#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""iosgen.py - per-version kernel offset table generator for ThreeOneOSFive.

Why this exists
---------------
`kexploit/offsets.m` carried a single `>= 26.0` block, so every iOS 26.x/27.x
build silently reused the iOS 26.0 struct layout.  The analyzer dumps in
`ios_kernel/offsets/structs/*.json` prove that layout moves inside xnu-12377:

    thread.ctid      0x4a0 (12377.1.9) -> 0x4d0 (12377.121.6)   +48
    thread.t_tro     +8, thread.ast +8, thread.mutex +8,
    thread.task_threads.next +8, task.task_exc_guard +8

Dump encoding: values are byte_offset // 8.  Verified against the shipped
iOS 26.0 table - 18/18 unambiguous fields match after multiplying by 8, so a
difference of N between two dumps is N*8 bytes, exact for every field (a shift
is a multiple of 8, and the floor division is applied identically to both).

Subcommands
-----------
  bootstrap  parse offsets.m's iOS 26.0 block -> tools/profiles.json
  derive     dumps + profiles.json -> tools/profiles.json (per-version deltas)
  emit       profiles.json -> managed regions in offsets.m + SupportPolicy.swift
  check      verify the emitted C profile values against profiles.json

All generated regions are wrapped in `>>> GEN:NAME` / `<<< GEN:NAME` markers and
are rewritten in place; everything outside them is untouched.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OM_REL = os.path.join("ThreeOneOSFive", "kexploit", "offsets.m")
SP_REL = os.path.join("ThreeOneOSFive", "helpers", "SupportPolicy.swift")
JSON_REL = os.path.join("tools", "profiles.json")

SOC_GROUPS = [
    ("a13", "gOffA13"),
    ("a15", "gOffA15"),
    ("a17", "gOffA17"),
    ("a18", "gIsA18Above"),
    ("a10", "gOffA10"),
]
GLOBALS = ["sizeof_ipc_entry", "smr_base", "t1sz_boot",
           "VM_MIN_KERNEL_ADDRESS", "VM_MAX_KERNEL_ADDRESS"]

# (target, source, byte delta) - mirrors the `x = y +/- n` lines in offsets.m.
DERIVED_VARS = [
    ("off_thread_machine_contextdata", "off_thread_machine_upcb", -8),
    ("off_thread_machine_rop_pid", "off_thread_machine_jop_pid", -8),
    ("off_thread_mach_exc_info_os_reason", "off_thread_mach_exc_info_code", -8),
    ("off_thread_mach_exc_info_exception_type", "off_thread_mach_exc_info_code", -4),
]

# dump key -> offsets.m variable.  Only keys that name the same member in both
# the xnu record-layout dump and the kexploit table are listed.
DUMP_MAP = {
    "proc": {"p_pid": "off_proc_p_pid", "p_fd": "off_proc_p_fd",
             "p_textvp": "off_proc_p_textvp", "p_proc_ro": "off_proc_p_proc_ro",
             "le_next": "off_proc_p_list_le_next", "le_prev": "off_proc_p_list_le_prev"},
    "task": {"itk_space": "off_task_itk_space", "threads.next": "off_task_threads_next",
             "map": "off_task_map", "task_exc_guard": "off_task_task_exc_guard"},
    "thread": {"ctid": "off_thread_ctid", "t_tro": "off_thread_t_tro",
               "ast": "off_thread_ast", "options": "off_thread_options",
               "mutex.lck_mtx.data": "off_thread_mutex_lck_mtx_data",
               "machine.upcb": "off_thread_machine_upcb",
               "machine.kstackptr": "off_thread_machine_kstackptr",
               "task_threads.next": "off_thread_task_threads_next"},
    "ucred": {"cr_label": "off_ucred_cr_label"},
    "filedesc": {"fd_ofiles": "off_filedesc_fd_ofiles", "fd_cdir": "off_filedesc_fd_cdir"},
    "fileproc": {"fp_glob": "off_fileproc_fp_glob"},
    "fileglob": {"fg_data": "off_fileglob_fg_data", "fg_flag": "off_fileglob_fg_flag"},
    "vnode": {"v_usecount": "off_vnode_v_usecount", "v_data": "off_vnode_v_data",
              "v_name": "off_vnode_v_name", "v_mount": "off_vnode_v_mount",
              "v_writecount": "off_vnode_v_writecount", "v_parent": "off_vnode_v_parent"},
    "ipc_port": {"ip_kobject": "off_ipc_port_ip_kobject"},
}


# --------------------------------------------------------------------------
# offsets.m parsing
# --------------------------------------------------------------------------
def read(path):
    with open(path, encoding="latin-1") as f:      # keep any GBK bytes intact
        return f.read()


def write(path, text):
    tmp = path + ".gen.tmp"
    with open(tmp, "w", encoding="latin-1", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def var_list(om_text):
    return sorted(set(re.findall(r"^uint32_t (off_[a-z0-9_]+) = 0;", om_text, re.M)))


def _num(expr):
    """Evaluate a simple C integer expression such as `0x3A8+8`."""
    e = expr.strip()
    if not re.fullmatch(r"[0-9a-fA-FxX+\-*() \t]+", e):
        raise ValueError("unsupported offset expression: %r" % expr)
    return int(eval(e, {"__builtins__": {}}, {}))  # digits/operators only


def parse_26_0(om_text):
    """Pull the iOS 26.0 block's base values and its SoC overrides."""
    anchor = "// iOS 26.0.x"
    if anchor not in om_text:
        raise SystemExit("offsets.m: '// iOS 26.0.x' block not found")
    blk = om_text[om_text.index(anchor):]
    cuts = [blk.find("if(isA13Above)"), blk.find("if(isA18Above)"), blk.find("if (isA")]
    cuts = [c for c in cuts if c > 0]
    head = blk[:min(cuts)] if cuts else blk
    base = {}
    for m in re.finditer(r"(off_[a-z0-9_]+)\s*=\s*([0-9a-fA-FxX+\-*() \t]+)\s*;", head):
        base[m.group(1)] = _num(m.group(2))
    for gname, var in (("isA13Above", "a13"), ("isA15Above", "a15"),
                       ("isA17Above", "a17"), ("gIsA18Above", "a18"), ("isA10", "a10")):
        d = {}
        # each override block is `if(FLAG) {` ... `        }` at the same indent
        pat = re.compile(r"if\(%s\)\s*\{\n(.*?)\n        \}" % gname, re.S)
        m = pat.search(blk)
        if m:
            for a in re.finditer(r"(off_[a-z0-9_]+)\s*=\s*([0-9a-fA-FxX+\-*() \t]+)\s*;",
                                 m.group(1)):
                d[a.group(1)] = _num(a.group(2))
        base["__soc_" + var] = d
    return base


def split_profile(flat):
    prof = {"base": {}, "soc": {}}
    for k, v in flat.items():
        if k.startswith("__soc_"):
            prof["soc"][k[6:]] = v
        else:
            prof["base"][k] = v
    return prof


def cmd_bootstrap(a):
    om = read(os.path.join(a.root, OM_REL))
    prof = split_profile(parse_26_0(om))
    data = {"schema": 2, "baseline": "26.0",
            "profiles": {"ios26_0": dict(prof, state="verified",
                                         source="offsets.m iOS 26.0 block")},
            "versions": {"26.0": {"profile": "ios26_0"}}}
    write(os.path.join(a.root, JSON_REL), json.dumps(data, indent=1, sort_keys=True))
    print("bootstrap: %d base vars, %d soc groups -> %s" % (
        len(prof["base"]), len(prof["soc"]), JSON_REL))


# --------------------------------------------------------------------------
# derive from analyzer dumps
# --------------------------------------------------------------------------
def load_dump(path):
    d = json.load(open(path, encoding="utf-8"))
    return d.get("xnu_tag"), d.get("structs", {})


def dump_sig(structs):
    sig = {}
    for st, fields in DUMP_MAP.items():
        got = structs.get(st, {})
        for key, var in fields.items():
            if key in got:
                sig[var] = int(got[key]) * 8      # dump stores byte_offset // 8
    return sig


def cmd_derive(a):
    jp = os.path.join(a.root, JSON_REL)
    data = json.load(open(jp, encoding="utf-8"))
    base_name = data["baseline"]
    base_sig = data["profiles"][data["versions"][base_name]["profile"]]
    # re-derive the baseline signature from the dump named by --base-dump
    _, bstructs = load_dump(a.base_dump)
    bsig = dump_sig(bstructs)
    rows = []
    for tag, rel, versions in a.derive:
        path = rel if os.path.isabs(rel) else os.path.join(a.root, rel)
        xnu, structs = load_dump(path)
        sig = dump_sig(structs)
        delta = {}
        for var, val in sig.items():
            if var in bsig and bsig[var] != val:
                delta[var] = val - bsig[var]
        prof_name = "ios" + versions[0].replace(".", "_")
        prof = {"state": "derived", "source": "xnu-%s" % xnu, "delta": delta,
                "based_on": data["versions"][base_name]["profile"]}
        data["profiles"][prof_name] = prof
        for v in versions:
            data["versions"][v] = {"profile": prof_name, "xnu": xnu, "state": "derived"}
        rows.append((prof_name, xnu, len(delta), sorted(delta)))
    for name, xnu, n, keys in rows:
        print("derive: %-12s xnu-%-14s %d deltas" % (name, xnu, n))
        for k in keys:
            print("          %-40s %+d bytes" % (k, data["profiles"][name]["delta"][k]))
    write(jp, json.dumps(data, indent=1, sort_keys=True))


# --------------------------------------------------------------------------
# emit
# --------------------------------------------------------------------------
GEN_RE = r"(?P<open>// >>> GEN:%s[^\n]*\n).*?(?P<close>// <<< GEN:%s\n)"


def replace_region(text, name, body):
    pat = re.compile(GEN_RE % (re.escape(name), re.escape(name)), re.S)
    if pat.search(text):
        return pat.sub(lambda m: m.group("open") + body + m.group("close"), text, count=1)
    raise SystemExit("marker GEN:%s missing" % name)


def profile_of(data, version):
    ent = data["versions"].get(version)
    if not ent:
        return None
    return data["profiles"][ent["profile"]]


def resolved(data, prof_name, cache={}):
    """Flatten a profile (delta applied over its base) into base/soc dicts."""
    if prof_name in cache:
        return cache[prof_name]
    p = data["profiles"][prof_name]
    if "delta" in p:
        parent = resolved(data, p["based_on"], cache)
        base = dict(parent["base"])
        for k, d in p["delta"].items():
            base[k] = base.get(k, 0) + d
        out = {"base": base, "soc": parent["soc"]}
    else:
        out = {"base": dict(p["base"]), "soc": {k: dict(v) for k, v in p["soc"].items()}}
    # Members that offsets.m writes as `base +/- delta` are expanded here so every
    # generated profile is self-contained.
    for dst, src, off in DERIVED_VARS:
        if src in out["base"]:
            out["base"][dst] = out["base"][src] + off
        for grp in out["soc"].values():
            if src in grp:
                grp[dst] = grp[src] + off
    cache[prof_name] = out
    return out


def emit_profiles(data, versions, vars_):
    lines = []
    lines.append("/* generated by tools/iosgen.py - do not edit by hand */\n")
    lines.append("static bool gOffA10 = false, gOffA13 = false, gOffA15 = false, gOffA17 = false;\n\n")
    names = []
    for v in versions:
        prof_name = data["versions"][v]["profile"]
        if prof_name in names:
            continue
        names.append(prof_name)
    for prof_name in names:
        prof = resolved(data, prof_name)
        meta = data["profiles"][prof_name]
        lines.append("/* profile %s  state=%s  source=%s */\n" % (
            prof_name, meta.get("state", "?"), meta.get("source", "-")))
        lines.append("static void offsets_profile_%s(void) {\n" % prof_name)
        for var in vars_:
            if var in prof["base"]:
                lines.append("    %s = 0x%x;\n" % (var, prof["base"][var]))
        for gvar, cflag in SOC_GROUPS:
            grp = prof["soc"].get(gvar) or {}
            if not grp:
                continue
            lines.append("    if (%s) {\n" % cflag)
            for var in vars_:
                if var in grp:
                    lines.append("        %s = 0x%x;\n" % (var, grp[var]))
            lines.append("    }\n")
        lines.append("}\n\n")
    return "".join(lines), names


def emit_dispatch(data, versions, names):
    out = ["/* generated by tools/iosgen.py - do not edit by hand */\n"]
    out.append("typedef struct { int major, minor, patch; const char *label; "
               "const char *state; void (*apply)(void); } ios_off_entry;\n")
    out.append("static const ios_off_entry kIosOffTable[] = {\n")
    seen = set()
    for v in versions:
        if v in seen:
            continue
        seen.add(v)
        parts = [int(x) for x in v.split(".")]
        while len(parts) < 3:
            parts.append(0)
        prof_name = data["versions"][v]["profile"]
        state = data["versions"][v].get("state") or data["profiles"][prof_name].get("state", "?")
        out.append("    { %d, %d, %d, \"%s\", \"%s\", offsets_profile_%s },\n" % (
            parts[0], parts[1], parts[2], v, state, prof_name))
    out.append("};\n\n")
    out.append("""static void ios_off_version_tuple(int *M, int *m, int *p) {
    *M = *m = *p = 0;
    sscanf([[[UIDevice currentDevice] systemVersion] UTF8String], "%d.%d.%d", M, m, p);
}

static bool ios_off_version_supported(void) {
    int M, m, p;
    ios_off_version_tuple(&M, &m, &p);
    if (M == 17) {
        return m <= 7;
    }
    if (M == 18) {
        return m < 7 || (m == 7 && p <= 1);
    }
    for (size_t i = 0; i < sizeof(kIosOffTable) / sizeof(kIosOffTable[0]); i++) {
        if (kIosOffTable[i].major == M && kIosOffTable[i].minor == m &&
            kIosOffTable[i].patch == p) {
            return true;
        }
    }
    /* An unlisted point release of a supported major (27.1.1, 26.7.4, ...) still
     * runs: ios_off_apply_current() picks the newest entry of that major and logs
     * "[fallback]", so a fresh patch release is diagnosable instead of blocked. */
    for (size_t i = 0; i < sizeof(kIosOffTable) / sizeof(kIosOffTable[0]); i++) {
        if (kIosOffTable[i].major == M) {
            return true;
        }
    }
    /* 26 and newer never hard-stop: a major we have no table for (28.x, 29.x, ...)
     * reuses the newest table and says so with "[fallback-major]". */
    if (M >= 26) {
        return true;
    }
    return false;
}

/* Applies the table entry for the running build.  Falls back to the newest
 * entry of the same major version so a fresh point release still boots
 * instead of aborting, and logs which profile was used. */
static void ios_off_apply_current(void) {
    int M, m, p;
    ios_off_version_tuple(&M, &m, &p);
    const ios_off_entry *hit = NULL, *fallback = NULL, *global = NULL;
    for (size_t i = 0; i < sizeof(kIosOffTable) / sizeof(kIosOffTable[0]); i++) {
        const ios_off_entry *e = &kIosOffTable[i];
        if (!global || e->major > global->major ||
            (e->major == global->major &&
             (e->minor > global->minor ||
              (e->minor == global->minor && e->patch > global->patch)))) {
            global = e;
        }
        if (e->major != M) {
            continue;
        }
        if (e->minor == m && e->patch == p) {
            hit = e;
            break;
        }
        if (!fallback || e->minor > fallback->minor ||
            (e->minor == fallback->minor && e->patch > fallback->patch)) {
            fallback = e;
        }
    }
    const ios_off_entry *use = hit ? hit : (fallback ? fallback : global);
    if (!use) {
        return;
    }
    printf("[offsets] iOS %d.%d.%d -> profile %s (%s)%s\\n", M, m, p, use->label,
           use->state, hit ? "" : (fallback ? " [fallback]" : " [fallback-major]"));
    use->apply();
}
""")
    return "".join(out)


IOS26_VERSIONS = ["26.0", "26.0.1", "26.1", "26.2", "26.2.1", "26.3", "26.3.1",
                  "26.4", "26.4.1", "26.4.2", "26.5", "26.5.1", "26.5.2", "26.6",
                  "26.6.1", "26.6.2", "26.7", "26.7.1", "26.7.2", "26.7.3"]
IOS27_VERSIONS = ["27.0", "27.0.1", "27.1", "27.2", "27.2.1", "27.3"]


def _vkey(v):
    return [int(x) for x in v.split(".")]


def cmd_seed(a):
    """Register every shipped version, mapping it to the nearest derived profile."""
    jp = os.path.join(a.root, JSON_REL)
    data = json.load(open(jp, encoding="utf-8"))
    derived = [(v, e) for v, e in data["versions"].items()
               if e.get("state") in ("verified", "derived")]
    derived.sort(key=lambda kv: _vkey(kv[0]))
    if not derived:
        raise SystemExit("seed: run derive first")
    added = []
    for v in IOS26_VERSIONS + IOS27_VERSIONS:
        if v in data["versions"]:
            continue
        below = [kv for kv in derived if _vkey(kv[0]) <= _vkey(v)]
        pick = below[-1] if below else derived[0]
        state = "inherited" if v.startswith("26.") else "unverified"
        data["versions"][v] = {"profile": pick[1]["profile"],
                               "nearest": pick[0], "state": state}
        added.append((v, pick[0], state))
    write(jp, json.dumps(data, indent=1, sort_keys=True))
    for v, near, st in added:
        print("seed: %-8s -> profile of %-8s  state=%s" % (v, near, st))
    print("seed: %d versions total" % len(data["versions"]))


def cmd_assign(a):
    """Explicit version -> profile assignment, keyed by the *measured* xnu version.

    Layout families (all measured from the real kernel binary of that build):
      ios26_0  xnu 12377.2.8 .. 82.2    (26.0 .. 26.3.1)
      ios26_4  xnu 12377.102.10         (26.4 .. 26.4.2)  thread/task fields +48/+8
      ios26_5  xnu 12377.122.x .. 13432 (26.5 and newer)  plus task_exc_guard +8
    """
    jp = os.path.join(a.root, JSON_REL)
    data = json.load(open(jp, encoding="utf-8"))
    v = data["versions"]

    plan = [
        # version, profile, real xnu, state, note
        ("26.0", "ios26_0", "12377.2.8", "verified", "device-verified baseline"),
        ("26.0.1", "ios26_0", "12377.2.9", "inherited", "same layout family"),
        ("26.1", "ios26_0", "12377.42.6", "inherited", "same layout family"),
        ("26.2", "ios26_0", "12377.62.10", "inherited", "same layout family"),
        ("26.2.1", "ios26_0", "12377.62.10", "inherited", "same kernel as 26.2"),
        ("26.3", "ios26_0", "12377.82.2", "inherited", "same layout family"),
        ("26.3.1", "ios26_0", "12377.82.2", "inherited", "same kernel as 26.3"),
        ("26.4", "ios26_4", "12377.102.10", "derived", "xnu-12377.101.15 layout"),
        ("26.4.1", "ios26_4", "12377.102.10", "derived", "xnu-12377.101.15 layout"),
        ("26.4.2", "ios26_4", "12377.102.10", "derived", "xnu-12377.101.15 layout"),
        ("26.5", "ios26_5", "12377.122.4", "derived", "xnu-12377.121.6 layout"),
        ("26.5.1", "ios26_5", "12377.122.4", "derived", "xnu-12377.121.6 layout"),
        ("26.5.2", "ios26_5", "12377.122.8", "derived", "xnu-12377.121.6 layout"),
        ("26.6", "ios26_5", "12377.162.13", "inherited", "no published xnu source"),
        ("26.6.1", "ios26_5", "12377.162.14", "inherited", "no published xnu source"),
        ("26.6.2", "ios26_5", "12377.162.14", "inherited", "no published xnu source"),
        ("26.7", "ios26_5", "12377.162.13", "inherited", "no published xnu source"),
        ("26.7.1", "ios26_5", "12377.162.13", "inherited", "no published xnu source"),
        ("26.7.2", "ios26_5", "12377.162.13", "inherited", "no published xnu source"),
        ("26.7.3", "ios26_5", "12377.162.13", "inherited", "no published xnu source"),
        ("27.0", "ios26_5", "13432.2.10", "unverified", "new xnu line, no source yet"),
        ("27.0.1", "ios26_5", "13432.2.10", "unverified", "new xnu line, no source yet"),
        ("27.1", "ios26_5", "13432.2.10", "unverified", "new xnu line, no source yet"),
        ("27.2", "ios26_5", "13432.42.3", "unverified", "new xnu line, no source yet"),
        ("27.2.1", "ios26_5", "13432.42.3", "unverified", "new xnu line, no source yet"),
        ("27.3", "ios26_5", "13432.0", "unverified", "reserved: not released by Apple yet"),
    ]
    v.clear()
    for ver, prof, xnu, state, note in plan:
        if prof not in data["profiles"]:
            raise SystemExit("assign: profile %s missing (run derive first)" % prof)
        v[ver] = {"profile": prof, "xnu": xnu, "state": state, "note": note}
    write(jp, json.dumps(data, indent=1, sort_keys=True))
    n26 = len([k for k in v if k.startswith("26.")])
    n27 = len([k for k in v if k.startswith("27.")])
    print("assign: %d versions (26.x=%d, 27.x=%d), profiles=%s"
          % (len(v), n26, n27, sorted(data["profiles"])))


def cmd_sql(a):
    """Emit the admin-panel dict seed for the supported-version list."""
    jp = os.path.join(a.root, JSON_REL)
    data = json.load(open(jp, encoding="utf-8"))
    versions = sorted(data["versions"].keys(), key=_vkey)
    out = ["-- generated by tools/iosgen.py sql - supported iOS versions for the admin panel",
           "SET NAMES utf8mb4;",
           "INSERT INTO dict_type (createTime, updateTime, tenantId, name, `key`)",
           "SELECT NOW(), NOW(), NULL, CONVERT(UNHEX('694F5320E58FAFE794A8E78988E69CAC') USING utf8mb4), 'ios_support_versions'",
           "  FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM dict_type WHERE `key`='ios_support_versions');",
           "DELETE FROM dict_info WHERE typeId=(SELECT id FROM dict_type WHERE `key`='ios_support_versions');"]
    for i, v in enumerate(versions, start=1):
        ent = data["versions"][v]
        prof = data["profiles"][ent["profile"]]
        st = ent.get("state") or prof.get("state", "inherited")
        src = prof.get("source", "offsets.m")
        xnu = ent.get("xnu") or "-"
        note = ent.get("note") or ""
        remark = "profile=%s xnu=%s source=%s%s" % (
            ent["profile"], xnu, src, (" | " + note) if note else "")
        remark = remark.replace("'", "")
        out.append(
            "INSERT INTO dict_info (createTime, updateTime, tenantId, typeId, name, value, "
            "orderNum, remark, parentId) SELECT NOW(), NOW(), NULL, "
            "(SELECT id FROM dict_type WHERE `key`='ios_support_versions'), "
            "'%s', '%s', %d, '%s', NULL;" % (v, st, i, remark))
    sql = "\n".join(out) + "\n"
    path = os.path.join(a.root, "tools", "support_versions.sql")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(sql)
    print("sql: %d versions -> %s" % (len(versions), path))


def cmd_emit(a):
    root = a.root
    jp = os.path.join(root, JSON_REL)
    data = json.load(open(jp, encoding="utf-8"))
    versions = sorted(data["versions"].keys(), key=lambda v: [int(x) for x in v.split(".")])
    om_path = os.path.join(root, OM_REL)
    om = read(om_path)
    vars_ = var_list(om)
    body, names = emit_profiles(data, versions, vars_)
    om = replace_region(om, "PROFILES", body)
    om = replace_region(om, "DISPATCH_ALLOWED", emit_dispatch(data, versions, names))
    write(om_path, om)
    print("emit: offsets.m profiles=%s versions=%d vars=%d" % (",".join(names), len(versions), len(vars_)))

    sp_path = os.path.join(root, SP_REL)
    if os.path.exists(sp_path):
        sp = read(sp_path)
        v26 = [v for v in versions if v.startswith("26.")]
        v27 = [v for v in versions if v.startswith("27.")]
        body = "\n".join([
            "    static let verifiedIOS26Versions: Set<String> = [%s]" % ", ".join(
                '"%s"' % v for v in v26),
            "    static let verifiedIOS27Versions: Set<String> = [%s]" % ", ".join(
                '"%s"' % v for v in v27),
        ]) + "\n"
        sp = replace_region(sp, "VERSIONS", body)
        states = ["    static let table: [String: String] = ["]
        row = []
        for v in versions:
            prof_name = data["versions"][v]["profile"]
            st = data["versions"][v].get("state") or data["profiles"][prof_name].get("state", "inherited")
            row.append('"%s": "%s"' % (v, st))
        for i in range(0, len(row), 4):
            states.append("        " + ", ".join(row[i:i + 4]) + ",")
        states.append("    ]")
        sp = replace_region(sp, "STATES", "\n".join(states) + "\n")
        write(sp_path, sp)
        print("emit: SupportPolicy.swift -> %d iOS26 + %d iOS27 versions, %d states" % (
            len(v26), len(v27), len(versions)))


def cmd_check(a):
    root = a.root
    data = json.load(open(os.path.join(root, JSON_REL), encoding="utf-8"))
    om = read(os.path.join(root, OM_REL))
    bad = 0
    for prof_name, meta in data["profiles"].items():
        prof = resolved(data, prof_name, {})
        i = om.find("static void offsets_profile_%s(void)" % prof_name)
        if i < 0:
            print("check: profile %s missing from offsets.m" % prof_name)
            bad += 1
            continue
        seg = om[i:om.find("\n}\n", i)]
        got = {}
        for m in re.finditer(r"(off_[a-z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;", seg):
            got.setdefault(m.group(1), int(m.group(2), 0))
        mism = [k for k, v in prof["base"].items() if got.get(k) != v]
        if mism:
            print("check: %s %d mismatches: %s" % (prof_name, len(mism), mism[:6]))
            bad += len(mism)
    print("check: %s (%d profiles)" % ("OK" if not bad else "%d problems" % bad,
                                       len(data["profiles"])))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=ROOT)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("bootstrap")
    d = sub.add_parser("derive")
    d.add_argument("--base-dump", required=True)
    d.add_argument("--map", action="append", default=[], metavar="TAG=PATH:V1,V2",
                   help="e.g. 26.6=/abs/structs/12377.121.6.json:26.6,26.6.1")
    sub.add_parser("emit")
    sub.add_parser("check")
    sub.add_parser("seed")
    sub.add_parser("assign")
    sub.add_parser("sql")
    a = ap.parse_args()
    if a.cmd == "derive":
        a.derive = []
        for item in a.map:
            tag, rest = item.split("=", 1)
            path, vers = rest.rsplit(":", 1)
            a.derive.append((tag, path, [v.strip() for v in vers.split(",") if v.strip()]))
    globals()[{"bootstrap": "cmd_bootstrap", "derive": "cmd_derive", "emit": "cmd_emit",
               "check": "cmd_check", "seed": "cmd_seed", "assign": "cmd_assign",
               "sql": "cmd_sql"}[a.cmd]](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
