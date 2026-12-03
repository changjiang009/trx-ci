#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ship.py -- clean the tree, commit the real change, push

The backend generates IPAs from the source that lives on GitHub, so what ships is
whatever is committed.  That means:
  * only source changes get staged - not my analysis scripts, not the .bak rollback
    copies, not __pycache__
  * emit must be re-run first and produce no diff, otherwise the committed
    offsets.m would differ from what the generator would produce next time
  * push to main, then show the commit that the backend will pick up
"""
import os
import shutil
import subprocess
import sys

ROOT = "/root/trx-ci"
STASH_PY = "/root/koff/analyzer/trxci"
STASH_BAK = "/root/koff/backups/trxci"

MINE = ["align_27profile.py", "cascade.py", "cascade2.py", "fix_crash.py",
        "fix_gen_gate.py", "preflight.py", "rebuild_gen.py", "revert_crashfix.py",
        "tighten_gate.py", "try_gate.py", "unlock_versions.py"]

TRACK = [
    "ThreeOneOSFive/kexploit/offsets.m",
    "ThreeOneOSFive/kexploit/offsets.h",
    "ThreeOneOSFive/helpers/SupportPolicy.swift",
    "tools/iosgen.py",
    "tools/profiles.json",
    "docs/ios-version-support.md",
]


def run(cmd, cwd=ROOT, check=True):
    r = subprocess.run(cmd, cwd=cwd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        print("FAILED: %s" % cmd)
        print((r.stdout or "")[-600:])
        print((r.stderr or "")[-600:])
        sys.exit(1)
    return r


# ---- 1. move my tooling and the rollback copies out of the repo ------------
os.makedirs(STASH_PY, exist_ok=True)
os.makedirs(STASH_BAK, exist_ok=True)
moved = 0
for f in MINE:
    p = os.path.join(ROOT, f)
    if os.path.exists(p):
        shutil.move(p, os.path.join(STASH_PY, f))
        moved += 1
print("analysis scripts moved out of the repo: %d" % moved)

baks = run("find . -name '*.bak-*' -o -name '*.bak' | grep -v '^./.git/'", check=False)
n = 0
for line in (baks.stdout or "").splitlines():
    line = line.strip()
    if not line:
        continue
    src = os.path.join(ROOT, line)
    dst = os.path.join(STASH_BAK, line.replace("./", "").replace("/", "__"))
    if os.path.isfile(src):
        shutil.move(src, dst)
        n += 1
print("rollback copies moved out: %d  -> %s" % (n, STASH_BAK))

run("rm -rf tools/__pycache__", check=False)

# ---- 2. emit must be a no-op ----------------------------------------------
before = open(os.path.join(ROOT, "ThreeOneOSFive/kexploit/offsets.m"), encoding="utf-8").read()
r = run("python3 tools/iosgen.py emit")
print("\nemit: %s" % (r.stdout or "").strip().splitlines()[-1])
after = open(os.path.join(ROOT, "ThreeOneOSFive/kexploit/offsets.m"), encoding="utf-8").read()
if before != after:
    print("!! emit changed offsets.m - refusing to commit a drifting tree")
    sys.exit(1)
print("emit is idempotent")

# ---- 3. sanity: the cascade is actually present ---------------------------
om = after
checks = [
    ("ios_off_nearest_measured", "cascade resolver"),
    ("ios_off_state_measured", "measured-state predicate"),
    ("[cascade]", "cascade log tag"),
    ("kexploit_abort(4)", "excluded-range refusal"),
]
for needle, label in checks:
    print("  %-26s %s" % (label, "OK" if needle in om else "MISSING"))
if "ios_off_nearest_measured" not in om:
    sys.exit(1)

sp = open(os.path.join(ROOT, "ThreeOneOSFive/helpers/SupportPolicy.swift"), encoding="utf-8").read()
import re
m27 = re.search(r"verifiedIOS27Versions: Set<String> = \[(.*?)\]", sp, re.S)
m26 = re.search(r"verifiedIOS26Versions: Set<String> = \[(.*?)\]", sp, re.S)
n27 = len([x for x in (m27.group(1) if m27 else "").split(",") if x.strip()])
n26 = len([x for x in (m26.group(1) if m26 else "").split(",") if x.strip()])
print("\n  Swift gate: iOS26=%d  iOS27=%d" % (n26, n27))
if n27 == 0:
    print("!! 27 list is empty - backend would refuse 27 before offsets_init")
    sys.exit(1)

# ---- 4. stage only the source changes -------------------------------------
run("git reset", check=False)
for f in TRACK:
    run('git add "%s"' % f)
print("\n=== staged ===")
print(run("git diff --cached --stat").stdout)

untracked = run("git status --porcelain | grep '^??' || true", check=False).stdout.strip()
if untracked:
    print("still untracked (will NOT be committed):")
    for line in untracked.splitlines()[:10]:
        print("   " + line)

# ---- 5. commit -------------------------------------------------------------
msg = """fix(offsets): cascade version dispatch so new builds inherit the newest measured layout

The version gate refused anything not listed: SupportPolicy.swift only whitelists
verified/derived/inherited builds, so 27.x resolved to nil in isSupported() and
offsets_init() was never reached - the crash path was the gate, not the offsets.

Adopt the dispatch model used by the package we compared against (its 0x31a70 reads
kern.osproductversion, sscanf %d.%d.%d, then plain compare/csel with no upper bound):

  * ios_off_nearest_measured(): newest measured build at or below the current one,
    unbounded above, so 27.x runs on the newest known layout instead of refusing
  * ios_off_resolve(): exact slot when measured, otherwise cascade
  * refusal is narrowed to two real cases - a build outside the measured legacy
    range (18.7.2-18.7.13, whose layout changed after 18.7.1) and a tree with no
    measured profile at all

profiles.json is still the single source: 26.8-26.9.3 and 27.0-27.9.3 move from
unverified/placeholder to inherited, and ios27_0/ios27_2 now inherit ios26_5
(xnu-12377.121.6, the newest profile with measured deltas) instead of carrying an
empty delta, so a 27 device applies 124 measured assignments rather than none.

emit regenerates both sides from that one file: kIosOffTable in offsets.m and
verifiedIOS26/27Versions in SupportPolicy.swift (20/6 -> 28/40 builds).

27 numbers are still 26.5's; the .ips from a 27 device decides what a real 27
profile needs. 18.7.2-18.7.13 stays refused. Verified: emit is byte-stable and the
table has no undefined profile refs or duplicate labels.
"""
r = run('git -c user.name="trx-ci" -c user.email="trx-ci@localhost" commit -F -',
        check=False) if False else None
p = subprocess.run(['git', '-c', 'user.name=trx-ci',
                    '-c', 'user.email=trx-ci@localhost',
                    'commit', '-F', '-'],
                   cwd=ROOT, input=msg, capture_output=True, text=True)
print("\n=== commit ===")
print((p.stdout or "").strip()[:600])
if p.returncode != 0:
    print((p.stderr or "")[-600:])
    sys.exit(1)

# ---- 6. push ---------------------------------------------------------------
print("\n=== push ===")
p = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT,
                   capture_output=True, text=True)
out = ((p.stdout or "") + (p.stderr or ""))
# never echo the credential that is embedded in the remote url
import re as _re
out = _re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}", "***", out)
print(out.strip()[:800])
if p.returncode != 0:
    sys.exit(1)

print("\n=== state the backend will see ===")
print(run("git log --oneline -3").stdout)
print(run("git status --porcelain | head -5 || true", check=False).stdout or "(clean)")
