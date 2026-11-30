"""Strictly verify the generated ios26_0 profile against the legacy 26.0 block.

Every base assignment and every SoC override must match the source exactly, and
each override group must contain exactly the keys the source sets.
"""
import json, re, sys

OM = r"C:\Users\Administrator\Desktop\PAYJS\iosapp\app\ThreeOneOSFive\kexploit\offsets.m"
JP = r"C:\Users\Administrator\Desktop\PAYJS\iosapp\app\tools\profiles.json"


def num(e):
    e = e.strip()
    if not re.fullmatch(r"[0-9a-fA-FxX+\-*() \t]+", e):
        raise ValueError(e)
    return int(eval(e, {"__builtins__": {}}, {}))


om = open(OM, encoding="latin-1").read()
data = json.load(open(JP, encoding="utf-8"))
prof = data["profiles"]["ios26_0"]

blk = om[om.index("// iOS 26.0.x"):]
blk = blk[:blk.index("    pac_mask = ~((1ULL")]

soc_flags = [("isA13Above", "a13"), ("isA15Above", "a15"), ("isA17Above", "a17"),
             ("gIsA18Above", "a18")]

# base = everything outside the if() blocks
base_src = {}
stripped = blk
for flag, _ in soc_flags:
    stripped = re.sub(r"if\(%s\)\s*\{.*?\n        \}" % flag, "", stripped, flags=re.S)
for m in re.finditer(r"(off_[a-z0-9_]+)\s*=\s*([0-9a-fA-FxX+\-*() \t]+)\s*;", stripped):
    base_src[m.group(1)] = num(m.group(2))

print("legacy base vars: %d   json base vars: %d" % (len(base_src), len(prof["base"])))
bad = 0
for k, v in base_src.items():
    jv = prof["base"].get(k)
    if jv != v:
        print("  base mismatch %-42s legacy=%#x json=%s" % (k, v, hex(jv) if jv is not None else None))
        bad += 1
extra = [k for k in prof["base"] if k not in base_src]
if extra:
    print("  base keys not in legacy:", extra)
    bad += len(extra)

for flag, jkey in soc_flags:
    m = re.search(r"if\(%s\)\s*\{\n(.*?)\n        \}" % flag, blk, re.S)
    src = {a.group(1): num(a.group(2)) for a in
           re.finditer(r"(off_[a-z0-9_]+)\s*=\s*([0-9a-fA-FxX+\-*() \t]+)\s*;", m.group(1))}
    js = prof["soc"].get(jkey) or {}
    print("%-12s legacy=%-3d json=%-3d" % (flag, len(src), len(js)))
    for k, v in src.items():
        if js.get(k) != v:
            print("   %-12s mismatch %-40s legacy=%#x json=%s" % (
                flag, k, v, hex(js[k]) if k in js else None))
            bad += 1
    for k in js:
        if k not in src:
            print("   %-12s extra key in json: %s" % (flag, k))
            bad += 1

print("\nRESULT:", "EXACT MATCH" if bad == 0 else "%d problems" % bad)
sys.exit(0 if bad == 0 else 1)