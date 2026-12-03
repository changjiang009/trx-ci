import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): set weak_import in the chained import table

Previous attempts patched the symtab (n_type / n_desc) and the LC_LOAD_DYLIB
cmd. dyld4 never reads either for this binary: kfd is linked with
LC_DYLD_CHAINED_FIXUPS, so bind targets come from the import table, where the
weak bit is a field of its own.

  idx 79  lib=3  weak=0  _gPrimitives   0x75003
  idx 80  lib=3  weak=0  _gSystemInfo   0x76a03

Set bit 8 on both entries. The symbol then resolves to NULL when libjailbreak
is absent instead of failing the whole dlopen, which is what the device kept
reporting:

  Symbol not found: _gPrimitives
  Expected in: <no uuid> unknown

Nothing dereferences those pointers - the ADRP+LDR sweep over __text finds zero
references to either - so a NULL bind is inert.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:200])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:120])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
