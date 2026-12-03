import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): weak-import the two libjailbreak symbols

dlopen still failed with:
  Symbol not found: _gPrimitives
  Expected in: <no uuid> unknown

The N_ABS retype was wrong: 0x144e8 does not belong to any section (__const
ends at 0x14458, __DATA_CONST ends at 0x14600), so dyld had nothing to resolve
against and fell back to the weak libjailbreak image.

Mark both as N_UNDF | N_WEAK_REF instead. A weak import that stays unresolved
binds to NULL and dlopen succeeds; the full ADRP+LDR sweep over __text shows
zero references to either symbol, so nothing ever dereferences the NULL.

The load command stays LC_LOAD_WEAK_DYLIB, which matches the import type.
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
