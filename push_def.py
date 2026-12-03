import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): give gPrimitives and gSystemInfo real writable storage

kfd_init crashed immediately after "calling kfd_init()". The cause is visible in
_exploit_init:

  0x10444  adrp x9, 0x14000
  0x10448  ldr  x9, [x9, 0x278]     ; x9 = gPrimitives
  0x1045c  str  x16, [x9, 0x0]      ; write a function pointer
  0x1046c  str  x16, [x9, 0x8]      ; write a second one

exploit_init populates the primitive table, exploit_deinit reads the entries back
and compares them. The earlier weak-import fix made the symbol resolve to NULL,
so the first `str` was a null dereference - which is exactly the hard crash with
no return value.

Two changes:

1. Define both symbols as N_SECT in __DATA.__common (section 13, zerofill):
     _gPrimitives -> 0x18028
     _gSystemInfo -> 0x18100
   Zerofill means there are no file bytes to reconcile and __DATA is mapped
   writable, so exploit_init's stores land somewhere valid.

2. Point the chained import entries at lib_ordinal 0 (self) instead of 3, and
   clear the weak bit. dyld now resolves the slot against the local definition
   rather than searching the absent libjailbreak image.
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
