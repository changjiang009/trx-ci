import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): address the primitive table directly, drop the symbol lookup

Previous build got one error further and said:

  Symbol not found: _gPrimitives
  Expected in: <kfd itself>

lib_ordinal 0 did route the lookup into kfd, but an N_SECT symbol that was never
exported is not in the export trie, so dyld still could not satisfy it.

Stop asking dyld. The two sites are known instructions:

  _exploit_init   0x10444  adrp x9, 0x14000
                  0x10448  ldr  x9, [x9, #0x278]   ; -> gPrimitives
  _exploit_deinit 0x10520  adrp x8, 0x14000
                  0x10524  ldr  x8, [x8, #0x278]

Rewrite them to address __DATA.__common directly, which is position independent
and needs no relocation:

  0x10448 -> add x9, x9, #0x28     ; 0x90000049 / 0x9100A129
  0x10524 -> add x8, x8, #0x28     ; 0x90000048 / 0x9100A108

exploit_init then stores its two function pointers at 0x18028 and reads them back
from the same place in deinit. The import entries stay weak so dyld ignores the
now-unused slots instead of failing the load.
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
