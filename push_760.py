import subprocess, re, time
R = "/root/trx-ci"
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

MSG = """fix(koff): repair build break - `all` shadowed by stdlib

SwiftCompile failed on the previous commit:

    Utils.swift:760:37: error: generic parameter 'Storage' could not be inferred
    Utils.swift:760:41: error: value of type '(SIMDMask<Storage>) -> Bool' has no
                              member 'isEmpty'

`if let all = byName["all"] { ... }` binds `all` only inside the braces, so the
later `all.isEmpty` resolved to Swift's generic `all` and the build never produced
an IPA.  Rename the binding to `allRow` and append the match inside the same block.
"""

print(sh("git add ThreeOneOSFive/helpers/Utils.swift"))
p = subprocess.run(["git", "-c", "user.name=trx-ci", "-c", "user.email=trx-ci@localhost",
                    "commit", "-F", "-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:400])
if p.returncode != 0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)

p = subprocess.run(["git", "push", "origin", "main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}", "***", (p.stdout or "") + (p.stderr or "")).strip()[:300])
if p.returncode != 0:
    raise SystemExit(1)
print(sh("git log --oneline -1; git rev-parse HEAD origin/main"))
