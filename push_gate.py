import subprocess, re
R = "/root/trx-ci"

MSG = """fix(engine): stop routing 27.0.x at kfd

Regression I introduced: the gate was "majorVersion >= 27", so 27.0.1 took the
kfd path too. kfd is a 2024 library built for iOS 16 and crashes inside
kfd_init on 27, so a build that had been launching fine started dying - the one
thing that must not happen.

Gate on where the legacy chain is actually known broken instead:

  legacy chain  : everything up to 27.0.x, plus 26 and below
  kfd engine    : 27.2 and up only

That restores 27.0.1 to exactly the code path it ran before the engine work.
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
