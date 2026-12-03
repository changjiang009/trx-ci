import subprocess, re
R = "/root/trx-ci"

src = open(R + "/ThreeOneOSFive/helpers/Utils.swift", encoding="utf-8").read()
if "timeout: TimeInterval = 8" in src:
    src = src.replace("timeout: TimeInterval = 8", "timeout: TimeInterval = 4", 1)
    open(R + "/ThreeOneOSFive/helpers/Utils.swift", "w", encoding="utf-8").write(src)
    print("koff fetch timeout 8 -> 4s")
else:
    print("timeout default not found (already changed?)")

MSG = """feat(kprobe): report before the first risky kernel access, not 20s after it

Every crash so far left the panel with nothing: the watchdog's first tick was 20s,
so a fault inside kexploit_opa334() killed the process before any checkpoint was
uploaded.  The only evidence was the app being gone.

Upload once immediately, then at 2/5/10/15s before the old 20s cascade, and raise
the caps (pings 6->10, partials 12->20) so the early ticks are not swallowed.
Also cut the panel koff fetch timeout 8s->4s: a slow panel delayed the first risky
call and made the run look like a hang.

Nothing about offsets or the exploit itself changes here - this is purely so the
next attempt says which stage it died in.
"""

def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive/helpers/KernelExploit.swift ThreeOneOSFive/helpers/Utils.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:400])
if p.returncode != 0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)

p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:300])
print(sh("git log --oneline -1"))
