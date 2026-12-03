import subprocess, re
R = "/root/trx-ci"

MSG = """fix(trace): route step markers through the C writer

Documents/log2 stayed blank on device even after adding synchronize(), while
Documents/probe.log always carried the C-side records. The Swift writer is the
unreliable half, so stop depending on it: add probe_step() next to kprobe_boot()
using the same open/append/fsync/close path, and send every progress marker
through it.

Now the whole launch -> koff fetch -> chain entry sequence lands in one plaintext
file that survives a kill.
"""

def sh(c, t=400):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive/kexploit ThreeOneOSFive/helpers/KernelExploit.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:160])
print(sh("git log --oneline -1"))
