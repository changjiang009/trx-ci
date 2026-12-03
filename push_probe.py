import subprocess, re
R = "/root/trx-ci"

MSG = """feat(probe): write the [PROBE] trail to a plaintext file

kprobe_add() printed to stdout, which setupLogCapture() redirects into AppLog.
AppLog AES-encrypts every line and drops lines containing Chinese or "/api", so
the stage trail was never readable on the device - and the in-app log file came
back looking blank in the Files app.

Append each record to Documents/probe.log as plaintext: open/append/fsync/close
per line, under a mutex, with the path resolved once from $HOME. No buffering, so
a panic or a kill still leaves every stage that ran.
"""

def sh(c, t=400):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive/kexploit/kexploit_opa334.m ThreeOneOSFive/helpers/DebugLogWriter.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:200])
print(sh("git log --oneline -2"))
