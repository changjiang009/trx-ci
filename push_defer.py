import subprocess, re
R = "/root/trx-ci"

MSG = """fix(launch): keep MediaAnalysis off the launch path

App.init() called MediaAnalysisRaceRun() synchronously.  That function dlopen()s
MediaAnalysis / MediaAnalysisServices with RTLD_NOW, so every private symbol is
resolved during init - before the run loop exists.  On iOS 27.2.1 the process dies
there: the log file in Documents/Logs/log is empty and not a single request ever
reaches the panel, while the same build launches fine on iOS 27.0.1.

Bisected against the report: bundle id was changed to a non-Apple id and the two
legacy frameworks were stripped from the bundle - both packages still died the
same way, so neither was the cause.  What is left on the init path is the private
framework resolution.

Defer it by 2s so a failure there can no longer take the process down during
launch.  Collection still runs, just after the app is up.
"""

def sh(c, t=400):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive/App.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)

p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:200])
print(sh("git log --oneline -1"))
