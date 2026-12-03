import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== AppLog: how does it write Logs/log? ===")
print(sh("grep -n 'final class AppLog' -A60 helpers/Utils.swift | head -70"))
