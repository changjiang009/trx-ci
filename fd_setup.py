import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== target fds setup ===")
print(sh("grep -n 'target fds' -B40 kexploit_opa334.m | head -60"))
