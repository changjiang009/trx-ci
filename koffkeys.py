import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== koffVersionKeys ===")
print(sh("grep -n 'func koffVersionKeys' -A25 helpers/KernelExploit.swift"))
