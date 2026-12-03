import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== where the oob_read pwritev probe lives ===")
print(sh("grep -n 'oob_read pwritev' -B45 kexploit_opa334.m | head -70"))
