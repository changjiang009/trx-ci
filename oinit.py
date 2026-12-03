import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== offsets_init body ===")
print(sh("grep -n 'void offsets_init' -A70 offsets.m | head -80"))
