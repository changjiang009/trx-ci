import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== init_target_file ===")
print(sh("grep -n 'void init_target_file' -A45 kexploit_opa334.m"))
