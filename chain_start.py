import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== first kprobe_add inside kexploit_opa334, and what precedes it ===")
print(sh("grep -n 'int kexploit_opa334' kexploit_opa334.m"))
print(sh("sed -n '1340,1400p' kexploit_opa334.m"))
