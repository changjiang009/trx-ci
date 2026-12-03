import subprocess
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== KernelExploit.run() full ===")
print(sh("sed -n '40,140p' ThreeOneOSFive/helpers/KernelExploit.swift"))

print("\n=== kexploit_abort + failure handling ===")
print(sh("sed -n '1,90p' ThreeOneOSFive/kexploit/kexploit_opa334.m"))
