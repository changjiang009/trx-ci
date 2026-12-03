import subprocess
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== KernelProbeReport ===")
print(sh("grep -n 'class KernelProbeReport' -A 90 ThreeOneOSFive/helpers/KernelExploit.swift | head -110"))
