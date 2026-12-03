import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== who calls KernelExploit.run() and on which thread ===")
print(sh("grep -rn 'KernelExploit.run' --include=*.swift . "))

print("\n=== detectSupport ===")
print(sh("grep -rn 'func detectSupport' -A40 --include=*.swift . | head -50"))
