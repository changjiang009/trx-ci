import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== DebugLogWriter: file name + what it logs ===")
print(sh("grep -rn 'class DebugLogWriter' -A45 --include=*.swift . | head -60"))

print("\n=== maybeAutoRunKernelExploit + refresh ===")
print(sh("sed -n '180,215p' App.swift"))
