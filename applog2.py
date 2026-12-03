import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== find AppLog definition ===")
print(sh("grep -rn 'AppLog' --include=*.swift . | head -10"))
print("\n=== body ===")
print(sh("grep -rn 'class AppLog' -A55 --include=*.swift . | head -70"))
