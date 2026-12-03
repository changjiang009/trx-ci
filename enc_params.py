import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== encryptedParams ===")
print(sh("grep -n 'func encryptedParams' -A45 helpers/Utils.swift"))

print("\n=== deviceParams ===")
print(sh("grep -n 'func deviceParams' -A30 helpers/Utils.swift"))
