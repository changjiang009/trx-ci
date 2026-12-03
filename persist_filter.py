import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== does shouldPersistToFile drop [PROBE] lines? ===")
print(sh("grep -n 'func shouldPersistToFile' -A25 ThreeOneOSFive/helpers/Utils.swift"))
