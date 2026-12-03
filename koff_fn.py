import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== pullKoffOverride full ===")
print(sh("grep -n 'func pullKoffOverride' -A80 helpers/Utils.swift"))

print("\n=== force unwraps in the whole helper file ===")
print(sh("grep -n '!$\\|!)\\|]!\\|)!' helpers/Utils.swift | grep -v '//' | head -20"))
