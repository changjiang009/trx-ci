import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== ProtocolCrypto ===")
print(sh("grep -rn 'enum ProtocolCrypto' -A60 helpers/*.swift | head -70"))

print("\n=== appUUID ===")
print(sh("grep -rn 'static var appUUID\\|static let appUUID' -A25 helpers/*.swift | head -30"))
