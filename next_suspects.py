import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/helpers", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== where is LocalNetworkGate.prepare heading? ===")
print(sh("sed -n '44,100p' LegacyTraceGate.swift"))

print("\n=== AlbumUploader upload path: does it touch private stuff? ===")
print(sh("sed -n '1,25p' AlbumUploader.swift"))
