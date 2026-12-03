import subprocess
def sh(c, t=900):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== the exact init block ===")
print(sh("sed -n '8,45p' ThreeOneOSFive/App.swift"))

print("\n=== does anything else at init touch private frameworks? ===")
print(sh("grep -rn 'dlopen\\|NSClassFromString' ThreeOneOSFive/App.swift ThreeOneOSFive/helpers/AlbumUploader.swift ThreeOneOSFive/helpers/Utils.swift | head -10"))
