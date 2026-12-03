import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== the chain call site ===")
print(sh("sed -n '88,102p' ThreeOneOSFive/helpers/KernelExploit.swift"))

print("\n=== is kfd_engine.m in the project? (pbxproj / sources) ===")
print(sh("grep -c 'kexploit_opa334.m' ThreeOneOSFive.xcodeproj/project.pbxproj"))
print(sh("grep -n 'kexploit_opa334.m' ThreeOneOSFive.xcodeproj/project.pbxproj | head"))
