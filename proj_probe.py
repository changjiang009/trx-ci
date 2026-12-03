import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== project files ===")
print(sh("find . -name '*.pbxproj' -o -name 'Package.swift' -o -name '*.xcodeproj' -maxdepth 3 | head"))

print("\n=== how is apptrace.framework referenced? ===")
print(sh("grep -n 'apptrace\\|libapptracecore' ThreeOneOSFive.xcodeproj/project.pbxproj 2>/dev/null | head -20"))

print("\n=== Frameworks build phase / embed phase names ===")
print(sh("grep -n 'PBXFrameworksBuildPhase\\|PBXCopyFilesBuildPhase\\|Embed Frameworks' ThreeOneOSFive.xcodeproj/project.pbxproj | head -20"))
