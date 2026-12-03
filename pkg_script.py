import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== scripts/package-ipa.sh ===")
print(sh("cat scripts/package-ipa.sh"))

print("\n=== how does the app target copy Frameworks/ dir? ===")
print(sh("grep -n 'Frameworks' ThreeOneOSFive.xcodeproj/project.pbxproj | head -20"))

print("\n=== OTHER_LDFLAGS / build settings ===")
print(sh("grep -n 'OTHER_LDFLAGS\\|LD_RUNPATH\\|FRAMEWORK_SEARCH' ThreeOneOSFive.xcodeproj/project.pbxproj | head -10"))
