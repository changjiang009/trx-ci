import subprocess, os
R = "/root/trx-ci"
def sh(c):
    p = subprocess.run(c, shell=True, cwd=R, capture_output=True, text=True)
    return (p.stdout + p.stderr).rstrip()

print("=== workflow triggers ===")
print(sh("grep -nE 'push|branches|tags|workflow_dispatch|paths' .github/workflows/build-ipa.yml | head -20"))
print("\n=== HEAD ===")
print(sh("git log --oneline -3"))
print("\n=== does HEAD carry the koff order fix? ===")
print(sh("grep -n 'reversed()' ThreeOneOSFive/helpers/Utils.swift"))
print(sh("grep -c 'versionKeys.reversed' ThreeOneOSFive/helpers/Utils.swift"))
print("\n=== working tree ===")
print(sh("git status --porcelain"))
print("\n=== is HEAD pushed? ===")
print(sh("git rev-parse HEAD; git rev-parse origin/main"))
