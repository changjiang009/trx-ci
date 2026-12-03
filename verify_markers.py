import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== all step markers now in KernelExploit.swift ===")
print(sh("grep -n 'DebugLogWriter.shared.write(\"step' ThreeOneOSFive/helpers/KernelExploit.swift"))

print("\n=== surrounding context ===")
print(sh("grep -n 'step: fetching koff' -A10 ThreeOneOSFive/helpers/KernelExploit.swift"))
