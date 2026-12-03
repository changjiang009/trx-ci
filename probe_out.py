import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== kprobe_add: where printf happens ===")
print(sh("grep -n 'printf(\"\\[PROBE\\]' -B3 -A3 ThreeOneOSFive/kexploit/kexploit_opa334.m"))

print("\n=== is there a Swift-side hook for kprobe lines? ===")
print(sh("grep -n 'kprobe_add\\|kprobe_json' ThreeOneOSFive/kexploit/kexploit_opa334.h"))

print("\n=== how big is the trace buffer ===")
print(sh("grep -n 'KPROBE_MAX' ThreeOneOSFive/kexploit/kexploit_opa334.m"))
