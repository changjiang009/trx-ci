import subprocess
def sh(c, t=200):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== source at 0c41939 (what the OLD template was built from) ===")
print(sh("git show 0c41939:ThreeOneOSFive/helpers/Utils.swift | grep -n 'koff: rows\\|want=\\|used=\\|spec=' | head"))

print("\n=== source at c7c581e (NEW) ===")
print(sh("git show c7c581e:ThreeOneOSFive/helpers/Utils.swift | grep -n 'koff: rows\\|want=\\|used=\\|spec=' | head"))

print("\n=== all 'koff:' literals in NEW binary with offsets ===")
print(sh("grep -aob 'koff:' /root/ci_new/x/Payload/TRX.app/TRX | head -20"))

print("\n=== raw bytes around the first hits ===")
print(sh("for off in $(grep -aob 'koff:' /root/ci_new/x/Payload/TRX.app/TRX | cut -d: -f1 | head -6); do "
         "printf '%s: ' $off; dd if=/root/ci_new/x/Payload/TRX.app/TRX bs=1 skip=$off count=60 2>/dev/null | tr -c '[:print:]' '.' ; echo; done"))
