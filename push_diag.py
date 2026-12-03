import subprocess, re
R = "/root/trx-ci"

MSG = """diag(kfd): capture the library's own log and verify the call sites

kfd_init still dies with no output and no return value. Two blind spots:

1. kfd reports progress with printf/fprintf and through its exported
   g_kfd_log_fd, all of which go to a stdout nobody reads on iOS. Redirect fd 1,
   fd 2 and that log fd to Documents/kfd.log, unbuffered, before calling init, so
   whatever it managed to print is on disk when the process dies.

2. Add a runtime check that the two rewritten call sites are actually live:
   dladdr(kfd_init) gives the image base, and the words at base+0x10448 and
   base+0x10524 must read 0x9100a129 and 0x9100a108. If a rebuild ever restores
   the originals this line says so, instead of leaving us guessing at the next
   crash the way the last several rounds went.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:200])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:120])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
