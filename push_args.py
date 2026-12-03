import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): call kfd_init with defined arguments

_puaf_init stores its first argument into the kfd struct before doing anything
else:

  0xa4cc  _puaf_init
  0xa4f0  str x1, [x0, #0x3d0]

_krkw_init likewise branches on its arguments at 0xd8a0. So kfd_init is not the
(void) function its prototype claims: it forwards four registers into the
sub-initialisers.

Calling it through `int (*)(void)` passed whatever happened to be in x0..x3 -
values that differ per launch, which is consistent with the base address and fd
number changing every run while the crash stayed put. Declare the four
parameters and pass zeros so the call is deterministic.

Also drop backtrace_symbols_fd from the crash handler: it allocates, malloc is
not async-signal-safe, and a deadlock inside the handler costs the whole file.
pc_off is what identifies the instruction; the flat trace was not worth the risk.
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
