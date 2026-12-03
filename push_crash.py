import subprocess, re
R = "/root/trx-ci"

MSG = """diag(kfd): catch the fault inside kfd_init and leave a backtrace

kfd_init runs _info_init, _puaf_init, _krkw_init, _perf_init in that order and
one of them takes the process down with no output. Nothing in the app can report
it afterwards, so install handlers for SIGSEGV/SIGBUS/SIGILL/SIGABRT/SIGTRAP/
SIGFPE before the call and write from the handler itself:

  [CRASH] sig=11 addr=<fault> pc=<pc> lr=<lr> fp=<fp> sp=<sp>
  [CRASH] kfd_base=<base> pc_off=<pc-base> lr_off=<lr-base>
  <backtrace via backtrace_symbols_fd>

The descriptor for Documents/crash.log is opened before init and only write(2) is
used inside the handler. pc_off converts straight into a kfd file offset for
disassembly, which is the whole point - the last several rounds were spent
guessing at the crash site instead of reading it.

Unrelated to 27.0.x: this lives in kfd_engine_run, which only 27.2+ reaches.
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
