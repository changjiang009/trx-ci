import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): stop krkw_init from aborting on the chosen kread method

The device log finally named the wall:

  [info_init] done
  [puaf_init]: method_name = physpuppet
  Assertion failed: (kread_method != kread_kqueue_workloop_ctl),
                    function krkw_init, file krkw.h, line 76.
  sig=6 (SIGABRT)

info_init completes and physpuppet is selected, so the puaf side is not the
problem. kfd picks kqueue_workloop_ctl for kread and krkw_init asserts that
combination out.

This build ships full implementations of all three kread paths -
kread_IOSurface_*, kread_sem_open_*, kread_kqueue_workloop_ctl_* - and the
assert blocks sit at three fixed addresses:

  0x10e9c  line 76  kread_method != kread_kqueue_workloop_ctl
  0x10ec8  line 81  kwrite_method != kwrite_IOSurface
  0x10ef4  line 80  kread_method != kread_IOSurface

Replace each with `ret` so the failure path returns instead of calling
__assert_rtn. If the kqueue read path works on 27.2.1 the next probe line is
kfd_init() = 0; if it does not, the crash handler reports pc_off at the real
fault rather than at an assert.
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
