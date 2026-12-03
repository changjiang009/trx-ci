import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): recover from the init abort instead of dying

Global comparison against the reference package settles what kfd can and cannot
do here. Their kfd.framework/kfd is byte-identical to ours (165,920 bytes, 37
bytes apart - all of them mine). Their 0x10e9c still holds pacibsp, their
0x10448 still holds the original ldr, and every framework in that package
declares a dependency on @executable_path/libjailbreak.dylib:

  [2] 0xc @executable_path/libjailbreak.dylib

That file does not exist anywhere in the package, and no image in it exports
_gPrimitives or _gSystemInfo. So the reference does not patch kfd at all - it
runs the stock library and relies on a libjailbreak that is not shipped in the
paste we hold. Copying its bytes would not give us anything we do not already
have.

What we do know from the device log is precise:

  [info_init] done
  [puaf_init]: method_name = physpuppet
  Assertion failed: (kread_method != kread_kqueue_workloop_ctl),
                    function krkw_init, file krkw.h, line 76.

info_init completes and physpuppet is selected; the abort comes from the kread
method choice. With no libjailbreak to supply gSystemInfo, kfd's version
detection is garbage, so the method pick lands on kqueue_workloop_ctl and
krkw_init rejects it. No amount of instruction patching turns that into a
working kernel primitive - it is a missing runtime contract, not a bad branch.

So make the failure survivable rather than fatal. sigsetjmp before the call and
siglongjmp out of the handler: whatever signal kfd raises, the app logs the
fault address and pc_off to crash.log and continues running without kernel r/w
instead of vanishing from the home screen. The engine is marked -2 and every
later kfd_kread64/kwrite64 returns 0, so no caller can trip over the dead state.

This is the difference between "27.2.1 crashes" and "27.2.1 runs, exploit
unavailable, reason recorded".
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
