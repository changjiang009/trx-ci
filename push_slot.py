import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): the primitive table was landing on _dynamic_system_info

0x18028 is not spare space. The __DATA symbol map says so plainly:

  0x18018  _g_kfd_log_fd
  0x18028  _dynamic_system_info
  0x18028  _gPrimitives        <- same address
  0x18160  _g_kfd_have_jmp
  0x18338  __MergedGlobals

So when exploit_init stored its two function pointers it wrote 16 bytes straight
over dynamic_system_info, and the next reader of that struct - during the info
stage of kfd_init - got garbage and faulted. That is the crash: not a missing
symbol, not a null deref, but a structure I had quietly overwritten two rounds
ago.

Move the table to 0x18400, past the last __DATA symbol and still inside the
segment's 0x18000..0x1c000 mapping:

  0x10448  add x9, x9, #0x400   (0x91100129)
  0x10524  add x8, x8, #0x400   (0x91100108)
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
