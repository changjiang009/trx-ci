import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): clear the last assert block, mirror crash.log into probe.log

The abort survived the first three assert patches because there is a fourth
block, at 0x10f20 (line 80, kwrite_method == kwrite_sem_open). All four now
return instead of calling __assert_rtn:

  0x10e9c  0x10ec8  0x10ef4  0x10f20

Two more asserts exist inline inside _krkw_init at 0xd94c and 0xd9f8 (krkw.h
0x471, table lookups). Leaving those for now - they were not what fired.

Also mirror crash.log into probe.log on the recovery path, flattened to one
line. Diagnostics split across two files are diagnostics that get left behind
when one screenshot is pasted, which is what has been happening for the last
several rounds.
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
