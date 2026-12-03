import subprocess, re
R = "/root/trx-ci"

MSG = """feat(trace): plaintext step markers through KernelExploit.run()

probe.log only ever showed the boot record, i.e. the process died after
kprobe_boot() and before kexploit_opa334() reached its first kprobe_add. That
window contains the koff fetch and the entry into the chain, so mark each step in
Documents/log2 (plaintext, flushed) to see which one it actually dies in:

  run() entered -> koff fetch -> fetch returned -> calling kexploit_opa334
  -> returned N -> stage 2 -> proc_self=0x...

A crash now leaves the last completed step on disk.
"""

def sh(c, t=400):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive/helpers/KernelExploit.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:200])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:160])
print(sh("git log --oneline -1"))

# kick the build
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
