import subprocess, re
R = "/root/trx-ci"

MSG = """feat(engine): add the kfd puaf engine for iOS 27.x

The trace settles it: on 27.2.1 the pe_v1 physical OOB race never wins. Across
300 outer retries x 500 inner tries pwritev returns the byte count (0x1000)
instead of -1, so the read window never opens and the primitive never exists.
Offsets are fine - ctid/guard/pcb all match, A13 and PAC are detected correctly.

iOS <= 26 keeps kexploit_opa334() untouched. iOS >= 27 now tries kfd instead:
three puaf families (physpuppet / smith / landa) plus kread64/kwrite64, i.e. the
"pick a primitive that works for this build" structure the rival package uses,
rather than one chain for every kernel.

kfd is dlopen()ed lazily rather than linked: its LC_LOAD_DYLIB names
@executable_path/libjailbreak.dylib, which we do not ship, and a failed load must
degrade to the legacy chain instead of breaking launch.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive ThreeOneOSFive.xcodeproj"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:400])
if p.returncode != 0:
    print((p.stderr or "")[-500:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:200])
print(sh("git log --oneline -1"))
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
