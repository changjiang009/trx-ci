import subprocess, re
R = "/root/trx-ci"
def sh(c, t=900):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive.xcodeproj/project.pbxproj && git diff --cached --stat"))
MSG = """build: register kernelcache27 in the Resources phase

The previous commit added the file but project.pbxproj lives beside the source
directory rather than under it, so the path-scoped add missed it and xcodebuild
would have shipped no kernel. Reference 3105A118 + build file 3105A246, wired in
three places: PBXBuildFile, PBXFileReference, the ThreeOneOSFive group, and the
Resources files list.
"""
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
print(sh("git push origin main 2>&1 | tail -2"))
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
