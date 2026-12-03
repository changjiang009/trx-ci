import subprocess, re
R = "/root/trx-ci"
def sh(c,t=900):
    p=subprocess.run(["bash","-lc",c],cwd=R,capture_output=True,text=True,timeout=t)
    return ((p.stdout or "")+(p.stderr or "")).strip()

MSG = """fix(frameworks): thin libxpf and libgrabkernel2 to arm64 so the signature can be replaced

Step26 died before reaching libxpf, and the reason was in the dyld error, not in
the exploit code:

  Library not loaded: @executable_path/Frameworks/libxpf.dylib
  Reason: tried: '.../Frameworks/libxpf.dylib'
    (code signature invalid ... sliceOffset=0x00040000,
     codeBlobOffset=0x00036720, codeBlobSize=0x00004E30)

The file was found at the right path. sliceOffset=0x00040000 is where the SECOND
slice starts: both libxpf.dylib and libgrabkernel2.dylib are fat containers holding
arm64 + arm64e. The signing pipeline re-signs nested dylibs - kfd.framework loaded
fine at Step21 even after we patched its machine code, which only makes sense if it
was re-signed - but it cannot handle a fat container, so the arm64e slice kept the
reference developer's signature and AMFI rejected the whole file.

The app is thin arm64 (cputype 0x100000c, subtype 0), libuiopsersvc.framework is
thin arm64, kfd is thin arm64. So slice 0 is all we ever needed:

  libxpf.dylib          505168 -> 243008 B  thin arm64, subtype 0
  libgrabkernel2.dylib  243792 -> 112720 B  thin arm64, subtype 0

Extraction is a byte-exact copy of the slice, so the slice stays internally
consistent; only the embedded signature is stale, which is precisely the state the
pipeline knows how to handle.

Also confirmed the staged kernel is intact - sha256 is identical across
ThreeOneOSFive/kernelcache27, the file inside Step26.ipa, and
/root/kernels/27.2.1_24B156.kc:
  f6f31ac427bed2cdcf1353a6d84e3c2897354a86b2cc708f0e330a99be9a5939
The device reported 79,150,480 B staged and copied, so the whole 79 MB reached
Documents before the dlopen attempt.
"""

print(sh("git add -A ThreeOneOSFive/Frameworks && git status --short && git diff --cached --stat"))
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
