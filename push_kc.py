import subprocess, re
R = "/root/trx-ci"

MSG = """feat(xpf): feed libxpf the bare kernel fileset and stop blocking on offsets_init

Step25 log ended at "calling offsets_init()" with no recovery line and no
crash.log entry. The signal handler was armed, so that was not a signal - it was
SIGKILL: offsets_init() blocked the main thread and the watchdog took the app.
It was called unconditionally, with no kernelcache on disk, which is the one
state libuiopsersvc says it must never be in ("kernelcache missing at %s ... 15/16
needs it BEFORE exploit").

Read out of libxpf itself, the loader chain is:
    "Failed to open kernelcache" -> "Failed to map kernelcache"
    -> "Failed to load kernel macho" -> "com.apple.kernel" / "__PLK_TEXT_EXEC"
so it wants a bare Mach-O kernel FILESET and mmaps it itself. IMG4/IM4P/krnl
appear only next to kernelSymbol.pmap_image4_trust_c..., i.e. how it resolves the
Image4 trust-cache symbol - they are not the input format.

Changes:
  * kernelcache27 bundled as an app resource: 27.2.1 / 24B156, thin arm64e,
    MH_FILESET (filetype 12), 78,512,128 B. Verified magic before vendoring.
    pbxproj gets a file reference plus a Resources entry, and .gitattributes pins
    it binary so it stays byte-exact.
  * xpf_engine_run stages that file into Documents/kernelcache on first launch.
  * offsets_init() is gone from this path. Order is now: stage -> dlopen ->
    dlsym -> xpf_start_with_kernel_path(path) -> ds_get_kernel_base.
  * every step is written to Documents/xpf_mark.log with write() + fsync(), not
    just probe_step, so a SIGKILL between two statements still leaves the trail
    and we stop guessing at cause.

Nothing here writes kernel memory. It opens and parses a file, so a rejection is
logged rather than panicking the device.

Scope: still only inside the noWorkingPrimitive gate (major > 27, or 27.2+).
27.0.x and everything at or below 26 keep the existing chain untouched.
"""

def sh(c, t=900):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive .gitattributes && git status --short | head -12"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:400])
if p.returncode != 0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:200])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
