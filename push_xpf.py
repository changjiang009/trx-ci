import subprocess, re
R = "/root/trx-ci"

MSG = """feat(xpf): run the iOS 17/18/26/27 engine instead of giving up on 27.2+

Verified against the reference package's own wiring, not guessed:

  libuiopsersvc strings
    "kernelcache missing at %s ... 15/16 needs it BEFORE exploit
     (unlike 17/18/26)"
    "libjailbreak.dylib not embedded. Put kfd.framework + libjailbreak.dylib
     in vendor/legacy1516/ and rebuild IPA."
    "XPF ok kernelBase=0x%llx version=%s"  /  "xpf_ok"
    "helper: libjailbreak missing"

So kfd + libjailbreak is the legacy1516 (iOS 15/16) path. iOS 17 and up resolves
through libxpf.dylib: xpf_start_with_kernel_path() parses the kernelcache and
rebuilds the offset dictionary by pattern-matching (_pfsec_run_pattern_metric,
_xpf_construct_offset_dictionary, _xpf_item_resolve), which is why it carries no
27-specific table. The "iOS 15.0 - 26.0.x" ceiling I kept quoting belongs to the
hardcoded-offset module, not to this path - that was my misread.

libxpf.dylib is self-contained: two slices (arm64 + arm64e), dependencies only
Foundation / libcompression / libSystem / CoreFoundation, zero dlopen and zero
libjailbreak references, 308 exports including _gPhysRWSet, _gPerfKRWSet,
_gArm64KcallSet, _gSandboxSet, _gTrustcache16Set and _xpf_start_with_kernel_path.

New engine (xpf_engine_run in kfd_engine.m, no pbxproj change needed):
  dlopen Frameworks/libuiopsersvc.framework/libuiopsersvc
  dlsym offsets_init / xpf_start_with_kernel_path / ds_get_kernel_base /
        ds_get_kernel_slide / ds_kread64 / xpf_get_error
  locate Documents/kernelcache (the name it stages), else Caches, else tmp
  offsets_init() -> xpf_start_with_kernel_path(path) -> read kernel_base

It never writes kernel memory: it opens and parses a file. Rejection is logged,
not turned into a panic, which is what Step23 cost us.

Scope: the new branch sits strictly inside the noWorkingPrimitive gate
(major > 27, or 27 with minor >= 2). iOS 27.0.x and everything at or below 26
keep the existing chain, untouched, as required.

Frameworks/libxpf.dylib, libgrabkernel2.dylib and libuiopsersvc.framework are
now vendored; Frameworks is a folder reference in the Resources build phase, so
they land in TRX.app/Frameworks/ with the rpath @executable_path/Frameworks
already configured.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive && git status --short | head -12"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:150])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
