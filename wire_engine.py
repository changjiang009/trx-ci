import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

old = '''        log("kexploit: ===== STAGE 1/2: kernel r/w (kexploit_opa334) =====")
        log("kexploit: starting (may take 10-30s, device may briefly freeze)")
        probe_step("step: calling kexploit_opa334()")
        let ret = kexploit_opa334()
        probe_step("step: kexploit_opa334 returned \\(ret)")'''

new = '''        // Engine selection.  iOS <= 26 keeps the built-in chain untouched.
        // iOS 27.x only, switch to the kfd puaf engine: pe_v1 cannot win its
        // window on 27.2.1 (pwritev returns the byte count instead of -1 for
        // ~150k attempts, so the physical OOB never materialises).
        let v27 = ProcessInfo.processInfo.operatingSystemVersion
        var ret: Int32 = -999
        if v27.majorVersion >= 27 {
            log("kexploit: iOS \\(AppInfo.osVersion) — trying kfd engine")
            probe_step("step: engine = kfd (iOS >= 27)")
            ret = Int32(kfd_engine_run())
            probe_step("step: kfd_engine_run returned \\(ret)")
            KernelProbeReport.shared.ping("kfd-ret-\\(ret)")
            if ret == 0 {
                log("kexploit: kfd engine established kernel r/w")
            } else {
                log("kexploit: kfd engine failed (\\(ret)) — falling back to kexploit_opa334")
                probe_step("step: falling back to kexploit_opa334()")
                log("kexploit: starting (may take 10-30s, device may briefly freeze)")
                ret = kexploit_opa334()
                probe_step("step: kexploit_opa334 returned \\(ret)")
            }
        } else {
            log("kexploit: ===== STAGE 1/2: kernel r/w (kexploit_opa334) =====")
            log("kexploit: starting (may take 10-30s, device may briefly freeze)")
            probe_step("step: calling kexploit_opa334()")
            ret = kexploit_opa334()
            probe_step("step: kexploit_opa334 returned \\(ret)")
        }'''

if "engine = kfd (iOS >= 27)" in src:
    print("already wired")
elif src.count(old) == 1:
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("wired engine selection")
else:
    print("ANCHOR count", src.count(old))

print("\n=== ensure the bridging header exposes kfd_engine.h ===")
print(subprocess.run(["bash","-lc",
    "grep -rn 'kexploit_opa334.h' /root/trx-ci/ThreeOneOSFive/*.h /root/trx-ci/ThreeOneOSFive/*.swift 2>/dev/null | head"],
    capture_output=True, text=True).stdout)
