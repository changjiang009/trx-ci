import subprocess
F = "/root/trx-ci/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

old = """            if ret == 0 {
                log("kexploit: kfd engine established kernel r/w")
            } else {
                log("kexploit: kfd engine failed (\\(ret)) — falling back to kexploit_opa334")
                probe_step("step: falling back to kexploit_opa334()")
                log("kexploit: starting (may take 10-30s, device may briefly freeze)")
                ret = kexploit_opa334()
                probe_step("step: kexploit_opa334 returned \\(ret)")
            }"""

new = """            if ret == 0 {
                log("kexploit: kfd engine established kernel r/w")
            } else {
                // Do NOT fall back. On 27.2.1 pe_v1 runs 300 outer retries x 500
                // inner tries without ever winning the window - ~150k pwritev +
                // mach_vm_map calls - and the process dies inside that storm.
                // Running it again just kills the app for no information; the
                // kfd verdict above is the useful result.
                log("kexploit: kfd engine failed (\\(ret)) — pe_v1 is not viable on iOS 27, not retrying")
                probe_step("step: no fallback on iOS 27 (pe_v1 known dead here)")
            }"""

if "no fallback on iOS 27" in src:
    print("already patched")
elif src.count(old) == 1:
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("fallback disabled for iOS 27")
else:
    print("ANCHOR count", src.count(old))
