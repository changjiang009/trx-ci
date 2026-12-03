import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

old = '''        probe_step("step: ping done, computing koff keys")
        let koffKeys = KernelExploit.koffVersionKeys()
        probe_step("step: koff keys ready")
        probe_step("step: fetching koff for \\(koffKeys.joined(separator: ","))")
        let spec0 = ProtocolAPI.pullKoffOverride(versionKeys: koffKeys)
        probe_step("step: koff fetch returned \\(spec0 == nil ? "nil" : "\\(spec0!.count) chars")")'''

new = '''        probe_step("step: ping done, computing koff keys")
        let koffKeys = KernelExploit.koffVersionKeys()
        probe_step("step: koff keys ready")
        // The panel fetch is skipped on this build.  Two runs of the trace show
        // URLSession never fires its completion handler on 27.2.1 - not even the
        // error branch - so every wait burns its full timeout and the process
        // dies during the second one.  Skipping it gets us into the chain, which
        // is the part that actually needs measuring.  pullKoffOverride() stays
        // intact and is switched back on once the callback path is understood.
        probe_step("step: koff fetch SKIPPED (network callback never fires)")
        let spec0: String? = nil
        probe_step("step: proceeding with compiled profile")'''

if "SKIPPED (network callback never fires)" in src:
    print("already patched")
elif src.count(old) == 1:
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("koff fetch bypassed")
else:
    print("ANCHOR count", src.count(old))
    i = src.find('probe_step("step: koff keys ready")')
    print(repr(src[i-80:i+400]))
