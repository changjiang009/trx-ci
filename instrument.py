import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

PAIRS = [
(
"""        let koffKeys = KernelExploit.koffVersionKeys()
        if let spec = ProtocolAPI.pullKoffOverride(versionKeys: koffKeys) {""",
"""        let koffKeys = KernelExploit.koffVersionKeys()
        DebugLogWriter.shared.write("step: fetching koff for \\(koffKeys.joined(separator: ","))")
        let spec0 = ProtocolAPI.pullKoffOverride(versionKeys: koffKeys)
        DebugLogWriter.shared.write("step: koff fetch returned \\(spec0 == nil ? "nil" : "\\(spec0!.count) chars")")
        if let spec = spec0 {"""
),
(
"""        log("kexploit: ===== STAGE 1/2: kernel r/w (kexploit_opa334) =====")
        log("kexploit: starting (may take 10-30s, device may briefly freeze)")
        let ret = kexploit_opa334()""",
"""        log("kexploit: ===== STAGE 1/2: kernel r/w (kexploit_opa334) =====")
        log("kexploit: starting (may take 10-30s, device may briefly freeze)")
        DebugLogWriter.shared.write("step: calling kexploit_opa334()")
        let ret = kexploit_opa334()
        DebugLogWriter.shared.write("step: kexploit_opa334 returned \\(ret)")"""
),
(
"""        let selfProc = proc_self()""",
"""        DebugLogWriter.shared.write("step: entering stage 2 (sandbox_escape)")
        let selfProc = proc_self()"""
),
]

for old, new in PAIRS:
    if old not in src:
        print("ANCHOR MISSING:\n" + old[:90]); raise SystemExit(1)
    if new.splitlines()[1].strip() in src:
        print("already present, skip"); continue
    src = src.replace(old, new, 1)

open(F, "w", encoding="utf-8").write(src)
print("instrumented run()")

# also mark entry of run()
mark = """        kprobe_reset()
        let osv = ProcessInfo.processInfo.operatingSystemVersion"""
mark2 = """        DebugLogWriter.shared.write("step: KernelExploit.run() entered")
        kprobe_reset()
        let osv = ProcessInfo.processInfo.operatingSystemVersion"""
if mark2 in src:
    print("entry marker already there")
elif mark in src:
    src = src.replace(mark, mark2, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("marked run() entry")
else:
    print("entry anchor missing")
