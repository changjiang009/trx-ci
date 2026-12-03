import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

def once(old, new, label):
    global src
    if new in src:
        print("skip (present):", label); return
    if src.count(old) != 1:
        print("anchor count=%d for %s" % (src.count(old), label)); return
    src = src.replace(old, new, 1)
    print("applied:", label)

once(
'''        let ret = kexploit_opa334()
        KernelProbeReport.shared.ping("kexploit-ret-\\(ret)")''',
'''        DebugLogWriter.shared.write("step: calling kexploit_opa334()")
        let ret = kexploit_opa334()
        DebugLogWriter.shared.write("step: kexploit_opa334 returned \\(ret)")
        KernelProbeReport.shared.ping("kexploit-ret-\\(ret)")''',
"kexploit call")

once(
'''        let selfProc = proc_self()''',
'''        DebugLogWriter.shared.write("step: stage 2 entering proc_self()")
        let selfProc = proc_self()
        DebugLogWriter.shared.write("step: proc_self=0x\\(String(selfProc, radix: 16))")''',
"stage 2")

open(F, "w", encoding="utf-8").write(src)

print("\n=== markers now ===")
for i, l in enumerate(src.splitlines(), 1):
    if 'DebugLogWriter.shared.write("step' in l:
        print("%4d: %s" % (i, l.strip()))
