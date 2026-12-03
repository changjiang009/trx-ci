import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

old = '''            let url = dir.appendingPathComponent("kprobe-\\(stamp)-\\(tryNo)-\\(kind).json")
            try? text.data(using: .utf8)?.write(to: url)'''
new = '''            let url = dir.appendingPathComponent("kprobe-\\(stamp)-\\(tryNo)-\\(kind).json")
            try? text.data(using: .utf8)?.write(to: url)
            probe_step("send: json written")'''

if "send: json written" in src:
    print("already there")
elif src.count(old) == 1:
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("applied json-written marker")
else:
    print("anchor count %d" % src.count(old))
    i = src.find("appendingPathComponent(\"kprobe-")
    print(repr(src[i-120:i+200]))
