import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

old = '''        send(head, kind: "kprobe-stage", ok: false, tryNo: 0, wait: true)'''
new = '''        // Do NOT block here. Blocking on the upload is what killed the launch:
        // the process died between "request launched" and the wait returning on
        // every attempt, and no request ever reached the panel. A checkpoint is
        // only worth anything if the app survives to write the next one.
        send(head, kind: "kprobe-stage", ok: false, tryNo: 0, wait: false)'''

if "Wait: do not block" in src or "Do NOT block here" in src:
    print("already applied")
elif src.count(old) == 1:
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("applied wait:false for ping")
else:
    print("count", src.count(old))
