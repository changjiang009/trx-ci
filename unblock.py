import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

edits = [
# 1. marker at completion-handler entry
(
'''        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error {''',
'''        URLSession.shared.dataTask(with: request) { data, response, error in
            probe_step("send: callback")
            if let error {'''
),
# 2. marker after the error-branch log
(
'''                log("kprobe: upload FAILED - \\(error.localizedDescription)")
                gate?.signal()
                return''',
'''                log("kprobe: upload FAILED - \\(error.localizedDescription)")
                probe_step("send: callback logged err")
                gate?.signal()
                return'''
),
# 3. marker after the success log
(
'''            log("kprobe: upload http=\\(code) \\(body.prefix(120))")
            gate?.signal()''',
'''            log("kprobe: upload http=\\(code) \\(body.prefix(120))")
            probe_step("send: callback logged ok")
            gate?.signal()'''
),
# 4. stop blocking: ping is a checkpoint, not a gate
(
'''        let head = "[kprobe] stage=\\(stage) n=\\(kprobe_count()) v\\(AppInfo.osVersion) \\(AppInfo.machineName)"
        send(head, kind: "kprobe-stage", ok: false, tryNo: 0, wait: true)''',
'''        let head = "[kprobe] stage=\\(stage) n=\\(kprobe_count()) v\\(AppInfo.osVersion) \\(AppInfo.machineName)"
        // Do NOT block here. Blocking on the upload is what killed the launch:
        // the process died between "request launched" and the wait returning, on
        // every single attempt, and no request ever reached the panel. A
        // checkpoint is only useful if the app survives to make more of them.
        send(head, kind: "kprobe-stage", ok: false, tryNo: 0, wait: false)'''
),
]

for old, new in edits:
    if new.strip().splitlines()[-1].strip() and new.strip().splitlines()[0].strip() in src and "wait: false)" in new and "wait: false)" in src:
        print("skip"); continue
    if src.count(old) != 1:
        print("ANCHOR %d: %s" % (src.count(old), old.strip().splitlines()[0][:60])); continue
    src = src.replace(old, new, 1)
    print("applied:", old.strip().splitlines()[0][:60])

open(F, "w", encoding="utf-8").write(src)

print("\n=== wait flags ===")
for i, l in enumerate(src.splitlines(), 1):
    if "wait: " in l and "send(" in l:
        print("%4d: %s" % (i, l.strip()))
