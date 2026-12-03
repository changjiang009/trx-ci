import subprocess
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

pairs = [
(
'''            try? text.data(using: .utf8)?.write(to: url)
            log("kprobe: saved to \\(url.lastPathComponent)")''',
'''            try? text.data(using: .utf8)?.write(to: url)
            probe_step("send: json written")
            log("kprobe: saved to \\(url.lastPathComponent)")'''
),
(
'''        let params = ProtocolAPI.deviceParams(extra: [''',
'''        probe_step("send: building params")
        let params = ProtocolAPI.deviceParams(extra: ['''
),
(
'''        guard let encrypted = ProtocolAPI.encryptedParams(params) else {''',
'''        probe_step("send: params built, encrypting")
        guard let encrypted = ProtocolAPI.encryptedParams(params) else {'''
),
(
'''        var request = URLRequest(url: ProtocolAPI.baseURL.appendingPathComponent("api/log/report"))''',
'''        probe_step("send: encrypted ok")
        var request = URLRequest(url: ProtocolAPI.baseURL.appendingPathComponent("api/log/report"))'''
),
(
'''        _ = gate?.wait(timeout: .now() + 6)''',
'''        probe_step("send: request launched")
        _ = gate?.wait(timeout: .now() + 6)
        probe_step("send: wait done")'''
),
(
'''        let koffKeys = KernelExploit.koffVersionKeys()''',
'''        probe_step("step: ping done, computing koff keys")
        let koffKeys = KernelExploit.koffVersionKeys()
        probe_step("step: koff keys ready")'''
),
]

for old, new in pairs:
    if new.strip().splitlines()[0] in src:
        print("skip:", new.strip().splitlines()[0][:50]); continue
    if src.count(old) != 1:
        print("ANCHOR %d: %s" % (src.count(old), old[:60])); continue
    src = src.replace(old, new, 1)
    print("applied:", new.strip().splitlines()[0][:60])

open(F, "w", encoding="utf-8").write(src)

print("\n=== all probe_step lines ===")
for i, l in enumerate(src.splitlines(), 1):
    if "probe_step(" in l:
        print("%4d: %s" % (i, l.strip()))
