import subprocess, re
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/KernelExploit.swift"
src = open(F, encoding="utf-8").read()

# Replace every DebugLogWriter.shared.write("step: ...") with probe_step("...")
out = []
n = 0
for line in src.splitlines(keepends=True):
    s = line.strip()
    if s.startswith('DebugLogWriter.shared.write("step:') and s.endswith('")'):
        # extract the payload between the outer quotes
        payload = s[len('DebugLogWriter.shared.write("'):-2]
        indent = line[:len(line) - len(line.lstrip())]
        # keep Swift interpolation by closing/reopening the C string
        payload = payload.replace('\\\\(', '\\(" + (')
        # simpler: build a Swift expression that concatenates
        parts = payload.split('\\(" + (')
        if len(parts) == 1:
            new = indent + 'probe_step(' + '"' + payload + '"' + ')\n'
        else:
            new = None
        if new is None:
            out.append(line); continue
        out.append(new); n += 1
    else:
        out.append(line)

src2 = "".join(out)
print("simple markers converted:", n)
print("remaining DebugLogWriter step lines:",
      sum(1 for l in src2.splitlines() if 'DebugLogWriter.shared.write("step' in l))
for l in src2.splitlines():
    if 'probe_step' in l:
        print("   ", l.strip())
open(F, "w", encoding="utf-8").write(src2)
