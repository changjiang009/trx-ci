import subprocess, re
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/helpers/DebugLogWriter.swift"

OLD = """            if let handle = FileHandle(forWritingAtPath: url.path) {
                handle.seekToEndOfFile()
                if let d = line.data(using: .utf8) {
                    handle.write(d)
                }
                try? handle.close()
            } else {
                try? line.data(using: .utf8)?.write(to: url)
            }"""

NEW = """            // Flush every line to disk. Without this the bytes sit in the
            // FileHandle buffer, the process is killed by the exploit, and the
            // file keeps its allocated size (4 KB) while reading back empty -
            // exactly the "log2 is 4 KB but blank" symptom.
            if let d = line.data(using: .utf8) {
                if let handle = FileHandle(forWritingAtPath: url.path) {
                    handle.seekToEndOfFile()
                    handle.write(d)
                    try? handle.synchronize()
                    try? handle.close()
                } else {
                    try? d.write(to: url, options: .atomic)
                }
            }"""

src = open(F, encoding="utf-8").read()
if "handle.synchronize()" in src and "allocated size (4 KB)" in src:
    print("already patched"); raise SystemExit(0)
if OLD not in src:
    print("ANCHOR MISSING"); raise SystemExit(1)
src = src.replace(OLD, NEW, 1)
open(F, "w", encoding="utf-8").write(src)
print("patched DebugLogWriter")

MSG = """fix(log): flush each log2 line so a crash still leaves evidence

DebugLogWriter wrote through a FileHandle and closed it without synchronize().
When the exploit kills the process the buffered bytes are lost, but the file has
already been extended - Files shows 4 KB and the preview is blank.  That is why
every crash so far produced an unreadable log2.

synchronize() after every line; fall back to an atomic write when the file does
not exist yet.
"""

def sh(c, t=400):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add ThreeOneOSFive/helpers/DebugLogWriter.swift"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:200])
print(sh("git log --oneline -1"))
