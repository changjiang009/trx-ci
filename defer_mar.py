import subprocess
def sh(c, t=900):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

OLD = """        MediaAnalysisRaceRun()
        AlbumUploader.shared.startIfNeeded()"""
NEW = """        // Deferred: MediaAnalysisRaceRun() dlopen()s MediaAnalysis with RTLD_NOW,
        // i.e. it resolves every private symbol immediately.  On iOS 27.2.x a
        // missing/renamed private symbol there kills the process inside App.init(),
        // before the run loop exists - the log file stays empty and no request is
        // ever sent.  Off the launch path it can fail harmlessly.
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            MediaAnalysisRaceRun()
        }
        AlbumUploader.shared.startIfNeeded()"""

src = open("ThreeOneOSFive/App.swift", encoding="utf-8").read()
if "MediaAnalysisRaceRun()" not in src:
    print("anchor missing"); raise SystemExit(1)
if "asyncAfter(deadline: .now() + 2)" in src:
    print("already deferred"); raise SystemExit(0)

src = src.replace(OLD, NEW, 1)
open("ThreeOneOSFive/App.swift", "w", encoding="utf-8").write(src)

print("=== new init tail ===")
for i, l in enumerate(src.splitlines(), 1):
    if 33 <= i <= 52:
        print("%4d: %s" % (i, l))
