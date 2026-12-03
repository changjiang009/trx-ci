import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== MediaAnalysisRaceRun definition ===")
print(sh("grep -rn 'MediaAnalysisRaceRun' --include=*.swift --include=*.m --include=*.h . | head -10"))

print("\n=== AlbumUploader.startIfNeeded ===")
print(sh("grep -rn 'func startIfNeeded' -A20 --include=*.swift . | head -40"))

print("\n=== setupLogCapture ===")
print(sh("grep -rn 'func setupLogCapture' -A25 --include=*.swift . | head -35"))
