import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== AppLog: where does it write? ===")
print(sh("grep -n 'persistentLogPath\\|DocumentDirectory\\|documentDirectory' -A6 helpers/Utils.swift | head -40"))

print("\n=== what runs at init and could abort? ===")
print(sh("grep -rn 'MediaAnalysisRaceRun' --include=*.swift . | head -5"))
print(sh("grep -n 'enum MediaAnalysisRaceRun\\|struct MediaAnalysisRaceRun\\|class MediaAnalysisRaceRun' -A25 --include=*.swift -r . | head -40"))
