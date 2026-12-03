import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/helpers", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== MediaAnalysisRaceRun (sync at init) ===")
print(sh("sed -n '678,700p' MediaAnalysisRace.m"))

print("\n=== runner init ===")
print(sh("sed -n '62,110p' MediaAnalysisRace.m"))

print("\n=== private symbols it grabs ===")
print(sh("grep -n 'dlsym\\|dlopen\\|NSClassFromString\\|objc_getClass' MediaAnalysisRace.m | head -30"))
