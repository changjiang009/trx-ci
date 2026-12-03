import subprocess, json
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== version-dependent logic reachable at launch ===")
print(sh("grep -rn 'operatingSystemVersion\\|osVersion\\|majorVersion\\|#available\\|legacyCutoff' "
         "App.swift helpers/LegacyTraceGate.swift helpers/Utils.swift helpers/MG.swift helpers/SBX.swift 2>/dev/null | head -40"))

print("\n=== LegacyTraceGate ===")
print(sh("sed -n '1,60p' helpers/LegacyTraceGate.swift"))

print("\n=== CI status ===")
ot = sh("curl -s --max-time 25 -H 'Authorization: Bearer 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' "
        "'https://api.github.com/repos/changjiang009/trx-ci/actions/runs?per_page=3'")
try:
    d = json.loads(ot[ot.index("{"):])
    for r in d.get("workflow_runs", []):
        print("  run", r["id"], r["head_sha"][:8], r["status"], r.get("conclusion"))
except Exception as e:
    print("  parse fail:", ot[:200])
