import subprocess
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== App.swift head (launch path) ===")
print(sh("sed -n '1,80p' App.swift"))

print("\n=== fatalError / precondition / try! / as! in launch-critical files ===")
print(sh("grep -rn 'fatalError\\|preconditionFailure\\|try!\\|as! ' App.swift ContentView.swift helpers/LinksURLProtocol.swift helpers/LegacyTraceGate.swift helpers/Utils.swift views/DesignSystem.swift helpers/Localization.swift 2>/dev/null | head -30"))

print("\n=== anything reading links.txt / shell.txt at launch ===")
print(sh("grep -rn 'links.txt\\|shell.txt' --include=*.swift . | head -20"))
