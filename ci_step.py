import subprocess
def sh(c, t=600):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== where do apptrace/libapptracecore come from? ===")
print(sh("find . -iname '*apptrace*' | head -20"))

print("\n=== build script ===")
print(sh("ls -la *.sh tools/ scripts/ 2>/dev/null | head -30"))

print("\n=== CI workflow build step ===")
print(sh("sed -n '1,120p' .github/workflows/build-ipa.yml"))
