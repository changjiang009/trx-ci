import subprocess
def sh(c, t=300):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci/ThreeOneOSFive/kexploit", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print("=== how does our chain find kernel base / allproc / kernproc? ===")
print(sh("grep -rn 'allproc\\|kernproc\\|kernel_slide\\|kbase\\|kaslr\\|find_symbol\\|pattern' *.m *.h 2>/dev/null | head -40"))

print("\n=== files in kexploit ===")
print(sh("ls -la *.m *.h *.inc 2>/dev/null | head -30"))

print("\n=== kernelcache sizes we have on the box ===")
print(sh("ls -la /root/kernels 2>/dev/null | head -20; ls -la /root/koff 2>/dev/null | head"))
