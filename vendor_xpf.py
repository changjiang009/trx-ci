import subprocess
def sh(c, t=900):
    p = subprocess.run(["bash","-lc",c], cwd="/root/trx-ci", capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

RIVAL = "/root/ipa/Payload/OPEN.app/Frameworks"
print(sh("cp -v %s/libxpf.dylib ThreeOneOSFive/Frameworks/libxpf.dylib" % RIVAL))
print(sh("cp -v %s/libgrabkernel2.dylib ThreeOneOSFive/Frameworks/libgrabkernel2.dylib" % RIVAL))
print(sh("cp -v /root/ipa/Payload/OPEN.app/LICENSE_XPF.md ThreeOneOSFive/Frameworks/LICENSE_XPF.md"))
print(sh("cp -v /root/ipa/Payload/OPEN.app/LICENSE_libgrabkernel2.md ThreeOneOSFive/Frameworks/LICENSE_libgrabkernel2.md"))

print("\n=== confirm installed ===")
print(sh("ls -la ThreeOneOSFive/Frameworks/"))

print("\n=== sanity: dylibs are arm64 device builds ===")
print(sh("python3 -c \"import lief;"
         "[print(p.split('/')[-1], lief.parse(p).header.cpu_type, lief.parse(p).header.cpu_subtype) "
         "for p in ['ThreeOneOSFive/Frameworks/libxpf.dylib','ThreeOneOSFive/Frameworks/libgrabkernel2.dylib']]\""))
