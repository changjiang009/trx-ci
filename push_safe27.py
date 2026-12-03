import subprocess, re
R = "/root/trx-ci"

MSG = """fix(engine): 27.2+ has no primitive here, so do not run one

Stop iterating on the device. The offline evidence is conclusive and this build
acts on it.

What the assets actually cover, read out of their own binaries:

  libuiopsersvc (the real orchestrator, 938 KB)
    "(offs) only supported offset for iOS 15.0 - 26.0.x"
    "no catalog PPL for this build (dmaFail<=16.5.1)"
    "16.6.1 is landa only, not smith"
    version table: 15.0 ... 17.4, 18.0 ... 18.6, 26.0, 26.0.1   <- stops at 26.0.1
    every primitive it can drive (kfd / weightBufs / multicast_bytecopy /
    badRecovery / dmaFail / physpuppet / landa / smith) is named in it, and all
    of them sit under that 26.0.x ceiling

  libxpf        Darwin 20.0.0 - 23.0.0          -> iOS 14 - 17
  kfd           2024 build, asserts on the
                kread/kwrite combination it
                selects on 27.x

Nothing in either package targets 27. The site's "17-27.3" claim is not backed by
the binaries in the paste we hold.

The last run is what matters most: "calling kfd_init(0,0,prim,sinfo)" was
followed by the app restarting with no recovery line. Every previous failure
raised a signal our handler caught and jumped out of; that one did not. Passing
real structure pointers let physpuppet reach the live kernel, and the process
was killed in a way no in-process handler can survive. That is a device-level
failure and it is not worth one panic per signing.

So 27.2+ now stops before touching any kernel code: no dlopen of kfd, no puaf,
no physpuppet. It logs the reason, reports "no-primitive-27" to the panel and
returns a clean failure. Everything at or below 27.0.x keeps the built-in chain
unchanged, which is the path that already works.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:200])
if p.returncode != 0:
    print((p.stderr or "")[-300:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:120])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
