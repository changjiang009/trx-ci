import subprocess, re
R="/root/trx-ci"
def sh(c,t=900):
    p=subprocess.run(["bash","-lc",c],cwd=R,capture_output=True,text=True,timeout=t)
    return ((p.stdout or "")+(p.stderr or "")).strip()

MSG = """diag(net): four-way probe for the silent URLSession callbacks on 27.2.1

The reference package is ~10 MB and still works on 27+, so it does not carry a
kernel - it pulls one at runtime through libgrabkernel2. That means its network
works and ours does not, and the same fault is what writes
"koff fetch SKIPPED (network callback never fires)" into every trace. Until it is
fixed the kernel has to be bundled, which is why our IPA is 29 MB instead of 10.

Not LinksURLProtocol: App.swift only registers it when
LegacyTraceGate.shouldRunLegacyBinaries is true (iOS <= 26.1), so on 27.2.1 it is
never installed and cannot be swallowing anything.

So one run now measures four independent paths, all bounded:
  1. getaddrinfo + a real TCP connect to the API host:port, with errno
  2. URLSession.shared.dataTask - the path that is currently silent
  3. an ephemeral session with protocolClasses = [] - bypasses any globally
     registered URLProtocol
  4. Data(contentsOf:) off a background queue - no URLSession involved at all

Any one of them completing isolates the layer: DNS/raw-socket failure is sandbox or
routing, shared-only failure is session state, and all-four-silent is the process.

Runs only inside the 27.2+ gate. 27.0.x and everything at or below 26 are
untouched, and the bundled kernel stays for this round so the XPF question can
still be answered in the same session.
"""

print(sh("git add -A ThreeOneOSFive/helpers/KernelExploit.swift && git diff --cached --stat"))
p=subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                  "commit","-F","-"],cwd=R,input=MSG,capture_output=True,text=True)
print((p.stdout or "").strip()[:300])
if p.returncode!=0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)
print(sh("git push origin main 2>&1 | tail -2"))
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
