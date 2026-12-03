import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): supply the libjailbreak structures kfd_init expects

The recovery trace finally shows the missing contract instead of a symptom:

  [CRASH] sig=11 addr=0x40 pc_off=0xda88

and _krkw_helper_init at that offset is a two-instruction thunk:

  0xda88  ldr x1, [x1, #0x40]
  0xda8c  br  x1

It loads a function pointer out of x1+0x40 and tail-calls it. x1 comes from the
registers kfd_init forwards into _krkw_init, so calling it with zeros makes the
thunk read address 0x40. Those arguments are the libjailbreak contract: pointers
to the primitives and system-info structures. That is also why the reference
package declares @executable_path/libjailbreak.dylib and never exercises a patched
kfd - it supplies the structures.

We have no libjailbreak, so hand kfd writable storage inside its own __DATA
segment: 0x400 bytes at +0x18400 for primitives, 0x400 at +0x18C00 for system
info, both zeroed before the call. If the next fault moves past 0xda88 the
contract shape is right and the next pc_off says which field is still missing.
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
