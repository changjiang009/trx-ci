import subprocess, re
R = "/root/trx-ci"

MSG = """fix(kfd): stop requiring libjailbreak at all

kfd imported two live symbols from @executable_path/libjailbreak.dylib:

  _gPrimitives  (struct of kernel primitives)
  _gSystemInfo  (struct of version/pac info)

Neither is reachable: a full ADRP+LDR sweep over __text finds zero references
to their __got slots (0x144e8 / 0x144f0), and both slots sit in the zero tail
of __DATA_CONST.__const. They are leftover from linking against Dopamine's
jailbreak library.

Rather than ship a fake dylib that exports two zeroed structs - which would
turn a null function pointer into a crash the moment anything did call through
them - retype both symbols in the symtab to N_ABS with their value pointing at
those two zero slots. dyld now resolves the binds locally; libjailbreak stays a
weak dependency that never needs to exist.

Together with the earlier LC_LOAD_WEAK_DYLIB retype this means kfd.framework
dlopens with only IOKit, Foundation, libobjc and libSystem behind it.
"""

def sh(c, t=500):
    p = subprocess.run(["bash","-lc",c], cwd=R, capture_output=True, text=True, timeout=t)
    return ((p.stdout or "") + (p.stderr or "")).strip()

print(sh("git add -A ThreeOneOSFive"))
p = subprocess.run(["git","-c","user.name=trx-ci","-c","user.email=trx-ci@localhost",
                    "commit","-F","-"], cwd=R, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:300])
if p.returncode != 0:
    print((p.stderr or "")[-400:]); raise SystemExit(1)
p = subprocess.run(["git","push","origin","main"], cwd=R, capture_output=True, text=True)
print(re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}","***",(p.stdout or "")+(p.stderr or "")).strip()[:140])
print(sh("curl -s -X POST -H 'Authorization: Bearer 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' "
         "-H 'Accept: application/vnd.github+json' "
         "'https://api.github.com/repos/changjiang009/trx-ci/actions/workflows/build-ipa.yml/dispatches' "
         "-d '{\"ref\":\"main\"}' -o /dev/null -w 'dispatch=%{http_code}\\n'"))
