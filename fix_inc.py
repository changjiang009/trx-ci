import subprocess
F = "/root/trx-ci/ThreeOneOSFive/kexploit/kfd_engine.m"
src = open(F, encoding="utf-8").read()

old = '#include "kfd_engine.h"'
new = '#include "kfd_engine.h"\n#include "kexploit_opa334.h"   // probe_step()'

if 'kexploit_opa334.h' in src:
    print("already included")
else:
    assert src.count(old) == 1
    src = src.replace(old, new, 1)
    open(F, "w", encoding="utf-8").write(src)
    print("added probe_step declaration header")

print(open(F, encoding="utf-8").read()[:420])
