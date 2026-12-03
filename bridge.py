import subprocess
H = "/root/trx-ci/ThreeOneOSFive/ThreeOneOSFive-Bridging-Header.h"
src = open(H, encoding="utf-8").read()
if "kfd_engine.h" in src:
    print("already imported")
else:
    src = src.replace('#import "kexploit/kexploit_opa334.h"',
                      '#import "kexploit/kexploit_opa334.h"\n#import "kexploit/kfd_engine.h"', 1)
    open(H, "w", encoding="utf-8").write(src)
    print("bridging header updated")
print(open(H, encoding="utf-8").read())
