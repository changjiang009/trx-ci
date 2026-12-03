import subprocess, re
R = "/root/trx-ci"
UT = R + "/ThreeOneOSFive/helpers/Utils.swift"

src = open(UT, encoding="utf-8").read()
lines = src.splitlines()
print("=== line 755-775 as-is ===")
for i in range(754, min(775, len(lines))):
    print("%4d: %s" % (i + 1, lines[i]))
