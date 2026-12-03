import subprocess
UT = "/root/trx-ci/ThreeOneOSFive/helpers/Utils.swift"

OLD = """            var parts: [String] = []
            if let all = byName["all"] { parts.append(all) }
            var matched: [String] = all.isEmpty ? [] : ["all"]"""

NEW = """            var parts: [String] = []
            var matched: [String] = []
            if let allRow = byName["all"] {
                parts.append(allRow)
                matched.append("all")
            }"""

src = open(UT, encoding="utf-8").read()
if OLD not in src:
    print("pattern missing")
    raise SystemExit(1)
src = src.replace(OLD, NEW, 1)
open(UT, "w", encoding="utf-8").write(src)

print("=== patched 756-772 ===")
for i, l in enumerate(src.splitlines()[755:772], start=756):
    print("%4d: %s" % (i, l))

print("\n=== any remaining bare `all` identifier? ===")
for n, l in enumerate(src.splitlines(), 1):
    if "all" in l and ("all." in l or " let all " in l or "(all)" in l):
        print("%4d: %s" % (n, l.strip()[:100]))
