import subprocess, re
P = "/root/trx-ci/ThreeOneOSFive.xcodeproj/project.pbxproj"
src = open(P, encoding="utf-8").read()

if "kfd_engine.m" in src:
    print("already wired"); raise SystemExit(0)

# stable unused IDs
BUILD_ID = "3105A2F0"
FILE_ID  = "3105A0F0"

def need(snippet, where, after):
    global src
    if snippet in src: return
    assert where in src, "anchor missing: " + after[:40]
    src = src.replace(where, where + snippet, 1)

# 1. PBXBuildFile entry
need(
    "\t\t%s /* kfd_engine.m in Sources */ = {isa = PBXBuildFile; fileRef = %s; };\n" % (BUILD_ID, FILE_ID),
    "\t\t3105A220 /* kexploit_opa334.m in Sources */ = {isa = PBXBuildFile; fileRef = 3105A080; };\n",
    "buildfile")

# 2. PBXFileReference entry
need(
    "\t\t%s /* kfd_engine.m */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = kfd_engine.m; sourceTree = \"<group>\"; };\n" % FILE_ID,
    "\t\t3105A080 /* kexploit_opa334.m */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = kexploit_opa334.m; sourceTree = \"<group>\"; };\n",
    "fileref")

# 3. group child
need(
    "\t\t\t\t%s /* kfd_engine.m */,\n" % FILE_ID,
    "\t\t\t\t3105A080 /* kexploit_opa334.m */,\n",
    "group")

# 4. Sources build phase
m = re.search(r"(isa = PBXSourcesBuildPhase;.*?files = \(\n)", src, re.S)
assert m, "sources phase missing"
src = src[:m.end()] + "\t\t\t\t%s /* kfd_engine.m in Sources */,\n" % BUILD_ID + src[m.end():]

open(P, "w", encoding="utf-8").write(src)
print("wired kfd_engine.m into project")

print("\n=== verify ===")
s2 = open(P, encoding="utf-8").read()
for pat in ("kfd_engine.m in Sources", "path = kfd_engine.m"):
    print("  %-28s x%d" % (pat, s2.count(pat)))
