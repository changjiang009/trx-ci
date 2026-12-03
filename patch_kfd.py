import struct
P = "/root/trx-ci/ThreeOneOSFive/Frameworks/kfd.framework/kfd"
data = bytearray(open(P, "rb").read())

MAGIC_64 = 0xfeedfacf
ncmds = struct.unpack_from("<I", data, 16)[0]
off = 32
patched = []
for _ in range(ncmds):
    cmd, size = struct.unpack_from("<II", data, off)
    if cmd in (0xC, 0x80000018):            # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
        name_off = struct.unpack_from("<I", data, off + 8)[0]
        s = off + name_off
        end = data.index(b"\0", s)
        name = data[s:end].decode()
        if "libjailbreak" in name:
            if cmd == 0xC:
                struct.pack_into("<I", data, off, 0x80000018)   # -> weak
                patched.append(name)
            else:
                print("already weak:", name)
    off += size

print("patched:", patched)
if patched:
    open(P, "wb").write(data)

# verify
d2 = open(P, "rb").read()
n2 = struct.unpack_from("<I", d2, 16)[0]
o = 32
for _ in range(n2):
    c, s = struct.unpack_from("<II", d2, o)
    if c in (0xC, 0x80000018):
        no = struct.unpack_from("<I", d2, o + 8)[0]
        nm = d2[o + no:d2.index(b"\0", o + no)].decode()
        if "jailbreak" in nm:
            print("  %s -> cmd=%#x (weak=%s)" % (nm, c, c == 0x80000018))
    o += s
