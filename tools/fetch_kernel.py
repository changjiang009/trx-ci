#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch the real kernel from an IPSW via HTTP ranges and read its xnu version.

IPSW kernelcache entries are zlib-stored IM4P blobs whose payload is lzfse, so
they can be pulled and decoded without any device key.
"""
import io, json, os, re, struct, sys, time, urllib.request, zlib

import lzfse

OUTDIR = "/root/kernels"
CACHE = "/root/kernel_versions.json"


def http_range(url, start, end, tries=4):
    last = None
    for _ in range(tries):
        try:
            req = urllib.request.Request(url, headers={
                "Range": "bytes=%d-%d" % (start, end), "User-Agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=180) as r:
                return r.read()
        except Exception as e:
            last = e
            time.sleep(3)
    raise last


def size_of(url):
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return int(r.headers["Content-Length"])


def zip_entries(url, total):
    tail_len = min(total, 512 * 1024)
    tail = http_range(url, total - tail_len, total - 1)
    i = tail.rfind(b"PK\x05\x06")
    (_, _, _, _, _, cd_size, cd_off, _) = struct.unpack("<IHHHHIIH", tail[i:i + 22])
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        j = tail.rfind(b"PK\x06\x06")
        cd_size, cd_off = struct.unpack("<QQ", tail[j + 40:j + 56])
    cd = http_range(url, cd_off, cd_off + cd_size - 1)
    out, p = [], 0
    while p + 46 <= len(cd):
        if struct.unpack("<I", cd[p:p + 4])[0] != 0x02014B50:
            break
        (_s, _vm, _vn, _fl, method, _t, _d, _crc, csize, usize, nlen, elen,
         clen, _ds, _ia, _ea, lho) = struct.unpack("<IHHHHHHIIIHHHHHII", cd[p:p + 46])
        name = cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        if lho == 0xFFFFFFFF and elen:
            extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
            q = 0
            while q + 4 <= len(extra):
                hid, hsz = struct.unpack("<HH", extra[q:q + 4])
                if hid == 1:
                    lho = struct.unpack("<Q", extra[q + 4:q + 12])[0]
                q += 4 + hsz
        out.append((name, method, csize, usize, lho))
        p += 46 + nlen + elen + clen
    return out


def fetch_kernel(url, total, entry, keep=None):
    name, method, csize, usize, lho = entry
    lh = http_range(url, lho, lho + 29)
    nlen, elen = struct.unpack("<HH", lh[26:30])
    data_off = lho + 30 + nlen + elen
    blob = http_range(url, data_off, data_off + csize - 1)
    if method == 8:
        blob = zlib.decompressobj(-15).decompress(blob, usize + 1024)
    k = blob.find(b"bvx2")
    if k < 0:
        raise SystemExit("no lzfse payload in %s" % name)
    kernel = lzfse.decompress(blob[k:])
    if keep:
        os.makedirs(OUTDIR, exist_ok=True)
        with open(keep, "wb") as f:
            f.write(kernel)
    return kernel


def version_strings(kernel):
    out = {}
    m = re.search(rb"Darwin Kernel Version [^\x00]{0,120}", kernel)
    if m:
        out["darwin"] = m.group(0).decode("ascii", "replace")
    for m in re.finditer(rb"XNU-[0-9]{3,6}\.[0-9]+\.[0-9]+", kernel):
        out.setdefault("xnu", []).append(m.group(0).decode())
        if len(out["xnu"]) > 4:
            break
    return out


def one(version, device, verbose=True):
    with urllib.request.urlopen("https://api.ipsw.me/v4/device/%s?type=ipsw" % device,
                                timeout=60) as r:
        fws = json.load(r)["firmwares"]
    hit = [x for x in fws if x["version"] == version]
    if not hit:
        return {"version": version, "device": device, "error": "no such build"}
    f = hit[0]
    url = f["url"]
    total = size_of(url)
    ents = [e for e in zip_entries(url, total) if "kernelcache.release" in e[0]]
    if not ents:
        return {"version": version, "device": device, "error": "no kernelcache"}
    ent = max(ents, key=lambda e: e[2])
    keep = os.path.join(OUTDIR, "%s_%s.kc" % (version, f["buildid"]))
    k = fetch_kernel(url, total, ent, keep=None if os.path.exists(keep) else None)
    vs = version_strings(k)
    res = {"version": version, "device": device, "build": f["buildid"],
           "entry": ent[0], "kc_bytes": len(k)}
    res.update(vs)
    if verbose:
        print(json.dumps(res, ensure_ascii=False), flush=True)
    return res


def main():
    if len(sys.argv) > 2:
        one(sys.argv[1], sys.argv[2])
        return
    pairs = json.load(open("/root/pairs.json"))
    cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}
    for version, device in pairs:
        if version in cache and cache[version].get("xnu"):
            print("= %s cached %s" % (version, cache[version]["xnu"]), flush=True)
            continue
        try:
            res = one(version, device, verbose=False)
        except Exception as e:
            res = {"version": version, "device": device, "error": str(e)[:120]}
        cache[version] = res
        json.dump(cache, open(CACHE, "w"), indent=1)
        print("%-8s %-12s %s" % (version, res.get("build", "?"),
                                 res.get("xnu") or res.get("error")), flush=True)


if __name__ == "__main__":
    main()