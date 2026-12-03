#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_koff_order.py -- most-specific panel row must win

The C side applies each `k=v` in order, so the LAST occurrence of a key wins:

    if (kKoffSlots[i].bits == 64) *(uint64_t *)addr = v;
    else *(uint32_t *)addr = (uint32_t)v;

The client joined rows as  all;27.0.1;27.0;27  - i.e. the broadest row last - so a
generic "27" row silently overwrote a hand-tuned "27.0.1" row.  Reverse the join
order so priority increases: all, 27, 27.0, 27.0.1.

koffVersionKeys() keeps returning most-specific-first, because it is also used for
logging ("want=27.0.1,27.0,27").
"""
import re
import shutil
import subprocess
import sys
import time

ROOT = "/root/trx-ci"
UT = ROOT + "/ThreeOneOSFive/helpers/Utils.swift"
STAMP = time.strftime("%H%M%S")

OLD = """            var parts: [String] = []
            if let all = byName["all"] { parts.append(all) }
            for key in versionKeys {
                if let value = byName[key] { parts.append(value) }
            }
            let joined = parts.joined(separator: ";")"""

NEW = """            // The C side applies each `k=v` in order and the LAST write to a
            // key wins, so rows must be appended lowest-priority-first:
            // "all", then "27", then "27.0", then "27.0.1".  Appending them in
            // koffVersionKeys() order would let a broad row overwrite a narrow
            // one, which silently discarded hand-tuned point-release values.
            var parts: [String] = []
            if let all = byName["all"] { parts.append(all) }
            var matched: [String] = all.isEmpty ? [] : ["all"]
            for key in versionKeys.reversed() {
                if let value = byName[key] {
                    parts.append(value)
                    matched.append(key)
                }
            }
            let joined = parts.joined(separator: ";")"""

src = open(UT, encoding="utf-8").read()
if "versionKeys.reversed()" in src:
    print("already ordered correctly")
    sys.exit(0)
if OLD not in src:
    print("!! join block not found - file changed upstream, aborting")
    sys.exit(1)

shutil.copy2(UT, UT + ".bak-kofforder-" + STAMP)
src = src.replace(OLD, NEW, 1)

# make the log say which rows actually landed
old_log = ('            log("koff: rows=\\(rows.count) want=\\(versionKeys.joined(separator: ",")) "\n'
           '                + "spec=\\(joined.isEmpty ? "(none)" : String(joined.prefix(160)))")')
new_log = ('            log("koff: rows=\\(rows.count) want=\\(versionKeys.joined(separator: ",")) "\n'
           '                + "used=\\(matched.isEmpty ? "(none)" : matched.joined(separator: ",")) "\n'
           '                + "spec=\\(joined.isEmpty ? "(none)" : String(joined.prefix(160)))")')
if old_log in src:
    src = src.replace(old_log, new_log, 1)
    print("log line extended with used=[...]")
else:
    print("(log line unchanged - pattern differs, skipping)")

open(UT, "w", encoding="utf-8").write(src)
print("Utils.swift patched")

# emit must stay a no-op: nothing here touches generated regions
before = open(ROOT + "/ThreeOneOSFive/kexploit/offsets.m", encoding="utf-8").read()
r = subprocess.run(["python3", "tools/iosgen.py", "emit"], cwd=ROOT,
                   capture_output=True, text=True)
after = open(ROOT + "/ThreeOneOSFive/kexploit/offsets.m", encoding="utf-8").read()
print("emit rc=%d  %s" % (r.returncode, (r.stdout or "").strip().splitlines()[-1] if r.stdout else ""))
if before != after:
    print("!! emit drifted")
    sys.exit(1)
print("emit still idempotent")

# sanity: the reversed join really is in place
chk = open(UT, encoding="utf-8").read()
for needle, label in (("versionKeys.reversed()", "reversed join"),
                      ("matched.append(key)", "matched tracking"),
                      ("used=", "log tag")):
    print("  %-20s %s" % (label, "OK" if needle in chk else "MISSING"))
if "versionKeys.reversed()" not in chk:
    sys.exit(1)
