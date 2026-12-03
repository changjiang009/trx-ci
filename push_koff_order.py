#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""push_koff_order.py -- commit the row-priority fix and push to main"""
import re
import subprocess
import sys

ROOT = "/root/trx-ci"

MSG = """fix(koff): narrowest panel row must win, not the broadest

The C override applies each `k=v` in order and the last write to a key wins
(koff_apply_pair writes straight through to the global).  pullKoffOverride joined
rows as  all;27.0.1;27.0;27  - broadest last - so any generic "27" row silently
clobbered a hand-tuned "27.0.1" row, which made point-release tuning look like it
did nothing.

Append rows lowest-priority-first (all, 27, 27.0, 27.0.1) so a narrow row always
beats a broad one.  koffVersionKeys() still returns most-specific-first because it
is also what the log prints.

Also log `used=...` so the panel trace shows which rows actually matched instead of
only which ones were looked for.
"""

p = subprocess.run(["git", "add", "ThreeOneOSFive/helpers/Utils.swift"], cwd=ROOT,
                   capture_output=True, text=True)
print((p.stdout or "") + (p.stderr or "")[:300])

p = subprocess.run(["git", "-c", "user.name=trx-ci", "-c", "user.email=trx-ci@localhost",
                    "commit", "-F", "-"],
                   cwd=ROOT, input=MSG, capture_output=True, text=True)
print((p.stdout or "").strip()[:500])
if p.returncode != 0:
    print((p.stderr or "")[-500:])
    sys.exit(1)

p = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT,
                   capture_output=True, text=True)
out = re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}", "***", (p.stdout or "") + (p.stderr or ""))
print(out.strip()[:600])
if p.returncode != 0:
    sys.exit(1)

print("\n=== main now ===")
print(subprocess.run(["git", "log", "--oneline", "-2"], cwd=ROOT,
                     capture_output=True, text=True).stdout)
print(subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                     capture_output=True, text=True).stdout or "(clean)")
