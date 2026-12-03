import subprocess
UT = "/root/trx-ci/ThreeOneOSFive/helpers/KernelExploit.swift"

OLD = """        // Watchdog: while the chain runs (or hangs) upload what we have so far.
        // A hang or a panic is otherwise invisible — the panel only ever sees
        // `finish()`, which never runs if the exploit never returns.
        // Early ticks matter: a panic before the first upload leaves nothing.
        for t in [20, 40, 60, 90, 120, 180, 240, 300, 420, 540, 600] {"""

NEW = """        // Watchdog: while the chain runs (or hangs) upload what we have so far.
        // A hang or a panic is otherwise invisible — the panel only ever sees
        // `finish()`, which never runs if the exploit never returns.
        //
        // The first tick used to be 20s, but the chain can die inside
        // kexploit_opa334() well before that, which left the panel with nothing
        // at all.  Tick early and often: 2/5/10/15s land before the first risky
        // kernel access, so a crash now reports which stage it died in.
        KernelProbeReport.shared.partial(after: 0)
        for t in [2, 5, 10, 15, 20, 40, 60, 90, 120, 180, 240, 300, 420, 540, 600] {"""

src = open(UT, encoding="utf-8").read()
if NEW.splitlines()[9].strip() in src or "partial(after: 0)" in src:
    print("already patched")
    raise SystemExit(0)
if OLD not in src:
    print("anchor missing")
    raise SystemExit(1)

src = src.replace(OLD, NEW, 1)

# more partial uploads must be allowed now that we tick more often
src = src.replace("    private let maxPartials = 12",
                  "    private let maxPartials = 20", 1)
src = src.replace("    private let maxPings = 6",
                  "    private let maxPings = 10", 1)

open(UT, "w", encoding="utf-8").write(src)

print("=== patched watchdog ===")
for i, l in enumerate(src.splitlines(), 1):
    if "partial(after: 0)" in l or "for t in [2, 5, 10" in l or "maxPartials" in l or "maxPings" in l:
        print("%4d: %s" % (i, l))
