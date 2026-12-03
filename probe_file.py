import subprocess, re
R = "/root/trx-ci"
F = R + "/ThreeOneOSFive/kexploit/kexploit_opa334.m"

OLD = """    printf("[PROBE] %d ok=%d a=%#llx b=%#llx c=%#llx %s\\n", stage, ok,
           (unsigned long long)a, (unsigned long long)b,
           (unsigned long long)c, note);
    fflush(stdout);"""

NEW = """    printf("[PROBE] %d ok=%d a=%#llx b=%#llx c=%#llx %s\\n", stage, ok,
           (unsigned long long)a, (unsigned long long)b,
           (unsigned long long)c, note);
    fflush(stdout);
    // Also append the plain-text line to Documents/probe.log. stdout is
    // redirected into AppLog, which AES-encrypts every line and filters some of
    // them, so the [PROBE] trail was never readable on-device. This file is
    // plaintext, opened/closed per line (no buffering), and flushed, so it
    // survives a panic or an immediate kill.
    {
        static pthread_mutex_t s_probeFileLock = PTHREAD_MUTEX_INITIALIZER;
        static char s_probePath[1024];
        static int s_probePathReady = 0;
        pthread_mutex_lock(&s_probeFileLock);
        if (!s_probePathReady) {
            const char *home = getenv("HOME");
            if (home) {
                snprintf(s_probePath, sizeof(s_probePath), "%s/Documents/probe.log", home);
            }
            s_probePathReady = 1;
        }
        if (s_probePath[0]) {
            FILE *fp = fopen(s_probePath, "a");
            if (fp) {
                fprintf(fp, "[PROBE] %d ok=%d a=%#llx b=%#llx c=%#llx %s\\n", stage, ok,
                        (unsigned long long)a, (unsigned long long)b,
                        (unsigned long long)c, note);
                fflush(fp);
                fsync(fileno(fp));
                fclose(fp);
            }
        }
        pthread_mutex_unlock(&s_probeFileLock);
    }"""

src = open(F, encoding="utf-8").read()
if "probe.log" in src:
    print("already patched"); raise SystemExit(0)
if OLD not in src:
    print("ANCHOR MISSING"); raise SystemExit(1)
src = src.replace(OLD, NEW, 1)
open(F, "w", encoding="utf-8").write(src)

print("patched kprobe_add")
sl = src.splitlines()
for i, l in enumerate(sl, 1):
    if "probe.log" in l or "s_probePath" in l and i < 140:
        print("%4d: %s" % (i, l))
