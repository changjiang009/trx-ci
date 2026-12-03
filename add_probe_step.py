import subprocess, re
R = "/root/trx-ci"
M = R + "/ThreeOneOSFive/kexploit/kexploit_opa334.m"
H = R + "/ThreeOneOSFive/kexploit/kexploit_opa334.h"

m = open(M, encoding="utf-8").read()
h = open(H, encoding="utf-8").read()

if "void probe_step(" in m:
    print("already present in .m")
else:
    anchor = "void kprobe_boot(int major, int minor, int patch) {"
    if anchor not in m:
        print("boot anchor missing"); raise SystemExit(1)
    impl = '''// Plaintext step marker written from Swift. Swift's own writer
// (DebugLogWriter/log2) has proven unreliable on device, while the C path below
// is confirmed working (probe.log carries the boot record), so route the Swift
// progress markers through the same open/append/fsync/close helper.
void probe_step(const char *msg)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static char path[1024];
    static int ready = 0;
    pthread_mutex_lock(&lock);
    if (!ready) {
        const char *home = getenv("HOME");
        if (home) snprintf(path, sizeof(path), "%s/Documents/probe.log", home);
        ready = 1;
    }
    if (path[0]) {
        FILE *fp = fopen(path, "a");
        if (fp) {
            fprintf(fp, "[STEP] %s\\n", msg ? msg : "?");
            fflush(fp);
            fsync(fileno(fp));
            fclose(fp);
        }
    }
    pthread_mutex_unlock(&lock);
}

'''
    m = m.replace(anchor, impl + anchor, 1)
    open(M, "w", encoding="utf-8").write(m)
    print("added probe_step to .m")

if "void probe_step(const char *msg);" in h:
    print("already declared")
else:
    anchor_h = "void kprobe_boot(int major, int minor, int patch);"
    if anchor_h not in h:
        print("header anchor missing"); raise SystemExit(1)
    h = h.replace(anchor_h, anchor_h + "\nvoid probe_step(const char *msg);", 1)
    open(H, "w", encoding="utf-8").write(h)
    print("declared in .h")

print("\n=== verify ===")
print(open(H, encoding="utf-8").read()[-400:])
