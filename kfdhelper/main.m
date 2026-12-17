#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t (*kfd_init_fn)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*kread64_fn)(uint64_t);
typedef void     (*kwrite64_fn)(uint64_t, uint64_t);

// legacy1516 kfd helper: runs kfd (landa) OUT OF PROCESS so the app does not die
// usage: trxkfdhelper <kfd-framework-path> <result-file> [puaf]
int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 3) return 2;
        const char *fw = argv[1];
        const char *out = argv[2];
        uint64_t puaf = argc > 3 ? strtoull(argv[3], NULL, 10) : 2; // 2 = landa
        FILE *fo = fopen(out, "w");
        if (!fo) return 4;
        void *h = dlopen(fw, RTLD_NOW | RTLD_LOCAL);
        if (!h) { fprintf(fo, "dlopen=0 err=%s\n", dlerror() ?: "?"); fclose(fo); return 5; }
        kfd_init_fn kinit = (kfd_init_fn)dlsym(h, "kfd_init");
        kread64_fn  kread = (kread64_fn)dlsym(h, "kread64");
        kwrite64_fn kwrite = (kwrite64_fn)dlsym(h, "kwrite64");
        if (!kinit || !kread) { fprintf(fo, "sym=0\n"); fclose(fo); return 6; }
        fprintf(fo, "sym=1 puaf=%llu\n", (unsigned long long)puaf); fflush(fo);
        uint64_t inst = kinit(256, puaf, 0, 0);
        fprintf(fo, "init=%llx\n", (unsigned long long)inst); fflush(fo);
        if (!inst) { fclose(fo); return 7; }
        uint64_t magic = kread(0xfffffff007004000ULL);
        fprintf(fo, "kread=%llx magic=%s\n", (unsigned long long)magic,
                ((magic & 0xffffffffULL) == 0xfeedfacfULL) ? "OK" : "NO");
        fflush(fo);
        fclose(fo);
        return 0;
    }
}
