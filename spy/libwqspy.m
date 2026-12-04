
// 替身探针：拦截 OPEN 对 worse_query_run / worse_query_is_ready 的调用，
// 记录参数、时序、返回值，然后转发给真实现。
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <pthread.h>

static FILE *g_fp = NULL;
static pthread_mutex_t g_mx = PTHREAD_MUTEX_INITIALIZER;

static void spy_open(void) {
    if (g_fp) return;
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *p = [docs stringByAppendingPathComponent:@"spy.log"];
    g_fp = fopen(p.UTF8String, "a");
}
static void spy(const char *fmt, ...) {
    pthread_mutex_lock(&g_mx);
    spy_open();
    if (g_fp) {
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        fprintf(g_fp, "[%lld.%03ld] ", (long long)ts.tv_sec, ts.tv_nsec/1000000);
        va_list ap; va_start(ap, fmt); vfprintf(g_fp, fmt, ap); va_end(ap);
        fputc('\n', g_fp); fflush(g_fp);
    }
    pthread_mutex_unlock(&g_mx);
}

__attribute__((constructor)) static void spy_init(void) { spy("spy: dylib loaded"); }

int worse_query_is_ready(void) {
    typedef int (*fn_t)(void);
    static fn_t real = NULL;
    if (!real) real = (fn_t)dlsym(RTLD_NEXT, "worse_query_is_ready");
    if (!real) { spy("is_ready: real=NULL"); return 0; }
    int r = real();
    spy("is_ready -> %d", r);
    return r;
}

int worse_query_run(void) {
    typedef int (*fn_t)(void);
    static fn_t real = NULL;
    if (!real) real = (fn_t)dlsym(RTLD_NEXT, "worse_query_run");
    if (!real) { spy("run: real=NULL"); return -1; }
    spy("run: ENTER real=%p", (void *)real);
    int r = real();
    spy("run: EXIT ret=%d", r);
    return r;
}
