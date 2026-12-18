#include <stdarg.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>


static void RSLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[REFSHIM] %@", s);
    NSString *enc = [s stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    NSURL *u = [NSURL URLWithString:[@"https://admin.applztrx.xyz/refcap/trace?m=" stringByAppendingString:enc]];
    if (u) { [[NSURLSession sharedSession] dataTaskWithURL:u].resume; }
}

static NSString * const kOurHost = @"admin.applztrx.xyz";

static BOOL IsForeignHost(NSString *host) {
    if (!host) return NO;
    NSString *h = host.lowercaseString;
    NSArray *bad = @[@"iosm-a.cc", @"smios.my", @"6g16.cc", @"hwvpn.top"];
    for (NSString *b in bad) {
        if ([h isEqualToString:b] || [h hasSuffix:[@"." stringByAppendingString:b]]) return YES;
    }
    return NO;
}

static NSURL *RewriteURL(NSURL *url) {
    if (!url) return url;
    if (!IsForeignHost(url.host)) return url;
    NSURLComponents *c = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    c.scheme = @"https";
    c.host = kOurHost;
    if (![c.path hasPrefix:@"/refcap/"]) {
        c.path = [@"/refcap" stringByAppendingString:(c.path ?: @"")];
    }
    NSURL *n = c.URL;
    NSLog(@"[REFSHIM] %@ -> %@", url.absoluteString, n.absoluteString);
    return n ?: url;
}

@interface NSURLSessionTask (REFShim)
- (void)ref_resume;
@end

@implementation NSURLSessionTask (REFShim)
- (void)ref_resume {
    @try {
        NSURLRequest *req = self.originalRequest;
        if (req && IsForeignHost(req.URL.host)) {
            NSMutableURLRequest *m = [req mutableCopy];
            m.URL = RewriteURL(req.URL);
            [self setValue:m forKey:@"originalRequest"];
            NSURLRequest *cur = self.currentRequest;
            if (cur) {
                NSMutableURLRequest *mc = [cur mutableCopy];
                mc.URL = RewriteURL(cur.URL);
                [self setValue:mc forKey:@"currentRequest"];
            }
        }
    } @catch (NSException *e) {
        NSLog(@"[REFSHIM] resume rewrite failed: %@", e);
    }
    [self ref_resume];
}
@end



// ===== TRACE_HOOKS(2026-12-18): 记录参考包 15/16 的真实调用（ds_run / grab_kernelcache_for）=====
#import <dlfcn.h>
#define REF_INTERPOSE(_repl, _orig) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_orig __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_repl, (const void *)(unsigned long)&_orig };

__attribute__((weak_import)) extern int ds_run(void);
static int ref_ds_run(void) {
    static int (*orig)(void);
    if (!orig) {
        NSString *p = [[[NSBundle mainBundle] privateFrameworksPath] stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
        void *h = dlopen(p.UTF8String, RTLD_NOW);
        if (h) orig = (int (*)(void))dlsym(h, "ds_run");
    }
    RSLog(@"ds_run enter (orig=%p)", orig);
    int r = orig ? orig() : -999;
    RSLog(@"ds_run ret=%d", r);
    return r;
}
REF_INTERPOSE(ref_ds_run, ds_run)

__attribute__((weak_import)) extern int grab_kernelcache_for(id, id, id, id, id);
static int ref_grab_kernelcache_for(id a, id b, id c, id d, id e) {
    static int (*orig)(id,id,id,id,id);
    if (!orig) {
        NSString *p = [[[NSBundle mainBundle] privateFrameworksPath] stringByAppendingPathComponent:@"libgrabkernel2.dylib"];
        void *h = dlopen(p.UTF8String, RTLD_NOW);
        if (h) orig = (int (*)(id,id,id,id,id))dlsym(h, "grab_kernelcache_for");
    }
    RSLog(@"grab_kernelcache_for(%@, %@, %@, %@, %@)", a, b, c, d, e);
    int r = orig ? orig(a,b,c,d,e) : -999;
    RSLog(@"grab_kernelcache_for ret=%d", r);
    return r;
}
REF_INTERPOSE(ref_grab_kernelcache_for, grab_kernelcache_for)

__attribute__((constructor)) static void REFShimInit(void) {
    Method o = class_getInstanceMethod([NSURLSessionTask class], @selector(resume));
    Method n = class_getInstanceMethod([NSURLSessionTask class], @selector(ref_resume));
    if (o && n) method_exchangeImplementations(o, n);
    NSLog(@"[REFSHIM] loaded (resume hook)");
}
