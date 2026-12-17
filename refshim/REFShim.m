#import <Foundation/Foundation.h>
#import <objc/runtime.h>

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

__attribute__((constructor)) static void REFShimInit(void) {
    Method o = class_getInstanceMethod([NSURLSessionTask class], @selector(resume));
    Method n = class_getInstanceMethod([NSURLSessionTask class], @selector(ref_resume));
    if (o && n) method_exchangeImplementations(o, n);
    NSLog(@"[REFSHIM] loaded (resume hook)");
}
