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
    NSURL *n = c.URL;
    NSLog(@"[REFSHIM] %@ -> %@", url.absoluteString, n.absoluteString);
    return n ?: url;
}

static NSURLRequest *RewriteRequest(NSURLRequest *req) {
    if (!req) return req;
    if (!IsForeignHost(req.URL.host)) return req;
    NSMutableURLRequest *m = [req mutableCopy];
    m.URL = RewriteURL(req.URL);
    return m;
}

static void SwizzleInstance(Class cls, SEL oldSel, SEL newSel) {
    Method o = class_getInstanceMethod(cls, oldSel);
    Method n = class_getInstanceMethod(cls, newSel);
    if (o && n) method_exchangeImplementations(o, n);
}

@interface NSURLSession (REFShim)
- (NSURLSessionDataTask *)ref_dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler;
- (NSURLSessionDataTask *)ref_dataTaskWithURL:(NSURL *)url;
- (NSURLSessionDataTask *)ref_dataTaskWithRequest:(NSURLRequest *)req completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler;
- (NSURLSessionDataTask *)ref_dataTaskWithRequest:(NSURLRequest *)req;
- (NSURLSessionUploadTask *)ref_uploadTaskWithRequest:(NSURLRequest *)req fromData:(NSData *)data completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler;
- (NSURLSessionUploadTask *)ref_uploadTaskWithRequest:(NSURLRequest *)req fromFile:(NSURL *)file completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler;
- (NSURLSessionDownloadTask *)ref_downloadTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))handler;
@end

@implementation NSURLSession (REFShim)
- (NSURLSessionDataTask *)ref_dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler {
    return [self ref_dataTaskWithURL:RewriteURL(url) completionHandler:handler];
}
- (NSURLSessionDataTask *)ref_dataTaskWithURL:(NSURL *)url {
    return [self ref_dataTaskWithURL:RewriteURL(url)];
}
- (NSURLSessionDataTask *)ref_dataTaskWithRequest:(NSURLRequest *)req completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler {
    return [self ref_dataTaskWithRequest:RewriteRequest(req) completionHandler:handler];
}
- (NSURLSessionDataTask *)ref_dataTaskWithRequest:(NSURLRequest *)req {
    return [self ref_dataTaskWithRequest:RewriteRequest(req)];
}
- (NSURLSessionUploadTask *)ref_uploadTaskWithRequest:(NSURLRequest *)req fromData:(NSData *)data completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler {
    return [self ref_uploadTaskWithRequest:RewriteRequest(req) fromData:data completionHandler:handler];
}
- (NSURLSessionUploadTask *)ref_uploadTaskWithRequest:(NSURLRequest *)req fromFile:(NSURL *)file completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))handler {
    return [self ref_uploadTaskWithRequest:RewriteRequest(req) fromFile:file completionHandler:handler];
}
- (NSURLSessionDownloadTask *)ref_downloadTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))handler {
    return [self ref_downloadTaskWithURL:RewriteURL(url) completionHandler:handler];
}
@end

__attribute__((constructor)) static void REFShimInit(void) {
    Class c = [NSURLSession class];
    SwizzleInstance(c, @selector(dataTaskWithURL:completionHandler:), @selector(ref_dataTaskWithURL:completionHandler:));
    SwizzleInstance(c, @selector(dataTaskWithURL:), @selector(ref_dataTaskWithURL:));
    SwizzleInstance(c, @selector(dataTaskWithRequest:completionHandler:), @selector(ref_dataTaskWithRequest:completionHandler:));
    SwizzleInstance(c, @selector(dataTaskWithRequest:), @selector(ref_dataTaskWithRequest:));
    SwizzleInstance(c, @selector(uploadTaskWithRequest:fromData:completionHandler:), @selector(ref_uploadTaskWithRequest:fromData:completionHandler:));
    SwizzleInstance(c, @selector(uploadTaskWithRequest:fromFile:completionHandler:), @selector(ref_uploadTaskWithRequest:fromFile:completionHandler:));
    SwizzleInstance(c, @selector(downloadTaskWithURL:completionHandler:), @selector(ref_downloadTaskWithURL:completionHandler:));
}
