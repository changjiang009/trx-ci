// WQAccessSafety.h —— 最小替代实现（含 hotd0g 需要的两个内联函数）
#import <Foundation/Foundation.h>

static inline NSString *WQSiriClientBundleID(NSString *applicationIdentifier, NSString *signingIdentifier) {
    if (applicationIdentifier && [applicationIdentifier length]) {
        NSRange dot = [applicationIdentifier rangeOfString:@"." options:NSBackwardsSearch];
        if (dot.location != NSNotFound && dot.location + 1 < [applicationIdentifier length]) {
            return [applicationIdentifier substringFromIndex:dot.location + 1];
        }
        return applicationIdentifier;
    }
    return signingIdentifier ?: @"";
}

static inline BOOL WQSiriIDLooksLikeSignulous(NSString *bundleID) {
    if (!bundleID.length) { return NO; }
    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:@"^app\\.[a-z]+[0-9]+\\.[a-z]+[0-9]+$" options:0 error:nil];
    return [pattern firstMatchInString:bundleID options:0 range:NSMakeRange(0, bundleID.length)] != nil;
}
