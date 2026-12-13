// WQAccessSafety.h —— 最小替代实现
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
