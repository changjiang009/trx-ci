#import <Foundation/Foundation.h>
#import "WQAccess.h"

static NSMutableString *gWQLog = nil;

void wq_log(NSString *format, ...) {
    va_list ap; va_start(ap, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:ap];
    va_end(ap);
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gWQLog = [NSMutableString new]; });
    @synchronized (gWQLog) {
        [gWQLog appendString:msg ?: @""];
        [gWQLog appendString:@"\n"];
        if (gWQLog.length > 20000) { [gWQLog deleteCharactersInRange:NSMakeRange(0, gWQLog.length - 20000)]; }
    }
    NSLog(@"[hotd0g] %@", msg);
}

NSString *wq_log_text(void) {
    @synchronized (gWQLog) { return gWQLog ? [gWQLog copy] : @""; }
}
