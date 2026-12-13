// WQAccess.h —— 最小替代实现（只声明 WQHotdog.m 真正用到的符号）
#import <Foundation/Foundation.h>

void wq_log(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
NSString *wq_log_text(void);
