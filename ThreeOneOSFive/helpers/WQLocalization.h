// WQLocalization.h —— 最小替代实现（不做本地化，直接返回原文）
#import <Foundation/Foundation.h>

#define WQLocalized(key) (key)
#define WQLocalizedFormat(key, ...) [NSString stringWithFormat:(key), ##__VA_ARGS__]
