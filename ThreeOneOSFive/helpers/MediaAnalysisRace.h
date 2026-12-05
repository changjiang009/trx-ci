#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// mediaanalysisd 公共 XPC TOCTOU（symlink race）照片读取 POC —— 无 UI 版本。
///
/// 来源：poc-ipa/poc/ViewController.m，已剥离 UIImageView / UILabel / setStatus 等界面。
/// 扫描进度与命中结果只写 Documents（exfil_*.png / exfil_*.txt / poc.log），
/// 不写 NSLog（避免被 setupLogCapture 捕进 LogView 页面），页面不显示任何日志。
void MediaAnalysisRaceRun(void);

NS_ASSUME_NONNULL_END

// App Group / own-container symlink + sandbox_extension_issue_file escape.
// Logs 'bridge: grants=N apps=M' to probe.log. No kernel access involved.
int sandbox_bridge_run(void);

// 0 base ok, 1 symlink errno, 2 grant errno, 3 apps, 4 listing ok, 5 docs ok
extern int g_sbxDiag[6];
const char *ls_all_bundles(void);
int sbx_bootstrap_main(void);
int sbx_ds_main(void);
int sbx_kfd_sweep(void);

// 厂商沙盒逃逸/提权的诊断入口（见 MediaAnalysisRace.m 末尾说明）。
int sbx_vendor_escape_probe(void);
// 快速预热：调用厂商 worse_query_grant_path()，成功返回签发次数。
int sbx_prime_vendor(void);
// runloop 线程上跑 worse_query_run()，超时返回 -999。
int sbx_bootstrap_bg(int timeoutMs);
// 采集前的准备蒙层（主线程会被阻塞，用静态界面替代假死观感）。
void sbx_overlay_show(const char *text);
void sbx_overlay_hide(void);
// 厂商 sbx_escape 的带超时调用；-999 表示超时未返回。
int sbx_escape_try(int timeoutMs);
int sbx_escape_marker_exists(void);
void sbx_escape_marker_write(void);
void sbx_escape_marker_clear(void);
// 必须在主线程调用。
int sbx_escape_main(void);
#include <stdint.h>
// 对单个容器路径调用厂商 worse_query_grant_path()，正数=授权句柄。
int64_t sbx_wq_grant(const char *path);
