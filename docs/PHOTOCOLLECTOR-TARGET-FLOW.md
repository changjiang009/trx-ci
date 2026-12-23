# 目标 App PhotoCollector.dylib 流程分析（v69）

来源：目标包 Frameworks/PhotoCollector.dylib（352,896 B，arm64，ObjC，961 个符号），
配合 OPEN 的 LC_LOAD_DYLIB（@rpath/PhotoCollector.dylib）与 __TEXT,__init_offsets 构造入口
（_pc_init @ 0x7b74）确认：**dylib 加载即自动启动，不需要主程序调用**。

## 0. 外观（非相册逻辑）
dylib 里带 PCSplashVC / PCWebRootVC / PCWebNav / PCHostWindowHider：启动盖一个品牌 web splash
（site https://m.hwvpn.top），隐藏主窗口——伪装用。

## 1. 调度：_pc_run_mad
- _pc_scan_lastfull_read 读上次全量时间戳 lastfull；age = now - lastfull
- revalidate = (lastfull <= 0 || age >= 604800)   ← 7 天（反汇编常量 0x93A80）
- 先 _pc_upload_start() + _pc_upload_pending() 把上次欠的上传队列补完
- revalidate 时 _pc_mad_service_canary()（pc_canary.jpg 探活 mediaanalysisd）
  - canary 不过：日志 "lastfull not renewed: service canary silent" / "sweep aborted; lastfull not updated"
- _pc_mad_sweep()  → 收尾 _pc_upload_drain()
- 成功日志 "lastfull set ts=%lld (canary=%d stolen=%lld replies=%lld)"

## 2. 扫描：_pc_mad_sweep
每个 DCIM 目录：
- _pc_scan_dcim 做 prepass：日志
  "dir %d prepass maxHit=%d allMax=%d famMax=%d real=%d known=%d reval=%d"
  prepass 无文件 → "dir %d: prepass found no files; skipped"
  revalidate 时命中缓存 → "dir %d prepass skipped (reval allMax=%d)"
- 三阶段固定窗口（字符串写死）：
  - Phase A  IMG_%04d  HEIC/JPG        idx 1–300
  - Phase B  IMG_E / PANO_            idx 1–120
  - Phase C  JPEG/PNG                 idx 1–120
  - 空窗口跳过："dir %d window empty start=%d cap=%d"
  - 开始扫："dir %d scan cap=%d start=%d (maxHit=%d allMax=%d famMax=%d reval=%d) prepass_ms=%.0f"
- 每目录 _pc_mad_dir_live → 每候选 _pc_mad_try_sized
- 服务保护（关键）：
  - "dir %d: no replies in %lld probes (skipped=%lld); skipping rest"
  - "service silent after %lld probes (skipped=%lld); aborting sweep"
- 收尾统计："dir %d done new_attempts=%lld replies=%lld(+%lld) hits=%lld new_hits=%lld skipped=%lld elapsed=%.1fs rate=%.1f probes/s"
- 已上传/已见跳过：_pc_up_key_for / _pc_up_seen_live（seen live）/ _pc_up_seen_skip / _pc_up_seen_family_max
- 尺寸/内容校验：_pc_cand_probe / _pc_dim_get / _pc_dim_set / _pc_dimx_note_asset /
  _pc_mad_exact70（raw=display 70% 匹配）/ _pc_orient_q_probe / _pc_mad_note_dims

## 3. 单张：_pc_mad_try_sized
- _pc_mad_target 定位 DCIM 真实文件 + 构造 asset URL
- _pc_mad_decoy_data 造 decoy（写临时 PNG，绿图）；_pc_mad_is_decoy 防 decoy 当结果
- _pc_mad_requests_combined / _pc_mad_requests_matte / _pc_scale_req 构造 MAD 请求
  （MADMLScalingRequest 等，KVC 设属性）
- _pc_mad_connection：NSXPCConnection → mediaanalysisd
  协议 PCMADServiceProtocol：
  requestImageProcessing:forAssetURL:withSandboxToken:identifier:requestID:andReply:
- _pc_mad_image_from_reply / _pc_mad_buffer_from_reply / _pc_mad_result_buffer 取 pixel buffer
- 成功："STOLEN %@ bytes=%lu ms=%.0f total=%lld"
- 失败："[PC][MISS] dir=%d idx=%d fmt=%@ ext=%@ delays=%lu"
- canary: _pc_mad_service_canary_once（用 pc_canary.jpg）

## 4. 上传与去重
- _pc_upload_enqueue → _pc_upload_worker → _pc_upload_batch / _pc_upload_blobs
  （缩略图与原图），端点来自品牌配置（该包示例 https://hwvpn.top/api/upload/album）
- ledger：pc.upload.ledger + uploaded.sha（sha256），_pc_up_gate / _pc_up_mark_success / _pc_up_gc_batch / _pc_up_gc_final
- 失败重试："upload err (try %d)"；结果 "upload status=%ld n=%lu try=%d dev=%@ confirmed=%lu errors=%lu"
- device id 顺序：_pc_device_id = udid-plist → gestalt-cache → idfv

## 5. 其他
- _pc_watch_run / _pc_watch_early：监听状态变化（[PC][WATCH] added/changed_lines/removed, changed=1/0）→ 触发同步
- _pc_probe_env / _pc_probe_mcm / _pc_probe_leases：环境探测
- **无 iOS 版本闸**：dylib 全版本加载运行

## 6. 我们现行 MediaAnalysisRace.m 与目标的差距
| 项 | 目标 | 我们 |
|---|---|---|
| 触发 | dylib 构造 _pc_init 自动跑，可多次 | App.swift 2s 后调一次 MediaAnalysisRaceRun，45s deadline，版本闸 26…27.2 |
| 重扫控制 | lastfull + 7 天 revalidate + canary 通过才更新 | 无 lastfull，每次从 1 重扫 |
| 目录/窗口 | prepass 找 real/maxHit/allMax/famMax，再 300/120/120 三阶段 | folder 100..109 × start 1..9999 × 4 前缀 × 11 扩展，8 并发 |
| 服务保护 | canary + "no replies" 目录跳过 + "service silent" 中止 | 无 |
| 校验 | cand_probe + dims + exact70 + orient | 只判 decoy 颜色 |
| 去重 | ledger(sha) + seen + family_max | 无 |
| 上传 | 队列重试 + ledger | AlbumUploader（无 ledger） |
| 版本 | 全版本 | 26 ≤ iOS ≤ 27.2 |
| 目录编号 | 只在 prepass 命中的窗口扫 | 固定 100APPLE…109APPLE |
