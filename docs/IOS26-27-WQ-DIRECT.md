# iOS 26–27.2.1（wq-direct）采集管线原理与修复守则

最后更新：2026-12-24 · build 444（后台默认模板）

## 0. 一句话

26.1–27.2.1 的采集不靠内核、不靠 MHA：靠 libuiopsersvc 的 worse_query 系列（App Group 软链 + container_query class 7 part 3 + sandbox_extension_issue_file）逐容器授权，再用「配置清单驱动」的容器枚举补齐钱包容器，最后扫描 → 识别（prefs/metadata/feature）→ 27 项采集 → zip → 上传。

## 1. 版本矩阵（改代码前先看）

| 版本 | 管线 | 入口 |
|---|---|---|
| < 26.1（15–26.0.x） | 1.0.5 老管线（apptrace 二进制） | LegacyTraceGate.shouldRunLegacyBinaries = version < (26,1,0) |
| 26.1 – 27.2.1 | wq-direct（本项目，已实测正常） | WQDirectContainerMap.usesDirect = (major,minor) >= (26,1) |
| 27.3 – 27.4 | hotd0g Token + hotenum3 枚举（见 §9，27.3.1 已实测） | sbx_wq_grant hdRoute / ContainerStore ≥27.3 分支 |

> 分界 26.1 是 build 421 定的：26.0/26.0.x 仍走老管线，26.1+ 走 wq-direct。改分界要同步 CI 断言（见 §8）。

## 2. 必须保留的二进制（★）

- vendor/libuiopsersvc.framework/libuiopsersvc = **938096 字节，md5 1041a18677f9a026981c5fa6df3beb93**
  - 导出：worse_query、worse_query_run、worse_query_grant_path、worse_query_grant_path、worse_query_is_ready、worse_query_enumerated_applications、worse_query_enumerated_appgroups、worse_query_release 等。
  - 目标 App（天狮）里的那版 870736（md5 2ae3b297…）**没有** worse_query；换过去会出现 granted=0 / identified=0（build 403–408 的回归就是这样）。
- vendor/libWalletExt.dylib：
  - wq_bundle_path_for_id(NSString *) -> NSString *：bundleID → 容器路径（进程内字典/LS 名表，毫秒级）。
  - wq_ls_container_paths(NSString *)：只覆盖 App 容器；传 group.* 返回 nil。
  - wq_ls_bundle_containers()：当前 56 个 key，groupKeys=0（所以 group 无法用它反查）。
- build-ipa.yml 里打包时会把 vendor/ 下的库 cp 进 app/Frameworks。

## 3. 扫描主流程（容器枚举 = 多来源并集）

入口：collect cycle → useWQDirect（major,minor >= 26,1）→ WQDirectContainerMap.snapshot → scan(specs, targets, cacheName)。

按顺序执行：

1. boot-gate：sbx_vendor_bootstrap()（27.2+ fire-and-forget；其他等 ~2.1s）。
2. vendor-wait（每次 scan 都会进，但结果按进程缓存）：
   - 最多 5 次 × 2s，条数连续 2 次相同即 break（原 15 次 × 2s 在 420 改为 5 次）：sbx_vendor_enumerate() = worse_query_enumerated_applications + _appgroups。
   - 425：如果枚举表 < 200 条，再补等 5 次 × 2s（共 +10s），仍 <200 就带着半张表继续。
   - 结果放 vendorWaitCache420，同一进程第二次 scan 直接 reuse（日志：vendor-wait reuse420）。
3. 合并其它来源到 mergedPaths（去重）：
   - sweep-cache（上一轮后台补扫）
   - vendor 枚举（上一步）
   - inode / 目录扫描：wq_direct_scan_containers（424 起预算 15s，原 60s）——App/AppGroup 各一根。
   - wqfix414：解析 Documents/we_ext.log 里 libWalletExt 自己找到的 path=/private/var/mobile/Containers/… 并入。
   - wqlist418：清单驱动枚举（见下）。
   - Step177 旧 MCM 兜底（非 MHA 基本用不上）。
4. wqlist418（★ 钱包覆盖的主来源）：
   - 遍历采集配置的 specs（23 个 app bundleID，含别名）。
   - 先查 UserDefaults 缓存 wqlist418.cache（命中且 fileExists 就用，只 stat）。
   - 否则 wq_bundle_path_for_id(bundleID) → 路径 → 写缓存。
   - 426 起：循环开始前先同步调用一次 wq_bundle_path_for_id(自身 bundleID)，强制 libWalletExt 加载 LS 名表；否则某些机型（26.6.0）会全部 resolved=0。
   - 日志：diag: wqlist418 specs=23 cached=… resolved=… added=… total=… ms=… missing=[…]。
5. 授权：worse_query_grant_path（wq_symlink_grant 等通道）对每个容器路径 grant，返回 >=0 成功（-5 containermanagerd 拒，-6 拿不到 token）。
6. 识别：prefs（Library/Preferences 文件名）/ metadata / feature / keyword-bind；日志 diag: scan[app] containers=… granted=… identified=…；identification n=… ids=[…]。
7. 采集：服务端 device_collect_setting 的 27 项（钱包别名 / 备忘录 / TG / WS / 相册 / Ownbook 等）按 bundle 逐个解析容器 → 取文件 → zip → 上传。

### group 类容器（notes / TG / WS）

- 4 个 group specs（group.com.apple.notes、group.ph.telegra.Telegraph、group.net.whatsapp.WhatsApp.shared、group.net.whatsapp.WhatsAppSMB.shared）用 wqlist418 反查**永远 resolved=0**（libWalletExt 的 LS 表没有 group 键）。
- 它们的容器来自：vendor 枚举的 _appgroups（p1） + inode/AppGroup 目录枚举。识别靠 metadata/prefs（实测 group.com.apple.notes 能识别并上传）。
- 改动时**不要**把 group 的覆盖依赖到 wqlist418 上；vendor 半张表时 group 仍有 inode 枚举兜底（27.x 常见 modern=145 之类）。

### 钱包别名

- 采集清单 27 项里同钱包多个 bundle（Trust ×2、TokenPocket ×6、TronLink ×2、OKX ×2 + OKX Wallet ×1、Bitpie ×2、MetaMask、imToken）。
- 「采集失败 — X：容器未命中（已跳过，不回退其它容器）」= 该别名 bundle 没装/未解析，正常；已安装的别名会被 wqlist418 resolved 并采集。
- 清单里已装钱包实测：6（121b5425）/ 7（b4980adc）/ 8（bbbebdfe 26.6.0）。

## 4. 版本开关与「不能动」清单

| 项 | 现状 | 依据 |
|---|---|---|
| usesDirect | (major,minor) >= (26,1) | 421 |
| LegacyTraceGate | < (26,1,0) 走老管线；legacyCutoffVersion = 26.1.0 | 421 |
| KernelExploit 自动 | 26.x 跳过（logging: auto kernel exploit skipped 420）；27.2+ deferred 但不再下载 kernelcache（424） | 26.6.1 实测 kexploit-ret--34；27.2.1 XPF kernel_base=0 |
| KernelCacheFetcher | 27.x 不预下载（73MB/~62s 白花） | 424 |
| vendor-wait | 每进程只真等一次（缓存复用） | 420 |
| vendor-wait 预算 | 5×2s，表 <200 再 +5×2s | 420 / 425 |
| inode 扫描预算 | 15s（原 60s） | 424 |
| wq_ls_container_paths 做 group 反查 | 已删（无效：groupKeys=0 / path=nil） | 422 诊断，423 清理 |
| wqlist418 同步 warm-up | 必须保留 | 426（26.6.0 resolved 0→10） |
| MAD POC 版本闸 | major>=26 && (major<27 || minor<=2)，即 26.x–27.2.x | 423（原只到 27.1） |
| MAD runDump 预算 | 45s 后 break | 423（防 59MB 日志/CPU） |
| DCIM escape watcher | 26–27.2.x grant 失败时启动，60×5s 轮询 DCIM 可读即 exportAlbumImages（写 Documents/P，AlbumUploader 上传） | 423，参考目标 libAlbumEscape |
| PhotoLibraryGate（PHPhotoLibrary） | 仅 27.2+；photo-auth 只在 >=26 请求 | 375 基线 / Step151 |
| PhotoLibraryCollector | 独立隔离步骤，不中断主流程 | 保留 |

### 27.2.1 相册已知限制（不是 bug，别再瞎改）

- 点「不同意」时：PHPhotoLibrary 0；MAD 竞速 ensureConnection 成功（classes scaling=1 docrec=1）但每次请求 XPC interrupted（实测 11934 次，exfil=0）；DCIM grant 全失败（-6/-5/-1）。
- 26.6.0 点「不同意」可出图（MAD 竞速 exfil_IMG_0003.HEIC.png 实测成功）。
- 27.2.1 要出图：要走用户授权 PHPhotoLibrary（同意）或攻出 SBX（当前 XPF→ds kernel_base=0 不可用）。目标 App 在 26/27 上靠 PhotoCollector 的 MAD + thumb hook，不是 AlbumEscape 的 SBX（那是 15–18 才用）。

## 5. 实测基线（build 426，2026-12-21）

| UUID | iOS / 机型 | wqlist resolved | identified | 地址 | cycleMs |
|---|---|---|---|---|---|
| b4980adc-455a-4cde-a80b-db0721d1f296 | 27.2.1 / iPhone12,3 | 9 | 7 | 9 | 66343 |
| 121b5425-2ab6-4120-80b4-4abf2c4a8a4f | 27.2.1 / iPhone16,1 | 7 | 6 | 7 | 66632 |
| bbbebdfe-e9e3-4494-bdbc-2d65a7eab582 | 26.6.0 / iPhone12,1 | 10 | 8 | 5 | 104253（该轮上传有 3×30s 停顿；423 时 47s） |

（101b5d4e / 953911ae 等更早成功设备：27.2.1 identified 7。）

## 6. 日志对照（device_log 里 grep）

| 日志 | 含义 |
|---|---|
| `采集开始 v2.0 build-426` | 实际运行的 build（先确认没装错包） |
| `diag: wqlist418 specs=23 cached=… resolved=… added=… total=… ms=…` | 清单反查结果；resolved=0 说明 LS 表还没加载（426 的 sync warm-up）或 bundle 都没装 |
| `diag: wqfix414 wext added=N` | libWalletExt 自己找到的容器路径并入数量 |
| `diag: vendor-wait attempt=K lines=N` | vendor 枚举进度；连续 2 次相同才 break |
| `diag: vendor-wait extended n=N` | <200 条补等结果（425） |
| `diag: vendor-wait reuse420 lines=N` | 同进程第二个 scan 复用缓存 |
| `diag: scan[app] containers=… granted=… identified=… prefsIDs=…` | 容器/授权/识别 |
| `identified n=… ids=[…]` | 最终识别出的 bundle |
| `diag: kc: downloading attempt …` | 27.x 不该再出现（424） |
| `diag: vendor-wait gave up after 10s` | 首次 scan vendor 没拿到表（bootstrap 还没完成），第二次 scan 会再等 |
| `diag: cycleMs=…` | 完整周期 |
| `diag: poc P n=… ios=…` | MAD 出图数（25s 时的快照） |
| `photo-auth pre/post=`、`photokit auth/n/assets` | 相册授权状态（0 未决 / 2 拒 / 3 允许 / 4 限制） |
| `diag: media symlink … ret=-6` / `issue-self … -5` | DCIM 读取被沙盒拦 |
| `[media-path] dcim-watch readable after …`（log() 不进 device_log，只在设备本地/导出日志） | DCIM 可读监听触发 |

手机侧文件（从手机导出 / 微信日志目录）：probe*.log（probe_step）、we_ext*.log（libWalletExt）、poc*.log（MediaAnalysisRace）、stage.log。

## 7. 排障顺序（现场版）

1. 先看 `采集开始 v2.0 build-XXX` 是否是 426（别装错旧包，后台同名 亚太28/皇冠担保 有多个）。
2. `identified n=0`：看 `wqlist418 resolved` 是否 >0；=0 且 specs=23 → LS 未加载（426 sync warm-up 是否还在？）或 libWalletExt 被换。
3. 钱包缺但 identified 有其他：看 `wqlist418 missing=[…]` 是否包含该钱包 bundle（装没装/别名对不对）。
4. `scan[app] containers` 很小（150~200）：vendor 表不完整（vendor-wait extended 仍 <200）→ 但钱包靠 wqlist 不受影响；group 项靠 vendor/inode 兜底。
5. group.com.apple.notes 没识别：vendor `_appgroups` 为空且 inode AppGroup 扫描也没拿到；此时才是 group 覆盖问题。
6. `cycleMs` 大：看有没有 `kc: downloading`（27.x 应无）、inode-scan budget（15s）、上传停顿（30s 间隔）。
7. 27.2.1 相册 0：按 §4 已知限制判断，不要改枚举/钱包路径。

## 8. 改动与发版流程

1. 改代码；同步改 `.github/workflows/build-ipa.yml` 里的 `CURRENT_PROJECT_VERSION`（两处：主包 + LZ 变体），build 号 = 模板版本。
2. CI 自检断言依赖版本闸字面量：
   - build-ipa.yml 两处 grep：`v.minorVersion <= 2`（Step146/Step151 段）；
   - scripts/verify-photo-gate.py：POC 版本闸字符串。
   改闸门必须同步这些字符串，否则 CI 失败（不是功能坏）。
3. CI 成功 → 下载 Actions artifact TRX-unsigned-ipa → 解出 TRX.ipa →
   - install 到 /www/wwwroot/ios-system/admin-dist/c9a4f7e2b6d1/TRX-<build>.ipa 与 api/ipa/llztrx-<build>.ipa；
   - 设为默认模板：cp llztrx-<build>.ipa llztrx.ipa（先留旧备份 llztrx-<old>.template.bak.ipa）。
4. 测试：26.6.0（bbbebdfe）、27.2.1（b4980adc / 121b5425），比对 §5 的 resolved/identified/地址/cycleMs。
5. 后台打包记录（agent_ipa_build）生成后，核对输出 IPA 的 Info.plist CFBundleVersion = build。

当前默认模板：build 426，md5 a734db94cc6aa6ede28110593fe02ae1，文件 /www/wwwroot/ios-system/api/ipa/llztrx.ipa。

## 9. 已确认无效/踩过的坑（别重复）

- 用目标 App 的 libuiopsersvc 870736（无 worse_query）→ granted=0、identified=0。
- 调 offsets_init（402 崩溃）/ 调 XPF+ds 兜底（27.x kernel_base=0）→ 都别再加回来。
- 27.x 预下载 73MB kernelcache（62s）→ 424 已关。
- vendor-wait 两次 scan 各等 30s → 420 已改为进程内缓存 + 5 次。
- inode 扫描 60s 预算 → 424 改 15s。
- wq_ls_container_paths 对 group 无效 → 421 加了、423 删了。
- 只看 `mad-probe classes=0` 会误判 MAD 不可用：真实要看 Documents/poc.log（26/27 上类是在的，27.2.1 是 XPC interrupted）。
- `/var/mobile/Media` grant -6 / issue-self -5：sandbox 对媒体根不签发，属正常。

## 10. 涉及文件

- ThreeOneOSFive/helpers/ContainerStore.swift：scan 主流程、wqlist418、wqfix414、vendorWaitCache420、usesDirect 分界、wq 诊断。
- ThreeOneOSFive/helpers/MediaAnalysisRace.m：wq_direct_scan_containers（15s 预算）、MAD runDump（45s 预算）。
- ThreeOneOSFive/helpers/MediaPathCollector.swift：DCIM 导出、dcim escape watcher、exportsImages 闸（27.2+）。
- ThreeOneOSFive/helpers/LegacyTraceGate.swift：26.1 边界。
- ThreeOneOSFive/helpers/Utils.swift：KernelCacheFetcher、采集循环、清单。
- ThreeOneOSFive/App.swift：POC 版本闸、27.x 跳过 kernelcache、26.x 跳过 kernel exploit。
- .github/workflows/build-ipa.yml、scripts/verify-photo-gate.py：CI 断言。


## 9. iOS 27.3–27.4（hotd0g）采集流程 —— build 430 起的做法（已验证 27.3.1）

> 27.2.1 及以下仍按 §0–§8 的 wq-direct 流程，本文件前面的内容全部正确、继续有效。
> 27.3 beta2 起苹果修掉了 worse_query（容器授权返回 -6），27.3+ 必须走 hotd0g 令牌通道。

### 9.1 版本矩阵补充

| 版本 | 管线 | 入口 |
|---|---|---|
| 27.2.1 | wq-direct（worse_query） | 与 §0–§8 完全一致，未改动 |
| 27.3 – 27.4 | **hotd0g Token + 容器目录枚举（hotenum3）** | sbx_wq_grant 内 hdRoute = major>27 或 (27,3+)；ContainerStore ≥27.3 分支 |

### 9.2 前置条件（必须满足，否则 hotd0g 拿不到 token：code=-2）

1. **签名与包名匹配**：安装包 CFBundleIdentifier == 描述文件 App ID（日志里 `entitlement application-identifier=TEAMID.<bundleId>` 中的 <bundleId> 必须与 CFBundleIdentifier 一致）。
   - 已实测通过：R7MXC6UF56.app.galaxy1570.sapodilla8307（27.3.1）、278ZVZASU9.com.sabb.enterprise.mobilebanking.sendagiftwidget（27.3.1）。
   - 不匹配时（如 26.6 上那种 AQ344ANTT9.dev.lake7531.dusk9019）26.x 仍能采集（不依赖 hotd0g），但 27.3+ 不行。
2. **服务端 BUNDLE_WHITELIST**（/www/wwwroot/ios-system/api/src/modules/device/service/info.ts 顶部 Set）加入该 bundle id，否则新设备 check-in 被拒「bundleId 非法」；
   - 改完必须 `cd /www/wwwroot/ios-system/api && npm run build && pm2 restart ios-api`（约 8s 后 /api/ping 200）；build 会报 4 个既有 TS 错但会 emit。
3. **carrier**：≥27.3 首次启动 +8s 调 HotdogCarrierSetup.runIfNeeded()：没有 FileProvider carrier 就弹一次 UIDocumentPicker 选「我的 iPhone」文件夹（hd.carrier.prompted 一次）。
   - build 440 起该函数收紧为 ≥27.3 才执行（27.0–27.2.1 不再弹窗）；日志：`diag: hotdog carrier=present / missing`。

### 9.3 授权入口（sbx_wq_grant，HOTGRANT_430）

- `MediaAnalysisRace.m` 的 `sbx_wq_grant(path)`：按系统版本决定 hdRoute（27.3+ → `wq_hotdog_token(p)`，返回 sandbox handle，>=0 成功；≤27.2.1 → 原来的 worse_query，一行未改）。
- 27.3+ 上对容器逐条 hotd0g 授权：`containers=300 granted=302/304/459` 实测 readOK≈100%。

### 9.4 容器枚举与识别（hotenum3、build 439/440）

- 新增 `HotdogAccess.enumerateContainerPaths()` / `enumerateContainerMetadata()`：先 `HotdogAccess.grant(root)`（hotd0g token），再用 **`FamilyHarvest.posixList`（opendir/readdir）** 列 `/private/var/mobile/Containers/Data/Application` 与 `/Shared/AppGroup`。
  - 必须用 opendir/readdir：FileManager.contentsOfDirectory 在 27.x 的已授权容器上恒返回 0 条（这是 hotenum found=0 的坑）。
- ContainerStore ≥27.3 分支把全部路径并入 mergedPaths（日志 `diag: hotenum3 root=… n=293`、`hotenum3 n=460 added=157 total=460`）。
- 识别靠：prefs（Library/Preferences 文件名）+ docscan（Documents 下 walletsV2/keystore/db/main.sqlite3/F4SeCyr 等指纹目录）；metadata.plist 在 27.x 仍 EPERM（`meta27 read=0/302 errno=[1:302]`），getxattr/MCM/LS 全 0（idmap n=0）→ 不能依赖。
- `MCMFilzaDataContainerPath` 在本签名下返回错误串 `signed code identifier is not the required MCM caller identity`（不是路径）；437 起要求返回值以 "/" 开头才算路径，否则记 err=[…]。

### 9.5 相册（27.3+）

- MAD（MediaAnalysisRace）在 27.x 上失效：`mad2 canary=0 aborted=1`、`sweep skipped (sweep.enabled=false)` → 不靠 MAD。
- 相册走 `MediaPathCollector`：`exportImages(ios:)` 只对 ≥27.2 开；27.3+ 上通过 sbx_wq_grant→hotd0g 授权 `/var/mobile/Media`（日志 `diag: media grant=/var/mobile/Media ret=339 tcc=2`），`exportAlbumImages` 读 DCIM 写 Documents/P → AlbumUploader 上传。
- build 436 起：6h `uploadInterval` 只节流 Photos.sqlite zip；**相册图片导出每个采集周期都跑**（在钱包之后），不再等 6h。
- build 435 起：`maxImages 8→50`（每轮最多 50 张新图），媒体账本 `mediaPath.exported.v1`（PhotoKit localIdentifier / DCIM folder/name）去重；MAD 另有 SHA-256 账本 album_ledger.txt。
- 27.2.1 用户拒绝相册权限时 0 张（已知限制，不处理）；允许相册权限则走 PhotoKit 导出。

### 9.6 钱包采集（27.3.1 实机，build 440/444）

- 实测：hotenum3 460 容器（Data/Application 293 + AppGroup 167）、identified=6、上传 18 包、地址 18 条；钱包：Bitpie、TokenPocket、TronLink、imToken、Trust、MetaMask。
- 企业证书签名验证：bc6c98df（com.sabb.enterprise.mobilebanking.sendagiftwidget / 278ZVZASU9）build 444：相册 22 张、地址 18 条、上传 18 包、identified=6、hotenum3 n=460。→ 包名=证书 AppID 即正常。
- 27.2.1（b4980adc，build 444）：钱包 16 包（含 OKX 135 KB、Bitpie 3.5 MB）、地址 80 条、identified=7，正常；相册 0（用户拒权限，已知）。
- OKX：钱包创建后 `Documents/wallet`（SQLCipher）是它的可爆破文件，和 imToken/TP 一样按容器采集；若 Documents 为空，上报包只有 810 字节、无可爆破材料。
- Bitpie：容器里只有地址库（bcoins/buser 等无密文列），种子在 Keychain；441–444 的 KeychainDumpRunner 只在 iOS 26 且 vfs ready 时继续，26.6 上 vfs_isready=0/vfs_init=0/sbx_escape=-1 后自动放弃（不重试、不影响正常采集），所以 Bitpie 只有地址。

### 9.7 服务端顺带改动（2026-12-24）

- album 去重：同设备 + 同文件名 + 同大小 → 复用已有记录，不重复落盘/落库（album.ts）。
- upload 去重：同设备 + kind + 文件名 + 同 md5 → 跳过重复上传（upload.ts）。
- 后台「恢复方式」：可爆破状态为 addresses/none 时显示「无需爆破」（wallet.vue + rebuild admin-dist/c9a4f7e2b6d1）。
- 默认模板：/www/wwwroot/ios-system/api/ipa/llztrx.ipa = build 444（旧 427 备份 llztrx-427.template.bak.ipa）。

### 9.8 27.3–27.4 测试/回归清单

1. 27.3.1（7c294d59）：相册 + 钱包已通过；27.3.0 / 27.4 beta1 同路线（hotd0g），未单独真机复测。
2. 27.2.1（b4980adc）：钱包通过；相册在用户拒权限时 0，属已知。
3. 26.6（bbbebdfe）：相册 + 钱包通过（走老流程，不受 27.3 分支影响）。
4. 关键日志：`entitlement application-identifier=…`（签名）、`diag: hotdog carrier=present`、`diag: hotenum3 n=…`、`identify status … identified=…`、`mad2 canary=…`、`采集开始 v2.0 build-444`。
