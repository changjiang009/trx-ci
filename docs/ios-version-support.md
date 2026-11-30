# iOS 版本支持与偏移表说明

本文件说明 App 现在如何判定"这个系统版本能不能用"，以及新增版本时该怎么补数据。

## 1. 三层结构

| 层 | 文件 | 作用 |
| --- | --- | --- |
| 版本判定（Swift） | `ThreeOneOSFive/helpers/SupportPolicy.swift` | 哪些版本允许跑内核链、每个版本的"数据可信度" |
| 偏移表（C/ObjC） | `ThreeOneOSFive/kexploit/offsets.m` | 每个版本对应的 `off_*` 结构体偏移 |
| 数据与生成器 | `tools/profiles.json`、`tools/iosgen.py` | 单一数据源，同时生成上面两个文件的受管区块 |

`profiles.json` 是唯一真相。Swift 的版本集合和 C 的偏移表都由 `tools/iosgen.py emit`
从这里生成，两侧不会漂移。

## 2. 受管区块

`offsets.m` 内有两段由生成器改写、不要手改的区域：

```
// >>> GEN:PROFILES   ... // <<< GEN:PROFILES         每个版本的 offsets_profile_*() 函数
// >>> GEN:DISPATCH_ALLOWED ... // <<< GEN:DISPATCH_ALLOWED  版本 → profile 的分发表和查找函数
```

`SupportPolicy.swift` 内同理：

```
// >>> GEN:VERSIONS ... // <<< GEN:VERSIONS   26.x / 27.x 版本白名单
// >>> GEN:STATES   ... // <<< GEN:STATES     每个版本的数据等级
```

## 3. 数据等级（tier）

| tier | 含义 | 来源 |
| --- | --- | --- |
| `verified` | 有该版本内核的结构体偏移实测 | 该版本 kernelcache 分析结果 |
| `derived` | 同一 xnu 线上，相对基线实测出增量 | 增量 dump 比对 |
| `inherited` | 该小版本没有 dump，沿用最近的低版本表 | 推断 |
| `unverified` | 完全没有内核数据（目前 iOS 27.x 是这一档） | 推断，运行时会打印提示 |

运行到 unsupported 版本会直接 abort，不会再出现"版本被拒绝但 UI 说支持"的矛盾。

## 4. 当前实测到的关键事实

用 `xnu-12377.1.9`（iOS 26.0）与 `xnu-12377.121.6`（iOS 26.6）的结构体 dump 对比，
同一个 xnu 大版本内部布局**会变**：

```
thread.ctid              +48 字节
thread.t_tro             +8
thread.ast               +8
thread.mutex.lck_mtx     +8
thread.task_threads.next +8
task.task_exc_guard      +8
```

所以原来"所有 >= 26.0 共用一个表"是错的：26.6 上会读错 tro/ctid，直接崩。
现在 26.6 / 26.6.1 用派生出来的独立 profile。

dump 文件的数值是 `字节偏移 // 8`（分析器多除了一次 8），验证方式：把 dump 值乘 8，
18 个可无歧义映射的字段全部与线上表一致，因此**版本间差值 × 8 就是精确字节增量**。

## 5. 补一个新版本（例如 26.7.3 / 27.x）

```bash
# 1. 取该版本 kernelcache（服务器有公网）
ipsw download ipsw -d <DeviceID> -v <Version> --kernel

# 2. 用 xnu 源码生成结构体 dump（clang 需要装：apt install clang）
python3 analyzer/struct_offsets.py --kernel <kernelcache> --tag <xnu_tag>

# 3. 把 dump 登记进数据源，重算 profile
python3 tools/iosgen.py derive \
    --base-dump <基线 dump>.json \
    --map "26.7.3=<dump>.json:26.7,26.7.1,26.7.2,26.7.3"

# 4. 重新生成 C / Swift 两张表并自检
python3 tools/iosgen.py assign && python3 tools/iosgen.py emit && python3 tools/iosgen.py check

# 5. 推仓库 → GitHub Actions 出未签名 IPA
```

数据补齐后，对应版本的 tier 会从 `inherited` 变成 `derived`，UI 与后台字典同步更新。

## 6. 后台"可用版本"记录

后台字典里有一条 `ios_support_versions`（字典管理 → iOS 可用版本），由
`tools/support_versions.sql` 生成写入，每行是 `版本 / tier`，与管理端一致。
重新生成：

```bash
python3 tools/iosgen.py sql
mysql -u<user> -p<pass> <db> < tools/support_versions.sql
```

## 7. 出包链路

```
trx-ci (GitHub) ──push──> macOS runner 编译、自检、打 IPA
                              │
                              ▼ 项目产物 TRX.ipa
      /www/wwwroot/ios-system/api/ipa/llztrx.ipa   ← 定制打包的底板
                              │
                              ▼ ipa_build.py（注入 links/shell/图标/诱捕门）
                 output/admin/llztrx_admin_*.ipa   ← 各定制包下载
```

更换 App 本体时：替换 `llztrx.ipa`（保留 `.bak-*` 备份），然后用同样的参数把
`output/admin/*.ipa` 全部重打一遍，否则线上还在发旧版本的 App。
