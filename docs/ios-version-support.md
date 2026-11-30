# iOS 版本支持与偏移表说明

本文件说明 App 如何判定"这个系统版本能不能用"，每个版本的偏移数据从哪来，以及新增版本时怎么补。

## 1. 三层结构

| 层 | 文件 | 作用 |
| --- | --- | --- |
| 版本判定（Swift） | `ThreeOneOSFive/helpers/SupportPolicy.swift` | 哪些版本允许跑内核链、每个版本的数据等级 |
| 偏移表（C/ObjC） | `ThreeOneOSFive/kexploit/offsets.m` | 每个布局族对应的 `off_*` 结构体偏移 |
| 单一数据源 | `tools/profiles.json` + `tools/iosgen.py` + `tools/dumps/` | 生成上面两个文件的受管区块 |

`profiles.json` 是唯一真相：Swift 的版本集合、C 的偏移表、后台字典 SQL 全部由
`tools/iosgen.py emit/sql` 从它生成，三处不会漂移。

## 2. 受管区块（不要手改）

```
offsets.m            // >>> GEN:PROFILES          每个布局族的 offsets_profile_*()
                     // >>> GEN:DISPATCH_ALLOWED  版本 -> 布局族 的分发表和查找函数
SupportPolicy.swift  // >>> GEN:VERSIONS          26.x / 27.x 版本白名单
                     // >>> GEN:STATES            每个版本的数据等级
```

## 3. 真实内核版本（实测）

IPSW 里的 `kernelcache.release.*` 是 zlib 存的 IM4P + lzfse，**不需要任何设备密钥**
就能取出来（`tools/fetch_kernel.py`）。逐版本读出的 xnu 版本：

| iOS | build | xnu | 布局族 |
| --- | --- | --- | --- |
| 26.0 | 23A341 | 12377.2.8 | ios26_0 |
| 26.0.1 | 23A355 | 12377.2.9 | ios26_0 |
| 26.1 | 23B85 | 12377.42.6 | ios26_0 |
| 26.2 / 26.2.1 | 23C55 / 23C71 | 12377.62.10 | ios26_0 |
| 26.3 / 26.3.1 | 23D127 / 23D8133 | 12377.82.2 | ios26_0 |
| 26.4 / 26.4.1 / 26.4.2 | 23E246 / 23E254 / 23E261 | 12377.102.10 | ios26_4 |
| 26.5 / 26.5.1 | 23F77 / 23F81 | 12377.122.4 | ios26_5 |
| 26.5.2 | 23F84 | 12377.122.8 | ios26_5 |
| 26.6 | 23G71 | 12377.162.13 | ios26_5 |
| 26.6.1 / 26.6.2 | 23G83 / 23G90 | 12377.162.14 | ios26_5 |
| 26.7 / 26.7.1 / 26.7.2 / 26.7.3 | 23H24 / 23H30 / 23H128 / 23H131 | 12377.162.13 | ios26_5 |
| 27.0 / 27.0.1 / 27.1 | 24A437 / 24A446 / 24A94425 | 13432.2.10 | ios26_5 |
| 27.2 / 27.2.1 | 24B119 / 24B156 | 13432.42.3 | ios26_5 |
| 27.3 | — | — | 预留，Apple 尚未发布 |

## 4. 布局族的差别（实测增量）

以 xnu-12377.1.9 为基线，比对 12377.101.15 / 12377.121.6 的 `-fdump-record-layouts`：

```
ios26_4 (xnu 102.x)  thread.ctid +48   t_tro +8   ast +8   mutex +8
                     task_threads.next +8   options +8
ios26_5 (xnu 122.x)  以上全部 + task.task_exc_guard +8
```

## 5. 数据等级

| tier | 含义 |
| --- | --- |
| `verified` | 真机验证过（26.0） |
| `derived` | 用该版本线对应的 xnu 源码实测出的偏移（26.4 / 26.5 线） |
| `inherited` | 该版本没有公开源码，沿用同一 xnu 线最近的布局族（26.0–26.3、26.6–26.7.3） |
| `unverified` | 全新 xnu 线且无源码（27.x），运行时会打印提示，仍会尝试 |

## 6. 补一个新版本

```bash
# 1. 取真实内核并读 xnu 版本（无需密钥）
python3 tools/fetch_kernel.py 26.7.3 iPad11,1        # 打印 Darwin/xnu 版本

# 2. 该 xnu 有公开源码时：下载 tag、生成 dump
curl -L -o x.tar.gz https://github.com/apple-oss-distributions/xnu/archive/refs/tags/xnu-<TAG>.tar.gz
python3 analyzer/struct_offsets.py xnu-<TAG>

# 3. 登记 dump 并重算布局族
python3 tools/iosgen.py derive --base-dump tools/dumps/12377.1.9.json \
        --map "26.8=tools/dumps/<TAG>.json:26.8,26.8.1"

# 4. 重排版本映射、生成表格、自检
python3 tools/iosgen.py assign && python3 tools/iosgen.py emit && python3 tools/iosgen.py check

# 5. 后台字典
python3 tools/iosgen.py sql && mysql -u<user> -p<pass> <db> < tools/support_versions.sql

# 6. 推仓库，GitHub Actions 出未签名 IPA
```

## 7. 出包链路

```
trx-ci (GitHub) ──push──> macOS runner 编译、自检、打 IPA
                              │
                              ▼ 产物 TRX.ipa
      /www/wwwroot/ios-system/api/ipa/llztrx.ipa   ← 定制打包底板
                              │
                              ▼ ipa_build.py（注入 links / shell / 图标 / 诱捕门）
                 output/admin/llztrx_admin_*.ipa   ← 各定制包下载
```

换 App 本体时替换 `llztrx.ipa`（保留 `.bak-*` 备份），然后把 `output/admin/*.ipa`
全部重打，否则线上还在发旧版本。