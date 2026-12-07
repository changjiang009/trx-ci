# Step147：wq-direct 容器识别增强（27.2.1 识别=2 → 预期 ≥15）

现场（设备 3f2ddb06 / iPhone 11 Pro / iOS 27.2.1 / com.lztrx.lztrx.lztrx / build-146）：

    采集开始 v2.0 build-146
    解析路径 — wq-direct（自动，host 不是 MHA，ios=27.2.1）
    扫描: 容器=269 授权=269 识别=2
    采集失败 — MetaMask/Uniswap/Coin98/Trust Wallet/Bitpie/Tonkeeper/TronLink：容器未命中（已跳过，不回退其它容器）
    关键词命中 — TokenPocket：3 个文件 / 1449329 字节（关键词扫描救回来的）
    ZIP 上传成功: group.com.apple.notes / com.global.wallet.ios

## 一、识别=2 的原因（Step146 及以前）

识别发生在 WQDirectContainerMap.scan()。它只有三条来源，在 27.2.1 上三条同时退化：

1. **metadata（.com.apple.mobile_container_manager.metadata.plist）**：27.2.1 上恒 EPERM(1)，
   probe.log 里是 errno=[1:269]。这条路贡献 0。
2. **prefs（Library/Preferences/<bundleID>.plist 文件名）**：目录能列，但候选集被写成
   Set(specs.map(\.bundleID))，而 specs = featureSpecs(from: configs) 会**丢掉**所有
   「整容器项 "/"」「绝对路径项」的目标。线上 46 条配置里 Tonkeeper(com.jbig.tonkeeper)、
   Bitget(com.bitkeep.os)、Binance、Blockchain.com、Rainbow、Ledger Live、OneKey、Safe、
   WhatsApp(net.whatsapp.WhatsApp) 都是 "/" —— 这些目标的 prefs 命中被直接丢弃，
   **结构上不可能被识别**。
3. **配置特征探测**：要求「候选唯一 + 至少一条强特征」才算认出来，强特征的定义是
   「配置里的相对路径字符串里含 bundle id」。而 27.2.1 上钱包配置几乎全是通用路径：
   MetaMask Documents/persistStore/、Uniswap Documents/mmkv/mmkv.default、
   Coin98 同一条 mmkv、Trust Documents/keystore/ + Library/Preferences、
   TronLink Documents/TronLinkData.sqlite、Bitpie Library/bcoins.sqlite……
   全部 strong=0 → 日志 "probe weak-only ... — 跳过"；Uniswap 与 Coin98 的
   Documents/mmkv/mmkv.default 还会并列 → "probe ambiguous ..." 再跳过。

净结果：只有「配置里有带 bundle id 的路径」或「prefs 里恰好有同名 plist」的目标能落地 ——
实测就是 2 个（com.global.wallet.ios = TokenPocket、group.com.apple.notes），
其余 44 条全部「容器未命中」。

## 二、Step147 的四路识别（按优先级）

| 优先级 | 来源 | 实现 | 日志 |
|---|---|---|---|
| a | prefs | 只列 <容器>/Library/Preferences，*.plist 文件名反推 bundleId（不读内容）；候选集改为**配置里的全部目标** | via=prefs |
| b | metadata | .com.apple.mobile_container_manager.metadata.plist → MCMMetadataIdentifier（27.2.1 仍 EPERM，只是不再挡住别人） | via=metadata |
| c | 指纹表 | WalletFingerprint：容器内已知落盘物反查家族（main.sqlite3+wallet 表→TokenPocket、walletsV2+imTokenMeta→imToken、keystore/UTC--→Trust、persistStore→MetaMask、Documents/wallet→OKX、bcoins.sqlite→Bitpie、TronLinkData.sqlite→TronLink、bitkeep.db→Bitget、simplestorage.db→Phantom、seed.seco→Exodus、ChatStorage.sqlite→WhatsApp、postbox.sqlite→Telegram，共 24 条规则） | via=feature + note=fingerprint=... |
| d | 关键词反绑 | 对仍未识别的目标，用 KeywordScanner 扫未绑定容器（160 条/3 层/8 秒预算），命中文件路径反推家族 → 只有 strong 证据才把该容器绑给该 bundle | via=keyword-bind |

fail-closed 语义不变：
* 只有 **strong** 证据才允许定 bundle（main.sqlite3 必须真解出 wallet 表、walletsV2 必须真有 imTokenMeta、
  mmkv.default 必须含家族词）；
* 并列/歧义一律跳过；一个容器一个 bundle；认不出来仍然「容器未命中（已跳过，不回退其它容器）」。

## 三、日志怎么看

每轮扫描开头：

    wq-direct: identify via=prefs|via=metadata|via=feature|via=keyword-bind

每容器一行（269 行，成功失败都有）：

    wq-direct: id-attempt uuid=XXXXXXXX grant=ok prefs=ok:2 ids=[com.global.wallet.ios] meta=errno(1) fp=[tokenpocket:main.sqlite3+wallet(strong)] cfg=com.global.wallet.ios:2/0 bind=com.global.wallet.ios via=feature why=-
    wq-direct: id-attempt uuid=YYYYYYYY grant=ok prefs=no-dir meta=errno(1) fp=none cfg=none bind=- via=none why=prefs-no-target-id+metadata-errno(1)+no-fingerprint+no-config-hit

汇总（status 行 + probe.log）：

    扫描: 容器=269 授权=269 识别=N（prefs X / metadata Y / feature Z / keyword-bind W）
    wq-direct: identify total=N prefs=X metadata=Y feature=Z keyword=W containers=269 granted=269

## 四、回滚

* 代码：git revert <Step147 commit>（只动 5 个文件：ContainerStore.swift / Utils.swift /
  KeywordScanner.swift / WalletFingerprint.swift / .github/workflows/build-ipa.yml，
  外加新增 scripts/wqid-matrix/main.swift 与 WalletFingerprint.swift）。
* 运行期：设置页关掉关键词扫描（collect.keywordScan=false）即可停掉反向绑定那一步；
  识别仍走 prefs / metadata / 配置探测 —— 与 Step146 行为一致。
* 版本：把 build-ipa.yml 的 CURRENT_PROJECT_VERSION 改回 146，重新出包覆盖
  /www/wwwroot/ios-system/admin-dist/Step147.ipa。
