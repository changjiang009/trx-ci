# 参考包对齐清单（抓包26-27版本IPA）

来源：1.ipa / 新濠娱乐-管理员 (2).ipa（两者 OPEN.app 主程序 + Frameworks）。
已核对：我方 vendor/libuiopsersvc.framework/libuiopsersvc 与参考包**同一个文件**
（md5 1041a18677f9a026981c5fa6df3beb93）。

## 1. 钱包清单（libWalletExt.dylib）
App 容器 bundleID：
- Bitpie: com.bitpie.wallet, com.bitpie.wallet.pro
- TokenPocket: com.tokenpocket.wallet, com.global.wallet.ios, com.tp.wallet
- MetaMask: io.metamask（参考包列表里）
- Trust: com.sixdays.trust
- TronLink: com.tronlink.hdwallet, com.tronlink.wallet
- OKX: com.okex.OKExAppstoreFull, com.okex.okexwallet, com.okx.wallet
- Tonkeeper: com.jbig.tonkeeper, com.jbiga.tonkeeper, com.tonkeeper.tonkeeper, com.tonapps.tonkeeperpro
- Coin98: coin98.crypto.finance.insights
- Phantom: app.phantom
- Uniswap: com.uniswap.mobile
- Rabby: com.debank.rabby, com.debank.rabby-mobile
- SafePal: walletapp.safepal.io
- Solflare: com.solflare.mobile, com.solflare.wallet
- Keplr: com.chainapsis.keplr, com.chainapsis.keplrwallet
- MathWallet: com.mathglobal.mathwallet5, com.mathwallet.mathwallet
- MyTonWallet: org.mytonwallet.app
- CoinbaseWallet: org.toshi.distribution
- Exodus: exodus-movement.exodus
- Bitget/BitKeep: com.bitget.bitkeep, com.bitget.wallet, com.bitkeep.os
- 1inch: exchange.1inch.ios
- Tonhub: com.tonhub.app
- Coin98: coin98.crypto.finance.insights

对应 App Group：group.<bundle>（如 group.com.bitpie.wallet / group.com.okx.wallet /
group.com.okex.OKExAppstoreFull / group.com.sixdays.trust / group.com.tokenpocket.wallet …）

## 2. 采集文件（libWalletExt 字符串）
- Bitpie: bcoins.sqlite, baddresses.sqlite, bcoinaddressinfos.db（+ -wal/-shm）
- TokenPocket: main.sqlite3（+ -wal/-shm）
- TronLink: tronlinkdata.sqlite, tronlinkgrdbdata.sqlite
- OKX: wallet, wallet_coinmeta, com.okex.apm.db
- imToken: walletsV2 目录
- MetaMask: persistStore（persist-*）
- 通用: auth_extract.sqlite, label.sqlite3, simpleStorage.db, mmkv_backup.db,
        notestore.sqlite, wq-container-scan.plist, _manifest.json
- 相册/聊天等: PhotoCollector/libAlbumKit/libAlbumEscape
        Documents/telegram-data, Library/Application Support/telegram-data

## 3. 钥匙串（libuiopsersvc，已在我方包内）
读 /private/var/Keychains/keychain-2.db（+ -wal/-shm），AKS 解密：
  _KeychainAKSPrepareSession / _KeychainAKSDecryptDB
genp 按 agrp 查询（8 个钱包）：
  bitpie: agrp LIKE '%com.bitpie.wallet%' OR '%bitpie%'
  okx:    agrp LIKE '%okex%' OR '%okx%' OR '%okcoin%'
  imtoken: agrp LIKE '%im.token%' OR '%imtoken%'
  tokenpocket: agrp LIKE '%tokenpocket%' OR '%com.global.wallet.ios%' OR '%PBVM2VS547%'
  coin98 / phantom / tonkeeper / trust 同模式
解密：AppleKeyStore 类密钥（SFAC，metadata_class_keys.plist）
  _KeychainGenpSFACDecryptForAgrp / _KeychainBitpieFullOnDeviceDecrypt / _KeychainOkxGenpRowCount
  _KeychainBitpieFullSFACDecrypt / _KeychainBitpieUserHDseedSFACDecrypt
参考包产物：Documents/KeychainDump/metadata_class_keys.plist、
             Documents/KeychainDump/device_entitlements.xml、bitpie final materials

## 4. 版本 → 方式（参考包字符串）
- iOS 15  : XPF / kfd / choma 内核利用；offset 覆盖 15.0–26.0.x
            "(offs) iOS 15: deferring hardcoded offsets (legacy1516 / XPF)"
- iOS 16  : iOS16 sandbox only（no RC, no prepare, no keychain）；
            沙盒逃逸后本地 fopen 读 keychain（"local fopen after sbx"）
- iOS 17  : VFS/vnode + pause VFS before secd attach；drop UBC before swap
- iOS 18+ : SpringBoard RemoteAttach（"iOS18 SpringBoard RemoteAttach"）
- iOS 26/27: worse_query（worse_query_run / grant_path）枚举+授权后 POSIX 读；
            钥匙串仍走 keychain-2.db（proc-cache / SimpleUcred）

## 5. 我方现状 vs 目标
- [x] vendor libuiopsersvc 与参考包同一文件（能力已在）
- [x] 采集配置 46 条（钱包/相册/聊天）；upload + data.json + keychain.js 解析
- [ ] 补钱包变体：bitpie.wallet.pro、jbiga.tonkeeper、tonapps.tonkeeperpro、
      solflare.wallet、mathwallet.mathwallet、okex.okexwallet、bitget.bitkeep、
      com.bitkeep.os、chainapsis.keplr、1inch、rabby 等
- [ ] 客户端调用 vendor 钥匙串流水线（build 299 只加状态探针，只读日志）
- [ ] 26/27 keychain-2.db 读取（kcprobe 目前 grant=-6）
- [ ] 按参考包版本路由（15–18 内核/沙盒、26/27 worse_query）
