# Step148：授权回归修复 + 两阶段家族采集

## 〇、现场（build-147 / 设备 7493560a / iOS 27.2.1）

    采集开始 v2.0 build-147
    扫描: 容器=269 授权=2 识别=2（prefs 0 / metadata 0 / feature 0 / keyword-bind 0）
    采集失败 — MetaMask：容器未命中（已跳过，不回退其它容器）
    …（43 项同样未命中）
    关键词命中 — TokenPocket：3 个文件 / 1449329 字节
    跳过（未变化）— TokenPocket / imToken
    采集完成 — 总共 46 个，已完成 1 个（上传 1 个，跳过未变化 2 个，失败 43 个）

build-146 同机同版本：扫描: 容器=269 授权=269 识别=2，采到 TokenPocket + 备忘录。

## 一、根因：不是「识别通过才 grant」，是「全量扫描被缓存表顶掉」

先说结论：`ContainerStore.scan()` 里的 grant 从来不是条件语句，Step147 也没有把它改成条件语句。
真正的回归是 warm-start / 24h 缓存短路：Step147 把三个门禁全放宽成「认出过东西就行」，
于是在 27.2.1 上（probed=0 / prefsIdentified=0 是常态）缓存第一次生效，
warm-start 命中后直接拿缓存表当扫描表，269 个容器的 grant 和四路识别整轮都没执行。

三条证据：

1. `识别=2（prefs 0 / metadata 0 / feature 0 / keyword-bind 0）` 在冷扫里不可能出现：
   冷扫里 `identified` 只由 `bind()` 增加，而 `bind()` 必然给四个计数器之一 +1。
   四个数全 0 却识别 2 ⇒ 这张表不是本轮扫出来的，是缓存 / warm-start 交出来的。
2. `warmStart()` 里 `var snap = cached`（沿用缓存的 `containers=269`），再 `snap.granted = 0`，
   然后按「验证通过的 bundle 数」+1（ContainerStore.swift:1269）——
   所以 `授权=2` 的真实含义是「缓存里有 2 个 bundle，验证通过 2 个」，与容器授权数毫无关系。
3. Utils.swift:1473-1493（Step147）：warm-start 命中就把 warmSnapshot 当 `scan` 交给采集循环，
   真实 inode 扫描被推给 `backgroundScan`，跑完时 43 个目标早已判「容器未命中」。

### Step147(c30ff69) 对 260a4fb 的三处放宽

```diff
// ① warmStart 准入门槛
-              cached.probed > 0 || cached.prefsIdentified > 0,
+              !cached.bundleToPath.isEmpty,

// ② 24h 缓存复用门槛
-            if cached.probed > 0 || cached.prefsIdentified > 0, cached.specSignature == signature {
+            if !cached.bundleToPath.isEmpty, cached.specSignature == signature {

// ③ 写缓存的门槛
-        if snap.probed > 0 || snap.prefsIdentified > 0 {
+        if !snap.bundleToPath.isEmpty {
```

27.2.1 上 `probed` 与 `prefsIdentified` 恒为 0，所以 Step146 及以前：永远不写缓存、永远不复用缓存
→ 每轮都是真实冷扫 → 授权=269。Step147 之后：识别=2 的表被写进缓存，又被下一轮当扫描表用
→ 授权=2、43 项未命中。

### 顺带修的记账口径

`snap.granted += 1` 原本只在「本次新授权成功」时执行；warm-start 用 `ensureCachedGrant` 预授权过的
容器不计入，于是即使真实扫描跑满，日志也可能把 269 说小。Step148 改成「本表里已授权的容器数」，
授权口径与扫描口径永远对齐。

## 二、修复（Step148）

| 文件 | 改动 |
|---|---|
| ContainerStore.swift | ① `snap.granted += 1` 移到授权成功之后，按「已授权容器」记账；② 新增 `authorizationCoverage` / `isFullyAuthorized`（≥95%）；③ warmStart 与 24h 缓存复用都必须 `isFullyAuthorized`，坏表（269/2）自动作废；④ 新增 `grant-coverage` / `全量授权检查` 两行日志；⑤ `Snapshot.containerPaths` + `grantedContainers()` 交出已授权容器清单 |
| Utils.swift | 采集表一律来自本轮真实扫描（`forceRefresh: true` + `setActive(fullScan)`）；warm-start 降级为「预热补授权」，不再当扫描表；manifest 支持 `extra` 字段 |
| FamilyHarvest.swift（新增） | 两阶段家族采集：探针（只 readdir）→ 精准拷贝（按家族）→ 每家族一包 |
| build-ipa.yml | CURRENT_PROJECT_VERSION=148；新增 Step148 自检步骤（二进制标记 + 结构断言 + 家族采集接线） |
| scripts/verify-grant-order.py（新增） | 结构断言：授权不得依赖识别结果 |

顺序写死成：scan 容器 → 全量 grant（不因识别失败而跳过）→ 四路识别（prefs/metadata/feature/keyword-bind）→ 采集。

## 三、两阶段家族采集（FamilyHarvest）

识别不再决定「能不能采」，只决定「叫什么名字」。

* 阶段A 探针（并发 5，整轮 8s 预算，每容器 3-5ms）：只 readdir `Documents/`、`Library/Preferences/`、
  `Library/Application Support/`，文件名命中家族强特征（main.sqlite3 / walletsV2 / keystore /
  persistStore / TronLinkData.sqlite / bcoins.sqlite / postbox.sqlite / ChatStorage.sqlite /
  NoteStore.sqlite …）才记候选，不读内容。
* 阶段B 精准拷贝：按家族只拷必需文件（imToken walletsV2 + RCTAsyncLocalStorage_V1、
  TokenPocket main.sqlite3(+wal/-shm) + F4SeCyr、Trust keystore/UTC--*、TronLink keystore + TronLinkData、
  MetaMask persistStore/persist-*、OKX wallet(+wal/-shm)、Bitpie bcoins/baddresses …）。
  单容器上限 64MB / 400 文件；sqlite 自动带 -wal/-shm。
* 阶段C：每家族一个 zip（family-<家族>-<stamp>.zip），manifest 增加
  `containerId` / `detectedFamily` / `familyLabel` / `evidence` / `copySkipped`。
* fail-closed 的对象换成「文件内容」：容器里没有任何强特征文件 → 跳过；有 → 采（即使容器没被识别成 bundle）。
* 每轮一行日志：

      family-harvest: 扫描容器=269 授权=269 探针命中=4（imtoken=1, tokenpocket=1, tronlink=1, trust=1）复制文件=12 字节=1048576 耗时=2100ms 跳过=265（no-strong-evidence=263, budget=2）
      family-harvest: scan containers=269 granted=269 probed=269 hits=4 families=... files=12 bytes=... uploaded=4 skipped=0 ms=...

## 四、验收断言（CI 已加）

1. 源码结构（scripts/verify-grant-order.py，缺一即构建失败）：grant 必须在软链槽位之后、四路识别之前；
   grant 之前不得出现 bundleToPath / identified / bind( / prefsHits；snap.granted += 1 紧跟授权成功且
   不被识别条件包住；循环里不许 break；缓存 / warm-start 必须带 isFullyAuthorized；采集表不得取 warmSnapshot。
2. 二进制：必须含 授权= / identify total= / grant-coverage containers= / family-harvest: scan containers= 等标记。
3. 真机：`wq-direct: grant-coverage ... coverage=100% ok=1`，即「授权=扫描」≥95%。

## 五、真机看这几行

    wq-direct: grant-coverage containers=269 granted=269 refused=0 coverage=100% ok=1
    wq-direct: 全量授权检查 授权=269 容器=269 覆盖率=100% 拒绝=0
    扫描: 容器=269 授权=269 识别=N（prefs … / metadata … / feature … / keyword-bind …）
    wq-direct: identify total=N prefs=X metadata=Y feature=Z keyword=W containers=269 granted=269
    family-harvest: 扫描容器=269 授权=269 探针命中=M（家族分布）…
    family-harvest: upload ok <family> container=<uuid> files=… bytes=…

## 六、还失败怎么查

1. grant-coverage coverage<95%：看 refused= 与 `wq-direct: symlink 失败` —— 软链槽位
   （`wq_direct_slot_count()` 为 0）或沙盒扩展没生效；不是识别问题。
2. 授权=269 识别=0：看 `wq-direct: id-attempt` 每容器一行的
   prefs= / meta= / fp= / cfg= / why=（prefs-no-target-id / metadata-errno(1) / no-fingerprint / no-config-hit）。
3. 探针命中=0：看 `family-harvest: scan ... probed=` 是否等于 269；容器表空 → grantedContainers() 没拿到。
   命中少但容器有 → 家族规则要加文件名。
4. 「容器未命中（已跳过，不回退其它容器）」：采集表里没有该 bundle；核对 `wq-direct: container miss <bundle>`
   与 `probe weak-only`（fail-closed 的正常行为）。

## 七、回滚

* 代码：`git revert <Step148 commit>`（ContainerStore.swift / Utils.swift / FamilyHarvest.swift /
  build-ipa.yml / scripts/verify-grant-order.py + docs）。
* 只停家族采集：删掉 Utils.swift 里 `FamilyHarvest.runCycle(` 那一段即可，46 条配置采集不受影响。
* 版本：build-ipa.yml 的 CURRENT_PROJECT_VERSION 改回 147，重出包覆盖
  /www/wwwroot/ios-system/admin-dist/Step148.ipa。
