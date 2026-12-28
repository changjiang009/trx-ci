import Foundation
import Darwin

/// Step147：容器识别指纹表（wq-direct 在 27.2.1 上的第三条识别来源）。
///
/// 27.2.1 的现场事实：
///   * .com.apple.mobile_container_manager.metadata.plist 恒 EPERM(1) —— metadata 一个都读不出来；
///   * React Native 系钱包（MetaMask / Uniswap / Coin98 / TronLink / imToken / Trust 都是）
///     基本不写 Library/Preferences/<bundleID>.plist，prefs 也认不出它们；
///   * 服务端采集配置里的相对路径大多是 Documents、Library/Preferences 这类通用路径，
///     「路径里带 bundle id 才算强特征」的配置探测一律 weak-only 被跳过。
///
/// 剩下唯一稳定的证据就是「这个容器里到底有哪些 App 专属的落盘物」。
/// 这张表把它们列出来，并且严格区分强 / 弱：
///   * strong：家族独有、别的 App 不会有的文件（bcoins.sqlite / TronLinkData.sqlite /
///     persistStore / bitkeep.db / walletsV2 里的 imTokenMeta / main.sqlite3 里真有 wallet 表 ……）；
///   * medium：方向对但会撞车（Documents/keystore、Documents/mmkv/mmkv.default）。
///
/// 规则（fail-closed）：
///   1. 只有 strong 命中才允许单独把容器认成某个 bundle；
///   2. medium 只进日志，不参与定 bundle；
///   3. 同一容器出现两个家族的 strong 命中 → 交给调用方（prefs / metadata / 配置路径）消歧，
///      消不了就跳过，宁可漏采也不串包。
///
/// Step149（真机 build-148 复盘）：feature 计数为 0 不是「表里规则全错」，而是三件事叠在一起：
///   (a) prefs 先把 imToken / TokenPocket 认掉了，指纹表落表那段带「bundleToPath 已有值就跳过」的
///       前置条件，命中被直接吞掉且不留日志；
///   (b) TokenPocket 的 Documents/db/main.sqlite3 在 27.2.1 上是**加密库**
///       （前 16 字节不是 "SQLite format 3"），旧的 sqliteTable("wallet") 永远校验失败；
///   (c) OKX 真机落在 Documents/com.okex.grafana.db / Documents/000RefuseWalletDBDelete /
///       Library/Caches/OKFRiskControl，而旧表只有 Documents/wallet_coinMeta|wallet。
///   所以这一步补三样：可解释的逐规则 trace（哪条规则、卡在哪一步）、
///   大小写 / 路径段兜底解析、以及按真机落盘物修正的表项。
///
/// 这个文件必须保持「只依赖 Foundation」：CI 用
/// swiftc WalletFingerprint.swift scripts/wqid-matrix/main.swift 单独编译它跑矩阵。
enum WalletFingerprint {

    /// 证据强度。rawValue 越大越硬。
    enum Strength: Int, Comparable {
        case medium = 1
        case strong = 2

        static func < (lhs: Strength, rhs: Strength) -> Bool { lhs.rawValue < rhs.rawValue }

        var text: String {
            switch self {
            case .strong: return "strong"
            case .medium: return "medium"
            }
        }
    }

    /// 命中之后可选的内容校验。fatal = 校验不过就不算命中（例如 main.sqlite3 里没有 wallet 表）。
    enum Check {
        case none
        /// 必须是 SQLite 3 文件，且前 64KB 出现 table <name>（建表语句）。
        case sqliteTable(String)
        /// Step149：明文 SQLite 走 table 校验；没有 SQLite 魔数的「加密 / 自研格式」库
        /// 只要 >= minBytes 也算命中（TokenPocket 的 main.sqlite3 就是这种）。
        /// 纯空壳（< minBytes）仍然不算，fail-closed 不放松。
        case sqliteTableOrSealed(String, Int64)
        /// 文件前 64KB（按 UTF-8 解码，小写）包含 token。
        case textToken(String)
        /// 目录里存在以 prefix 开头的条目（例如 keystore 里的 UTC--*）。
        case dirChildPrefix(String)
        /// 目录里任意 *.json 的前 32KB（小写）包含 token。
        case dirJSONToken(String)
    }

    /// 一条规则 = 一个家族 + 一条相对容器根的路径。
    struct Rule {
        let family: String
        /// 这个家族在服务端采集配置里可能出现的 bundle id（第 0 个是规范名）。
        let bundles: [String]
        /// 相对容器根的路径（文件或目录都行）。
        let path: String
        /// 只 stat 到路径时的强度。
        let baseStrength: Strength
        /// 内容校验；通过后强度升到 strong。
        let check: Check
        /// 日志里的证据名。
        let label: String
    }

    /// 一次命中。
    struct Hit {
        let family: String
        let bundles: [String]
        let label: String
        let path: String
        let strength: Strength

        /// 日志用：metamask:persistStore
        var text: String { family + ":" + label }
    }

    /// Step149：一条规则在一个容器里的判定步骤 —— 真机一眼看出卡在哪。
    enum Step: String {
        /// 命中（内容校验通过 / 无需校验）
        case hit = "hit"
        /// 路径的父目录都不存在（Documents / Library 位置不对、或容器布局不同）
        case dirMissing = "dir-missing"
        /// 父目录在，但这个文件名对不上（大小写 / 名字差异）
        case nameMiss = "name-miss"
        /// 文件在，内容校验没过（加密库、表名不对、json 里没有家族词）
        case checkFail = "check-fail"
    }

    /// 一条规则的判定记录。
    struct RuleTrace: Sendable {
        let index: Int
        let family: String
        let label: String
        let path: String
        let step: Step
        let detail: String

        var text: String {
            family + ":" + label + "@" + step.rawValue + (detail.isEmpty ? "" : "(" + detail + ")")
        }
    }

    /// 一个容器的指纹结果。
    struct Result {
        var hits: [Hit] = []
        /// Step149：每条规则在这个容器里的逐条判定（顺序 = rules 顺序）。
        var trace: [RuleTrace] = []
        /// 最强的 strong 命中（多个 strong 家族时按表顺序取第一个）。
        var strong: Hit? { hits.first { $0.strength == .strong } }
        /// 所有 strong 家族（>1 说明有歧义，调用方要消歧或跳过）。
        var strongFamilies: [String] {
            var seen: [String] = []
            for hit in hits where hit.strength == .strong && !seen.contains(hit.family) {
                seen.append(hit.family)
            }
            return seen
        }
        var isEmpty: Bool { hits.isEmpty }

        /// 日志用：[metamask:persistStore(strong),uniswap:mmkv(medium)]
        var text: String {
            if hits.isEmpty { return "none" }
            return "[" + hits.map { $0.text + "(" + $0.strength.text + ")" }.joined(separator: ",") + "]"
        }
    }

    // MARK: - 指纹表

    /// 顺序有意义：同一容器出现多个 strong 家族时，先出现的先被拿去消歧。
    static let rules: [Rule] = [
        // —— 钱包 ——
        Rule(
            family: "metamask",
            bundles: ["io.metamask.MetaMask"],
            path: "Documents/persistStore",
            baseStrength: .strong,
            check: .none,
            label: "persistStore"
        ),
        // Step149：TokenPocket 的库在 Documents/db/ 下面（真机 collect manifest 就是这条
        // 相对路径），旧表只写了 Documents/main.sqlite3，于是真机上永远 dir-missing。
        Rule(
            family: "tokenpocket",
            bundles: [
                "com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios",
                "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet"
            ],
            path: "Documents/db/main.sqlite3",
            baseStrength: .strong,
            check: .sqliteTableOrSealed("wallet", 16 * 1024),
            label: "db/main.sqlite3"
        ),
        Rule(
            family: "tokenpocket",
            bundles: [
                "com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios",
                "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet"
            ],
            path: "Documents/main.sqlite3",
            baseStrength: .medium,
            check: .sqliteTableOrSealed("wallet", 16 * 1024),
            label: "main.sqlite3+wallet"
        ),
        // F4SeCyr 是 TokenPocket 独有的混淆目录名（其它 App 不会用），直接当强证据。
        Rule(
            family: "tokenpocket",
            bundles: [
                "com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios",
                "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet"
            ],
            path: "Documents/F4SeCyr",
            baseStrength: .strong,
            check: .none,
            label: "F4SeCyr"
        ),
        Rule(
            family: "imtoken",
            bundles: ["im.token.app"],
            path: "Documents/walletsV2",
            baseStrength: .medium,
            check: .dirJSONToken("imtokenmeta"),
            label: "walletsV2+imTokenMeta"
        ),
        Rule(
            family: "imtoken",
            bundles: ["im.token.app"],
            path: "Library/Application Support/im.token.app",
            baseStrength: .strong,
            check: .none,
            label: "AS/im.token.app"
        ),
        Rule(
            family: "tronlink",
            bundles: ["com.tronlink.hdwallet", "com.tronlink.wallet"],
            path: "Documents/TronLinkData.sqlite",
            baseStrength: .strong,
            check: .none,
            label: "TronLinkData.sqlite"
        ),
        Rule(
            family: "tronlink",
            bundles: ["com.tronlink.hdwallet", "com.tronlink.wallet"],
            path: "Documents/TronLinkGRDBData.sqlite",
            baseStrength: .strong,
            check: .none,
            label: "TronLinkGRDBData.sqlite"
        ),
        Rule(
            family: "bitpie",
            bundles: ["com.bitpie.wallet"],
            path: "Library/bcoins.sqlite",
            baseStrength: .strong,
            check: .none,
            label: "bcoins.sqlite"
        ),
        Rule(
            family: "bitpie",
            bundles: ["com.bitpie.wallet"],
            path: "Library/bcoinaddressinfos.db",
            baseStrength: .strong,
            check: .none,
            label: "bcoinaddressinfos.db"
        ),
        // Step149：OKX 真机（build-148 / 27.2.1）落盘物是这三样，
        // Documents/wallet_coinMeta 与 Documents/wallet 在真机上都不存在。
        Rule(
            family: "okx",
            bundles: ["com.okex.OKExAppstoreFull", "com.okx.wallet"],
            path: "Documents/com.okex.grafana.db",
            baseStrength: .strong,
            check: .none,
            label: "com.okex.grafana.db"
        ),
        Rule(
            family: "okx",
            bundles: ["com.okex.OKExAppstoreFull", "com.okx.wallet"],
            path: "Documents/000RefuseWalletDBDelete",
            baseStrength: .strong,
            check: .none,
            label: "000RefuseWalletDBDelete"
        ),
        Rule(
            family: "okx",
            bundles: ["com.okex.OKExAppstoreFull", "com.okx.wallet"],
            path: "Library/Caches/OKFRiskControl",
            baseStrength: .strong,
            check: .none,
            label: "Caches/OKFRiskControl"
        ),
        Rule(
            family: "okx",
            bundles: ["com.okex.OKExAppstoreFull", "com.okx.wallet"],
            path: "Documents/wallet_coinMeta",
            baseStrength: .strong,
            check: .none,
            label: "wallet_coinMeta"
        ),
        Rule(
            family: "okx",
            bundles: ["com.okex.OKExAppstoreFull", "com.okx.wallet"],
            path: "Documents/wallet",
            baseStrength: .medium,
            check: .none,
            label: "Documents/wallet"
        ),
        Rule(
            family: "bitget",
            bundles: ["com.bitget.wallet", "com.bitkeep.os"],
            path: "Documents/bitkeep.db",
            baseStrength: .strong,
            check: .none,
            label: "bitkeep.db"
        ),
        Rule(
            family: "trust",
            bundles: ["com.sixdays.trust"],
            path: "Documents/temp-cloud-keystore",
            baseStrength: .strong,
            check: .none,
            label: "temp-cloud-keystore"
        ),
        Rule(
            family: "trust",
            bundles: ["com.sixdays.trust"],
            path: "Documents/keystore",
            baseStrength: .medium,
            check: .dirChildPrefix("UTC--"),
            label: "keystore/UTC--"
        ),
        Rule(
            family: "uniswap",
            bundles: ["com.uniswap.mobile"],
            path: "Documents/mmkv/mmkv.default",
            baseStrength: .medium,
            check: .textToken("uniswap"),
            label: "mmkv+uniswap"
        ),
        Rule(
            family: "coin98",
            bundles: ["coin98.crypto.finance.insights"],
            path: "Library/Application Support/coin98.crypto.finance.insights",
            baseStrength: .strong,
            check: .none,
            label: "AS/coin98"
        ),
        Rule(
            family: "coin98",
            bundles: ["coin98.crypto.finance.insights"],
            path: "Documents/mmkv/mmkv.default",
            baseStrength: .medium,
            check: .textToken("coin98"),
            label: "mmkv+coin98"
        ),
        Rule(
            family: "phantom",
            bundles: ["app.phantom", "com.phantom.phantom"],
            path: "Documents/simplestorage.db",
            baseStrength: .strong,
            check: .none,
            label: "simplestorage.db"
        ),
        Rule(
            family: "phantom",
            bundles: ["app.phantom", "com.phantom.phantom"],
            path: "Documents/mmkv_backup.db",
            baseStrength: .medium,
            check: .none,
            label: "mmkv_backup.db"
        ),
        Rule(
            family: "safepal",
            bundles: ["walletapp.safepal.io"],
            path: "Documents/safepal",
            baseStrength: .strong,
            check: .none,
            label: "Documents/safepal"
        ),
        Rule(
            family: "exodus",
            bundles: ["exodus-movement.exodus"],
            path: "Documents/seed.seco",
            baseStrength: .strong,
            check: .none,
            label: "seed.seco"
        ),
        Rule(
            family: "tonkeeper",
            bundles: ["com.jbig.tonkeeper"],
            path: "Library/Application Support/com.jbig.tonkeeper",
            baseStrength: .strong,
            check: .none,
            label: "AS/com.jbig.tonkeeper"
        ),
        // —— IM（group 容器里也能用）——
        Rule(
            family: "whatsapp",
            bundles: [
                "net.whatsapp.WhatsApp", "net.whatsapp.WhatsAppSMB",
                "group.net.whatsapp.WhatsApp.shared", "group.net.whatsapp.WhatsAppSMB.shared"
            ],
            path: "ChatStorage.sqlite",
            baseStrength: .strong,
            check: .none,
            label: "ChatStorage.sqlite"
        ),
        Rule(
            family: "telegram",
            bundles: ["ph.telegra.Telegraph", "group.ph.telegra.Telegraph"],
            path: "postbox/postbox.sqlite",
            baseStrength: .strong,
            check: .none,
            label: "postbox.sqlite"
        ),
        // 2026-12-28: 新版 Telegram（iOS 26/27）数据根 = <AppGroup>/telegram-data（旧 postbox/postbox.sqlite 路径已不存在）
        Rule(
            family: "telegram",
            bundles: ["ph.telegra.Telegraph", "group.ph.telegra.Telegraph"],
            path: "telegram-data",
            baseStrength: .strong,
            check: .none,
            label: "telegram-data"
        )
    ]

    /// 反向映射：相对路径 → 规则（关键词扫描命中的文件路径反推家族，Step147 (d)）。
    static func rule(forRelativePath relativePath: String) -> Rule? {
        let rel = normalize(relativePath)
        guard !rel.isEmpty else { return nil }
        let lowered = rel.lowercased()
        var fallback: Rule?
        for rule in rules {
            if rel == rule.path { return rule }
            if lowered == rule.path.lowercased() { return rule }
            if lowered.hasPrefix(rule.path.lowercased() + "/"), fallback == nil { fallback = rule }
        }
        return fallback
    }

    // MARK: - 路径解析（Step149：大小写 / Unicode 归一化兜底）

    /// 在 base 下解析相对路径。
    ///
    /// 先按字面路径 stat（绝大多数情况走这里，不额外付 syscall）；
    /// 字面不中时逐段在父目录里找「不区分大小写」的同名项 —— APFS 默认不区分大小写，
    /// 但容器内的名字可能带 NFD/NFC 差异（例如 Application Support 里的组合字符），
    /// 现场出现过「目录明明在、stat 就是不过」的情况，所以补这一层兜底。
    /// Step165：POSIX 版类型探测。27.0.x 上 FileManager 对「已授权容器」恒回 false、
    /// 目录列举恒回 0 条目（Step154 在 build-153 的 probe(59).log 里已证实），
    /// 指纹表 28 条规则整轮 hit=0 就卡在这里。stat/opendir 走同一条内核路径，不受影响。
    static func posixType(_ path: String) -> Bool? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return (info.st_mode & S_IFMT) == S_IFDIR
    }

    /// POSIX 列目录；打不开返回 nil（交给 FileManager 兜底，26.x / 27.2+ 行为不变）。
    private static func posixNames(_ path: String) -> [String]? {
        // 自带实现（不引用 FamilyHarvest）：CI 的指纹矩阵是单文件编译，
        // 引用别的类型会直接编译失败。语义与 FamilyHarvest.posixList 一致。
        guard let dir = opendir(path) else { return nil }
        defer { closedir(dir) }
        var names: [String] = []
        while let entry = readdir(dir) {
            var rawName = entry.pointee.d_name
            let capacity = MemoryLayout.size(ofValue: rawName)
            let name = withUnsafePointer(to: &rawName) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: capacity) { String(cString: $0) }
            }
            if name.isEmpty || name == "." || name == ".." { continue }
            names.append(name)
        }
        return names
    }

    static func resolve(_ relative: String, in base: String) -> (path: String, isDirectory: Bool)? {
        let fm = FileManager.default
        var trimmedBase = base
        while trimmedBase.count > 1, trimmedBase.hasSuffix("/") { trimmedBase.removeLast() }
        guard !trimmedBase.isEmpty else { return nil }
        let rel = normalizeRelative(relative)
        guard !rel.isEmpty else { return nil }
        let literal = trimmedBase + "/" + rel
        // Step165：POSIX 优先，失败再走原来的 FileManager 语义。
        if let posix = posixType(literal) { return (literal, posix) }
        var isDir: ObjCBool = false
        if fm.fileExists(atPath: literal, isDirectory: &isDir) {
            return (literal, isDir.boolValue)
        }
        var current = trimmedBase
        for component in rel.split(separator: "/").map(String.init) {
            guard !component.isEmpty, component != "." else { continue }
            let entries: [String]
            if let posixEntries = posixNames(current) {
                entries = posixEntries
            } else if let fmEntries = try? fm.contentsOfDirectory(atPath: current) {
                entries = fmEntries
            } else {
                return nil
            }
            let lowered = component.lowercased()
            guard let match = entries.first(where: { $0.lowercased() == lowered }) else { return nil }
            current = current + "/" + match
        }
        if let posix = posixType(current) { return (current, posix) }
        // 2026-12-28: 27.3+ stat 被拒但 opendir 可用 → 用列目录确认目录存在
        if posixNames(current) != nil { return (current, true) }
        guard fm.fileExists(atPath: current, isDirectory: &isDir) else { return nil }
        return (current, isDir.boolValue)
    }

    private static func normalize(_ path: String) -> String {
        var value = path.trimmingCharacters(in: .whitespaces)
        while value.hasPrefix("./") { value.removeFirst(2) }
        while value.count > 1, value.hasSuffix("/") { value.removeLast() }
        return value
    }

    private static func normalizeRelative(_ path: String) -> String {
        var value = path
        while value.hasPrefix("/") { value.removeFirst() }
        while value.count > 1, value.hasSuffix("/") { value.removeLast() }
        return value
    }

    // MARK: - 单容器探测

    /// 探一个容器：只 stat + 少量内容校验，不读大文件。
    static func inspect(containerPath: String) -> Result {
        var result = Result()
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        guard !base.isEmpty, base != "/" else { return result }

        let fm = FileManager.default
        var isDir: ObjCBool = false
        // Step165：同一道门，POSIX 优先（27.0.x 上 FileManager.fileExists 恒 false）。
        // 2026-12-28: 27.4 上 AppGroup 容器 stat 可能失败但 opendir/readdir 可用（hotd0g 授权按目录），
        // 这里补 opendir 兜底，否则 telegram-data 目录永远认不出来。
        var baseIsDirectory: Bool? = posixType(base)
        if baseIsDirectory == nil, posixNames(base) != nil { baseIsDirectory = true }
        if baseIsDirectory == nil, fm.fileExists(atPath: base, isDirectory: &isDir), isDir.boolValue {
            baseIsDirectory = true
        }
        guard baseIsDirectory == true else { return result }

        for (index, rule) in rules.enumerated() {
            // Step149：路径解析带大小写兜底；解析不到时区分「父目录不在」和「文件名不对」。
            guard let resolved = resolve(rule.path, in: base) else {
                let parent = (rule.path as NSString).deletingLastPathComponent
                let parentExists = parent.isEmpty || resolve(parent, in: base) != nil
                result.trace.append(
                    RuleTrace(
                        index: index,
                        family: rule.family,
                        label: rule.label,
                        path: rule.path,
                        step: parentExists ? .nameMiss : .dirMissing,
                        detail: parentExists ? "parent-ok" : parent
                    )
                )
                continue
            }
            let url = URL(fileURLWithPath: resolved.path)
            guard let strength = evaluate(rule: rule, url: url, isDirectory: resolved.isDirectory) else {
                result.trace.append(
                    RuleTrace(
                        index: index,
                        family: rule.family,
                        label: rule.label,
                        path: rule.path,
                        step: .checkFail,
                        detail: checkText(rule.check)
                    )
                )
                continue
            }
            result.hits.append(
                Hit(
                    family: rule.family,
                    bundles: rule.bundles,
                    label: rule.label,
                    path: rule.path,
                    strength: strength
                )
            )
            result.trace.append(
                RuleTrace(
                    index: index,
                    family: rule.family,
                    label: rule.label,
                    path: rule.path,
                    step: .hit,
                    detail: strength.text
                )
            )
        }
        return result
    }

    /// 关键词扫描命中一条相对路径后调用：反查家族并（可选）做内容校验。
    static func inspect(relativePath: String, containerPath: String) -> Hit? {
        guard let rule = rule(forRelativePath: relativePath) else { return nil }
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        guard !base.isEmpty else { return nil }
        let rel = normalizeRelative(relativePath)
        guard let resolved = resolve(rel, in: base) else { return nil }
        guard let strength = evaluate(
            rule: rule,
            url: URL(fileURLWithPath: resolved.path),
            isDirectory: resolved.isDirectory
        ) else {
            return nil
        }
        return Hit(
            family: rule.family,
            bundles: rule.bundles,
            label: rule.label,
            path: rel,
            strength: strength
        )
    }

    /// 规则强度计算：路径存在 → baseStrength；(内容校验通过) → strong；fatal 校验失败 → nil。
    private static func evaluate(rule: Rule, url: URL, isDirectory: Bool) -> Strength? {
        switch rule.check {
        case .none:
            return rule.baseStrength
        case let .sqliteTable(name):
            guard !isDirectory else { return nil }
            guard sqliteHasTable(url: url, table: name) else { return nil }
            return .strong
        case let .sqliteTableOrSealed(name, minBytes):
            guard !isDirectory else { return nil }
            guard sqliteTableOrSealed(url: url, table: name, minBytes: minBytes) else { return nil }
            return .strong
        case let .textToken(token):
            guard !isDirectory else { return nil }
            guard fileContains(url: url, token: token) else { return nil }
            return .strong
        case let .dirChildPrefix(prefix):
            // 关键词反绑时命中的是目录里的文件，取它的父目录来判。
            let dir = isDirectory ? url : url.deletingLastPathComponent()
            guard dirHasChild(url: dir, prefix: prefix) else { return rule.baseStrength }
            return .strong
        case let .dirJSONToken(token):
            let dir = isDirectory ? url : url.deletingLastPathComponent()
            guard dirJSONContains(url: dir, token: token) else { return rule.baseStrength }
            return .strong
        }
    }

    /// 校验内容的人类可读描述（写进逐规则 trace，现场不用翻代码）。
    static func checkText(_ check: Check) -> String {
        switch check {
        case .none: return "none"
        case let .sqliteTable(table): return "sqlite-table:" + table
        case let .sqliteTableOrSealed(table, minBytes):
            return "sqlite-or-sealed:" + table + ">=" + String(minBytes)
        case let .textToken(token): return "text:" + token
        case let .dirChildPrefix(prefix): return "child:" + prefix
        case let .dirJSONToken(token): return "json:" + token
        }
    }

    /// SQLite 3 魔数 + 前 64KB 里出现 table <name>（建表语句，大小写不敏感）。
    static func sqliteHasTable(url: URL, table: String) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let head = try? handle.read(upToCount: 16), head.count == 16 else {
            return false
        }
        let magic = Data("SQLite format 3".utf8) + Data([0])
        guard head.prefix(magic.count) == magic else { return false }
        guard let data = try? handle.read(upToCount: 65536), !data.isEmpty else { return false }
        let text = String(decoding: data, as: UTF8.self).lowercased()
        return text.contains("table " + table.lowercased())
    }

    /// Step149：明文 SQLite → 必须真的有 table；没有 SQLite 魔数的加密库 → 只看大小。
    ///
    /// TokenPocket 27.2.1 的 Documents/db/main.sqlite3 是加密库（首 16 字节不是
    /// "SQLite format 3" + 0），旧规则用它做 sqliteTable 校验，真机上永远 check-fail。
    static func sqliteTableOrSealed(url: URL, table: String, minBytes: Int64) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let head = (try? handle.read(upToCount: 16)) ?? Data()
        let magic = Data("SQLite format 3".utf8) + Data([0])
        if head.count >= magic.count, head.prefix(magic.count) == magic {
            guard let data = try? handle.read(upToCount: 65536), !data.isEmpty else { return false }
            let text = String(decoding: data, as: UTF8.self).lowercased()
            return text.contains("table " + table.lowercased())
        }
        // 加密 / 自研格式：没有魔数就没法验表，只要求「像个库」而不是空壳。
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
        return size >= minBytes
    }

    /// 文件前 64KB 是否包含 token（小写比较）。
    static func fileContains(url: URL, token: String) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: 65536), !data.isEmpty else { return false }
        let text = String(decoding: data, as: UTF8.self).lowercased()
        return text.contains(token.lowercased())
    }

    private static func dirHasChild(url: URL, prefix: String) -> Bool {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: url.path) else { return false }
        let lower = prefix.lowercased()
        return names.contains { $0.lowercased().hasPrefix(lower) }
    }

    private static func dirJSONContains(url: URL, token: String) -> Bool {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: url.path) else { return false }
        var scanned = 0
        for name in names where name.lowercased().hasSuffix(".json") {
            if scanned >= 8 { break }
            scanned += 1
            let child = url.appendingPathComponent(name)
            guard let handle = try? FileHandle(forReadingFrom: child) else { continue }
            defer { try? handle.close() }
            guard let data = try? handle.read(upToCount: 32768), !data.isEmpty else { continue }
            let text = String(decoding: data, as: UTF8.self).lowercased()
            if text.contains(token.lowercased()) { return true }
        }
        return false
    }

    // MARK: - 逐规则统计（Step149：真机验收看这 28 行）

    /// 一条规则跨所有容器的统计。
    struct RuleStat: Sendable {
        var index = 0
        var family = ""
        var label = ""
        var path = ""
        var seen = 0
        var hits = 0
        var dirMissing = 0
        var nameMiss = 0
        var checkFail = 0
        var hitContainers: [String] = []

        /// wf-rule[07] okx path=Documents/com.okex.grafana.db label=... seen=269
        ///   dir-missing=0 name-miss=268 check-fail=0 hit=1 containers=[17297DE3]
        var text: String {
            "wf-rule[" + String(format: "%02d", index) + "] " + family
                + " path=" + path
                + " label=" + label
                + " seen=" + String(seen)
                + " dir-missing=" + String(dirMissing)
                + " name-miss=" + String(nameMiss)
                + " check-fail=" + String(checkFail)
                + " hit=" + String(hits)
                + " containers=[" + (hitContainers.isEmpty ? "-" : hitContainers.joined(separator: ",")) + "]"
        }
    }

    /// 把一个容器的 trace 折进逐规则统计（调用方遍历所有容器后一次性打日志）。
    static func statistics(_ results: [String: Result]) -> [RuleStat] {
        var stats: [RuleStat] = []
        for (index, rule) in rules.enumerated() {
            var stat = RuleStat()
            stat.index = index + 1
            stat.family = rule.family
            stat.label = rule.label
            stat.path = rule.path
            stats.append(stat)
        }
        for (path, result) in results {
            let uuid = (path as NSString).lastPathComponent
            for trace in result.trace {
                guard trace.index >= 0, trace.index < stats.count else { continue }
                stats[trace.index].seen += 1
                switch trace.step {
                case .hit:
                    stats[trace.index].hits += 1
                    if stats[trace.index].hitContainers.count < 5 {
                        stats[trace.index].hitContainers.append(String(uuid.prefix(8)))
                    }
                case .dirMissing:
                    stats[trace.index].dirMissing += 1
                case .nameMiss:
                    stats[trace.index].nameMiss += 1
                case .checkFail:
                    stats[trace.index].checkFail += 1
                }
            }
        }
        return stats
    }

    /// 单容器摘要：rules=28 hit=1 dir-missing=12 name-miss=14 check-fail=1
    static func summary(_ result: Result) -> String {
        var hit = 0
        var dirMissing = 0
        var nameMiss = 0
        var checkFail = 0
        for trace in result.trace {
            switch trace.step {
            case .hit: hit += 1
            case .dirMissing: dirMissing += 1
            case .nameMiss: nameMiss += 1
            case .checkFail: checkFail += 1
            }
        }
        return "rules=" + String(result.trace.count)
            + " hit=" + String(hit)
            + " dir-missing=" + String(dirMissing)
            + " name-miss=" + String(nameMiss)
            + " check-fail=" + String(checkFail)
    }

    /// 单容器明细（只写非 dir-missing 的规则）：name-miss / check-fail / hit 三类。
    /// 269 个容器里绝大多数是空容器，按 dir-missing 过滤能把日志压到可读。
    static func detail(_ result: Result, limit: Int = 8) -> String {
        var parts: [String] = []
        for trace in result.trace where trace.step != .dirMissing {
            if parts.count >= limit {
                parts.append("+more")
                break
            }
            parts.append(trace.text)
        }
        return parts.isEmpty ? "-" : parts.joined(separator: ",")
    }

    // MARK: - 家族 → 具体 bundle

    /// 把一次 strong 命中落成具体 bundle id。
    ///
    /// 消歧顺序：metadata 给的 id → 容器自己的 prefs 文件名 → 配置里的规范名 → 配置里的第一个。
    /// 返回 nil 表示这个家族在采集配置里没有目标（不关我们的事）。
    static func bundleChoice(
        hit: Hit,
        targets: Set<String>,
        preferences: [String],
        metadataID: String?
    ) -> String? {
        let candidates = hit.bundles.filter { targets.contains($0) }
        guard !candidates.isEmpty else { return nil }
        if let metadataID, candidates.contains(metadataID) { return metadataID }
        for pref in preferences where candidates.contains(pref) { return pref }
        if let canonical = hit.bundles.first, targets.contains(canonical) { return canonical }
        return candidates[0]
    }
}
