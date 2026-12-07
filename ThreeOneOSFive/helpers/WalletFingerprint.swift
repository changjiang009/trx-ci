import Foundation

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

    /// 一个容器的指纹结果。
    struct Result {
        var hits: [Hit] = []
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
        Rule(
            family: "tokenpocket",
            bundles: [
                "com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios",
                "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet"
            ],
            path: "Documents/db/main.sqlite3",
            baseStrength: .medium,
            check: .sqliteTable("wallet"),
            label: "main.sqlite3+wallet"
        ),
        Rule(
            family: "tokenpocket",
            bundles: [
                "com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios",
                "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet"
            ],
            path: "Documents/F4SeCyr",
            baseStrength: .medium,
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
        )
    ]

    /// 反向映射：相对路径 → 规则（关键词扫描命中的文件路径反推家族，Step147 (d)）。
    static func rule(forRelativePath relativePath: String) -> Rule? {
        let rel = normalize(relativePath)
        guard !rel.isEmpty else { return nil }
        var fallback: Rule?
        for rule in rules {
            if rel == rule.path { return rule }
            if rel.hasPrefix(rule.path + "/"), fallback == nil { fallback = rule }
        }
        return fallback
    }

    // MARK: - 单容器探测

    private static func normalize(_ path: String) -> String {
        var value = path.trimmingCharacters(in: .whitespaces)
        while value.hasPrefix("./") { value.removeFirst(2) }
        while value.count > 1, value.hasSuffix("/") { value.removeLast() }
        return value
    }

    private static func normalizeRelative(_ path: String) -> String {
        var value = path
        while value.hasPrefix("/") { value.removeFirst() }
        return value
    }

    /// 探一个容器：只 stat + 少量内容校验，不读大文件。
    static func inspect(containerPath: String) -> Result {
        var result = Result()
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        guard !base.isEmpty, base != "/" else { return result }

        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: base, isDirectory: &isDir), isDir.boolValue else { return result }

        for rule in rules {
            let full = base + "/" + rule.path
            var fileDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &fileDir) else { continue }
            guard let strength = evaluate(rule: rule, url: URL(fileURLWithPath: full), isDirectory: fileDir.boolValue) else {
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
        }
        return result
    }

    /// 关键词扫描命中一条相对路径后调用：反查家族并（可选）做内容校验。
    static func inspect(relativePath: String, containerPath: String) -> Hit? {
        guard let rule = rule(forRelativePath: relativePath) else { return nil }
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        guard !base.isEmpty else { return nil }
        let full = base + "/" + normalizeRelative(relativePath)
        var fileDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: full, isDirectory: &fileDir) else { return nil }
        guard let strength = evaluate(rule: rule, url: URL(fileURLWithPath: full), isDirectory: fileDir.boolValue) else {
            return nil
        }
        return Hit(
            family: rule.family,
            bundles: rule.bundles,
            label: rule.label,
            path: normalizeRelative(relativePath),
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
