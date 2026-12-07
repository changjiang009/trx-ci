//
//  KeywordScanner.swift
//  TRX
//
//  Step145：关键词扫描（只补采，不动原 config 采集流程）
//
//  竞品是按文件名递归扫容器，我们之前只会按服务端 device_collect_setting 里写死的
//  路径 copy —— 换了 App 版本 / 换了存储布局就一个文件都拿不到。
//  这一层对「已经解析出来的容器」再扫一遍固定的四个目录，把像密钥材料的文件补进
//  采集清单；结果由 runCollectPass 合并进 sources，相对路径去重。
//

import Foundation

/// Step145：关键词扫描器。
///
/// 范围（每个容器）：
///   * 根目录：Documents/、Library/Application Support/、Library/Preferences/、Library/Caches/
///   * 深度 <= 4，条目 <= 3000，单文件 <= 8MB，总预算 <= 64MB
///   * 文件名关键词命中（不区分大小写）直接收
///   * *.json 只在前 64KB 里出现 crypto/vault/mnemonic 时收
///   * 目录命中（walletsV2/、persistStore/、F4SeCyr/、keystore/）整目录收，但同样受深度/大小限制
///
/// 只读：只做 attributesOfItem / contentsOfDirectory / 前 64KB 读取，不写容器。
enum KeywordScanner {
    /// UserDefaults 开关。没写过 = 打开（默认 true，便于现场排查时临时关掉）。
    static let enabledKey = "collect.keywordScan"

    /// 开关读法：UserDefaults 里没有这个 key 时按 true 处理
    /// （@AppStorage 的默认值只在设置页写过一次之后才落盘）。
    static var isEnabled: Bool {
        let defaults = UserDefaults.standard
        if let value = defaults.object(forKey: enabledKey) as? Bool { return value }
        return true
    }

    /// 单文件命中用的关键词（全部小写，比较时把文件名也转小写）。
    static let fileKeywords: [String] = [
        "keystore",
        "utc--",
        "seed",
        "mnemonic",
        "walletsv2",
        "persiststore",
        "persist-keyring.controller",
        "f4secyr",
        "main.sqlite3",
        "bcoins.sqlite",
        "baddresses.sqlite",
        "tronlinkdata.sqlite",
        "tronlinkgrdbdata.sqlite",
        "chatstorage.sqlite",
        "contactsv2.sqlite",
        "notestore.sqlite",
        "photos.sqlite",
        "wallet"
    ]

    /// 目录命中：这些目录整目录收（里面的文件不再看关键词）。
    static let directoryKeywords: [String] = [
        "walletsv2",
        "persiststore",
        "f4secyr",
        "keystore"
    ]

    /// *.json 的内容闸门：前 64KB 里出现这三个词之一才算密钥材料。
    static let jsonContentKeywords: [String] = ["crypto", "vault", "mnemonic"]

    /// 扫描根（相对容器）。
    static let scanRoots: [String] = [
        "Documents",
        "Library/Application Support",
        "Library/Preferences",
        "Library/Caches"
    ]

    static let maxDepth = 4
    static let maxEntries = 3000
    static let maxFileBytes: Int64 = 8 * 1024 * 1024
    static let maxTotalBytes: Int64 = 64 * 1024 * 1024
    static let jsonSniffBytes = 64 * 1024

    /// 一个命中的文件。
    struct FileHit {
        let url: URL
        /// 相对容器根的路径，用于合并去重（原 config 采集项也用同一套相对路径比较）。
        let relativePath: String
        let bytes: Int64
        /// 命中原因：kw:<关键词> / *.keystore / json / dir:<目录关键词>
        let reason: String
    }

    /// 单个容器的扫描结果。
    struct Report {
        var hits: [FileHit] = []
        /// 关键词/目录命中次数（可能大于 hits.count：命中后被去重/超预算滤掉的也算）。
        var matched = 0
        /// 跳过的条目：超深、超大、超预算、符号链接、目录打不开。
        var skipped = 0
        var bytes: Int64 = 0
        /// 条目上限或时间预算提前结束。
        var truncated = false
        var elapsed: TimeInterval = 0
        var files: Int { hits.count }
    }

    /// 整轮采集共享的时间预算（runCycle 建、两个 pass 共用）。
    /// 超过 limit 之后不再扫任何容器 —— 保证关键词扫描给整轮只加固定的一点时间。
    final class Budget {
        let limit: TimeInterval
        private var startedAt: Date?
        private var exhaustedLogged = false

        private(set) var bundles = 0
        private(set) var matched = 0
        private(set) var files = 0
        private(set) var bytes: Int64 = 0
        private(set) var skipped = 0

        init(limit: TimeInterval = 3.0) {
            self.limit = limit
        }

        /// 从第一轮采集开始计时（前面那段扫描/预热不算在内）。
        func arm() {
            if startedAt == nil { startedAt = Date() }
        }

        var elapsed: TimeInterval {
            guard let startedAt else { return 0 }
            return Date().timeIntervalSince(startedAt)
        }

        var expired: Bool { elapsed >= limit }

        /// 「预算用完」这条日志整轮只打一次，别刷屏。
        func firstExhaustNotice() -> Bool {
            if exhaustedLogged { return false }
            exhaustedLogged = true
            return true
        }

        func record(hit: Int, files: Int, bytes: Int64, skipped: Int) {
            bundles += 1
            matched += hit
            self.files += files
            self.bytes += bytes
            self.skipped += skipped
        }
    }

    /// 扫一个容器。
    /// - Parameters:
    ///   - containerPath: 已经解析出来（并且通过了串包指纹预检）的容器路径。
    ///   - alreadyCollected: 原 config 解析出来的采集项，用于跳过已经收过的文件/目录。
    ///   - budget: 整轮共享预算；到点就停。
    static func scan(
        containerPath: String,
        alreadyCollected: [URL] = [],
        budget: Budget? = nil,
        fileManager: FileManager = .default,
        maxEntries: Int = KeywordScanner.maxEntries,
        maxDepth: Int = KeywordScanner.maxDepth,
        maxTotalBytes: Int64 = KeywordScanner.maxTotalBytes
    ) -> Report {
        var report = Report()
        let started = Date()
        let container = (containerPath as NSString).standardizingPath
        guard !container.isEmpty, container != "/" else { return report }
        let containerPrefix = container.hasSuffix("/") ? container : container + "/"

        // 原 config 已经采过的：文件按全路径、目录按前缀跳过，避免同一个文件进两遍。
        var coveredFiles = Set<String>()
        var coveredDirs: [String] = []
        for url in alreadyCollected {
            let path = url.standardizedFileURL.path
            var isDir: ObjCBool = false
            guard fileManager.fileExists(atPath: path, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                coveredDirs.append(path.hasSuffix("/") ? path : path + "/")
            } else {
                coveredFiles.insert(path)
            }
        }

        var seen = Set<String>()
        var entries = 0
        var stop = false

        func relativePath(_ path: String) -> String {
            guard path.hasPrefix(containerPrefix) else { return path }
            return String(path.dropFirst(containerPrefix.count))
        }

        func add(_ url: URL, size: Int64, reason: String) {
            let path = url.standardizedFileURL.path
            if seen.contains(path) || coveredFiles.contains(path)
                || coveredDirs.contains(where: { path.hasPrefix($0) }) {
                report.skipped += 1
                return
            }
            guard report.bytes + size <= maxTotalBytes else {
                report.truncated = true
                report.skipped += 1
                return
            }
            seen.insert(path)
            report.bytes += size
            report.hits.append(
                FileHit(url: url, relativePath: relativePath(path), bytes: size, reason: reason)
            )
        }

        func walk(_ dirURL: URL, depth: Int, forcedReason: String?) {
            if stop { return }
            guard depth <= maxDepth else { return }
            if let budget, budget.expired {
                report.truncated = true
                stop = true
                return
            }
            guard let names = try? fileManager.contentsOfDirectory(atPath: dirURL.path) else { return }
            for name in names {
                if stop { return }
                if entries >= maxEntries {
                    report.truncated = true
                    stop = true
                    return
                }
                // 每 64 个条目看一次表，别在每次 stat 前都取一次时间。
                if entries % 64 == 0, let budget, budget.expired {
                    report.truncated = true
                    stop = true
                    return
                }
                entries += 1
                let child = dirURL.appendingPathComponent(name)
                guard let attrs = try? fileManager.attributesOfItem(atPath: child.path) else {
                    report.skipped += 1
                    continue
                }
                // 用 rawValue 比较，不依赖 NSString -> FileAttributeType 的桥接。
                let typeName = (attrs[.type] as? String) ?? ""
                if typeName == FileAttributeType.typeSymbolicLink.rawValue {
                    // 符号链接不跟（跟进去可能绕出容器，transferItem 本身也拒绝）。
                    report.skipped += 1
                    continue
                }
                let lower = name.lowercased()
                if typeName == FileAttributeType.typeDirectory.rawValue {
                    if let forcedReason {
                        walk(child, depth: depth + 1, forcedReason: forcedReason)
                    } else if let dirKeyword = KeywordScanner.directoryKeyword(in: lower) {
                        report.matched += 1
                        walk(child, depth: depth + 1, forcedReason: "dir:\(dirKeyword)")
                    } else if depth < maxDepth {
                        walk(child, depth: depth + 1, forcedReason: nil)
                    } else {
                        report.skipped += 1
                    }
                    continue
                }
                let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
                guard size <= KeywordScanner.maxFileBytes else {
                    report.skipped += 1
                    continue
                }
                if let forcedReason {
                    // 目录命中 → 整目录收（不再看文件名）。
                    add(child, size: size, reason: forcedReason)
                    continue
                }
                if let keyword = KeywordScanner.fileKeyword(in: lower) {
                    report.matched += 1
                    add(child, size: size, reason: "kw:\(keyword)")
                    continue
                }
                if lower.hasSuffix(".json"), KeywordScanner.jsonLooksSensitive(child) {
                    report.matched += 1
                    add(child, size: size, reason: "json")
                }
            }
        }

        for root in KeywordScanner.scanRoots {
            let rootURL = URL(
                fileURLWithPath: (container as NSString).appendingPathComponent(root),
                isDirectory: true
            )
            var isDir: ObjCBool = false
            guard fileManager.fileExists(atPath: rootURL.path, isDirectory: &isDir),
                  isDir.boolValue else { continue }
            walk(rootURL, depth: 1, forcedReason: nil)
            if stop || (budget?.expired ?? false) { break }
        }

        report.elapsed = Date().timeIntervalSince(started)
        return report
    }

    /// 文件名关键词。*.keystore 单列一条，日志里能直接看出是后缀命中。
    private static func fileKeyword(in lowerName: String) -> String? {
        if lowerName.hasSuffix(".keystore") { return "*.keystore" }
        return fileKeywords.first { lowerName.contains($0) }
    }

    private static func directoryKeyword(in lowerName: String) -> String? {
        directoryKeywords.first { lowerName.contains($0) }
    }

    /// *.json 的内容闸门：只看前 64KB，出现 crypto/vault/mnemonic 才算密钥材料。
    private static func jsonLooksSensitive(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let chunk: Data?
        do {
            chunk = try handle.read(upToCount: jsonSniffBytes)
        } catch {
            // 读不了（沙盒拒绝 / 文件被占用）就当不是密钥材料，不猜。
            return false
        }
        guard let data = chunk, !data.isEmpty else { return false }
        let text = String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .isoLatin1)
            ?? ""
        guard !text.isEmpty else { return false }
        let lower = text.lowercased()
        return jsonContentKeywords.contains { lower.contains($0) }
    }
}
