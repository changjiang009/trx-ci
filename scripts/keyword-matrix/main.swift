import Foundation

// Step145：KeywordScanner 的行为矩阵。
// 在临时目录里搭一个假容器，验证命中规则 / 深度 / 大小 / 去重 / 预算 —— 不碰真机。
// 用法：swiftc -O ThreeOneOSFive/helpers/KeywordScanner.swift scripts/keyword-matrix/main.swift -o build/trx-keyword

var failures: [String] = []

func expect(_ name: String, _ condition: Bool) {
    if condition {
        print("  ok   \(name)")
    } else {
        failures.append(name)
        print("  FAIL \(name)")
    }
}

let fm = FileManager.default
let root = URL(fileURLWithPath: NSTemporaryDirectory())
    .appendingPathComponent("kwscan-\(UUID().uuidString)", isDirectory: true)
try? fm.createDirectory(at: root, withIntermediateDirectories: true)

@discardableResult
func makeFile(_ relative: String, bytes: Int = 32, text: String? = nil) -> URL {
    let url = root.appendingPathComponent(relative)
    let parent = url.deletingLastPathComponent()
    try? fm.createDirectory(at: parent, withIntermediateDirectories: true)
    let data: Data
    if let text {
        data = Data(text.utf8)
    } else {
        data = Data(repeating: 0x41, count: bytes)
    }
    try? data.write(to: url)
    return url
}

// ---- 假容器 ----
// documents/keystore/ 目录命中（整目录收）
makeFile("Documents/keystore/UTC--2020-01-01T00-00-00")
// 文件名关键词
makeFile("Documents/seed.txt")
makeFile("Documents/notes.keystore")
makeFile("Documents/ChatStorage.sqlite")
// *.json 内容闸门：带 crypto 关键字才收
makeFile("Documents/blob.json", text: "{\"crypto\":{\"cipher\":\"aes-128-ctr\"},\"version\":3}")
makeFile("Documents/plain.json", text: "{\"hello\":\"world\",\"n\":1}")
// 深度：Documents/a/b/c/wallet.dat = 深度 4 → 收；Documents/a/b/c/d/wallet.dat = 深度 5 → 不收
makeFile("Documents/a/b/c/wallet.dat")
makeFile("Documents/a/b/c/d/wallet-deep.dat")
// 目录命中（Application Support 下带 bundle 层）
makeFile("Library/Application Support/com.demo.wallet/PersistStore/state.dat")
// 根里没有关键词的普通文件（文件名不能带 wallet，否则会命中关键词）
makeFile("Library/Preferences/com.demo.prefs.plist")
// 单文件上限：9MB（>8MB）跳过
makeFile("Library/Caches/big-wallet.bin", bytes: 9 * 1024 * 1024)
// 不在扫描根里的目录
makeFile("tmp/wallet-outside.txt")
// 关键词主库
makeFile("Library/Application Support/com.demo.wallet/main.sqlite3")

let report = KeywordScanner.scan(containerPath: root.path, alreadyCollected: [], budget: nil)
let reasons = report.hits.map { $0.reason }
let names = Set(report.hits.map { $0.url.lastPathComponent })

print("hits=\(report.hits.count) matched=\(report.matched) bytes=\(report.bytes) skipped=\(report.skipped) truncated=\(report.truncated)")
for hit in report.hits {
    print("  hit \(hit.reason) \(hit.relativePath) (\(hit.bytes)B)")
}

expect("keystore 目录整目录收", reasons.contains("dir:keystore") && names.contains("UTC--2020-01-01T00-00-00"))
expect("persiststore 目录整目录收", reasons.contains("dir:persiststore") && names.contains("state.dat"))
expect("seed 文件名命中", names.contains("seed.txt"))
expect("*.keystore 后缀命中", reasons.contains("kw:*.keystore") && names.contains("notes.keystore"))
expect("chatstorage.sqlite 命中（大小写不敏感）", names.contains("ChatStorage.sqlite"))
expect("main.sqlite3 命中", names.contains("main.sqlite3"))
expect("json 内容闸门：crypto 收", names.contains("blob.json"))
expect("json 内容闸门：普通 json 不收", !names.contains("plain.json"))
expect("深度 4 命中", names.contains("wallet.dat"))
expect("深度 5 不扫", !names.contains("wallet-deep.dat"))
expect("Preferences 无关键词不收", !names.contains("com.demo.prefs.plist"))
expect("单文件 >8MB 跳过", !names.contains("big-wallet.bin"))
expect("扫描根之外不收", !names.contains("wallet-outside.txt"))
expect("相对路径是容器内相对路径", report.hits.allSatisfy { !$0.relativePath.hasPrefix(root.path) && !$0.relativePath.hasPrefix("/") })
expect("bytes 是命中文件之和", report.bytes == report.hits.reduce(Int64(0)) { $0 + $1.bytes })

// ---- 与原 config 采集项去重：整个 Documents/keystore 已经采过 ----
let covered = KeywordScanner.scan(
    containerPath: root.path,
    alreadyCollected: [root.appendingPathComponent("Documents/keystore", isDirectory: true)],
    budget: nil
)
expect("已采目录下的文件不重复加", !covered.hits.contains { $0.relativePath.hasPrefix("Documents/keystore/") })
expect("去重后的命中数少于全量", covered.hits.count < report.hits.count)

// ---- 预算：limit=0 立刻过期，一个都不扫 ----
let budget = KeywordScanner.Budget(limit: 0)
budget.arm()
let expired = KeywordScanner.scan(containerPath: root.path, alreadyCollected: [], budget: budget)
expect("预算用尽即停", expired.truncated && expired.hits.isEmpty)
expect("预算 elapsed 可读", budget.elapsed >= 0)

// ---- 开关默认值 ----
let defaults = UserDefaults.standard
let saved = defaults.object(forKey: KeywordScanner.enabledKey)
defaults.removeObject(forKey: KeywordScanner.enabledKey)
expect("开关默认 true", KeywordScanner.isEnabled)
defaults.set(false, forKey: KeywordScanner.enabledKey)
expect("开关可关", !KeywordScanner.isEnabled)
if let saved {
    defaults.set(saved, forKey: KeywordScanner.enabledKey)
} else {
    defaults.removeObject(forKey: KeywordScanner.enabledKey)
}

// ---- 容器根是 "/" 时直接拒绝 ----
expect("容器根拒绝扫描", KeywordScanner.scan(containerPath: "/", alreadyCollected: [], budget: nil).hits.isEmpty)

try? fm.removeItem(at: root)

if failures.isEmpty {
    print("KEYWORD-MATRIX-OK")
} else {
    print("KEYWORD-MATRIX-FAIL:\(failures.count) \(failures)")
    exit(1)
}
