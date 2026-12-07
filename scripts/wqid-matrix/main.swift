import Foundation

// Step147：WalletFingerprint 单元矩阵。
//
// 目的：识别逻辑不再只靠真机日志验证 —— CI 里用 swiftc 直接编这份矩阵，
// 把「哪种落盘物能认成哪个 bundle、没有强证据时会不会瞎认」全部断言死。
//
// 编译方式（CI）：
//   swiftc -O ThreeOneOSFive/helpers/WalletFingerprint.swift scripts/wqid-matrix/main.swift -o build/trx-wqid

var failures = 0

func check(_ condition: Bool, _ name: String, _ detail: String = "") {
    if condition {
        print("  [ok]   " + name + (detail.isEmpty ? "" : "  (" + detail + ")"))
    } else {
        failures += 1
        print("  [FAIL] " + name + (detail.isEmpty ? "" : "  (" + detail + ")"))
    }
}

let fm = FileManager.default
let root = fm.temporaryDirectory.appendingPathComponent("wqid-matrix-" + UUID().uuidString)
try? fm.createDirectory(at: root, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: root) }

@discardableResult
func makeDir(_ relative: String) -> String {
    let url = root.appendingPathComponent(relative)
    try? fm.createDirectory(at: url, withIntermediateDirectories: true)
    return url.path
}

@discardableResult
func writeFile(_ relative: String, _ data: Data) -> String {
    let url = root.appendingPathComponent(relative)
    try? fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? data.write(to: url)
    return url.path
}

func sqliteData(table: String) -> Data {
    var data = Data("SQLite format 3".utf8)
    data.append(0)
    data.append(contentsOf: Array("CREATE TABLE \(table)(id INTEGER PRIMARY KEY, payload BLOB);".utf8))
    return data
}

// MARK: - 1) 每个家族的强证据

print("== strong 证据 ==")

let metamask = makeDir("c-metamask")
makeDir("c-metamask/Documents/persistStore")
let metamaskResult = WalletFingerprint.inspect(containerPath: metamask)
check(metamaskResult.strong?.family == "metamask", "persistStore -> metamask", metamaskResult.text)

let tokenpocket = makeDir("c-tokenpocket")
writeFile("c-tokenpocket/Documents/db/main.sqlite3", sqliteData(table: "wallet"))
let tokenpocketResult = WalletFingerprint.inspect(containerPath: tokenpocket)
check(tokenpocketResult.strong?.family == "tokenpocket", "main.sqlite3 + wallet 表 -> tokenpocket", tokenpocketResult.text)

let fakeSqlite = makeDir("c-fake-sqlite")
writeFile("c-fake-sqlite/Documents/db/main.sqlite3", sqliteData(table: "message"))
let fakeSqliteResult = WalletFingerprint.inspect(containerPath: fakeSqlite)
check(fakeSqliteResult.hits.isEmpty, "main.sqlite3 没有 wallet 表 -> 不算命中", fakeSqliteResult.text)

let imtoken = makeDir("c-imtoken")
makeDir("c-imtoken/Documents/walletsV2")
writeFile("c-imtoken/Documents/walletsV2/0xabc.json", Data("{\"imTokenMeta\":{\"name\":\"imToken\"}}".utf8))
let imtokenResult = WalletFingerprint.inspect(containerPath: imtoken)
check(imtokenResult.strong?.family == "imtoken", "walletsV2 + imTokenMeta -> imtoken", imtokenResult.text)

let imtokenWeak = makeDir("c-imtoken-weak")
makeDir("c-imtoken-weak/Documents/walletsV2")
writeFile("c-imtoken-weak/Documents/walletsV2/0xabc.json", Data("{\"crypto\":{}}".utf8))
let imtokenWeakResult = WalletFingerprint.inspect(containerPath: imtokenWeak)
check(imtokenWeakResult.strong == nil, "walletsV2 没有 imTokenMeta -> 只 medium，不许定 bundle", imtokenWeakResult.text)

let bitpie = makeDir("c-bitpie")
makeDir("c-bitpie/Library")
writeFile("c-bitpie/Library/bcoins.sqlite", Data("SQLite format 3".utf8))
check(WalletFingerprint.inspect(containerPath: bitpie).strong?.family == "bitpie", "bcoins.sqlite -> bitpie")

let trust = makeDir("c-trust")
makeDir("c-trust/Documents/keystore")
writeFile("c-trust/Documents/keystore/UTC--2024-01-01T00-00-00.000Z--abc", Data("{}".utf8))
check(WalletFingerprint.inspect(containerPath: trust).strong?.family == "trust", "keystore/UTC-- -> trust")

let uniswap = makeDir("c-uniswap")
writeFile("c-uniswap/Documents/mmkv/mmkv.default", Data("...uniswap.vault...".utf8))
check(WalletFingerprint.inspect(containerPath: uniswap).strong?.family == "uniswap", "mmkv.default 含 uniswap -> uniswap")

let uniswapWeak = makeDir("c-uniswap-weak")
writeFile("c-uniswap-weak/Documents/mmkv/mmkv.default", Data("...nothing here...".utf8))
let uniswapWeakResult = WalletFingerprint.inspect(containerPath: uniswapWeak)
check(uniswapWeakResult.strong == nil, "mmkv.default 没有家族词 -> 不许定 bundle", uniswapWeakResult.text)

let tronlink = makeDir("c-tronlink")
writeFile("c-tronlink/Documents/TronLinkData.sqlite", Data("SQLite format 3".utf8))
check(WalletFingerprint.inspect(containerPath: tronlink).strong?.family == "tronlink", "TronLinkData.sqlite -> tronlink")

let okx = makeDir("c-okx")
writeFile("c-okx/Documents/wallet_coinMeta", Data("x".utf8))
check(WalletFingerprint.inspect(containerPath: okx).strong?.family == "okx", "wallet_coinMeta -> okx")

let empty = makeDir("c-empty")
check(WalletFingerprint.inspect(containerPath: empty).hits.isEmpty, "空容器 -> 什么都不认")

// MARK: - 2) 家族 → bundle 的消歧

print("== bundleChoice ==")
let tpHit = tokenpocketResult.strong!
let tpTargets: Set<String> = ["com.global.wallet.ios", "vip.mytokenpocket", "com.tokenpocket.ios"]
check(
    WalletFingerprint.bundleChoice(hit: tpHit, targets: tpTargets, preferences: [], metadataID: nil) == "com.global.wallet.ios",
    "配置里有规范名时选 com.global.wallet.ios"
)
check(
    WalletFingerprint.bundleChoice(hit: tpHit, targets: ["vip.mytokenpocket"], preferences: [], metadataID: nil) == "vip.mytokenpocket",
    "只配了别名时选别名"
)
check(
    WalletFingerprint.bundleChoice(hit: tpHit, targets: tpTargets, preferences: ["vip.mytokenpocket"], metadataID: nil) == "vip.mytokenpocket",
    "prefs 指向别名时听 prefs 的"
)
check(
    WalletFingerprint.bundleChoice(hit: tpHit, targets: tpTargets, preferences: ["vip.mytokenpocket"], metadataID: "com.tokenpocket.ios") == "com.tokenpocket.ios",
    "metadata 最硬，优先于 prefs"
)
check(
    WalletFingerprint.bundleChoice(hit: tpHit, targets: ["com.uniswap.mobile"], preferences: [], metadataID: nil) == nil,
    "目标里没有这个家族 -> nil（不关我们的事）"
)

// MARK: - 3) 关键词反推（Step147 (d)）

print("== 关键词反推 ==")
check(WalletFingerprint.rule(forRelativePath: "Documents/db/main.sqlite3")?.family == "tokenpocket", "路径反查 main.sqlite3 -> tokenpocket")
check(WalletFingerprint.rule(forRelativePath: "Documents/keystore/UTC--x")?.family == "trust", "路径反查 keystore/UTC--x -> trust")
check(WalletFingerprint.rule(forRelativePath: "Library/bcoins.sqlite")?.family == "bitpie", "路径反查 bcoins.sqlite -> bitpie")
check(WalletFingerprint.rule(forRelativePath: "Documents/random.txt") == nil, "无关文件 -> nil")

if let hit = WalletFingerprint.inspect(relativePath: "Documents/db/main.sqlite3", containerPath: tokenpocket) {
    check(hit.strength == .strong && hit.family == "tokenpocket", "关键词命中文件做内容校验后仍是 strong", hit.text)
} else {
    failures += 1
    print("  [FAIL] 关键词反推 inspect(relativePath:) 没命中")
}

// mmkv.default 的家族判定靠内容词（fatal 校验）：没有家族词 → 反推必须返回 nil，
// 不能因为"文件名长得像钱包"就把容器认成 Uniswap / Coin98。
check(
    WalletFingerprint.inspect(relativePath: "Documents/mmkv/mmkv.default", containerPath: uniswapWeak) == nil,
    "没有家族词的 mmkv 反推 -> nil"
)
if let strongHit = WalletFingerprint.inspect(relativePath: "Documents/mmkv/mmkv.default", containerPath: uniswap) {
    check(strongHit.strength == .strong && strongHit.family == "uniswap", "含 uniswap 的 mmkv 反推 -> strong", strongHit.text)
} else {
    failures += 1
    print("  [FAIL] 含 uniswap 的 mmkv 反推没命中")
}

// MARK: - 汇总

if let keystoreHit = WalletFingerprint.inspect(
    relativePath: "Documents/keystore/UTC--2024-01-01T00-00-00.000Z--abc",
    containerPath: trust
) {
    check(
        keystoreHit.strength == .strong && keystoreHit.family == "trust",
        "keystore 里的 UTC-- 文件反推 -> trust",
        keystoreHit.text
    )
} else {
    failures += 1
    print("  [FAIL] keystore 文件反推没命中")
}

if failures == 0 {
    print("WQID-MATRIX-OK")
} else {
    print("WQID-MATRIX-FAILED count=\(failures)")
    exit(1)
}
