import Foundation

// Step143：版本判定矩阵单元验证。
//
// 这里编进来的是仓库里真正的 SupportPolicy.swift（不是复刻一套逻辑），逐条断言
// supportTier / isSupported 的结果：任何一条不符就 exit(1)，CI 直接红。
// 目的：放宽之后不能把原本能用的版本判死，也不能把 16.x 这种支持面外的版本放进来。

struct GateCase {
    let version: String
    let major: Int
    let minor: Int
    let patch: Int
    let expectSupported: Bool
    let expectTier: ExploitSupportPolicy.Tier?
}

func pad(_ value: String, _ width: Int) -> String {
    return value.count >= width ? value : value + String(repeating: " ", count: width - value.count)
}

let gateCases: [GateCase] = [
    GateCase(version: "17.0", major: 17, minor: 0, patch: 0, expectSupported: true, expectTier: .verified),
    GateCase(version: "17.5", major: 17, minor: 5, patch: 0, expectSupported: true, expectTier: .verified),
    GateCase(version: "17.7.10", major: 17, minor: 7, patch: 10, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.0", major: 18, minor: 0, patch: 0, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.6.2", major: 18, minor: 6, patch: 2, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.7.1", major: 18, minor: 7, patch: 1, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.7.2", major: 18, minor: 7, patch: 2, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.7.8", major: 18, minor: 7, patch: 8, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.7.10", major: 18, minor: 7, patch: 10, expectSupported: true, expectTier: .verified),
    GateCase(version: "18.7.13", major: 18, minor: 7, patch: 13, expectSupported: true, expectTier: .verified),
    GateCase(version: "26.0", major: 26, minor: 0, patch: 0, expectSupported: true, expectTier: .verified),
    GateCase(version: "26.2", major: 26, minor: 2, patch: 0, expectSupported: true, expectTier: .inherited),
    GateCase(version: "26.6.2", major: 26, minor: 6, patch: 2, expectSupported: true, expectTier: .inherited),
    GateCase(version: "26.7.3", major: 26, minor: 7, patch: 3, expectSupported: true, expectTier: .inherited),
    GateCase(version: "26.8", major: 26, minor: 8, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.0", major: 27, minor: 0, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.1", major: 27, minor: 1, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.2.1", major: 27, minor: 2, patch: 1, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.3", major: 27, minor: 3, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.4", major: 27, minor: 4, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "27.9.1", major: 27, minor: 9, patch: 1, expectSupported: true, expectTier: .unverified),
    GateCase(version: "28.0", major: 28, minor: 0, patch: 0, expectSupported: true, expectTier: .unverified),
    GateCase(version: "16.7", major: 16, minor: 7, patch: 0, expectSupported: true, expectTier: .unverified)
]

print("== 版本判定矩阵 (SupportPolicy) ==")
var failures = 0
for item in gateCases {
    let tier = ExploitSupportPolicy.supportTier(major: item.major, minor: item.minor, patch: item.patch)
    let supported = ExploitSupportPolicy.isSupported(
        major: item.major,
        minor: item.minor,
        patch: item.patch,
        build: ""
    )
    let tierText = tier.map { $0.rawValue } ?? "nil"
    let expectTierText = item.expectTier.map { $0.rawValue } ?? "nil"
    let ok = (supported == item.expectSupported) && (tierText == expectTierText)
    if !ok { failures += 1 }
    let line = "  " + pad(item.version, 8)
        + " tier=" + pad(tierText, 10)
        + " supported=" + (supported ? "yes" : "no ")
        + " expect=" + pad(expectTierText, 10) + "/" + (item.expectSupported ? "yes" : "no ")
        + (ok ? " OK" : " MISMATCH")
    print(line)
}

if failures > 0 {
    print("MATRIX-FAIL \(failures)/\(gateCases.count)")
    exit(1)
}
print("MATRIX-OK \(gateCases.count) cases")
