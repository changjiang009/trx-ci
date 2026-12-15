import Foundation

/// KC_PROBE(2026-12-15): iOS 26+ 钥匙串读取可行性探测（只读、只打日志）。
/// 用 vendor 的 worse_query_grant_path 尝试授权 /private/var/Keychains/keychain-2.db，
/// 授权成功后统计大小/可读字节，写 diag 日志（不复制、不导出）。
enum KeychainProbe {
    static func run() {
        guard ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26 else { return }
        var granted = 0
        for p in ["/private/var/Keychains/keychain-2.db", "/private/var/Keychains/"] {
            let r = sbx_wq_grant(p)
            let ok = r >= 0 ? 1 : 0
            granted += ok
            var size = -1
            if ok == 1 {
                if let attrs = try? FileManager.default.attributesOfItem(atPath: p) {
                    size = (attrs[.size] as? NSNumber)?.intValue ?? 0
                }
            }
            diagLine("diag: kcprobe \(p) grant=\(r) granted=\(ok) size=\(size)")
        }
        diagLine("diag: kcprobe done granted=\(granted)")
    }
}
