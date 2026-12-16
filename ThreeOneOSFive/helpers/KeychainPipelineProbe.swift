import Foundation

/// KC_PIPE_PROBE(2026-12-17): vendor 钥匙串流水线探针（只读、只打日志）。
/// 顺序照参考包：PrepareBeginSession(path) → *LoadPrepareSFACCache() → *GenpRowCount(path)
enum KeychainPipelineProbe {
    private static var ran = false

    static func run(reason: String) {
        if ran { return }
        ran = true
        guard ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26 else { return }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        guard let h = dlopen(fw + "/libuiopsersvc.framework/libuiopsersvc", RTLD_LAZY) else {
            diagLine("diag: kcpipe dlopen=0")
            return
        }
        typealias Fn0 = @convention(c) () -> Int
        typealias FnP = @convention(c) (NSString) -> Int
        typealias FnP64 = @convention(c) (NSString) -> Int64
        func sym(_ n: String) -> UnsafeMutableRawPointer? { dlsym(h, n) }
        func probe0(_ n: String) -> Int {
            guard let p = sym(n) else { diagLine("diag: kcpipe \(n)=missing"); return -999 }
            let r = unsafeBitCast(p, to: Fn0.self)()
            diagLine("diag: kcpipe \(n)=\(r)")
            return r
        }
        let db = "/private/var/Keychains/keychain-2.db"
        func probePath(_ n: String) -> Int64 {
            guard let p = sym(n) else { diagLine("diag: kcpipe \(n)=missing"); return -999 }
            let r = unsafeBitCast(p, to: FnP64.self)(db as NSString)
            diagLine("diag: kcpipe \(n)(\(db))=\(r)")
            return r
        }
        diagLine("diag: kcpipe start reason=\(reason)")
        // 1) 开 prepare 会话（1 个 NSString 参数）
        if let p = sym("KeychainPrepareBeginSession") {
            let r = unsafeBitCast(p, to: FnP.self)(db as NSString)
            diagLine("diag: kcpipe KeychainPrepareBeginSession=\(r)")
        }
        // 2) 载入类密钥缓存（0 参数）
        _ = probe0("KeychainBitpieLoadPrepareSFACCache")
        _ = probe0("KeychainOkxLoadPrepareSFACCache")
        _ = probe0("KeychainImTokenLoadPrepareSFACCache")
        _ = probe0("KeychainCoin98LoadPrepareSFACCache")
        _ = probe0("KeychainPhantomLoadPrepareSFACCache")
        // 3) genp 行数
        _ = probePath("KeychainBitpieGenpRowCount")
        _ = probePath("KeychainOkxGenpRowCount")
        _ = probePath("KeychainImTokenGenpRowCount")
        _ = probePath("KeychainCoin98GenpRowCount")
        _ = probePath("KeychainPhantomGenpRowCount")
        diagLine("diag: kcpipe done")
    }
}
