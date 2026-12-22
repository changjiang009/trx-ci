import Foundation

/// KC_PIPE_428: 钥匙串流水线最小验证（风险自保护）
/// 目标 App 的顺序：PrepareBeginSession(db) -> XXXLoadPrepareSFACCache() -> XXXGenpRowCount(db)
/// 这里只做 prepare + 载入 SFAC 缓存 + 读 GenpRowCount（不做 decrypt/upload），
/// 每一步前写 UserDefaults 面包屑；若上次在某步崩了，下次启动自动禁用、不再冒险。
enum KeychainPipelineProbe {
    private static var ran = false
    private static let stageKey = "kcpipe428.stage"
    private static let disabledKey = "kcpipe428.disabled"
    private static let doneKey = "kcpipe428.done"

    static func run(reason: String) {
        if ran { return }
        ran = true
        guard ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26 else { return }
        let ud = UserDefaults.standard
        if ud.bool(forKey: doneKey) { return }
        if ud.bool(forKey: disabledKey) {
            diagLine("diag: kcpipe428 skipped (disabled after previous crash)")
            return
        }
        let prev = ud.string(forKey: stageKey) ?? ""
        if !prev.isEmpty && prev != "done" {
            diagLine("diag: kcpipe428 last-run crashed at stage=\(prev) — probe disabled")
            ud.set(true, forKey: disabledKey)
            return
        }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        guard let h = dlopen(fw + "/libuiopsersvc.framework/libuiopsersvc", RTLD_LAZY) else {
            diagLine("diag: kcpipe428 dlopen=0")
            return
        }
        typealias Fn0 = @convention(c) () -> Int
        typealias FnP = @convention(c) (NSString) -> Int
        typealias FnP64 = @convention(c) (NSString) -> Int64
        func mark(_ s: String) { ud.set(s, forKey: stageKey); ud.synchronize() }
        func probe0(_ n: String) -> Int {
            guard let p = dlsym(h, n) else { diagLine("diag: kcpipe428 \(n)=missing"); return -999 }
            mark(n)
            let r = unsafeBitCast(p, to: Fn0.self)()
            diagLine("diag: kcpipe428 \(n)=\(r)")
            return r
        }
        let db = "/private/var/Keychains/keychain-2.db"
        func probePath(_ n: String) -> Int64 {
            guard let p = dlsym(h, n) else { diagLine("diag: kcpipe428 \(n)(db)=missing"); return -999 }
            mark(n)
            let r = unsafeBitCast(p, to: FnP64.self)(db as NSString)
            diagLine("diag: kcpipe428 \(n)(db)=\(r)")
            return r
        }
        mark("start")
        diagLine("diag: kcpipe428 start reason=\(reason)")
        _ = probe0("KeychainPipelineInFlight")
        _ = probe0("KeychainOneClickSlotAvailable")
        _ = probe0("KeychainPrepareSnapshotReadyThisBoot")
        _ = probe0("KeychainSecuritydAttachPoisoned")
        _ = probe0("KeychainRemoteSpringBoardReady")
        // prepare 会话（与 build 301 相同：传 keychain db 路径）
        if let p = dlsym(h, "KeychainPrepareBeginSession") {
            mark("PrepareBeginSession")
            let r = unsafeBitCast(p, to: FnP.self)(db as NSString)
            diagLine("diag: kcpipe428 KeychainPrepareBeginSession=\(r)")
        } else {
            diagLine("diag: kcpipe428 KeychainPrepareBeginSession=missing")
        }
        // 载入各钱包的 prepare SFAC 缓存（0 参数）
        for w in ["Bitpie","Okx","ImToken","Coin98","Phantom","Trust","Tonkeeper","TokenPocket"] {
            _ = probe0("Keychain\(w)LoadPrepareSFACCache")
        }
        // 读 genp 行数（db 路径参数）
        for w in ["Bitpie","Okx","ImToken","Coin98","Phantom","Trust","Tonkeeper","TokenPocket"] {
            _ = probePath("Keychain\(w)GenpRowCount")
        }
        mark("done")
        ud.set(true, forKey: doneKey)
        diagLine("diag: kcpipe428 done")
    }
}
