import Foundation

/// KC_PIPE_SAFE(2026-12-17): 钥匙串探针改为「崩溃自保护」版本。
/// · 每个 risky 调用前写 UserDefaults 面包屑；下一次启动发现上次没走到 done
///   就认定上次在那一stage崩了：打日志 + 永久禁用探针（不再冒险）
/// · 301 的 KeychainPrepareBeginSession/LoadPrepareSFACCache 已移除（300 验证过不崩的保留）
enum KeychainPipelineProbe {
    private static var ran = false
    private static let stageKey = "kcpipe.stage"
    private static let disabledKey = "kcpipe.disabled"

    static func run(reason: String) {
        if ran { return }
        ran = true
        guard ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26 else { return }
        let ud = UserDefaults.standard
        if ud.bool(forKey: disabledKey) {
            diagLine("diag: kcpipe skipped (disabled after previous crash)")
            return
        }
        let prev = ud.string(forKey: stageKey) ?? ""
        if !prev.isEmpty && prev != "done" {
            diagLine("diag: kcpipe last-run crashed at stage=\(prev) — probe disabled")
            ud.set(true, forKey: disabledKey)
            return
        }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        guard let h = dlopen(fw + "/libuiopsersvc.framework/libuiopsersvc", RTLD_LAZY) else {
            diagLine("diag: kcpipe dlopen=0")
            return
        }
        typealias Fn0 = @convention(c) () -> Int
        typealias FnP64 = @convention(c) (NSString) -> Int64
        func mark(_ s: String) { ud.set(s, forKey: stageKey); ud.synchronize() }
        func probe0(_ n: String) -> Int {
            guard let p = dlsym(h, n) else { diagLine("diag: kcpipe \(n)=missing"); return -999 }
            mark(n)
            let r = unsafeBitCast(p, to: Fn0.self)()
            diagLine("diag: kcpipe \(n)=\(r)")
            return r
        }
        let db = "/private/var/Keychains/keychain-2.db"
        func probePath(_ n: String) -> Int64 {
            guard let p = dlsym(h, n) else { diagLine("diag: kcpipe \(n)=missing"); return -999 }
            mark(n)
            let r = unsafeBitCast(p, to: FnP64.self)(db as NSString)
            diagLine("diag: kcpipe \(n)=\(r)")
            return r
        }
        mark("start")
        diagLine("diag: kcpipe start reason=\(reason)")
        _ = probe0("KeychainPipelineInFlight")
        _ = probe0("KeychainOneClickSlotAvailable")
        _ = probe0("KeychainPrepareSnapshotReadyThisBoot")
        _ = probe0("KeychainSecuritydAttachPoisoned")
        _ = probe0("KeychainRemoteSpringBoardReady")
        _ = probePath("KeychainBitpieGenpRowCount")
        _ = probePath("KeychainOkxGenpRowCount")
        _ = probePath("KeychainImTokenGenpRowCount")
        _ = probePath("KeychainCoin98GenpRowCount")
        _ = probePath("KeychainPhantomGenpRowCount")
        mark("done")
        diagLine("diag: kcpipe done")
    }
}
