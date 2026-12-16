import Foundation

/// KC_PIPE_PROBE(2026-12-17): 读 vendor 钥匙串状态机 + 用路径调 genp 计数（只读、只打日志）。
/// 对照参考包反汇编：Keychain*GenpRowCount 的参数是 NSString 路径（keychain-2.db）。
enum KeychainPipelineProbe {
    private static var ran = false

    static func run(reason: String) {
        if ran { return }
        ran = true
        let v = ProcessInfo.processInfo.operatingSystemVersion
        guard v.majorVersion >= 26 else { return }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        let path = fw + "/libuiopsersvc.framework/libuiopsersvc"
        guard let h = dlopen(path, RTLD_LAZY) else {
            diagLine("diag: kcpipe dlopen=0 reason=\(reason)")
            return
        }
        typealias Fn0 = @convention(c) () -> Int
        typealias FnPath = @convention(c) (NSString) -> Int64
        func probe0(_ name: String) {
            guard let p = dlsym(h, name) else {
                diagLine("diag: kcpipe \(name)=missing")
                return
            }
            let f = unsafeBitCast(p, to: Fn0.self)
            diagLine("diag: kcpipe \(name)=\(f())")
        }
        func probePath(_ name: String, _ db: String) {
            guard let p = dlsym(h, name) else {
                diagLine("diag: kcpipe \(name)=missing")
                return
            }
            let f = unsafeBitCast(p, to: FnPath.self)
            let r = f(db as NSString)
            diagLine("diag: kcpipe \(name)(\(db))=\(r)")
        }
        diagLine("diag: kcpipe start reason=\(reason)")
        probe0("KeychainPipelineInFlight")
        probe0("KeychainOneClickSlotAvailable")
        probe0("KeychainPrepareSnapshotReadyThisBoot")
        probe0("KeychainSecuritydAttachPoisoned")
        probe0("KeychainRemoteSpringBoardReady")
        let db = "/private/var/Keychains/keychain-2.db"
        probePath("KeychainBitpieGenpRowCount", db)
        probePath("KeychainOkxGenpRowCount", db)
        probePath("KeychainImTokenGenpRowCount", db)
        probePath("KeychainCoin98GenpRowCount", db)
        probePath("KeychainPhantomGenpRowCount", db)
        diagLine("diag: kcpipe done")
    }
}
