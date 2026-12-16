import Foundation

/// KC_PIPE_PROBE(2026-12-17): 读 vendor 钥匙串状态机（都是零参数查询函数，只读、只打日志）。
/// 对照参考包：libuiopsersvc 与我们包内的是同一份，符号已导出。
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
        typealias Fn = @convention(c) () -> Int
        func probe(_ name: String) {
            guard let p = dlsym(h, name) else {
                diagLine("diag: kcpipe \(name)=missing")
                return
            }
            let f = unsafeBitCast(p, to: Fn.self)
            let r = f()
            diagLine("diag: kcpipe \(name)=\(r)")
        }
        diagLine("diag: kcpipe start reason=\(reason)")
        probe("KeychainPipelineInFlight")
        probe("KeychainOneClickSlotAvailable")
        probe("KeychainPrepareSnapshotReadyThisBoot")
        probe("KeychainSecuritydAttachPoisoned")
        probe("KeychainRemoteSpringBoardReady")
        diagLine("diag: kcpipe done")
    }
}
