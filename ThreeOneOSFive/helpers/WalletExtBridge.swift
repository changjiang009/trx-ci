import Foundation

/// WALLETEXT_PROBE(2026-12-17): 参考包的钱包采集扩展 libWalletExt.dylib 接入探针。
/// 只 dlopen + dlsym 记录符号（不调用），崩溃保护沿用 kcpipe 的面包屑+自禁。
enum WalletExtBridge {
    private static var ran = false
    private static let stageKey = "walletext.stage"
    private static let disabledKey = "walletext.disabled"

    static func probe() {
        if ran { return }
        ran = true
        let ud = UserDefaults.standard
        if ud.bool(forKey: disabledKey) {
            diagLine("diag: walletext skipped (disabled)")
            return
        }
        let prev = ud.string(forKey: stageKey) ?? ""
        if !prev.isEmpty && prev != "done" {
            diagLine("diag: walletext last-run crashed at stage=\(prev) — disabled")
            ud.set(true, forKey: disabledKey)
            return
        }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        let path = fw + "/libWalletExt.dylib"
        ud.set("dlopen", forKey: stageKey); ud.synchronize()
        let h = dlopen(path, RTLD_LAZY)
        if h == nil {
            diagLine("diag: walletext dlopen=0 path=\(path)")
            ud.set("done", forKey: stageKey)
            return
        }
        diagLine("diag: walletext dlopen=1")
        let syms = ["_WalletExtInit", "_WECollectFile", "_WECopyExternalFile",
                    "_WECopyIntKeyTable", "_wq_bundle_containers_locked",
                    "_wq_bundle_id_for_container", "_wq_copy_contents"]
        for s in syms {
            if let p = dlsym(h, s) {
                diagLine("diag: walletext sym \(s)=1 addr=\(String(UInt(bitPattern: p), radix: 16))")
            } else {
                diagLine("diag: walletext sym \(s)=0")
            }
        }
        ud.set("done", forKey: stageKey)
        diagLine("diag: walletext done")
    }
}
