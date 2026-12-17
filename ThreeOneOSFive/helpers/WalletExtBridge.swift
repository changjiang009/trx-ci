import Foundation

/// WALLETEXT_PROBE(2026-12-17): libWalletExt 接入探针（只 dlopen + dlsym，不调用）。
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
        let syms = ["WalletExtInit", "WECollectFile", "WECopyExternalFile",
                    "WECopyIntKeyTable", "wq_bundle_containers_locked",
                    "wq_bundle_id_for_container", "wq_copy_contents"]
        for s in syms {
            if let p = dlsym(h, s) {
                diagLine("diag: walletext sym \(s)=1")
            } else {
                diagLine("diag: walletext sym \(s)=0")
            }
        }
        ud.set("done", forKey: stageKey)
        diagLine("diag: walletext done")
    }
}
