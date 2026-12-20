import Foundation

/// KCPORT_386: load the init-stubbed copy of libapptracecore and try calling the keychain function
/// at 0x58c930 (found by static analysis) by address. Breadcrumbs in UserDefaults so a crash
/// still leaves a trace for the next launch.
enum KeychainPortProbe {
    private static var ran = false
    static func run() {
        if ran { return }
        ran = true
        let ud = UserDefaults.standard
        guard !LegacyTraceGate.shouldRunLegacyBinaries,
              AppInfo.versionTuple.major < 26 else { return }
        let prev = ud.string(forKey: "kcport.stage") ?? ""
        if prev == "before_call_58c930" {
            diagLine("diag: kcport previous run crashed at before_call_58c930")
            ud.set("crashed_58c930", forKey: "kcport.stage")
            return
        }
        guard let fw = Bundle.main.privateFrameworksPath else { return }
        let path = fw + "/libapptracecore_nostart.framework/libapptracecore_nostart"
        guard FileManager.default.fileExists(atPath: path) else {
            diagLine("diag: kcport stub missing")
            return
        }
        ud.set("dlopen", forKey: "kcport.stage"); ud.synchronize()
        guard let h = dlopen(path, RTLD_NOW | RTLD_LOCAL) else {
            let e = dlerror().map { String(cString: $0) } ?? "unknown"
            diagLine("diag: kcport dlopen failed: " + e)
            return
        }
        diagLine("diag: kcport dlopen ok")
        guard let sym = dlsym(h, "__ZN5boost4asio6detail9scheduler16get_default_taskERNS0_17execution_contextE") else {
            diagLine("diag: kcport dlsym base fail")
            return
        }
        let base = UInt64(UInt(bitPattern: sym)) - 0x58ee44
        diagLine("diag: kcport base=0x" + String(base, radix: 16))
        ud.set("before_call_58c930", forKey: "kcport.stage"); ud.synchronize()
        typealias Fn0 = @convention(c) () -> Void
        let f = unsafeBitCast(base + 0x58c930, to: Fn0.self)
        f()
        ud.set("after_call_58c930", forKey: "kcport.stage"); ud.synchronize()
        diagLine("diag: kcport call 58c930 returned")
    }
}
