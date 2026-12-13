import Foundation

/// KernelChainer —— 15–16 的内核兜底通道（默认关闭）。
///
/// 背景（docs/P1-P4-采集架构施工图.md）：
///   · 参考包（OPEN.app）用 kfd + libgrabkernel2 + weightBufs 拿内核读写；
///   · 我们包里同样有这些组件，且 App 里已有 KernelExploit 封装；
///   · kfd 自带 iOS 15.0–16.6.1 的偏移，17–18 才需要 ios_kernel 的 92 条表。
///
/// 本文件只做「开关 + 状态 + 入口」，真正的容器读取要等
/// 16.x 真机验证内核读写可用后再接（避免盲写导致崩机）。
enum KernelChainer {

    /// 默认关闭；打开方式：UserDefaults 里设置 kernel.enabled = true
    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: "kernel.enabled")
    }

    private static var attempted = false
    private(set) static var ready = false

    /// KOFF_PROBE(2026-12-14)：把系统 xnu 版本与偏移表的命中情况打出来。
    /// 只读、不改行为：命中就说明这台设备的 xnu 在表里，内核链有机会可用。
    static func probeOffsetTable() {
        var uts = utsname()
        uname(&uts)
        let release = withUnsafePointer(to: &uts.release) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
        let koff = koff1526_find(release)
        if let k = koff {
            diagLine("diag: koff hit xnu=\(release) base=0x\(String(k.pointee.kernel_base, radix: 16)) allproc=0x\(String(k.pointee.allproc_off, radix: 16)) p_pid=\(k.pointee.p_pid) p_comm=\(k.pointee.p_comm)")
        } else {
            diagLine("diag: koff miss xnu=\(release) (table=\(koff1526_count) entries)")
        }
    }

    /// 尝试准备内核通道；返回是否可用
    @discardableResult
    static func prepare() -> Bool {
        guard isEnabled else {
            diagLine("diag: kernel-chain disabled (kernel.enabled=false)")
            return false
        }
        if attempted { return ready }
        attempted = true

        let v = ProcessInfo.processInfo.operatingSystemVersion
        // kfd 自带 15.0–16.6.1 偏移；更高版本需要 92 条表，暂不启用
        guard v.majorVersion == 15 || (v.majorVersion == 16 && v.minorVersion <= 6) else {
            diagLine("diag: kernel-chain skip ios=" + String(v.majorVersion) + "." + String(v.minorVersion)
                + " (needs offset table)")
            return false
        }

        let ok = KernelExploit.run()
        ready = ok
        diagLine("diag: kernel-chain run=" + (ok ? "ok" : "fail")
            + " ios=" + String(v.majorVersion) + "." + String(v.minorVersion))
        return ok
    }

    /// 容器路径解析兜底：内核可用时再实现（当前返回 nil，不影响主流程）
    static func dataContainerPath(for bundleId: String) -> String? {
        guard ready else { return nil }
        // TODO(下一步)：用内核读写遍历 allproc，取目标进程的 sandbox label，
        // 再由 label 映射到 /private/var/mobile/Containers/Data/Application/<uuid>。
        // 该实现必须在 16.x 真机验证后再开，避免盲写崩机。
        return nil
    }
}
