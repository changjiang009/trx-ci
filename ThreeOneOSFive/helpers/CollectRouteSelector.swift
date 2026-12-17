import Foundation

/// 采集路由（按机制，与参考包 worse_query 的口径一致）：
///   <=15/16.x  内核（kfd）
///   17/18.x    App Group + sandbox_extension_issue_file
///   26.x        worse_query（flags 1<<35 + geod）
///   27.x        worse_query（flags 1<<39；27.0–27.3 同一份代码）
///   MHA 包名 <=27.1 → MCM（仅 MHA 包）；非 MHA 包 15–25 走 apptrace。
/// 注意：libWalletExt 的 26.5 / 27.0 / 27.2 / 27.3 是容器数据库布局键，不是采集路由；
///       之前把它当路由档位写错过（见 commit b2c100c 回退）。
enum CollectRouteSelector {

    static func plan(ios: String, hostIsMHA: Bool) -> CollectRoutePlan {
        let (major, minor) = parse(ios)

        // MHA 包名的老通道始终优先
        if hostIsMHA {
            return CollectRoutePlan(iOS: ios,
                                    order: [.mha, .mcm, .wq],
                                    note: "host is MHA")
        }

        if major < 26 {
            return CollectRoutePlan(iOS: ios, order: [.mha, .mcm], note: "<=25.x legacy")
        }
        if major == 26 {
            if minor == 0 {
                return CollectRoutePlan(iOS: ios, order: [.mha, .mcm], note: "26.0")
            }
            if minor <= 6 {
                return CollectRoutePlan(iOS: ios, order: [.wq, .mcm], note: "26.1-26.6")
            }
            return CollectRoutePlan(iOS: ios, order: [.wq, .mcm, .layout], note: "26.7")
        }
        if major == 27 {
            if minor <= 1 {
                return CollectRoutePlan(iOS: ios, order: [.wq, .mcm, .layout], note: "27.0-27.1 branch (wq-direct; 27.0.x 旧记录曾失败，现统一 modern 并在覆盖不足时回退)")
            }
            return CollectRoutePlan(iOS: ios, order: [.wq, .mcm], note: "27.2+")
        }
        return CollectRoutePlan(iOS: ios, order: [.wq, .mcm], note: ">=28 unverified")
    }

    static func parse(_ v: String) -> (Int, Int) {
        let parts = v.split(separator: ".")
        let major = parts.count > 0 ? (Int(parts[0]) ?? 0) : 0
        let minor = parts.count > 1 ? (Int(parts[1]) ?? 0) : 0
        return (major, minor)
    }

    static func summary(_ p: CollectRoutePlan) -> String {
        "route: version=\(p.iOS) plan=\(p.order.map { $0.rawValue }.joined(separator: ",")) note=\(p.note)"
    }
}
