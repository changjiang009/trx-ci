import Foundation

/// 采集路由选择器：按 iOS 版本决定容器采集路径的尝试顺序。
/// 依据：竞品 libWalletExt 的版本分支键（26.1 / 26.5 / 27.0 / 27.2 / 27.3）
/// 与我们实测（26.x 用 MHA+MCM；27.0.x wq 失败；27.2+ wq 可用）。
enum CollectRoute: String {
    case mha = "mha"
    case wq = "wq"
    case mcm = "mcm"
    case layout = "layout"
}

struct CollectRoutePlan {
    let iOS: String
    let order: [CollectRoute]
    let note: String
}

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
                return CollectRoutePlan(iOS: ios, order: [.wq, .mcm], note: "26.0 (26.x all wq-direct)")
            }
            if minor <= 6 {
                return CollectRoutePlan(iOS: ios, order: [.wq, .mcm], note: "26.1-26.6")
            }
            return CollectRoutePlan(iOS: ios, order: [.wq, .mcm, .layout], note: "26.7")
        }
        if major == 27 {
            if minor <= 1 {
                return CollectRoutePlan(iOS: ios, order: [.wq, .mcm, .layout], note: "27.0-27.1 wq fails")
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
