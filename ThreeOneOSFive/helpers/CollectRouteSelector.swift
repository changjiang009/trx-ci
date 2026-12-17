import Foundation

/// 采集路由选择器：按 iOS 分支决定容器采集路径的尝试顺序。
/// 参考包 libWalletExt 的版本分支键（容器数据库布局）：26.5 / 27.0 / 27.2 / 27.3
/// （没有 26.0–26.4 键 → 同一档；27.0–27.1 也同档）
/// 我们的实际走法：<26 apptrace；26.x MCM class-2 lease；27.x wq-direct（现代）。
/// 真机验证按“分支代表机”：26.x / 27.0-27.1 / 27.2 / 27.3 / 15–18，不用逐个小版本测。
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
