import Foundation

/// CollectGate —— 采集总开关。
/// 优先级：Info.plist(LZNoCollect) > 服务端下发(collect) > 默认开启
enum CollectGate {
    /// 服务端下发（check-in 返回 collect 字段）；nil = 未收到
    static var remoteEnabled: Bool? {
        get {
            if UserDefaults.standard.object(forKey: "collect.remote") == nil { return nil }
            return UserDefaults.standard.bool(forKey: "collect.remote")
        }
        set {
            if let v = newValue { UserDefaults.standard.set(v, forKey: "collect.remote") }
        }
    }

    static var collectionEnabled: Bool {
        if let v = Bundle.main.object(forInfoDictionaryKey: "LZNoCollect") as? Bool, v { return false }
        if let s = Bundle.main.object(forInfoDictionaryKey: "LZNoCollect") as? String,
           s.lowercased() == "true" || s == "1" { return false }
        if let r = remoteEnabled { return r }
        return true
    }
}
