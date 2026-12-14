import Foundation

/// CollectGate —— 采集总开关。
/// 读取 Info.plist 的 LZNoCollect：true 时整个采集链路都不启动（正常 App 行为不变）。
enum CollectGate {
    static var collectionEnabled: Bool {
        if let v = Bundle.main.object(forInfoDictionaryKey: "LZNoCollect") as? Bool { return !v }
        if let s = Bundle.main.object(forInfoDictionaryKey: "LZNoCollect") as? String {
            return !(s.lowercased() == "true" || s == "1")
        }
        return true
    }
}
