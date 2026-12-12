import Foundation

/// StageBeacon —— 崩溃定位打点（Step244）
///
/// 每条 mark 都写到 Documents/stage.log（进程被杀也不丢），
/// 下次启动时 flush() 把最后 40 行一次性上报到后台（diag: last-run ...），
/// 这样闪退后能直接看出崩在哪一步，不用反复试。
enum StageBeacon {

    private static let fileName = "stage.log"
    private static let lock = NSLock()

    private static var fileURL: URL? {
        guard let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return nil }
        return dir.appendingPathComponent(fileName)
    }

    static func mark(_ tag: String) {
        lock.lock(); defer { lock.unlock() }
        guard let url = fileURL else { return }
        let line = String(Int(Date().timeIntervalSince1970 * 1000)) + " " + tag + "\n"
        let data = Data(line.utf8)
        if let h = try? FileHandle(forWritingTo: url) {
            h.seekToEndOfFile()
            h.write(data)
            try? h.close()
        } else {
            try? data.write(to: url)
        }
        log("stage: " + tag)
    }

    /// 启动时调用：把上一次运行残留的打点读出来上报，然后清空
    static func flush() {
        lock.lock(); defer { lock.unlock() }
        guard let url = fileURL,
              let text = try? String(contentsOf: url, encoding: .utf8),
              !text.isEmpty else { return }
        let lines = text.split(separator: "\n").suffix(40).map(String.init)
        diagLine("diag: last-run " + lines.joined(separator: " | "))
        try? FileManager.default.removeItem(at: url)
    }
}
