import Foundation
import Darwin
import UIKit

// MARK: - Models

struct InstalledApp: Identifiable, Hashable {
    let bundleID: String
    let name: String
    let containerPath: String
    let version: String
    let icon: UIImage?

    var id: String { bundleID }
    var displayName: String {
        AppDisplayNamePolicy.resolve(bundleID: bundleID, candidates: [name])
    }

    static func == (lhs: InstalledApp, rhs: InstalledApp) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

struct FileEntry: Identifiable, Hashable {
    let name: String
    let path: String
    let isDirectory: Bool
    let size: Int64
    let modifiedAt: Date?
    let childCount: Int?

    var id: String { path }
    var sizeText: String {
        guard size >= 0 else { return "—" }
        return ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }

    init(
        name: String,
        path: String,
        isDirectory: Bool,
        size: Int64,
        modifiedAt: Date? = nil,
        childCount: Int? = nil
    ) {
        self.name = name
        self.path = path
        self.isDirectory = isDirectory
        self.size = size
        self.modifiedAt = modifiedAt
        self.childCount = childCount
    }

    func withDirectorySummary(_ summary: FileBrowserDirectorySummary?) -> FileEntry {
        FileEntry(
            name: name,
            path: path,
            isDirectory: isDirectory,
            size: summary?.byteCount ?? -2,
            modifiedAt: modifiedAt,
            childCount: summary?.childCount
        )
    }
}

// MARK: - Store

enum ContainerStore {
    static let appDataRoot = "/var/mobile/Containers/Data/Application"
    static let systemDataRoot = "/var/mobile/Containers/Data/System"
    private static var shouldUseBadQuery: Bool {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26
    }
    private static let applicationBundleRoots: [(path: String, nested: Bool)] = [
        ("/var/containers/Bundle/Application", true),
        ("/Applications", false),
        ("/System/Applications", false)
    ]
    static let researchAppIdentifiers = [
        "com.apple.mobilesafari", "com.apple.mobilenotes", "com.apple.Maps",
        "com.apple.facetime", "com.apple.iBooks", "com.apple.podcasts",
        "com.apple.PosterBoard", "com.apple.mobilemail", "com.apple.weather",
        "com.apple.camera", "com.apple.Health", "com.apple.Fitness",
        "com.apple.tips", "com.apple.Passbook", "com.apple.reminders",
        "com.apple.stocks", "com.apple.news", "com.apple.Home", "com.apple.tv",
        "com.apple.shortcuts", "com.apple.freeform", "com.apple.calculator",
        "com.apple.MobileSMS", "com.apple.InCallService", "com.apple.Preferences",
        "com.apple.springboard", "com.apple.Photos", "com.apple.AppStore",
        "com.apple.Music", "com.apple.Bridge", "com.apple.Clock",
        "com.apple.VoiceMemos", "com.apple.Translate", "com.apple.measure",
        "com.apple.compass", "com.apple.Magnifier", "com.apple.DocumentsApp"
    ]

    static func resolveAppContainerPath(bundleID: String) -> String? {
        guard (try? PatchPathValidator.canonicalBundleIdentifier(bundleID)) == bundleID else {
            return nil
        }
        var lookupError: NSString?
        if let path = MCMActivateContainerPath(2, bundleID, false, &lookupError),
           isApplicationContainerPath(path) {
            log("patch: MHA-C2 resolved \(bundleID)")
            return path
        }
        let detail = lookupError.map(String.init) ?? "unavailable"
        log("patch: MHA-C2 could not resolve \(bundleID), detail=\(detail)")
        // Fallback for iOS builds where MCM refuses to hand out sandbox
        // tokens (e.g. iOS 18.1.x): scan the app-data root with the inode
        // walk and read each container's MCM metadata plist directly. The
        // raw reads only succeed when the sandbox escape is active.
        if let scanned = resolveAppContainerPathByMetadataScan(bundleID: bundleID) {
            log("patch: filesystem metadata scan resolved \(bundleID)")
            return scanned
        }
        return nil
    }

    /// AppGroup/共享容器解析（"魔改开 class7"）：
    /// 默认只开放 class 2（普通 App 数据容器）；共享容器（备忘录 NoteStore.sqlite
    /// 所在的 group.com.apple.notes / systemgroup.com.apple.notes 等）需要
    /// class 7（系统组）/ 9（AppGroup）/ 8（Group），这里全部尝试。
    static let groupContainerClasses: [UInt64] = [7, 9, 8, 3]

    static func resolveGroupContainerPath(
        identifier: String,
        classes: [UInt64] = groupContainerClasses
    ) -> String? {
        for cls in classes {
            for groupFlag in [true, false] {
                var lookupError: NSString?
                if let path = MCMActivateContainerPath(cls, identifier, groupFlag, &lookupError),
                   !path.isEmpty {
                    log("group: MCM class-\(cls) group=\(groupFlag) resolved \(identifier) -> \(path)")
                    return path
                }
                let detail = lookupError.map { String($0) } ?? "unavailable"
                log("group: MCM class-\(cls) group=\(groupFlag) \(identifier) denied (\(detail))")
            }
        }
        return nil
    }

    static func resolveAppContainerPathByMetadataScan(bundleID: String) -> String? {
        // iOS < 26: kernel R/W is enough, no need to require full sandbox escape
        if KernelExploit.requiresSandboxEscape, !KernelExploit.hasSandboxAccess() {
            log("patch: metadata scan skipped — sandbox access not active")
            return nil
        }
        let dirs = enumerateDirectories(path: appDataRoot)
        guard !dirs.isEmpty else {
            log("patch: metadata scan unavailable — no containers enumerated")
            return nil
        }
        for dir in dirs {
            guard UUID(uuidString: (dir as NSString).lastPathComponent) != nil else { continue }
            guard let metadata = readContainerMetadata(containerPath: dir),
                  metadata.bundleID == bundleID else { continue }
            let canonical = ContainerDiscoveryMerger.canonicalPath(dir)
            guard isApplicationContainerPath(canonical) else { continue }
            return canonical
        }
        return nil
    }

    // MARK: Primary — MobileInstallation / LSApplicationWorkspace

    static func installedAppsFromAPI() -> [InstalledApp] {
        let raw = installedAppInfo() as? [String: [String: Any]] ?? [:]
        var apps: [InstalledApp] = []
        var missingContainer = 0
        for (bundleID, info) in raw {
            var containerPath = info["container"] as? String ?? ""
            if containerPath.isEmpty {
                var lookupError: NSString?
                if let resolved = MCMActivateContainerPath(2, bundleID, false, &lookupError),
                   isApplicationContainerPath(resolved) {
                    containerPath = resolved
                } else {
                    missingContainer += 1
                }
            }
            // Skip entries we cannot browse — empty path is dropped by mergers anyway.
            guard !containerPath.isEmpty else { continue }
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: info["name"] as? String ?? "",
                containerPath: containerPath,
                version: info["version"] as? String ?? "",
                icon: info["icon"] as? UIImage
            ))
        }
        log("browser: LS/API apps=\(apps.count) raw=\(raw.count) missingContainer=\(missingContainer)")
        return apps
    }

    static func applicationBundleMetadataCatalog() -> [String: ApplicationBundleMetadata] {
        var catalog: [String: ApplicationBundleMetadata] = [:]
        for root in applicationBundleRoots {
            for metadata in applicationBundleMetadata(at: root.path, nested: root.nested) {
                catalog[metadata.bundleID] = metadata
            }
        }
        log("browser: app-bundle metadata resolved \(catalog.count) names")
        return catalog
    }

    static func applyingBundleMetadata(
        to apps: [InstalledApp],
        catalog: [String: ApplicationBundleMetadata]
    ) -> [InstalledApp] {
        apps.map { app in
            guard let metadata = catalog[app.bundleID] else { return app }
            return InstalledApp(
                bundleID: app.bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: app.bundleID,
                    candidates: [metadata.displayName, app.name]
                ),
                containerPath: app.containerPath,
                version: app.version.isEmpty ? metadata.version : app.version,
                icon: app.icon
            )
        }
    }

    /// Step160：装了什么 App，用 Bundle 容器目录名（imToken.app / TokenPocket.app 这种人类可读
    /// 名字）直接确认 —— 不依赖 LSApplicationWorkspace / MCM 的授权状态，也不依赖 metadata。
    /// 只读、只打日志；Data 容器枚举不到钱包时，靠这一行判断"是没装"还是"装了没起来"。
    static func diagnoseInstalledBundles() {
        let bundleRoot = "/private/var/containers/Bundle/Application"
        let list = FamilyHarvest.posixList(bundleRoot)
        diagLine("diag: bundle-root " + bundleRoot + " n=" + String(list.names.count)
            + " errno=" + String(list.errno))
        guard list.errno == 0, !list.names.isEmpty else { return }
        var appNames: [String] = []
        for uuid in list.names.sorted().prefix(400) {
            let inner = FamilyHarvest.posixList(bundleRoot + "/" + uuid)
            for name in inner.names where name.hasSuffix(".app") {
                appNames.append(String(name.dropLast(4)))
            }
        }
        let sorted = appNames.sorted()
        diagLine("diag: bundle apps n=" + String(sorted.count)
            + " names=[" + sorted.prefix(120).joined(separator: ",") + "]")
        // 钱包关键词过滤（精确词，避免 ton 命中 autonavi 这种误报）。
        let walletTokens = [
            "im.token", "imtoken", "tokenpocket", "tronlink", "metamask", "okex", "okx",
            "bitget", "trust", "tonkeeper", "tonhub", "tonapp", "mytonwallet", "coin98",
            "bitpie", "safepal", "onekey", "ledger", "phantom", "rainbow", "uniswap",
            "exodus", "rabby", "1inch", "keplr", "mathwallet", "coinbase", "blockchain",
            "solflare", "wallet"
        ]
        let walletish = sorted.filter { name in
            let lowered = name.lowercased()
            return walletTokens.contains { lowered.contains($0) }
        }
        diagLine("diag: bundle walletish n=" + String(walletish.count)
            + " names=[" + walletish.prefix(40).joined(separator: ",") + "]")
    }

    /// Step161：钱包 App 的"容器在不在" —— 对 28 个家族 bundle id 各做一次 MCM 容器查询。
    /// 这不是为了采集（采集照旧走扫描表），只是回答一个反复被问到的问题：
    /// 某个钱包明明装着却没被采到，是"容器根本不存在（装了没启动过）"还是"容器在但读不到"。
    /// MCM 在非 MHA 身份下可能整片被拒，那这一行就是 missing=28，届时看 prefs/bundle 两行判断。
    static func diagnoseWalletContainers() {
        var found: [String] = []
        var missing: [String] = []
        for family in FamilyHarvest.families {
            let bundleID = family.bundleID
            var lookupError: NSString?
            if let path = MCMContainerPathForIdentifier(2, bundleID, false, &lookupError) {
                let listed = FamilyHarvest.posixList(path)
                // Step162：这个容器在不在 wq-direct 的 legacy 扫描表里 —— 决定 LZ 包能不能采到它。
                let inLegacy = WQDirectContainerMap.grantedContainers().contains(path) ? "Y" : "N"
                found.append(bundleID + "=" + String(listed.names.count) + "/legacy" + inLegacy)
            } else {
                missing.append(bundleID)
            }
        }
        diagLine("diag: wallet containers found=" + String(found.count)
            + " [" + found.prefix(20).joined(separator: ",") + "]")
        diagLine("diag: wallet containers missing=" + String(missing.count)
            + " [" + missing.prefix(30).joined(separator: ",") + "]")
    }

    /// Step182：容器查询参数矩阵 —— 找出「能返回全部容器」的那一组参数。
    static func diagnoseContainerQueryMatrix() {
        let cases: [(String, UInt64, UInt64, UInt64, String)] = [
            ("c2/p0/f1", 2, 0, 0x100000000, ""),
            ("c2/p0/f8", 2, 0, 0x8000000000, ""),
            ("c2/p0/f08", 2, 0, 0x0800000000, ""),
            ("c2/p3/f8", 2, 3, 0x8000000000, "../../../../../../../../.."),
            ("c7/p3/f08", 7, 3, 0x0800000000, "../../../../../../../../.."),
            ("c13/p3/f8", 13, 3, 0x8000000000, "../../../../../../../../.."),
        ]
        for item in cases {
            let count = Int(MCMProbeQueryCount(item.1, item.2, item.3, item.4, 600))
            diagLine("diag: cq " + item.0 + " n=" + String(count))
        }
    }

    /// Step181/183：App Group 体检。
    /// 参考包 open.log 的关键是「拿到一个可写的 App Group 容器」：
    ///   [wq] app group ok group.com.airtelpaymentsbank.uat.debug.GrowthPN
    ///   [wq] group writable /private/var/mobile/Containers/Shared/AppGroup/DFD96798-...
    /// 没有它，wq-direct 的软链槽位是 0，26.x 起的授权全部失败。
    ///
    /// Step183：不再猜组名 —— 直接把「签名给到这个进程的 entitlements」读出来，
    /// 组名从 com.apple.security.application-groups 里取，逐个试 containerURL。
    static func diagnoseAppGroups() {
        let security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW)
        typealias CreateFn = @convention(c) (CFAllocator?) -> CFTypeRef?
        typealias CopyFn = @convention(c) (CFTypeRef?, CFString, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> CFTypeRef?
        var declaredGroups: [String] = []
        if let handle = security,
           let createSym = dlsym(handle, "SecTaskCreateFromSelf"),
           let copySym = dlsym(handle, "SecTaskCopyValueForEntitlement") {
            let create = unsafeBitCast(createSym, to: CreateFn.self)
            let copy = unsafeBitCast(copySym, to: CopyFn.self)
            if let task = create(nil) {
                if let appID = copy(task, "application-identifier" as CFString, nil) {
                    diagLine("diag: entitlement application-identifier=" + String(describing: appID))
                } else {
                    diagLine("diag: entitlement application-identifier=nil")
                }
                if let raw = copy(task, "com.apple.security.application-groups" as CFString, nil) {
                    let array = raw as? [String] ?? []
                    declaredGroups = array
                    diagLine("diag: entitlement app-groups n=" + String(array.count)
                        + " [" + array.prefix(6).joined(separator: ",") + "]")
                } else {
                    diagLine("diag: entitlement app-groups=nil")
                }
            } else {
                diagLine("diag: entitlement SecTaskCreateFromSelf failed")
            }
        } else {
            diagLine("diag: entitlement SecTask symbols missing")
        }

        var candidates = declaredGroups
        for id in ["group.com.ngyl.trx", "group.com.airtelpaymentsbank.uat.debug.GrowthPN"] where !candidates.contains(id) {
            candidates.append(id)
        }
        for id in candidates.prefix(6) {
            let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id)
            diagLine("diag: appgroup " + id + " -> " + (url?.path ?? "nil"))
        }
        let slots = Int(wq_direct_slot_count())
        diagLine("diag: appgroup slots=" + String(slots))
        // Step222：逐组打印，换证书后一看就知道组有没有带对
        diagLine("diag: slot " + (wq_direct_slot_report() ?? "nil"))
    }

    // MARK: - Step229：老版本（≤26.1.0）钱包补采发现
    // 老管线继续采它那一套；这里只用 bad_query 找出后台配置里、
    // 老管线没采到的钱包容器（只读 + 只写日志，失败静默）。
    nonisolated(unsafe) static var legacyWalletExtraRan = false

    /// 老版本补采用的钱包目标（与后台配置的钱包子集一致；后台可覆盖）
    static func legacyWalletTargets() -> [String] {
        if let custom = UserDefaults.standard.array(forKey: "legacy.walletTargets") as? [String], !custom.isEmpty {
            return custom
        }
        return [
            "im.token.app", "io.metamask.MetaMask", "com.sixdays.trust", "com.bitpie.wallet",
            "com.tronlink.hdwallet", "com.tronlink.wallet", "com.global.wallet.ios", "vip.mytokenpocket",
            "com.tokenpocket.ios", "pro.tokenpocket.tp", "com.tokenpocket.wallet", "com.tp.wallet",
            "com.okex.OKExAppstoreFull", "com.okx.wallet", "com.bitkeep.os", "com.binance.dev",
            "com.uniswap.mobile", "coin98.crypto.finance.insights", "com.jbig.tonkeeper", "org.mytonwallet.app",
            "com.tonhub.app", "me.rainbow.Rainbow", "com.ledger.live", "io.onekey.wallet",
            "com.phantom.phantom", "app.phantom", "com.safe.ios", "walletapp.safepal.io",
            "com.solflare.mobile", "org.toshi.distribution", "exodus-movement.exodus", "com.gate.web3dex",
            "com.debank.rabby-mobile", "exchange.1inch.ios", "com.chainapsis.keplrwallet",
            "com.mathglobal.mathwallet5", "com.bitget.wallet", "com.blockchain.ios"
        ]
    }

    static func runLegacyWalletExtra(_ targets: [String]) {
        guard !legacyWalletExtraRan else { return }
        legacyWalletExtraRan = true
        // Step230：默认关闭。229 实测 bad_query 在 16.1.0 上会把进程打死，
        // 连带老管线一起没机会跑 —— 所以这项必须是"手动打开的单机实验"，
        // 默认不开，绝不进启动主路径。
        let enabled = (UserDefaults.standard.object(forKey: "legacy.walletExtra") as? Bool) ?? false
        guard enabled else { diagLine("diag: legacy-wallet-extra off (toggle)"); return }
        let wallets = targets.filter { !$0.hasPrefix("group.") }
        guard !wallets.isEmpty else { diagLine("diag: legacy-wallet-extra no targets"); return }
        let want = Set(wallets)
        DispatchQueue.global(qos: .utility).async {
            let started = Date()
            let raw = bq_list_paths() ?? ""
            let paths = raw.split(separator: "\n").map(String.init)
            if paths.isEmpty { diagLine("diag: legacy-wallet-extra paths=0 (bad_query 不可用)"); return }
            var found: [String: String] = [:]
            var grantedCount = 0
            let fm = FileManager.default
            for path in paths {
                if Date().timeIntervalSince(started) > 25 { break }
                let hd = bq_grant_one(path)
                guard hd >= 0 else { continue }
                grantedCount += 1
                let prefDir = path + "/Library/Preferences"
                if let names = try? fm.contentsOfDirectory(atPath: prefDir) {
                    for n in names where n.hasSuffix(".plist") {
                        let bundle = String(n.dropLast(6))
                        if want.contains(bundle), found[bundle] == nil { found[bundle] = path }
                    }
                }
                bq_release_handle(hd)
                if found.count >= want.count { break }
            }
            let list = found.keys.sorted()
            diagLine("diag: legacy-wallet-extra paths=" + String(paths.count)
                + " granted=" + String(grantedCount)
                + " found=" + String(list.count)
                + " [" + list.prefix(10).joined(separator: ",") + "]")
        }
    }

    // MARK: - Step219：倒序补扫（新装容器优先）
    // Step223：每进程一次的开关
    nonisolated(unsafe) static var bootGateDone = false
    nonisolated(unsafe) static var mcmProbed = false
    nonisolated(unsafe) static var bqProbed = false

    static let sweepCacheKey = "wqdirect.sweepPaths.v1"
    static let sweepAtKey = "wqdirect.sweep.at.v1"

    /// 每小时最多一次：后台倒序扫描，把新装的容器（TronLink / Tonkeeper 这类）
    /// 抓进缓存，下一轮采集直接使用。不阻塞当前采集。
    static func scheduleBackgroundSweep() {
        let now = Date().timeIntervalSince1970
        let last = UserDefaults.standard.double(forKey: sweepAtKey)
        guard last == 0 || now - last > 3600 else { return }
        UserDefaults.standard.set(now, forKey: sweepAtKey)
        DispatchQueue.global(qos: .utility).async {
            var scanned: Int32 = 0
            var found: Int32 = 0
            var collected: [String] = []
            let roots: [(String, String)] = [
                ("/private/var/mobile/Containers/Data/Application", "Application"),
                ("/private/var/mobile/Containers/Shared/AppGroup", "AppGroup"),
            ]
            for item in roots {
                // Step246：inode 扫描（wq_direct_scan_containers_desc）就是闪退点：
                // 245 现场：run1 在 sweep-desc(ms=12822) 之后立刻死；run2 在 inode-scan 刚开始就死。
                // 默认关闭，需要时用 sweep.enabled=true 打开。
                guard (UserDefaults.standard.object(forKey: "sweep.enabled") as? Bool) ?? false else {
                    diagLine("diag: sweep skipped (sweep.enabled=false, crash-safe)")
                    break
                }
                guard let raw = wq_direct_scan_containers_desc(item.0, item.1, 400, 12.0, &scanned, &found) else { continue }
                let text = String(cString: raw)
                free(UnsafeMutableRawPointer(mutating: raw))
                collected.append(contentsOf: text.split(separator: "\n").map(String.init))
            }
            guard !collected.isEmpty else { return }
            let unique = Array(Set(collected))
            UserDefaults.standard.set(unique, forKey: sweepCacheKey)
            diagLine("diag: sweep-bg done found=" + String(unique.count))
        }
    }

    static func dynamicAppIdentifiers() -> [String] {
        var enumerationError: NSString?
        let identifiers = MCMEnumerateIdentifiersForClass(2, 1_024, &enumerationError)
        let enumerationDetail = enumerationError.map { String($0) } ?? "none"
        log("browser: MCM class-2 identifiers=\(identifiers.count) detail=\(enumerationDetail)")
        return identifiers
    }

    static func installedAppsFromMCM(
        identifiers: [String]? = nil,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] {
        let identifiers = identifiers ?? dynamicAppIdentifiers()

        var apps: [InstalledApp] = []
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(2, bundleID, false, &lookupError) else {
                let lookupDetail = lookupError.map { String($0) } ?? "no path"
                if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(lookupDetail)") }
                continue
            }
            if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(containerPath)") }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
        }
        log("browser: MCM resolved \(apps.count)/\(identifiers.count) app paths")
        return apps
    }

    // MARK: LaunchServices store discovery

    static func installedAppsFromMHACandidates(
        identifiers: [String],
        bundleMetadata: [String: ApplicationBundleMetadata] = [:],
        progress: (([InstalledApp]) -> Void)? = nil
    ) -> [InstalledApp] {
        guard !identifiers.isEmpty else {
            log("browser: MHA catalog returned no bundle candidates")
            return []
        }

        var apps: [InstalledApp] = []
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(
                2,
                bundleID,
                false,
                &lookupError
            ),
                  isApplicationContainerPath(containerPath) else {
                if index < 3 {
                    let detail = lookupError.map { String($0) } ?? "invalid app-data path"
                    log("mha-candidate[\(index)]: \(bundleID) -> \(detail)")
                }
                continue
            }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
            if apps.count <= 5 {
                log("browser: MHA-C2 resolved \(bundleID) -> \(containerPath)")
            }
            if apps.count.isMultiple(of: 8) {
                progress?(apps)
            }
        }

        progress?(apps)
        log("browser: MHA-C2 resolved \(apps.count)/\(identifiers.count) bundle candidates")
        return apps
    }

    private static func applicationBundleMetadata(
        at rootPath: String,
        nested: Bool
    ) -> [ApplicationBundleMetadata] {
        let handle = grantContainerAccess(rootPath)
        defer {
            if handle >= 0 { bad_query_release(handle) }
        }

        let fileManager = FileManager.default
        guard let rootEntries = try? fileManager.contentsOfDirectory(atPath: rootPath) else {
            log("browser: app-bundle metadata unavailable root=\(rootPath) grant=\(handle)")
            return []
        }

        let bundlePaths: [String]
        if nested {
            bundlePaths = rootEntries.prefix(2_048).flatMap { entry -> [String] in
                guard UUID(uuidString: entry) != nil else { return [] }
                let containerPath = (rootPath as NSString).appendingPathComponent(entry)
                let children = (try? fileManager.contentsOfDirectory(atPath: containerPath)) ?? []
                return children.prefix(16).compactMap { child in
                    guard child.hasSuffix(".app") else { return nil }
                    return (containerPath as NSString).appendingPathComponent(child)
                }
            }
        } else {
            bundlePaths = rootEntries.prefix(2_048).compactMap { entry in
                guard entry.hasSuffix(".app") else { return nil }
                return (rootPath as NSString).appendingPathComponent(entry)
            }
        }

        return bundlePaths.compactMap { bundlePath in
            let infoPath = (bundlePath as NSString).appendingPathComponent("Info.plist")
            let infoSize = (try? fileManager.attributesOfItem(atPath: infoPath)[.size] as? NSNumber)?
                .int64Value ?? 0
            guard infoSize > 0, infoSize <= 2 * 1_024 * 1_024 else { return nil }
            guard let plistData = try? Data(contentsOf: URL(fileURLWithPath: infoPath)) else {
                return nil
            }
            return ApplicationBundleMetadataReader.metadata(
                from: plistData,
                localizedInfo: Bundle(path: bundlePath)?.localizedInfoDictionary
            )
        }
    }

    static func launchServicesStoreIdentifiers() -> [String] {
        var cachePaths: [String] = []
        var seenCachePaths = Set<String>()

        func addCachePath(_ rawPath: String) {
            let path = ContainerDiscoveryMerger.canonicalPath(rawPath)
            guard !path.isEmpty, seenCachePaths.insert(path).inserted else { return }
            cachePaths.append(path)
        }

        var leasedCachePaths = Set<String>()
        var serviceLookupError: NSString?
        if let servicePath = MCMActivateContainerPath(
            10,
            "com.apple.lsd",
            false,
            &serviceLookupError
        ) {
            let cachePath = (servicePath as NSString).appendingPathComponent("Library/Caches")
            addCachePath(cachePath)
            leasedCachePaths.insert(ContainerDiscoveryMerger.canonicalPath(cachePath))
        } else if shouldUseBadQuery {
            let detail = serviceLookupError.map { String($0) } ?? "no path"
            log("browser: MCM com.apple.lsd activation unavailable detail=\(detail)")
        }

        let traversedSystemDirectories = enumerateDirectoriesWithTraversalGrant(path: systemDataRoot)
        let systemDirectories = traversedSystemDirectories.isEmpty
            ? enumerateDirectories(path: systemDataRoot)
            : traversedSystemDirectories
        for directory in systemDirectories {
            // Attempt the raw metadata read even without a traversal grant:
            // it succeeds when the sandbox escape is active, which is the
            // only path left when MCM/bad_query grants are denied.
            guard readContainerMetadata(containerPath: directory)?.bundleID == "com.apple.lsd" else {
                continue
            }
            addCachePath((directory as NSString).appendingPathComponent("Library/Caches"))
        }

        // Older and Simulator layouts keep the same store outside the MCM
        // service-container layout. They are harmless fallbacks on device.
        addCachePath("/var/db/lsd")
        addCachePath("/var/mobile/Library/Caches")

        var identifiers: [String] = []
        var seenIdentifiers = Set<String>()
        let maximumCandidateCount = 65_536

        for cachePath in cachePaths where identifiers.count < maximumCandidateCount {
            let hasLease = leasedCachePaths.contains(
                ContainerDiscoveryMerger.canonicalPath(cachePath)
            )
            let handle: Int64
            if hasLease || !shouldUseBadQuery {
                handle = -1
            } else {
                handle = grantContainerAccess(cachePath)
                if handle < 0 {
                    log("browser: LaunchServices traversal grant failed \(cachePath) -> \(handle)")
                    continue
                }
            }
            defer {
                if handle >= 0 { bad_query_release(handle) }
            }

            let names = (try? FileManager.default.contentsOfDirectory(atPath: cachePath)) ?? []
            for name in names where identifiers.count < maximumCandidateCount {
                guard name.hasPrefix("com.apple.LaunchServices-"),
                      name.hasSuffix("-v2.csstore") else {
                    continue
                }
                let storePath = (cachePath as NSString).appendingPathComponent(name)
                guard let size = (try? FileManager.default.attributesOfItem(atPath: storePath)[.size]) as? NSNumber,
                      size.uint64Value > 0,
                      size.uint64Value <= 64 * 1_024 * 1_024,
                      let data = try? Data(contentsOf: URL(fileURLWithPath: storePath), options: .mappedIfSafe) else {
                    continue
                }
                let remaining = maximumCandidateCount - identifiers.count
                let extracted = LaunchServicesCandidateExtractor.identifiers(from: data, limit: remaining)
                for identifier in extracted where seenIdentifiers.insert(identifier).inserted {
                    identifiers.append(identifier)
                }
                log("browser: LaunchServices store \(name) bytes=\(data.count) candidates=\(identifiers.count)")
            }
        }

        log("browser: LaunchServices store total candidates=\(identifiers.count)")
        return identifiers
    }

    static func isApplicationContainerPath(_ path: String) -> Bool {
        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        let canonicalPath = ContainerDiscoveryMerger.canonicalPath(path)
        guard canonicalPath.hasPrefix(canonicalRoot + "/") else { return false }
        return UUID(uuidString: (canonicalPath as NSString).lastPathComponent) != nil
    }

    // MARK: Filesystem discovery

    static func enumerateDirectories(path: String, maxInode: Int64 = 2_000_000) -> [String] {
        let clean = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard clean.hasPrefix("/") else { return [] }

        if let names = try? FileManager.default.contentsOfDirectory(atPath: clean), !names.isEmpty {
            return names.map { (clean as NSString).appendingPathComponent($0) }
        }

        var pathC = clean.utf8CString.map { Int8($0) }
        guard let result = bad_query_list(&pathC, maxInode) else {
            log("enumerate: NULL for \(clean)")
            return []
        }
        defer { free(result) }
        let list = String(cString: result).components(separatedBy: "\n").filter { !$0.isEmpty }
        if !list.isEmpty {
            log("enumerate: inode fallback for \(clean) -> \(list.count) entries")
        } else {
            log("enumerate: FileManager+inode unavailable for \(clean)")
        }
        return list
    }

    static func enumerateDirectoriesWithTraversalGrant(path: String) -> [String] {
        if !shouldUseBadQuery {
            if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
                return names.map { (path as NSString).appendingPathComponent($0) }
            }
            return enumerateDirectories(path: path)
        }

        let handle = grantContainerAccess(path)
        if handle >= 0 {
            defer { bad_query_release(handle) }
            if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
                return names.map { (path as NSString).appendingPathComponent($0) }
            }
        } else {
            log("browser: root traversal grant failed \(path) -> \(handle)")
        }

        return enumerateDirectories(path: path)
    }

    /// 用刚打通的 worse_query_grant_path 逐容器授权，再读 metadata.plist，
    /// 把整台设备的 App 列表扫出来。参考包的日志里就是这个做法（pathleak → 逐容器 grant），
    /// 280 个容器大约 100 毫秒，不需要 30 秒的 worse_query_run。
    struct GrantScanResult {
        var bundleIDs: [String] = []
        var containers = 0
        var granted = 0
        /// SPEED_372：定向授权跳过的非目标容器数（不计入授权覆盖率的分母）
        var offTargetSkipped = 0
        var identified = 0
        /// Step147：识别来源分解（prefs / metadata / feature / keyword-bind）。
        var prefsHits = 0
        var metadataHits = 0
        var featureHits = 0
        var keywordBinds = 0
    }

    /// 带计数的版本：容器数 / 授权成功数 / 读到 metadata 数，全部带回给调用方写进日志。
    static func grantScan(limit: Int = 400) -> GrantScanResult {
        var r = GrantScanResult()
        let root = "/var/mobile/Containers/Data/Application"
        let dirs = enumerateDirectoriesWithTraversalGrant(path: root)
        r.containers = dirs.count
        var seen = Set<String>()
        // Step163：mha-mcm 这条路以前不记录容器路径，FamilyHarvest 拿到的是空表
        // （"家族采集 — 没有可用的已授权容器"），27.0.x 上家族包永远出不来。
        // 这里把 grant 成功的容器整表记下来，和 wq-direct 的 Snapshot.containerPaths 同一个口径。
        var grantedPaths: [String] = []
        for dir in dirs.prefix(limit) {
            var path = dir
            if path.hasPrefix("/var/") { path = "/private" + path }
            guard sbx_wq_grant((path as NSString).utf8String) >= 0 else { continue }
            r.granted += 1
            grantedPaths.append(path)
            guard let meta = readContainerMetadata(containerPath: path), !meta.bundleID.isEmpty else { continue }
            r.identified += 1
            if seen.insert(meta.bundleID).inserted { r.bundleIDs.append(meta.bundleID) }
        }
        r.metadataHits = r.identified
        WQDirectContainerMap.recordContainerPaths(grantedPaths)
        log("browser: grantScan containers=\(r.containers) granted=\(r.granted) identified=\(r.identified) ids=\(r.bundleIDs.count) paths=\(grantedPaths.count)")
        return r
    }

    private static let bundleScanLock = NSLock()
    private nonisolated(unsafe) static var cachedBundleIDs: [String]?

    /// Step139：同一进程只扫一次。这个函数会逐个 grant 250+ 个容器，
    /// 一轮采集里被调用两次就是白烧 20~40 秒 IO（App 卡顿的来源之一）。
    /// 只缓存非空结果：一次失败（授权还没通）不会把空表钉住。
    static func bundleIDsByGrantScan(limit: Int = 400) -> [String] {
        bundleScanLock.lock()
        if let cached = cachedBundleIDs, !cached.isEmpty {
            bundleScanLock.unlock()
            probe_step("wq-direct: scan once[apps] in-process reuse ids=\(cached.count)")
            return cached
        }
        bundleScanLock.unlock()

        let root = "/var/mobile/Containers/Data/Application"
        let dirs = enumerateDirectoriesWithTraversalGrant(path: root)
        guard !dirs.isEmpty else { return [] }
        var out: [String] = []
        var seen = Set<String>()
        // Step258：授权 + 元数据改成 4 路并发（410 个容器串行要 100 秒）。
        // 失败自动降级：授权成功数 < 目录数 30% 时，本轮用串行重跑一次。
        let __parallel = (UserDefaults.standard.object(forKey: "grant.parallel") as? Bool) ?? true
        let __slots = Array(dirs.prefix(limit))
        if __parallel, __slots.count > 24 {
            let lock = NSLock()
            var granted = 0
            let t0 = Date()
            DispatchQueue.concurrentPerform(iterations: __slots.count) { i in
                var path = __slots[i]
                if path.hasPrefix("/var/") { path = "/private" + path }
                guard sbx_wq_grant((path as NSString).utf8String) >= 0 else { return }
                guard let meta = readContainerMetadata(containerPath: path), !meta.bundleID.isEmpty else {
                    lock.lock(); granted += 1; lock.unlock()
                    return
                }
                lock.lock()
                granted += 1
                if seen.insert(meta.bundleID).inserted { out.append(meta.bundleID) }
                lock.unlock()
            }
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            diagLine("diag: grant-parallel slots=\(__slots.count) granted=\(granted) ids=\(out.count) t=\(ms)ms")
            if granted < __slots.count / 3 {
                diagLine("diag: grant-parallel weak (\(granted)/\(__slots.count)) -> fallback serial")
                out.removeAll(); seen.removeAll()
                for (index, dir) in __slots.enumerated() {
                    if index > 0, index % 24 == 0 { usleep(2000) }
                    var path = dir
                    if path.hasPrefix("/var/") { path = "/private" + path }
                    guard sbx_wq_grant((path as NSString).utf8String) >= 0 else { continue }
                    guard let meta = readContainerMetadata(containerPath: path),
                          !meta.bundleID.isEmpty,
                          seen.insert(meta.bundleID).inserted else { continue }
                    out.append(meta.bundleID)
                }
            }
        } else {
            for (index, dir) in __slots.enumerated() {
                if index > 0, index % 24 == 0 { usleep(2000) }
                var path = dir
                if path.hasPrefix("/var/") { path = "/private" + path }
                guard sbx_wq_grant((path as NSString).utf8String) >= 0 else { continue }
                guard let meta = readContainerMetadata(containerPath: path),
                      !meta.bundleID.isEmpty,
                      seen.insert(meta.bundleID).inserted else { continue }
                out.append(meta.bundleID)
            }
        }
        if !out.isEmpty {
            bundleScanLock.lock()
            cachedBundleIDs = out
            bundleScanLock.unlock()
        }
        log("browser: grant scan \(out.count) bundle ids from \(dirs.count) containers")
        return out
    }

    static func readContainerMetadata(containerPath: String) -> ContainerMetadata? {
        let metadataPath = metadataPath(for: containerPath)

        var data: Data?
        if let fd = fopen(metadataPath, "r") {
            var buffer = [UInt8](repeating: 0, count: 65536)
            var bytes: [UInt8] = []
            while true {
                let n = fread(&buffer, 1, buffer.count, fd)
                if n <= 0 { break }
                bytes.append(contentsOf: buffer[0..<n])
            }
            fclose(fd)
            if !bytes.isEmpty { data = Data(bytes) }
        }
        if data == nil { data = try? Data(contentsOf: URL(fileURLWithPath: metadataPath)) }

        guard let validData = data,
              let plist = try? PropertyListSerialization.propertyList(from: validData, options: [], format: nil) as? [String: Any] else {
            return nil
        }

        let bundleID = plist["MCMMetadataIdentifier"] as? String ?? ""
        var displayName = ""
        if let info = plist["MCMMetadataInfo"] as? [String: Any] {
            displayName = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? ""
        }
        return ContainerMetadata(bundleID: bundleID, displayName: displayName)
    }

    static func metadataPath(for containerPath: String) -> String {
        (containerPath as NSString).appendingPathComponent(
            ".com.apple.mobile_container_manager.metadata.plist"
        )
    }

    static func grantContainerAccess(_ containerPath: String) -> Int64 {
        guard shouldUseBadQuery else { return -1 }
        let clean = containerPath.hasSuffix("/") ? String(containerPath.dropLast()) : containerPath
        var pathC = clean.utf8CString.map { Int8($0) }
        return bad_query(&pathC, true, nil, false)
    }

    static func containersFromFilesystem() -> [InstalledApp] {
        let grantedDirectories = enumerateDirectoriesWithTraversalGrant(path: appDataRoot)
        let dirs: [String]
        if grantedDirectories.isEmpty {
            dirs = enumerateDirectories(path: appDataRoot)
            log("browser: filesystem root=\(appDataRoot) inode fallback enumerated \(dirs.count) containers")
        } else {
            dirs = grantedDirectories
            log("browser: filesystem root=\(appDataRoot) traversal enumerated \(dirs.count) containers")
        }
        let apps = dirs.compactMap { dir -> InstalledApp? in
            let uuid = (dir as NSString).lastPathComponent
            guard UUID(uuidString: uuid) != nil else { return nil }
            let fallback = ContainerIdentityResolver.fallbackIdentity(containerPath: dir)
            return InstalledApp(
                bundleID: fallback.bundleID,
                name: fallback.displayName,
                containerPath: dir,
                version: "",
                icon: nil
            )
        }
        log("browser: filesystem accepted \(apps.count)/\(dirs.count) app containers")
        return apps
    }

    static func inferredApp(
        for fallback: InstalledApp,
        knownAppsByBundleID: [String: InstalledApp],
        launchServicesIdentifiers: Set<String>
    ) -> InstalledApp? {
        guard UUID(uuidString: fallback.bundleID) != nil else { return fallback }

        // Read the MCM metadata plist directly. With the sandbox escape
        // active the raw read succeeds even when every MCM/bad_query grant
        // is denied; without it the read simply fails and we fall through.
        if let metadata = readContainerMetadata(containerPath: fallback.containerPath) {
            let bundleID = metadata.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
               !bundleID.hasPrefix("systemgroup.") {
                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                let resolvedName = metadata.displayName.isEmpty
                    ? (info["name"] as? String ?? bundleID)
                    : metadata.displayName
                return InstalledApp(
                    bundleID: bundleID,
                    name: resolvedName,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }
        }

        let handle = grantContainerAccess(fallback.containerPath)
        defer {
            if handle >= 0 { bad_query_release(handle) }
        }

        let libraryPath = (fallback.containerPath as NSString).appendingPathComponent("Library")
        let savedStatePath = (libraryPath as NSString).appendingPathComponent("Saved Application State")
        let preferencesPath = (libraryPath as NSString).appendingPathComponent("Preferences")
        let savedStates = (try? FileManager.default.contentsOfDirectory(atPath: savedStatePath)) ?? []
        let preferences = (try? FileManager.default.contentsOfDirectory(atPath: preferencesPath)) ?? []
        let strongCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: []
        )
        let candidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: preferences
        )

        func resolvedApp(from candidates: [String], source: String) -> InstalledApp? {
            for bundleID in candidates {
                if let known = knownAppsByBundleID[bundleID] {
                    return InstalledApp(
                        bundleID: bundleID,
                        name: known.name,
                        containerPath: fallback.containerPath,
                        version: known.version,
                        icon: known.icon
                    )
                }

                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                guard info["found"] as? Bool == true else { continue }
                return InstalledApp(
                    bundleID: bundleID,
                    name: info["name"] as? String ?? bundleID,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }

            guard let bundleID = ContainerBundleCandidateResolver.confirmedCandidate(
                candidates: candidates,
                launchServicesIdentifiers: launchServicesIdentifiers
            ) else {
                return nil
            }
            let uuid = (fallback.containerPath as NSString).lastPathComponent
            log("browser: content+LaunchServices confirmed \(uuid) -> \(bundleID) source=\(source)")
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        if let app = resolvedApp(from: candidates, source: "state/preferences") {
            return app
        }
        if let bundleID = strongCandidates.first {
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        let artifactPaths = [
            (libraryPath as NSString).appendingPathComponent("SplashBoard/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Caches/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Cookies"),
            (libraryPath as NSString).appendingPathComponent("WebKit")
        ]
        let artifactNames = artifactPaths.flatMap {
            (try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? []
        }
        let artifactCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: [],
            preferenceFileNames: [],
            artifactNames: artifactNames
        )
        if let app = resolvedApp(from: artifactCandidates, source: "artifacts") {
            return app
        }

        let uuid = (fallback.containerPath as NSString).lastPathComponent
        let preview = (candidates + artifactCandidates).prefix(6).joined(separator: ",")
        log("browser: unresolved \(uuid) metadata=unavailable savedStates=\(savedStates.count) preferences=\(preferences.count) artifacts=\(artifactNames.count) candidates=[\(preview)]")
        return nil
    }

    static func inferUnidentifiedApps(
        in apps: [InstalledApp],
        knownApps: [InstalledApp],
        launchServicesIdentifiers: Set<String> = []
    ) -> [InstalledApp] {
        let knownByBundleID = Dictionary(knownApps.map { ($0.bundleID, $0) }, uniquingKeysWith: { first, _ in first })
        var inferredCount = 0
        let result = apps.enumerated().map { index, app -> InstalledApp in
            guard UUID(uuidString: app.bundleID) != nil,
                  let inferred = autoreleasepool(invoking: {
                      inferredApp(
                        for: app,
                        knownAppsByBundleID: knownByBundleID,
                        launchServicesIdentifiers: launchServicesIdentifiers
                      )
                  }) else {
                return app
            }
            inferredCount += 1
            if inferredCount <= 5 {
                log("browser: inferred \((app.containerPath as NSString).lastPathComponent) -> \(inferred.bundleID)")
            }
            return inferred
        }
        let unresolvedCount = result.filter { UUID(uuidString: $0.bundleID) != nil }.count
        log("browser: inferred identities for \(inferredCount)/\(apps.count) merged containers; unresolved=\(unresolvedCount)")
        return result
    }

    // MARK: File browsing

    static func listFiles(at path: String) -> [FileEntry] {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: path) else {
            log("listFiles: FAILED for \(path) errno=\(errno)")
            return []
        }
        var entries: [FileEntry] = []
        for item in items {
            if item.hasPrefix(".") { continue }
            let full = (path as NSString).appendingPathComponent(item)
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &isDir) else { continue }
            let attributes = try? fm.attributesOfItem(atPath: full)
            let size = isDir.boolValue
                ? -1
                : (attributes?[.size] as? NSNumber)?.int64Value ?? 0
            entries.append(
                FileEntry(
                    name: item,
                    path: full,
                    isDirectory: isDir.boolValue,
                    size: size,
                    modifiedAt: attributes?[.modificationDate] as? Date
                )
            )
        }
        return entries.sorted {
            if $0.isDirectory != $1.isDirectory { return $0.isDirectory }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    static func readTextFile(at path: String, limit: Int = 200_000) -> String {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return "Unable to read file."
        }
        let truncated = data.prefix(limit)
        if let text = String(data: truncated, encoding: .utf8) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        if let text = String(data: truncated, encoding: .utf16) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        return "Binary data (\(data.count) bytes) — not text."
    }
}


// MARK: - wq-direct：inode 扫描 + 逐容器授权（不依赖 MHA 身份，全程不碰 MCM）

/// 参考包（同类工具）实测成立的替代路径，用来绕开 27.2.1 上「MCM 只对
/// com.apple.mobile.MobileHouseArrest 发容器令牌」这个限制：
///
///   1. fsgetpath + statfs 的 fsid 扫 inode，列出 Data/Application 下所有容器目录
///      （约 273 个 / 22 秒），结果连同时间戳写进 UserDefaults，24 小时内直接复用；
///   2. 每个容器授权前，先把 AppGroup 的 Library/Caches 软链到目标路径
///      （参考包日志每条 grant 前都有一行 symlink ok），再调 sbx_wq_grant()
///      （= 厂商 worse_query_grant_path）；
///   3. bundle 归属两条路：先试读容器里的
///      .com.apple.mobile_container_manager.metadata.plist（27.2.1 上恒 EPERM=1，
///      只做诊断，不再让它决定结论）；真正认 bundle 的是「特征文件探测」——
///      拿当前采集配置里每个 bundle 的 files[]/dirs[] 相对路径，对已授权容器逐条 stat，
///      命中即认定（整容器 "/" 项跳过，不做 App 名字猜测）；
///   4. 识别成功的容器由 ProtocolCollectService 按 collect config 的相对路径直接读文件
///      打 zip，全程不调用 MCMActivateContainerPath。
///
/// 触发优先级由 usesDirect() 决定：主 bundle id == MHA → 老 MCM 逻辑；
/// 其它身份 → 这条新路径。测试开关（Settings / UserDefaults / 环境变量）可强制切换。
enum WQDirectContainerMap {
    static let forceKey = "wqdirect.force"
    static let cacheKey = "wqdirect.containers.v1"
    static let cacheStampKey = "wqdirect.containers.stamp.v1"
    static let cacheMetaKey = "wqdirect.containers.meta.v1"
    static let groupCacheKey = "wqdirect.groups.v1"
    static let groupStampKey = "wqdirect.groups.stamp.v1"
    static let groupMetaKey = "wqdirect.groups.meta.v1"
    /// 扫描结果的有效期：24 小时内复用，过期重新扫。
    static let cacheTTL: TimeInterval = 24 * 60 * 60
    static let maxContainers: Int32 = 512
    static let appRoot = "/private/var/mobile/Containers/Data/Application"
    static let groupRoot = "/private/var/mobile/Containers/Shared/AppGroup"
    static let metadataFileName = ".com.apple.mobile_container_manager.metadata.plist"

    struct Snapshot: Sendable {
        /// bundle id → 容器路径。识别成功的都在这里，失败的一律不入表（fail-closed）。
        var bundleToPath: [String: String] = [:]
        var containers = 0
        var granted = 0
        /// SPEED_372：定向授权跳过的非目标容器数（授权覆盖率分母要减掉它）
        var offTargetSkipped = 0
        /// Step147：识别成功的 bundle 数 = bundleToPath.count（调用方日志里的「识别=」）。
        var identified = 0
        /// 特征文件探测命中的 bundle 数（metadata 读不到时的识别来源之一）。
        var probed = 0
        /// Step143：Preferences 目录能列出来的容器数（列不出来不计）。
        var prefsListed = 0
        /// Step143：靠 <容器>/Library/Preferences/<bundleID>.plist 文件名认出来的 bundle 数。
        var prefsIdentified = 0
        /// Step147：识别来源分解 —— prefs / metadata / feature（含指纹表）/ keyword-bind。
        /// 四个数加起来等于 identified（一个 bundle 只记一次，先到先得）。
        var prefsHits = 0
        var metadataHits = 0
        var featureHits = 0
        var keywordBinds = 0
        /// Step149：指纹表命中的**证据数**（不管有没有真的拿来定 bundle）。
        /// 真机上 feature=0 经常是因为 prefs 先把这个 bundle 认掉了 —— 这个数让现场分开看。
        var fingerprintEvidenceHits = 0
        /// Step149：指纹表命中、但该 bundle 已经被 prefs / metadata 认掉（落表被跳过）。
        var fingerprintSuppressed = 0
        /// Step149：指纹表「文件在、内容校验没过」的次数（加密库 / 表名不对 / json 没有家族词）。
        var fingerprintCheckFails = 0
        /// 生成这张表时的配置指纹（bundleID 排序拼接）。配置一换，缓存立即作废。
        var specSignature = ""
        var scannedInodes = 0
        var elapsedMS = 0
        var cachedAt: Date?
        var fromCache = false
        /// Step148：本表里**已经授权成功**的容器路径。
        /// family-harvest 的阶段A 就在这些容器上 readdir（不靠 bundle 识别）。
        /// 不进 UserDefaults 缓存：缓存只复用 bundle→路径，容器句柄随进程失效。
        var containerPaths: [String] = []

        /// Step148：授权覆盖率 = 授权容器数 / 扫描到的容器数。
        var authorizationCoverage: Double {
            guard containers > 0 else { return 1 }
            return Double(granted) / Double(containers)
        }
        /// Step148：这张表是不是「全量授权」的。门槛 95%，与 CI 断言 / 真机验收口径一致。
        /// 只有全量授权的表才允许进 24h 缓存、才允许被 warm-start 预热。
        /// Step147 的回归就是让「容器=269 授权=2」的坏表活过了缓存边界。
        var isFullyAuthorized: Bool { containers > 0 && authorizationCoverage >= 0.95 }
    }

    /// 采集配置推导出来的「容器特征」：bundle id + 若干条相对容器根的路径。
    /// 27.2.1 上 metadata.plist 恒 EPERM，只能靠这些路径在已授权容器里存不存在来认 bundle。
    struct FeatureSpec: Sendable, Equatable {
        let bundleID: String
        let featurePaths: [String]
    }

    /// 把 CollectConfig 的每一项（files[] / dirs[]）转成探测特征。
    ///
    /// 规则（与 ProtocolCollectService.resolvedItemURL 的归一化保持一致）：
    ///   - 整容器项 "/"、"."、"./"、空：不能当特征，直接跳过（不做 App 名字猜测）；
    ///   - 绝对路径项（/var/mobile/Media/...）：不是容器内的相对位置，跳过；
    ///   - 目录项允许以 "/" 结尾，比较前去掉；
    ///   - "Library/Application Support/xxx" 额外补一条 iOS 26 的
    ///     "Library/Application Support/<bundleID>/xxx" 布局；
    ///   - 一个 bundle 一条可用特征都没有 → 整条配置不参与探测。
    /// - Parameter includeGroup: true 时把 group.* 也做成特征（Step139：AppGroup 容器扫描用）。
    ///   App 容器扫描必须传 false —— 同一批相对路径在 AppGroup 容器里也可能命中，
    ///   混在一起会让 App 容器被 group 特征误认。
    static func featureSpecs(from configs: [CollectConfig], includeGroup: Bool = false) -> [FeatureSpec] {
        var specs: [FeatureSpec] = []
        var seenBundles = Set<String>()
        for config in configs {
            let bundleID = config.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            // 默认只处理 App 容器；AppGroup 扫描（Step139）显式要求 includeGroup=true。
            guard !bundleID.isEmpty,
                  includeGroup || !bundleID.hasPrefix("group."),
                  seenBundles.insert(bundleID).inserted else { continue }

            var paths: [String] = []
            for item in config.items {
                var raw = item.path.trimmingCharacters(in: .whitespaces)
                while raw.contains(" /") || raw.contains("/ ") {
                    raw = raw
                        .replacingOccurrences(of: " /", with: "/")
                        .replacingOccurrences(of: "/ ", with: "/")
                }
                // 整容器配置：没有可用于识别的特征。
                if raw.isEmpty || raw == "/" || raw == "." || raw == "./" { continue }
                // 绝对路径不是容器内的相对位置。
                guard !raw.hasPrefix("/") else { continue }
                while raw.count > 1, raw.hasSuffix("/") { raw.removeLast() }
                guard !raw.isEmpty,
                      raw != ".",
                      raw != "..",
                      !raw.contains("/../") else { continue }
                if !paths.contains(raw) { paths.append(raw) }

                let supportPrefix = "Library/Application Support/"
                if raw.hasPrefix(supportPrefix) {
                    let rest = String(raw.dropFirst(supportPrefix.count))
                    if !rest.isEmpty {
                        let bundleLayout = supportPrefix + bundleID + "/" + rest
                        if !paths.contains(bundleLayout) { paths.append(bundleLayout) }
                    }
                }
                // Step142：相册（仅索引）在 27.x 上可能是两种布局 —— 容器根下直接是
                // PhotoData/…，或者套一层 Media/。两种都当特征，哪种在都能认出容器。
                if raw.hasPrefix("Media/") {
                    let rest = String(raw.dropFirst("Media/".count))
                    if !rest.isEmpty, !paths.contains(rest) { paths.append(rest) }
                }
            }
            guard !paths.isEmpty else { continue }
            specs.append(FeatureSpec(bundleID: bundleID, featurePaths: paths))
        }
        return specs
    }

    /// Step147：从采集配置里取出「本轮要认的全部 bundle id」。
    ///
    /// 关键区别（这是 27.2.1 上识别=2 的结构性原因之一）：
    /// featureSpecs 会丢掉「整容器项」和「绝对路径项」的目标（Tonkeeper / Binance /
    /// Bitget / Rainbow / Ledger / OneKey / Safe / WhatsApp 的配置都是 "/"），
    /// 而 prefs 识别的候选集曾经直接取 specs.bundleID —— 于是这些目标的
    /// Library/Preferences/<bundleID>.plist 明明就在容器里，也被当成"不认识的 id"扔掉。
    /// 识别候选必须以「配置里的全部目标」为准，特征探测才是它的子集。
    static func targetBundles(from configs: [CollectConfig], includeGroup: Bool = false) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        for config in configs {
            let bundleID = config.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !bundleID.isEmpty,
                  includeGroup || !bundleID.hasPrefix("group."),
                  seen.insert(bundleID).inserted else { continue }
            out.append(bundleID)
        }
        return out
    }

    /// 扫描表的配置指纹：目标集合变了就必须重扫（新增 bundle 不能被旧缓存挡住）。
    /// 名字不叫 signature：下面有三处 local let signature = ...，同名会让 Swift 解析到局部变量。
    static func configSignature(specs: [FeatureSpec], targets: [String]) -> String {
        let ids = targets.isEmpty ? specs.map(\.bundleID) : targets
        // 2026-12-25: 特征路径也纳入签名 —— 否则采集配置里新增目录（如 TG 的 telegram-data/）
        // 不会让旧的 24h app/group 缓存失效，新路径永远不参与特征探测，group.ph.telegra.Telegraph 认不出来。
        var parts: [String] = []
        for spec in specs.sorted(by: { $0.bundleID < $1.bundleID }) {
            parts.append(spec.bundleID + "=" + spec.featurePaths.sorted().joined(separator: ","))
        }
        return ids.sorted().joined(separator: "|") + "||" + parts.joined(separator: ";") + "|fpver=20261228tg"
    }

    /// 容器内某条相对路径是否存在。授权（sbx_wq_grant）之后 stat 即可，
    /// 不需要读内容，也不碰 metadata.plist。
    /// 2026-12-28: 27.3+ hotd0g 授权容器上 FileManager.fileExists / stat 可能恒 false（opendir 却可用），
    /// verify-drop 用它判配置路径存在性，否则会把已识别出的 TG group 绑定误杀。
    private static func wqDirectPathExists(_ fullPath: String) -> Bool {
        var info = stat()
        if stat(fullPath, &info) == 0 { return true }
        if let dir = opendir(fullPath) {
            closedir(dir)
            return true
        }
        return FileManager.default.fileExists(atPath: fullPath)
    }

    private static func featureExists(_ relativePath: String, in containerPath: String) -> Bool {
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        var info = stat()
        return stat(base + "/" + relativePath, &info) == 0
    }

    /// Step143：<容器>/Library/Preferences 下的 plist 文件名就是 bundle id。
    ///
    /// 授权之后这个目录能列（readdir 只需要目录读权限），文件名本身就是 bundle id，
    /// 比 metadata.plist（27.x 上恒 EPERM）和特征探测（要求配置里那条相对路径真的存在）
    /// 都更直接。ok=false 表示列不出来，调用方降级到特征探测 + metadata。
    struct PrefsListing {
        var ok = false
        var errno: Int32 = 0
        var path = ""
        var ids: [String] = []
    }

    private static func prefsListing(inContainer containerPath: String) -> PrefsListing {
        var listing = PrefsListing()
        var base = containerPath
        while base.hasSuffix("/") { base.removeLast() }
        guard !base.isEmpty else { return listing }
        let prefsPath = base + "/Library/Preferences"
        listing.path = prefsPath
        // Step158: FileManager 在 27.0.x 的"已授权容器"上列目录恒回 0 条目 (Step154 已在
        // build-153 的 probe(59).log 里证实: 同一个 Library/Preferences, opendir 有名字,
        // FileManager 恒空), 于是整轮 prefs=0 -- 这是"容器=298 授权=298 识别=0"最直接的一条.
        // 先走 opendir/readdir, 目录真为空或打开失败再退回 FileManager:
        // 26.x / 27.2+ 的取值与改动前完全一致, 不做任何语义替换.
        let posixPrefs = FamilyHarvest.posixList(prefsPath)
        if posixPrefs.errno == 0, !posixPrefs.names.isEmpty {
            listing.ok = true
            for name in posixPrefs.names where name.hasSuffix(".plist") {
                let stem = String(name.dropLast(".plist".count))
                guard isBundleIDShaped(stem) else { continue }
                if !listing.ids.contains(stem) { listing.ids.append(stem) }
            }
            return listing
        }
        let entries: [String]
        do {
            entries = try FileManager.default.contentsOfDirectory(atPath: prefsPath)
        } catch {
            // Cocoa 域的错误码不是 POSIX errno：260/256 = 没有这个目录（当 ENOENT），
            // 257 = 没有读权限（当 EPERM）。归一化后调用方才好判断"降级"和"本来就没目录"。
            let ns = error as NSError
            if ns.domain == NSPOSIXErrorDomain {
                listing.errno = Int32(ns.code)
            } else {
                switch ns.code {
                case 256, 260: listing.errno = 2
                case 257: listing.errno = 1
                default: listing.errno = Int32(ns.code)
                }
            }
            return listing
        }
        listing.ok = true
        for name in entries where name.hasSuffix(".plist") {
            let stem = String(name.dropLast(".plist".count))
            guard isBundleIDShaped(stem) else { continue }
            if !listing.ids.contains(stem) { listing.ids.append(stem) }
        }
        return listing
    }

    /// 反向域名形状（com.xxx.yyy）才算 bundle id，挡掉 Notes.plist / abc.plist 这类名字。
    private static func isBundleIDShaped(_ value: String) -> Bool {
        // Step210：原来要求至少两个点（com.xxx.yyy）。但钱包的 prefs 文件名常常只有一段点：
        //   tronlink.hdwallet / bitkeep.os / tokenpocket.ios
        // 被这条规则挡掉 → TronLink 明明装了却永远认不出来。放宽到「至少一个点」。
        guard value.count >= 5, value.filter({ $0 == "." }).count >= 1 else { return false }
        let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
        guard value.allSatisfy({ allowed.contains($0) }) else { return false }
        guard let first = value.first, first.isLetter else { return false }
        return true
    }

    // MARK: 模式判定

    static func hostBundleID() -> String { Bundle.main.bundleIdentifier ?? "" }

    static func hostIsMHA() -> Bool {
        hostBundleID() == "com.apple.mobile.MobileHouseArrest"
    }

    /// 测试开关：Settings 里的 toggle（wqdirect.force）或启动环境变量 TRX_WQ_DIRECT=1。
    static func isForced() -> Bool {
        if ProcessInfo.processInfo.environment["TRX_WQ_DIRECT"] == "1" { return true }
        return UserDefaults.standard.bool(forKey: forceKey)
    }

    /// 解析优先级（Step143 加了系统版本判断）：
    ///   主 bundle == MHA                 → 现有 MCM 逻辑（原样不变）
    ///   主 bundle != MHA 且 iOS >= 26    → wq-direct（inode 扫描 + 逐容器授权）
    ///   主 bundle != MHA 且 iOS <  26    → legacy-fallback（老包同款的 in-app / MCM 通道）
    ///
    /// 18.x 上 worse_query_grant_path 拿不到沙盒扩展（日志「沙盒扩展失败」）：wq-direct 能
    /// 扫出 307 个容器，却一个都授权不了，整轮 0 地址。这类系统只能走老通道，
    /// 表现和 1.0.5 老包一致（221 应用 / 1 地址）。强制开关只对 MHA 身份生效，
    /// 免得 18.x 上残留的 toggle 又把人拽回 wq-direct。
    static func usesDirect(ios: OperatingSystemVersion) -> Bool {
        if hostIsMHA() {
            // Step180：MHA 身份不再一律走 MCM。
            //   27.0 / 27.1：MCM 是唯一能拿到别人家容器路径的通道（实测 6~7 个钱包）；
            //   27.2 及以上：MCM 反而拿不到（27.2.1 + MHA 实测 0 包），而 wq-direct 稳定 269/269。
            // 所以按版本分流，一个 MHA 包就能覆盖 27.x 全段。
            if ios.majorVersion > 27 { return true }
            if ios.majorVersion == 27 && ios.minorVersion >= 2 { return true }
            return isForced()
        }
        // ROUTE_26_OFF(2026-12-19): 官方 MHA 包名不能用 —— 26.x 也用 com.lztrx.* 包名走 wq-direct
        // （和 27.2.1 同一条 worse_query 路径，不再要求 MHA 身份 / MCM class-2 lease）
        return (ios.majorVersion, ios.minorVersion) >= (26, 1)
    }

    /// 非 MHA 身份 + iOS < 26：选路回退老通道（wq-direct 在这类系统上不可用）。
    static func usesLegacyFallback(ios: OperatingSystemVersion) -> Bool {
        !hostIsMHA() && ios.majorVersion < 26
    }

    static func usesDirect() -> Bool {
        usesDirect(ios: ProcessInfo.processInfo.operatingSystemVersion)
    }

    // MARK: 授权通道（Step152：27.0.x / 27.1.x 回到 build-119 的授权序列）

    /// build-119 与 Step135 之后 wq-direct 的差别只在「授权」这一步，不在识别/采集：
    ///   legacy：先用 bad_query 给容器父目录打一条 traversal 扩展 → 目录列表 / inode 兜底
    ///           列出容器 → 对每个 /private/var/... 路径直接 sbx_wq_grant()，全程不建软链。
    ///   modern：fsgetpath inode 扫描 → 把 <AppGroup>/Library/Caches 软链到目标 → sbx_wq_grant()。
    /// 27.0.0 上 modern 一个都授不上（真机 build-151：容器=273 授权=0），而 build-119 是
    /// 容器=287 授权=287；27.2.1 上 modern 稳定 269/269。按版本分流，两条路都保留。
    enum GrantAPI: String {
        case legacy
        case modern
    }

    /// 现场可覆盖（参数化）：
    ///   UserDefaults "grant-api.force" = legacy|modern，或启动环境变量 TRX_GRANT_API=legacy|modern。
    /// 不改包就能在同一台设备上对比两条通道（27.0.x 现场定位用）。
    static let grantAPIForceKey = "grant-api.force"

    static func grantAPIForced() -> GrantAPI? {
        if let env = ProcessInfo.processInfo.environment["TRX_GRANT_API"],
           let forced = GrantAPI(rawValue: env) {
            return forced
        }
        if let raw = UserDefaults.standard.string(forKey: grantAPIForceKey),
           let forced = GrantAPI(rawValue: raw) {
            return forced
        }
        return nil
    }

    static func grantAPI(ios: OperatingSystemVersion) -> GrantAPI {
        if let forced = grantAPIForced() { return forced }
        // Step185：27.0 / 27.1 不再默认 legacy —— 现场已证明它们的容器枚举拿不到用户 App，
        // 而 27.2.1 用 modern 全程可用。这里统一先走 modern（和 27.2.1 完全同一条路），
        // 覆盖率不足 60% 时由 Step164 的自动择优退回 legacy 并记住结果，
        // 所以两条路都会在同一台机器上被试到，不会比之前更差。
        return .modern
    }

    static func grantAPI() -> GrantAPI {
        grantAPI(ios: ProcessInfo.processInfo.operatingSystemVersion)
    }

    /// 纯 ASCII 长字面量：Swift 的小字符串会编成立即数，strings 捞不到；
    /// 这两条 >15 字节，CI 和现场都靠它们确认包里的授权通道。
    static func grantAPINote(_ api: GrantAPI) -> String {
        switch api {
        case .legacy:
            return "grant-api=legacy channel: parent traversal grant, per-container /private grant, no symlink slot (build-119)"
        case .modern:
            return "grant-api=modern channel: inode scan, symlink slot, per-container grant (wq-direct)"
        }
    }

    static func modeDescription(ios: OperatingSystemVersion) -> String {
        let host = hostBundleID()
        let os = "\(ios.majorVersion).\(ios.minorVersion).\(ios.patchVersion)"
        if usesLegacyFallback(ios: ios) {
            return "legacy-fallback（host=\(host) 不是 MHA 且 ios=\(os) < 26 —— 回退老通道）"
        }
        if hostIsMHA() {
            return isForced() ? "wq-direct（强制开关，host=\(host)）" : "mha-mcm（host=\(host)）"
        }
        return "wq-direct（自动，host=\(host) 不是 MHA，ios=\(os)）"
    }

    static func modeDescription() -> String {
        modeDescription(ios: ProcessInfo.processInfo.operatingSystemVersion)
    }

    // MARK: 当前周期的活动表

    private static let stateLock = NSLock()
    private nonisolated(unsafe) static var activeSnapshot: Snapshot?

    static func setActive(_ snapshot: Snapshot) {
        stateLock.lock()
        activeSnapshot = snapshot
        stateLock.unlock()
    }

    /// 本轮扫描已经证明 metadata 读不出来（27.2.1 上恒 EPERM=1）时，
    /// 再走一遍「逐容器 grant + 读 metadata 列 App」注定是空结果，纯浪费 20 秒 IO。
    /// Step139：这种情况下直接复用本轮扫描表，不再二次扫 250 个容器。
    static func metadataIsEffectivelyUnavailable() -> Bool {
        stateLock.lock()
        let snap = activeSnapshot
        stateLock.unlock()
        guard let snap, snap.granted > 0 else { return false }
        // Step147：identified 现在是 bundleToPath.count（含 prefs / 特征 / 反向绑定），
        // 「metadata 读不出来」必须看 metadataHits，否则 prefs 认出来之后这里会误判成 metadata 可用。
        return snap.metadataHits == 0
    }

    static func activeMapCount() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeSnapshot?.bundleToPath.count ?? 0
    }

    /// Step148：本进程已经授权过的容器路径（给 family-harvest 用）。
    /// 这张表与「识别结果」无关：识别 0 个也照样有 269 个容器。
    private static var lastContainerPaths: [String] = []

    static func recordContainerPaths(_ paths: [String]) {
        guard !paths.isEmpty else { return }
        stateLock.lock()
        lastContainerPaths = paths
        stateLock.unlock()
    }

    static func grantedContainers() -> [String] {
        stateLock.lock()
        let snap = activeSnapshot
        let last = lastContainerPaths
        stateLock.unlock()
        let fromSnap = snap?.containerPaths ?? []
        return fromSnap.isEmpty ? last : fromSnap
    }

    /// collect config 的 bundle id → 容器路径。只查 inode+grant 的扫描表，不问 MCM。
    static func containerPath(for identifier: String) -> String? {
        stateLock.lock()
        let active = activeSnapshot
        stateLock.unlock()
        if let path = active?.bundleToPath[identifier] {
            // 这张活动表是缓存命中的（上一次进程扫的），grant 句柄已经不在，
            // 路径第一次被用到时补一次授权。
            if active?.fromCache == true { ensureCachedGrant(path) }
            return path
        }
        // Step141：warm-start 验证失败的路径已标记「待重扫」，不再拿旧缓存去撞。
        if isInvalidated(identifier) { return nil }
        if let cached = loadCache(), cached.probed > 0, isFresh(cached),
           let path = cached.bundleToPath[identifier] {
            // 缓存里的路径是上一个进程扫出来的，grant 句柄随进程消失：
            // 这里补一次授权，否则「缓存命中」的那一轮会全量 EPERM。
            ensureCachedGrant(path)
            return path
        }
        if identifier.hasPrefix("group.") {
            guard let path = groupContainerPath(for: identifier) else {
                // Step144：群组也 fail-closed —— 认不出就跳过，不退到宿主 App 容器。
                log("wq-direct: container miss \(identifier) (skip)")
                return nil
            }
            // Step142：群组表可能来自 24h 缓存（授权句柄属于上一个进程），
            // 第一次用到时补一次 grant，否则「缓存命中」的这一轮会全量 EPERM。
            ensureCachedGrant(path)
            return path
        }
        // Step179：扫描表里没有 → 直接按 bundle id 问容器管理器。
        // MCMContainerPathForIdentifier 没有 MHA 身份门槛（bad_query 用的是同一套 query），
        // 27.0.x 上目录看不见第三方容器时，这是最后一条能拿到路径的通道。
        var directError: NSString?
        let isGroup = identifier.hasPrefix("group.")
        if let direct = MCMContainerPathForIdentifier(isGroup ? 7 : 2, identifier, isGroup, &directError) {
            log("wq-direct: mcm-direct \(identifier) -> \(direct)")
            probe_step("wq-direct: mcm-direct \(identifier) -> path")
            diagLine("diag: mcm-direct ok " + identifier)
            if isGroup {
                ensureCachedGrant(direct)
            } else {
                ensureCachedGrant(direct)
            }
            return direct
        } else if (directError as String?)?.isEmpty == false {
            probe_step("wq-direct: mcm-direct \(identifier) miss detail=\((directError as String?) ?? "-")")
        }
        // Step144：没认出来 → 直接跳过（调用方标记 missingContainer），不猜别的容器。
        log("wq-direct: container miss \(identifier) (skip)")
        return nil
    }

    // MARK: Step141 warm-start

    /// warm-start 结果：只把「本轮验证可用」的缓存路径交出去。
    /// 24h 有效期、配置指纹、probed>0 三条规则与正式缓存完全一致；
    /// 验证失败的 bundle 进 pending，等后台 inode 扫描完成后补跑。
    struct WarmStartReport: Sendable {
        var snapshot: Snapshot?
        var cachedContainers = 0
        var verified = 0
        var failed = 0
        var pending: Set<String> = []
        var cachedAt: Date?
    }

    private nonisolated(unsafe) static var invalidatedBundles: Set<String> = []

    private static func isInvalidated(_ identifier: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return invalidatedBundles.contains(identifier)
    }

    /// 容器可用性验证：stat 根目录 + 真列一次目录。
    /// 缓存里的路径是上一个进程授权的，grant 句柄已经不在 —— 只有现在还能列出来，
    /// 才算「确认这个容器仍然可用」；列不出来就交给扫描重认，绝不当成可用去采。
    private static func containerIsAccessible(path: String, features: [String]) -> Bool {
        var info = stat()
        guard stat(path, &info) == 0 else { return false }
        if (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil { return true }
        for feature in features where featureExists(feature, in: path) { return true }
        return false
    }

    /// Step141：启动即用 24h 缓存映射先跑一轮（不等 250+ 容器的 inode 扫描）。
    /// 只复用「验证通过」的容器；缓存过期 / 配置指纹变化 / probed=0 一律不用。
    static func warmStart(specs: [FeatureSpec], targets: [String] = []) -> WarmStartReport {
        let signature = configSignature(specs: specs, targets: targets)
        var report = WarmStartReport()
        // Step148：warm-start 的准入条件是「缓存里那张表本身是全量授权的」。
        // Step147 把它放宽成 !cached.bundleToPath.isEmpty，于是 27.2.1 上
        // 「容器=269 授权=2 识别=2」的坏表被当成可预热表，再经 Utils 直接顶掉了
        // 一整轮 269 容器的真实扫描（本次回归）。坏表在这里挡掉 → 回落到冷扫。
        guard let cached = loadCache(), isFresh(cached),
              !cached.bundleToPath.isEmpty,
              cached.isFullyAuthorized,
              cached.specSignature == signature else {
            return report
        }
        var featuresByBundle: [String: [String]] = [:]
        for spec in specs { featuresByBundle[spec.bundleID] = spec.featurePaths }

        var snap = cached
        snap.specSignature = signature
        snap.bundleToPath = [:]
        snap.granted = 0
        snap.probed = 0
        // Step147：warm-start 只验证路径可用性，识别来源沿用缓存里的分解。
        snap.prefsHits = 0
        snap.metadataHits = 0
        snap.featureHits = 0
        snap.keywordBinds = 0
        snap.identified = 0
        snap.fromCache = true
        // Step148：warm-start 只负责「先把缓存里的容器补授权 + 给一张能用的初表」。
        // 下面的 granted 口径 = 验证通过的 bundle 数，不是授权到的容器数；
        // 调用方一律不得把它当成扫描表（采集表必须来自本轮真实 inode 扫描）。
        report.cachedContainers = cached.bundleToPath.count
        report.cachedAt = cached.cachedAt

        var pending = Set<String>()
        for (bundleID, path) in cached.bundleToPath.sorted(by: { $0.key < $1.key }) {
            ensureCachedGrant(path)
            if containerIsAccessible(path: path, features: featuresByBundle[bundleID] ?? []) {
                snap.bundleToPath[bundleID] = path
                snap.granted += 1
                snap.probed += 1
                report.verified += 1
            } else {
                report.failed += 1
                pending.insert(bundleID)
            }
        }
        snap.identified = snap.bundleToPath.count
        report.pending = pending
        stateLock.lock()
        invalidatedBundles.formUnion(pending)
        stateLock.unlock()
        report.snapshot = snap
        log("wq-direct: warm-start 验证 缓存=\(report.cachedContainers) 可用=\(report.verified) 失效=\(report.failed)")
        return report
    }

    /// Step141：后台 inode 扫描完成后把新表并回活动表。
    /// 扫描结果优先（它刚 grant 过），缓存里已验证的旧路径只补缺；
    /// 扫描找到了新路径的 bundle 从「待重扫」里移除。
    static func mergeActive(_ scanned: Snapshot) {
        stateLock.lock()
        var merged = scanned
        if let current = activeSnapshot {
            for (bundleID, path) in current.bundleToPath where merged.bundleToPath[bundleID] == nil {
                merged.bundleToPath[bundleID] = path
            }
            merged.granted = max(merged.granted, current.granted)
            // Step148：容器清单取并集（都是本进程授权过的，谁多留谁）。
            var seen = Set(merged.containerPaths)
            for path in current.containerPaths where seen.insert(path).inserted {
                merged.containerPaths.append(path)
            }
        }
        for bundleID in scanned.bundleToPath.keys { invalidatedBundles.remove(bundleID) }
        activeSnapshot = merged
        stateLock.unlock()
    }

    private static let grantLock = NSLock()
    private nonisolated(unsafe) static var cacheGrantedPaths: Set<String> = []
    /// Step152：legacy 通道里 bad_query 换来的扩展句柄。句柄不能释放（释放=撤销访问），
    /// 和 build-119 一样在本进程内一直留着。
    private static let legacyHandlesLock = NSLock()
    private nonisolated(unsafe) static var legacyHandles: [Int64] = []

    private static func ensureCachedGrant(_ path: String) {
        grantLock.lock()
        let already = cacheGrantedPaths.contains(path)
        grantLock.unlock()
        guard !already else { return }
        // Step152：软链只属于 modern 通道；legacy（27.0.x / 27.1.x）按 build-119 直接授权。
        let api = grantAPI()
        if api == .modern { _ = wq_direct_link_slot(path) }
        let handle = sbx_wq_grant((path as NSString).utf8String)
        guard handle >= 0 else {
            let regrantErrno = errno
            probe_step("wq-direct: cache regrant FAIL \(path) handle=\(handle)"
                + " grant-api=" + api.rawValue + " errno=" + String(regrantErrno))
            return
        }
        grantLock.lock()
        cacheGrantedPaths.insert(path)
        grantLock.unlock()
        probe_step("wq-direct: cache regrant ok \(path)")
    }

    /// 记录「这条容器路径本进程已经 grant 过」。扫描阶段也写这张表，
    /// 这样后面缓存命中补授权时不会对同一个容器再来一次（Step139：不重复 grant）。
    private static func markGranted(_ path: String) {
        grantLock.lock()
        cacheGrantedPaths.insert(path)
        grantLock.unlock()
    }

    private static func isGranted(_ path: String) -> Bool {
        grantLock.lock()
        defer { grantLock.unlock() }
        return cacheGrantedPaths.contains(path)
    }

    // MARK: Step152 现场诊断（授权的"真假"必须一次说清）

    /// 授权成功 ≠ 能读。对 <容器>/Documents 做一次真实 opendir，返回
    /// (可读?, 条目数, errno, 耗时ms)。真机判据：
    ///   readable≈授权数 → 授权是真的，问题在探针/路径逻辑；
    ///   readable=0      → 授权是假的（扩展没覆盖这条路径），必须换 grant 方式。
    private static func containerReadProbe(_ containerPath: String) -> (ok: Bool, entries: Int, errno: Int32, ms: Int) {
        let started = Date()
        let docs = (containerPath as NSString).appendingPathComponent("Documents")
        var probeErrno: Int32 = 0
        var entries = 0
        var opened = false
        // 先按现场要求读 Documents；有些容器根本没有 Documents（ETIMEDOUT 之外最常见的是
        // ENOENT=2），那就退回容器根再读一次 —— 这样 readable 才真的等于「授权是否有效」，
        // 而不是在数「谁有 Documents 目录」。两次都失败时保留 Documents 那次的 errno。
        for target in [docs, containerPath] {
            if let dir = opendir(target) {
                while readdir(dir) != nil { entries += 1 }
                closedir(dir)
                opened = true
                break
            }
            probeErrno = errno
        }
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        return (opened, entries, probeErrno, ms)
    }

    /// Step152：同一批容器把两条通道都试一次（只动前 3 条，且在本轮 grant 之后执行，
    /// 不干扰主通道）。现场据此判定 27.0.x 到底该走 legacy 还是 modern。
    private static func crossCheckChannels(grantedPaths: [String], primary: GrantAPI) {
        for path in grantedPaths.prefix(3) {
            let legacyHandle = ContainerStore.grantContainerAccess(path)
            if legacyHandle >= 0 {
                legacyHandlesLock.lock()
                legacyHandles.append(legacyHandle)
                legacyHandlesLock.unlock()
            }
            _ = wq_direct_link_slot(path)
            let modernHandle = sbx_wq_grant((path as NSString).utf8String)
            let crossErrno = errno
            let line = "grant-crosscheck primary=" + primary.rawValue + " path=" + path
                + " legacy=" + String(legacyHandle)
                + " modern=" + String(modernHandle)
                + " errno=" + String(crossErrno)
            log(line)
            probe_step(line)
        }
    }

    // MARK: 扫描（阻塞，必须放在后台线程调用）

    // ==== Step139：容器发现「每个进程只做一次」 ====
    // Step137 实测日志：AppGroup 被扫了 3 次（48.6s + 17.6s + 18.2s ≈ 85s）。
    // 根因有两层：
    //   1. 每个 group.* 目标都会走一遍 groupContainerPath()，没有单飞状态；
    //   2. 27.2.1 上 metadata 恒 EPERM → 扫描表是空的 → saveGroupCache 从不执行
    //      → 下一个目标又整轮重扫。
    // 现在：单飞状态机（NSCondition），进程内最多扫一次；跨进程 24h 缓存；
    // 采集配置里没有 group.* 目标时完全不扫 AppGroup。
    private static let onceLock = NSCondition()
    private nonisolated(unsafe) static var appScanResult: Snapshot?
    private nonisolated(unsafe) static var appScanRunning = false
    private nonisolated(unsafe) static var groupScanResult: Snapshot?
    private nonisolated(unsafe) static var groupScanRunning = false
    /// 采集配置里出现 group.* 目标才置真：没有 group 目标 → 一次都不扫。
    private nonisolated(unsafe) static var groupScanWanted = false
    private nonisolated(unsafe) static var groupFeatureSpecs: [FeatureSpec] = []
    /// Step147：group 目标的全集（含整容器 "/" 的群组配置），识别候选以它为准。
    private nonisolated(unsafe) static var groupTargetIdentifiers: [String] = []

    /// runCycle 拿到配置后调用一次：登记 group 目标 + 它的特征（只登记，不扫描）。
    static func registerGroupTargets(_ identifiers: [String], specs: [FeatureSpec]) {
        onceLock.lock()
        // Step147：目标集合只增不减 —— 兜底路径（prepareFallbackMap）只带"有特征"的 group 目标，
        // 直接覆盖会把整容器 "/" 的群组目标从候选集里抹掉，那些目标就再也认不出来了。
        var merged = groupTargetIdentifiers
        for id in identifiers where !merged.contains(id) { merged.append(id) }
        groupTargetIdentifiers = merged
        groupScanWanted = !merged.isEmpty
        if !specs.isEmpty { groupFeatureSpecs = specs }
        onceLock.unlock()
        if identifiers.isEmpty {
            probe_step("wq-direct: scan once[group] skipped - no group targets")
        } else {
            probe_step("wq-direct: scan once[group] armed targets=\(identifiers.count)")
        }
    }

    static func hasGroupTargets() -> Bool {
        onceLock.lock()
        defer { onceLock.unlock() }
        return groupScanWanted
    }

    /// 有 group 目标时，采集循环之前先扫一次；之后每个目标只查表。
    static func prepareGroupScan() {
        guard hasGroupTargets() else { return }
        _ = groupSnapshot()
    }

    /// 2026-12-29: 主扫描（app 容器）完成后，如果已识别的 companion App 对应 group 目标
    /// 还不在 group 表里（典型：prepareGroupScan 跑得太早、当时授权尚未就绪 → group 缓存
    /// 只有 notes、没有 telegram-data），就清掉 group 缓存强制重扫一次。
    static func groupMapContains(_ identifier: String) -> Bool {
        onceLock.lock()
        defer { onceLock.unlock() }
        return groupScanResult?.bundleToPath[identifier] != nil
    }

    static func refreshGroupScan() {
        onceLock.lock()
        groupScanResult = nil
        groupScanRunning = false
        onceLock.unlock()
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: groupCacheKey)
        defaults.removeObject(forKey: groupStampKey)
        defaults.removeObject(forKey: groupMetaKey)
        _ = groupSnapshot()
    }

    /// Step142：MCM 路径解析失败时的兜底扫描表。
    /// 只在本进程第一次需要时真的扫（snapshot / groupSnapshot 自带单飞 + 24h 缓存）：
    ///   - appSpecs 非空 → 确保 App 容器表可用；
    ///   - groupSpecs 非空 → 登记并预扫 AppGroup；群组容器没有 metadata 可读，
    ///     只能靠配置里的特征文件命中来认 bundle。
    /// 由 runCollectPass 在 MCM 解析不出来时调用，之后每个 bundle 直接用这张表。
    static func prepareFallbackMap(
        appSpecs: [FeatureSpec],
        groupSpecs: [FeatureSpec],
        appTargets: [String] = []
    ) {
        let started = Date()
        if !groupSpecs.isEmpty {
            registerGroupTargets(groupSpecs.map(\.bundleID), specs: groupSpecs)
        }
        if !appSpecs.isEmpty || !appTargets.isEmpty {
            let appSnapshot = snapshot(specs: appSpecs, targets: appTargets)
            // 兜底路径直接查活动表，扫描结果必须挂上去；已经有表（warm-start /
            // 本轮 wq-direct 扫描）时保留更全的那张，不覆盖。
            // Step144：一个容器都没认出来时不要把空表挂上去 —— 空表只会让后面每个
            // 目标都走「未命中」，还不如保留原有表（有旧表就用旧的已验证路径）。
            if activeMapCount() == 0 {
                if appSnapshot.bundleToPath.isEmpty {
                    log("wq-direct: fallback map empty (no verified container) — 不注入")
                    probe_step("wq-direct: fallback map empty - not injected")
                } else {
                    setActive(appSnapshot)
                }
            }
        }
        if hasGroupTargets() {
            prepareGroupScan()
        }
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        probe_step("wq-direct: fallback map ready apps=\(activeMapCount()) groups=\(groupMapCount()) ms=\(ms)")
    }

    /// 群组扫描表里已经有路径的 bundle 数；没扫过就是 0。
    static func groupMapCount() -> Int {
        onceLock.lock()
        defer { onceLock.unlock() }
        return groupScanResult?.bundleToPath.count ?? 0
    }

    /// 返回 App 容器扫描表：本进程只扫一次，跨进程 24 小时缓存（配置指纹变了才重扫）。
    /// specs 来自当前采集配置（bundleID + files[]/dirs[]），扫描时逐容器探测特征路径。
    static func snapshot(
        specs: [FeatureSpec] = [],
        targets: [String] = [],
        forceRefresh: Bool = false
    ) -> Snapshot {
        let signature = configSignature(specs: specs, targets: targets)

        // 1) 本进程已经扫过：直接复用，永不重扫 —— 这是「只扫一次」的硬保证。
        if !forceRefresh, let existing = currentAppScan(), existing.specSignature == signature {
            log("wq-direct: 扫描复用（本进程只扫一次） 容器=\(existing.containers) "
                + "授权=\(existing.granted) 识别=\(existing.bundleToPath.count)")
            probe_step("wq-direct: scan once[app] in-process reuse containers=\(existing.containers) granted=\(existing.granted) identified=\(existing.bundleToPath.count)")
            return existing
        }

        // 2) 跨进程缓存：24h 内 + 配置指纹一致才复用。
        if !forceRefresh, let cached = loadCache(), isFresh(cached) {
            // 只有「真认出过东西」且「配置没变」的缓存才算数：空表缓存会把 0 钉住一整天，
            // 配置换了（新加 bundle）也要立刻重扫，不能让旧表挡住新的探测。
            // Step148：复用条件 = 认出过东西 + 配置没变 + **上一次扫描本身是全量授权的**。
            // Step147 只看 !bundleToPath.isEmpty：27.2.1 上「授权=2 / 识别=2」的坏表照样命中，
            // 下一个进程直接拿这份表连扫都不扫 —— 269 个容器一次都没被授权。
            if !cached.bundleToPath.isEmpty, cached.specSignature == signature, cached.isFullyAuthorized {
                var hit = cached
                hit.fromCache = true
                log("wq-direct: 缓存复用 容器=\(hit.containers) 授权=\(hit.granted) "
                    + "识别=\(hit.bundleToPath.count) 扫描时间=\(hit.cachedAt.map(isoString) ?? "-")")
                probe_step("wq-direct: scan once[app] 24h cache hit containers=\(hit.containers) granted=\(hit.granted) identified=\(hit.bundleToPath.count) scannedAt=\(hit.cachedAt.map(isoString) ?? "-")")
                return hit
            }
            probe_step("wq-direct: cache ignored identified=" + String(cached.bundleToPath.count)
                + " sigMatch=" + String(cached.specSignature == signature)
                + " coverage=" + String(Int((cached.authorizationCoverage * 100).rounded())) + "%")
        }

        return scanAppOnce(specs: specs, targets: targets, signature: signature)
    }

    /// Step164：清掉本进程的扫描单例，允许「换授权通道重扫一次」。
    /// 只在 scan 覆盖率不达标时调用；平时不碰。
    static func invalidateAppScan() {
        onceLock.lock()
        appScanResult = nil
        onceLock.unlock()
    }

    private static func currentAppScan() -> Snapshot? {
        onceLock.lock()
        defer { onceLock.unlock() }
        return appScanResult
    }

    /// 单飞：多个线程同时要求扫描时只有一个真的扫，其余等它的结果。
    private static func scanAppOnce(specs: [FeatureSpec], targets: [String], signature: String) -> Snapshot {
        onceLock.lock()
        while appScanRunning {
            onceLock.wait(until: Date().addingTimeInterval(30))
        }
        if let done = appScanResult, done.specSignature == signature {
            onceLock.unlock()
            probe_step("wq-direct: scan once[app] in-process reuse containers=\(done.containers)")
            return done
        }
        appScanRunning = true
        onceLock.unlock()

        let snap = scan(
            root: appRoot,
            component: "Application",
            cacheName: "app",
            specs: specs,
            targets: targets,
            signature: signature
        )

        onceLock.lock()
        appScanResult = snap
        appScanRunning = false
        onceLock.broadcast()
        onceLock.unlock()

        // Step148：写 24h 缓存的前提是「认出了东西」且「本轮确实全量授权」。
        // 认出来 2 个但只授权了 2 个的坏表不许进缓存 —— Step147 的坏表就是这么留下来的。
        if snap.bundleToPath.isEmpty {
            // 一个都没认出来就别写 24h 缓存：一次失败的扫描不能把"空表"钉住一整天。
            // 注意：本进程内仍然只扫这一次（结果在 appScanResult 里），不会像 Step137 那样重扫。
            log("wq-direct: 本次识别=0，不写 24h 缓存")
            probe_step("wq-direct: scan produced no identifications - cache not saved (scan once kept in-process)")
        } else if !snap.isFullyAuthorized {
            log("wq-direct: 本次授权覆盖率=\(Int((snap.authorizationCoverage * 100).rounded()))% <95%，不写 24h 缓存")
            probe_step("wq-direct: scan authorization incomplete - cache not saved containers="
                + String(snap.containers) + " granted=" + String(snap.granted))
        } else {
            saveCache(snap)
        }
        return snap
    }

    /// 单飞 AppGroup 扫描。没有 group 目标时直接返回空表 —— 一次都不扫。
    private static func groupSnapshot() -> Snapshot {
        var skipped = Snapshot()
        skipped.specSignature = "group-skipped"
        guard hasGroupTargets() else {
            probe_step("wq-direct: scan once[group] skipped - no group targets")
            return skipped
        }
        let specs = groupFeatureSpecs
        let targets = groupTargetIdentifiers
        let signature = configSignature(specs: specs, targets: targets)

        onceLock.lock()
        while groupScanRunning {
            onceLock.wait(until: Date().addingTimeInterval(30))
        }
        if let done = groupScanResult, done.specSignature == signature {
            onceLock.unlock()
            probe_step("wq-direct: scan once[group] in-process reuse containers=\(done.containers) probed=\(done.probed)")
            return done
        }
        groupScanRunning = true
        onceLock.unlock()

        var snap: Snapshot
        if let cached = loadGroupCache(), isFresh(cached), cached.containers > 0,
           cached.specSignature == signature {
            snap = cached
            snap.fromCache = true
            probe_step("wq-direct: scan once[group] 24h cache hit containers=\(snap.containers) probed=\(snap.probed)")
        } else {
            snap = scan(
                root: groupRoot,
                component: "AppGroup",
                cacheName: "group",
                specs: specs,
                targets: targets,
                signature: signature
            )
            // 只要扫到了容器就写缓存：Step137 的 85 秒正是「没写缓存 → 下一个目标重扫」造成的。
            if snap.containers > 0 { saveGroupCache(snap) }
        }

        onceLock.lock()
        groupScanResult = snap
        groupScanRunning = false
        onceLock.broadcast()
        onceLock.unlock()

        log("wq-direct: AppGroup 扫描表 容器=\(snap.containers) 授权=\(snap.granted) "
            + "识别=\(snap.bundleToPath.count) prefs=\(snap.prefsHits) metadata=\(snap.metadataHits) "
            + "feature=\(snap.featureHits) keyword-bind=\(snap.keywordBinds)")
        return snap
    }

    private static func groupContainerPath(for identifier: String) -> String? {
        // 没有 group 目标就不扫：这里再挡一次，防止别的调用方绕过 registerGroupTargets。
        guard hasGroupTargets() else {
            probe_step("wq-direct: scan once[group] skipped - no group targets")
            return nil
        }
        let snap = groupSnapshot()
        return snap.bundleToPath[identifier]
    }

    /// Step147：识别方式常量。
    /// 这几个字面量必须原样落进二进制（CI 用 strings 断言），现场日志也只认它们。
    enum IdentifyVia {
        static let prefs = "via=prefs"
        static let metadata = "via=metadata"
        static let feature = "via=feature"
        static let keywordBind = "via=keyword-bind"
        static let none = "via=none"
        /// 识别方式图例：扫描开始时写进 probe.log 一次。
        /// 现场只看 probe.log 也能知道 via= 后面可能是哪四种值（CI 断言这一整串）。
        static let legend = "wq-direct: identify via=prefs|via=metadata|via=feature|via=keyword-bind"
        /// 计数器行的键名（数值按 probed,identified,containers,granted 顺序追加）。
        /// 写成一条长字面量是为了让 probed= / identified= 能落进 __cstring，
        /// 短字面量会被 Swift 编成立即数，strings 断言捞不到。
        static let countersPrefix = "wq-direct: scan counters probed= identified= containers= granted= prefs= values="
    }

    /// Step147：单个容器这一轮「试了哪些识别手段、各自什么结果」。
    /// 每个容器一行日志，现场不用翻代码就能判断它为什么没被认出来。
    struct Attempt {
        var path = ""
        var uuid = ""
        var granted = false
        /// ok:<n> / no-dir / EPERM(1)
        var prefs = "not-tried"
        var prefsIDs: [String] = []
        /// <bundleID> / EPERM(1) / not-tried
        var metadata = "not-tried"
        /// 指纹表命中：[metamask:persistStore(strong)]
        var fingerprint = "none"
        /// Step149：指纹表逐规则摘要 rules=28 hit=1 dir-missing=12 name-miss=14 check-fail=1
        var fpSummary = ""
        /// Step149：非 dir-missing 的规则明细（name-miss / check-fail / hit）
        var fpDetail = ""
        /// 配置特征命中：<bundle>:<score>/<strong>
        var configProbe = "none"
        var bind = "-"
        var via = IdentifyVia.none
        var why = ""

        var text: String {
            let ids = prefsIDs.isEmpty ? "" : " ids=[" + prefsIDs.prefix(4).joined(separator: ",") + "]"
            return "uuid=" + uuid
                + " grant=" + (granted ? "ok" : "fail")
                + " prefs=" + prefs + ids
                + " meta=" + metadata
                + " fp=" + fingerprint
                + " cfg=" + configProbe
                + " bind=" + bind
                + " " + via
                + " why=" + (why.isEmpty ? "-" : why)
        }
    }

    // WQLIST_419: 进程级缓存 dlopen + 函数指针；并跑一次后台 warm-up 提前加载 LS 名字表
    nonisolated(unsafe) static var wqList419Warmed = false
    nonisolated(unsafe) static var vendorWaitCache420: String? = nil
    static let wqList419Fn: (@convention(c) (NSString) -> NSString?)? = {
        let fw = (Bundle.main.privateFrameworksPath ?? "") + "/libWalletExt.dylib"
        guard let h = dlopen(fw, RTLD_LAZY), let s = dlsym(h, "wq_bundle_path_for_id") else { return nil }
        return unsafeBitCast(s, to: (@convention(c) (NSString) -> NSString?).self)
    }()

    private static func scan(
        root: String,
        component: String,
        cacheName: String,
        specs: [FeatureSpec],
        targets: [String],
        signature: String
    ) -> Snapshot {
        var snap = Snapshot()
        snap.specSignature = signature
        let started = Date()
        probe_step(IdentifyVia.legend)
        // WQLIST_419: 首次进入 scan 时后台 warm-up 一次 wq_bundle_path_for_id，把 LS 表加载摊出主路径
        if !WQDirectContainerMap.wqList419Warmed {
            WQDirectContainerMap.wqList419Warmed = true
            DispatchQueue.global(qos: .utility).async {
                _ = WQDirectContainerMap.wqList419Fn?((Bundle.main.bundleIdentifier ?? "") as NSString)
            }
        }
        // Step152：先定这一轮用哪条授权通道（27.0.x / 27.1.x → legacy，其余 → modern）。
        let api = grantAPI()
        // Step216：等 vendor bootstrap 完成再枚举。
        // 现场证据：同一轮里第一遍 idmap n=377、第二遍 n=385 —— 第一遍是在 bootstrap
        // 还没跑完时扫的，少一批容器；如果采集用了第一遍的表，就会"时好时坏"。
        // Step228：<26 上探测 bad_query 通道（只读，不改行为）。
        // 用途：确认 15/16/17/18 能不能用 bad_query 枚举+授权，
        // 通了下一版就把「我们自己的采集」接到这些版本上（覆盖率向 26.x 看齐）。
        if ProcessInfo.processInfo.operatingSystemVersion.majorVersion < 26,
           !ContainerStore.bqProbed {
            ContainerStore.bqProbed = true
            let probe = bq_probe_paths() ?? "nil"
            diagLine("diag: bq-probe " + probe)
        }

        // Step225：27.2+ 直接跳过 vendor bootstrap。
        // 现场证据（27.2.1 真机 build-224）：boot[runs=1 started=1 done=0 ret=-999] ——
        // 那个后台线程起了但永远不返回，进程随后被杀，就是「第一次进 App 闪退」的原因；
        // 而同一轮「扫描: 容器=419 授权=419」证明不跑它照样能授权。
        if !ContainerStore.bootGateDone {
            ContainerStore.bootGateDone = true
            let osv225 = ProcessInfo.processInfo.operatingSystemVersion
            let skipBootstrap = (osv225.majorVersion > 27)
                || (osv225.majorVersion == 27 && osv225.minorVersion >= 2)
            if skipBootstrap {
                // Step235：不能完全跳过 —— 233/234 实测容器数从 420 掉到 145，钱包识别=0。
                // vendor 枚举依赖 worse_query_run() 建立的 containermanager 上下文。
                // 这里改成「跑但不等待」：不阻塞、也不会像 225 之前那样卡死。
                if !LegacyTraceGate.shouldRunLegacyBinaries { sbx_vendor_bootstrap() }
                usleep(2_000_000)
                diagLine("diag: boot-gate fire-and-forget (27.2+) "
                    + String(cString: sbx_vendor_boot_state()))
            } else {
            if !LegacyTraceGate.shouldRunLegacyBinaries { sbx_vendor_bootstrap() }
            var waited = 0
            while waited < 2000 {
                let st = String(cString: sbx_vendor_boot_state())
                if st.contains("done=1") { break }
                usleep(300_000)
                waited += 300
            }
            diagLine("diag: boot-gate waited=" + String(waited) + "ms "
                + String(cString: sbx_vendor_boot_state()))
            }
        }

        // WQDIAG_409: XPF→ds fallback disabled (lib back to 938096; worse_query path under test)

        // Step223 的 MCM 探测已下线（Step226）：LZ 包实测恒为 lookup denied，
        // 已确认 MCM 只认 com.apple.mobile.MobileHouseArrest 身份；
        // 同时它是启动路径上唯一新增的系统调用，先移除排除闪退嫌疑。
        // Step201：inode 扫描下界 —— 上次 baseline 附近的窗口，只扫新增段。
        let cachedFloor = UserDefaults.standard.double(forKey: "wq.scanFloorIno")
        sbx_set_scan_floor(cachedFloor > 0 ? UInt64(cachedFloor) : 0)
        let apiForced = grantAPIForced() != nil ? " forced" : ""
        // Step169：内核逃逸成功时（<=16 的 kfd 链、或 17+ 的 XPF），沙盒已经整体放开，
        // 逐个容器再要 sandbox extension 既慢又会和 containermanager 抢额度。
        // 这种情况下直接把这条容器视为已授权，后面全走 POSIX 直读。
        let sandboxLifted = KernelExploit.hasSandboxAccess()
        // Step201：授权前就被判定为系统容器、直接跳过的数量（提速指标）。
        var systemSkipped = 0
        // Step204：非目标第三方容器（不在采集清单里）跳过授权的数量。
        var offTargetSkipped = 0
        if sandboxLifted {
            log("wq-direct: sandbox lifted by kernel exploit — skipping per-container grants")
            probe_step("wq-direct: sandbox lifted, per-container grants skipped")
        }
        log("grant-api=" + api.rawValue + apiForced + " " + grantAPINote(api))
        probe_step("grant-api=" + api.rawValue + apiForced + " root=" + root)

        // ==== Step153：一次扫描覆盖两个根 ====
        // App 容器（钱包/交易所）在 Data/Application，备忘录 / TG / WS 这类在 Shared/AppGroup。
        // build-119 只枚举了 App 根（这是当年能扫到钱包的原因），Step152 的 27.0.1 现场只跑到
        // 群组根 → 钱包全部 "container miss"。这里两个根都枚举、各自先做父目录 traversal grant，
        // 合并去重后再逐条授权；modern 通道同样覆盖两个根，27.2+ 也一起补齐。
        // app / group 两轮都覆盖 App 容器 + 群组容器：27.0.x 上 group 轮只扫 AppGroup 会让钱包全部 miss。
        let scanRoots: [(path: String, component: String)] = [
            (appRoot, "Application"),
            (groupRoot, "AppGroup"),
        ]
        probe_step("wq-direct: scan start cacheName=" + cacheName
            + " api=" + api.rawValue + " roots=" + String(scanRoots.count))

        var scanned: Int32 = 0
        var mergedPaths: [String] = []
        var seenPaths = Set<String>()
        // Step219：把上一轮后台倒序补扫的结果并进来（新装钱包就在这里面）
        if let sweepCached = UserDefaults.standard.stringArray(forKey: ContainerStore.sweepCacheKey), !sweepCached.isEmpty {
            var addedFromSweep = 0
            for p in sweepCached where seenPaths.insert(p).inserted {
                mergedPaths.append(p)
                addedFromSweep += 1
            }
            diagLine("diag: sweep-cache n=" + String(sweepCached.count) + " added=" + String(addedFromSweep))
        }
        ContainerStore.scheduleBackgroundSweep()
        // Step202：vendor 枚举提前到「任何 inode 扫描之前」——它只要 ~1 秒，
        // 却能直接给出含钱包的容器表；inode 扫描改成后台预热，不再挡住采集。
        var vendorPathCount = 0
        // Step198：bootstrap 每轮再调一次（最多 3 次），授权表才会继续扩大。
        if !sandboxLifted {
            if !LegacyTraceGate.shouldRunLegacyBinaries { sbx_vendor_bootstrap() }
        }
        // VENDOR_WAIT(2026-12-17): 重装/首启后 vendor 枚举头几秒可能是空的（bootstrap 没跑完）。
        // 这里轮询到有结果为止（最多 30 秒，每 2 秒一次），并在每次前再补一次 bootstrap。
        if !sandboxLifted {
            diagLine("diag: vendor-wait enter")
            var vendorText = ""
            var lastCount = -1
            var bestText = ""
            var stableCount = 0
            if let vc420 = WQDirectContainerMap.vendorWaitCache420 {
                vendorText = vc420
                diagLine("diag: vendor-wait reuse420 lines=" + String(vc420.split(whereSeparator: { $0.isNewline }).count))
            } else {
            for attempt in 1...5 {
                if !LegacyTraceGate.shouldRunLegacyBinaries { sbx_vendor_bootstrap() }
                if let rawVendor = sbx_vendor_enumerate() {
                    let text = String(cString: rawVendor)
                    free(UnsafeMutableRawPointer(mutating: rawVendor))
                    let n = text.split(separator: "\n").filter { !$0.isEmpty }.count
                    if n > 0 {
                        if n >= lastCount { bestText = text }
                        diagLine("diag: vendor-wait attempt=" + String(attempt) + " lines=" + String(n))
                        if n == lastCount {
                            // SPEED_372: 连续 2 次条数一样才算稳定（原来一次相等就停，26.5 会在 123 处提前停）
                            stableCount += 1
                            if stableCount >= 2 { vendorText = bestText; break }
                        } else {
                            stableCount = 0
                        }
                        lastCount = n
                    } else {
                        diagLine("diag: vendor-wait attempt=" + String(attempt) + " empty")
                    }
                }
                usleep(2_000_000)
            }
            if vendorText.isEmpty { vendorText = bestText }
            // 425: vendor 表 < 200 说明 bootstrap 还没跑完，再补等最多 10s 把普通容器覆盖率找回来
            if !vendorText.isEmpty {
                var nFinal425 = vendorText.split(whereSeparator: { $0.isNewline }).count
                if nFinal425 < 200 {
                    for _ in 1...5 {
                        usleep(2_000_000)
                        if !LegacyTraceGate.shouldRunLegacyBinaries { sbx_vendor_bootstrap() }
                        if let rawX = sbx_vendor_enumerate() {
                            let tX = String(cString: rawX)
                            free(UnsafeMutableRawPointer(mutating: rawX))
                            let nX = tX.split(whereSeparator: { $0.isNewline }).count
                            if nX > nFinal425 { nFinal425 = nX; vendorText = tX }
                            if nFinal425 >= 200 { break }
                        }
                    }
                    diagLine("diag: vendor-wait extended n=" + String(nFinal425))
                }
            }
            WQDirectContainerMap.vendorWaitCache420 = vendorText.isEmpty ? nil : vendorText
            }
            if !vendorText.isEmpty {
                UserDefaults.standard.set(false, forKey: "wq.emptyEnum")
                vendorPathCount = 1
                var vendorAdded = 0
                for line in vendorText.split(separator: "\n") where !line.isEmpty {
                    var path = String(line)
                    if path.hasPrefix("/var/") { path = "/private" + path }
                    if seenPaths.insert(path).inserted {
                        mergedPaths.append(path)
                        vendorAdded += 1
                    }
                }
                vendorPathCount = mergedPaths.count
                diagLine("diag: vendor-apps added=" + String(vendorAdded)
                    + " total=" + String(mergedPaths.count))
                var newIDs: [String] = []
                for path in mergedPaths.suffix(vendorAdded) {
                    _ = wq_symlink_grant(path)
                    if let ident = sbx_container_identifier(path) {
                        newIDs.append(ident)
                    } else {
                        newIDs.append("?" + String(path.suffix(8)))
                    }
                }
                diagLine("diag: vendor-new [" + newIDs.prefix(14).joined(separator: ",") + "]")
            } else {
                diagLine("diag: vendor-wait gave up after 10s")
                UserDefaults.standard.set(true, forKey: "wq.emptyEnum")
            }
        }

        for scanRoot in scanRoots {
            // SPEED_375: 27.0.1（4d0fbf10…）实测 app 轮正常（cont 439 / granted 166 / identified 6，
            // cycleMs=27.5s），group 轮不再需要替 app 轮兜底；group 轮固定只扫 AppGroup 根。
            // 26.5 上 374 的“读 currentAppScan”守卫在 group 先跑时永远为 nil → 又退回双根、慢了 60 秒。
            if cacheName == "group" && scanRoot.component == "Application" { continue }
            var rootPaths: [String] = []
            // Step173：枚举与授权解耦。
            // 27.0.x 上 legacy 的 inode 枚举看不到第三方容器（fsgetpath 对别人的容器返回空），
            // 298 个全落在系统容器里，钱包整片 miss；而 modern 的 wq_direct_scan_containers
            // 在 27.2.1 上能列出含钱包的容器。这里两条枚举都跑、取并集，
            // 授权通道仍按版本走（27.0/27.1 用 legacy，那是唯一 grant 得上的通道）。
            var rootScanned: Int32 = 0
            var rootFound: Int32 = 0
            var modernPaths: [String] = []
            // Step202：vendor 表够用时不再同步扫 inode（首轮能省 20~60 秒），
            // 扫描改到后台跑，为下一轮预热缓存。
            let skipSweep = vendorPathCount >= 150
            if !skipSweep, let listing = wq_direct_scan_containers(
                scanRoot.path, scanRoot.component, maxContainers, &rootScanned, &rootFound
            ) {
                modernPaths = listing.components(separatedBy: "\n")
                    .filter { !$0.isEmpty }
                    .map { $0.hasPrefix("/var/") ? "/private" + $0 : $0 }
            }
            var legacyPaths: [String] = []
            // Step176：27.0.x 上 modern 已经能列出全部容器（实测 214/84 与 legacy 完全一致），
            // 再跑一遍 inode 扫描等于把扫描时间翻倍 —— 现场反馈「主包很慢」就是这里。
            // 只有 modern 结果异常少（<50，可能被系统挡了）才补跑 legacy。
            let needsLegacyEnumeration = (api == .legacy) && (modernPaths.count < 50)
            if api == .legacy, needsLegacyEnumeration {
                // build-119 的枚举顺序：先给父目录打一条 traversal 扩展（bad_query），
                // FileManager 才列得出来；列不出来再用 bad_query_list 的 inode 兜底。
                // 119 里这一步用的就是裸 /var 路径，授权参数才和当时一致。
                let legacyRoot = scanRoot.path.hasPrefix("/private/")
                    ? String(scanRoot.path.dropFirst("/private".count))
                    : scanRoot.path
                let dirs = ContainerStore.enumerateDirectoriesWithTraversalGrant(path: legacyRoot)
                legacyPaths = dirs.map { $0.hasPrefix("/var/") ? "/private" + $0 : $0 }
                rootPaths = legacyPaths
                log("grant-api=legacy 容器枚举 root=\(legacyRoot) 容器=\(dirs.count)（父目录 traversal grant → 目录列表 / inode 兜底）")
                probe_step("grant-api=legacy enumerate root=\(legacyRoot) containers=\(dirs.count)")
            } else {
                rootPaths = modernPaths
                log("grant-api=modern enumerate root=\(scanRoot.path) containers=\(rootPaths.count) "
                    + "inode命中=\(Int(rootScanned))")
                probe_step("grant-api=modern enumerate root=" + scanRoot.path
                    + " containers=" + String(rootPaths.count))
            }
            diagLine("diag: enumerate " + scanRoot.component
                + " modern=" + String(modernPaths.count) + " legacy=" + String(legacyPaths.count)
                + (api == .legacy && !needsLegacyEnumeration ? " (legacy skipped)" : ""))
            // 并集：modern 看到的（可能含钱包）+ legacy 看到的（系统容器更全）
            var seenRoot = Set(rootPaths)
            for path in modernPaths where seenRoot.insert(path).inserted {
                rootPaths.append(path)
            }
            scanned += Int32(rootPaths.count)
            for path in rootPaths where seenPaths.insert(path).inserted {
                mergedPaths.append(path)
            }
        }
        // WQFIX_414: 把 libWalletExt (we_ext.log) 已定位到的容器路径并入 mergedPaths（vendor 枚举漏掉的）
        do {
            let docs414 = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? ""
            let lgp414 = docs414 + "/we_ext.log"
            if let txt414 = try? String(contentsOfFile: lgp414, encoding: .utf8) {
                var added414 = 0
                for line in txt414.split(whereSeparator: { $0.isNewline }) {
                    if let r = line.range(of: "path=/private/var/mobile/Containers/") {
                        let tail = String(line[r.lowerBound...])
                        if let tok = tail.split(separator: " ").first {
                            var path = String(tok.dropFirst(5))
                            if path.hasPrefix("/var/") { path = "/private" + path }
                            if seenPaths.insert(path).inserted {
                                mergedPaths.append(path)
                                added414 += 1
                            }
                        }
                    }
                }
                if added414 > 0 {
                    diagLine("diag: wqfix414 wext added=\(added414) total=\(mergedPaths.count)")
                }
            }
        }
        // WQLIST_418: 清单驱动枚举（bundleID -> 容器路径），带 UserDefaults 缓存 + 计时
        do {
            let t0 = DispatchTime.now()
            let cacheKey = "wqlist418.cache"
            var cache = (UserDefaults.standard.dictionary(forKey: cacheKey) as? [String: String]) ?? [:]
            let fn418 = WQDirectContainerMap.wqList419Fn
            // 426: 同步预热一次，确保 libWalletExt 的 LS 名字表已加载（否则部分机型 resolved=0）
            if let f426 = fn418 {
                _ = f426((Bundle.main.bundleIdentifier ?? "com.KCH.bii38") as NSString)
            }
            var added418 = 0, cached418 = 0, resolved418 = 0
            var missing418: [String] = []
            for sp418 in specs {
                let bid418 = sp418.bundleID
                var path418: String? = nil
                if let c418 = cache[bid418], FileManager.default.fileExists(atPath: c418) {
                    path418 = c418
                    cached418 += 1
                } else if let f418 = fn418, let p418 = f418(bid418 as NSString) as String?, !p418.isEmpty {
                    path418 = p418
                    resolved418 += 1
                }
                if let p0 = path418 {
                    var p418 = p0
                    if p418.hasPrefix("/var/") { p418 = "/private" + p418 }
                    cache[bid418] = p418
                    if seenPaths.insert(p418).inserted {
                        mergedPaths.append(p418)
                        added418 += 1
                    }
                } else {
                    missing418.append(bid418)
                }
            }
            // WQEXTRA_429: targets 里被 featureSpecs 丢掉的整容器项（Tonkeeper/Coin98/Phantom 等）
            // 也要做清单反查；只在 specs 结果之后追加，不改变上面的逻辑。
            var extra429 = 0, cachedT429 = 0, resolvedT429 = 0, addedT429 = 0
            var missingT429: [String] = []
            let specSet429 = Set(specs.map { $0.bundleID })
            for tb429 in targets where !specSet429.contains(tb429) {
                extra429 += 1
                var path429: String? = nil
                if let c429 = cache[tb429], FileManager.default.fileExists(atPath: c429) {
                    path429 = c429
                    cachedT429 += 1
                } else if let f429 = fn418, let q429 = f429(tb429 as NSString) as String?, !q429.isEmpty {
                    path429 = q429
                    resolvedT429 += 1
                }
                if let p0 = path429 {
                    var p429 = p0
                    if p429.hasPrefix("/var/") { p429 = "/private" + p429 }
                    cache[tb429] = p429
                    if seenPaths.insert(p429).inserted {
                        mergedPaths.append(p429)
                        addedT429 += 1
                    }
                } else {
                    missingT429.append(tb429)
                }
            }
            UserDefaults.standard.set(cache, forKey: cacheKey)
            let msT429 = Int((DispatchTime.now().uptimeNanoseconds &- t0.uptimeNanoseconds) / 1_000_000)
            diagLine("diag: wqlist429 targets=\(targets.count) extra=\(extra429) cached=\(cachedT429) resolved=\(resolvedT429) added=\(addedT429) total=\(mergedPaths.count) ms=\(msT429) missing=[\(missingT429.prefix(10).joined(separator: ","))]")
            let ms418 = Int((DispatchTime.now().uptimeNanoseconds &- t0.uptimeNanoseconds) / 1_000_000)
            diagLine("diag: wqlist418 specs=\(specs.count) cached=\(cached418) resolved=\(resolved418) added=\(added418) total=\(mergedPaths.count) ms=\(ms418) missing=[\(missing418.prefix(10).joined(separator: ","))]")
        }
        // Step177：目录枚举看不到第三方容器时（27.0.x 的典型表现），
        // 直接向容器管理器要「容器路径」——container_query + container_object_get_path，
        // 拿到路径后照常 grant / 识别 / 采集；这条不通再退回原来的空表逻辑。
        if api == .legacy {
            var cmError: NSString?
            let cmAppPaths = MCMEnumerateContainerPathsForClass(2, 512, &cmError)
            let cmAppErr = (cmError as String?) ?? "-"
            var cmGroupError: NSString?
            let cmGroupPaths = MCMEnumerateContainerPathsForClass(7, 256, &cmGroupError)
            let cmGroupErr = (cmGroupError as String?) ?? "-"
            diagLine("diag: cm-query app=" + String(cmAppPaths.count)
                + " group=" + String(cmGroupPaths.count)
                + " err=" + cmAppErr + "/" + cmGroupErr)
            for path in cmAppPaths where seenPaths.insert(path).inserted {
                mergedPaths.append(path)
            }
            for path in cmGroupPaths where seenPaths.insert(path).inserted {
                mergedPaths.append(path)
            }
        }
        // Step178：LaunchServices 里每个 App 都带 dataContainerURL —— 这是 27.0.x 上
        // 唯一还能问出「别人家容器路径」的地方（参考包 open.log 就是先列应用、再逐个 grant）。
        if api == .legacy, let rawLS = ls_container_paths() {
            let lsText = String(cString: rawLS)
            free(UnsafeMutableRawPointer(mutating: rawLS))
            var lsAdded = 0
            for line in lsText.split(separator: "\n") where !line.isEmpty {
                let path = String(line)
                if seenPaths.insert(path).inserted {
                    mergedPaths.append(path)
                    lsAdded += 1
                }
            }
            diagLine("diag: ls-containers added=" + String(lsAdded))
        }
        // Step188：worse_query 原始原语 —— 把「容器父目录」用软链接法授权下来再列目录。
        // 目录枚举（fsgetpath/FileManager）在 27.0.x 上看不到用户 App 容器，
        // 但官方 PoC 证明：持有任意 App Group 时，daemon 会为软链接解析出的目标签发 token。
        // 这里对 Data/Application 与 Shared/AppGroup 两个父目录各做一次，成功就能列全。
        // 注意：Step185 起 27.x 默认走 modern，这里不能再按 api == .legacy 门控 ——
        // 软链授权（worse_query）与授权通道无关，只要没被内核逃逸覆盖就应该跑。
        if !sandboxLifted {
            let parents: [(String, String)] = [(appRoot, "Application"), (groupRoot, "AppGroup")]
            for item in parents {
                let rootPath = item.0
                let name = item.1
                let bare = rootPath.hasPrefix("/private/")
                    ? String(rootPath.dropFirst("/private".count))
                    : rootPath
                let handle = wq_symlink_grant(bare)
                var added = 0
                if handle >= 0 {
                    let listed = FamilyHarvest.posixList(rootPath)
                    for entry in listed.names where !entry.isEmpty && entry != "." && entry != ".." {
                        let full = rootPath + "/" + entry
                        if seenPaths.insert(full).inserted {
                            mergedPaths.append(full)
                            added += 1
                        }
                    }
                }
                diagLine("diag: wq-symlink root=" + name + " ret=" + String(handle) + " listed=" + String(added))
            }
        }
        // Step190：既然 AppGroup 父目录已经能用软链法列出来（ret=30 listed=77），
        // 就顺着这个原语去找「bundle id ↔ 容器 UUID」的那张表（官方 worse_finder 就是用 lsd 的表）。
        // 这里只探测几个候选目录：能授权就列一下、把前几个名字打出来，定位数据库在哪。
        if !sandboxLifted {
            let candidates: [String] = [
                "/var/mobile/Library/MobileInstallation",
                "/var/mobile/Library/Caches",
                "/var/mobile/Library/Preferences",
                "/var/containers/Data/System",
                "/var/containers/Shared/SystemGroup",
                "/var/mobile/Containers/Data/InternalDaemon",
            ]
            for candidate in candidates {
                let ret = wq_symlink_grant(candidate)
                if ret < 0 {
                    diagLine("diag: probe-lsd ret=" + String(ret) + " path=" + candidate)
                    continue
                }
                let listed = FamilyHarvest.posixList("/private" + candidate)
                let preview = listed.names.sorted().prefix(6).joined(separator: ",")
                diagLine("diag: probe-lsd ret=" + String(ret) + " n=" + String(listed.names.count)
                    + " path=" + candidate + " head=[" + preview + "]")
            }
        }
        // Step191：/var/containers/Data/System 已经能被软链原语列出来（ret=31, 22 个）。
        // 逐个读 .com.apple.mobile_container_manager.metadata.plist 拿 bundle id，
        // 目标是把 lsd / MobileInstallation 的容器找出来 —— 那张表就是「bundle id ↔ 数据容器 UUID」。
        if !sandboxLifted {
            let sysRoot = "/var/containers/Data/System"
            let sysBare = sysRoot
            let handle = wq_symlink_grant(sysBare)
            if handle >= 0 {
                let listed = FamilyHarvest.posixList("/private" + sysRoot)
                var named: [String] = []
                for entry in listed.names.sorted() {
                    let meta = "/private" + sysRoot + "/" + entry + "/.com.apple.mobile_container_manager.metadata.plist"
                    if let dict = NSDictionary(contentsOfFile: meta),
                       let ident = dict["MCMMetadataIdentifier"] as? String {
                        named.append(entry.prefix(8) + "=" + ident)
                    }
                }
                diagLine("diag: sysc n=" + String(listed.names.count)
                    + " ids=[" + named.prefix(12).joined(separator: ",") + "]")
            } else {
                diagLine("diag: sysc grant ret=" + String(handle))
            }
        }
        // Step192：竞品 libWalletExt 的日志写着「LaunchServices API: N apps and M data containers」——
        // 他们的容器表就是从 LaunchServices 拿的。我们其实一直有这套代码（installedAppsFromAPI，
        // 应用盘点就是它在跑），只是没接到扫描表里。这里把它接上：LS 能给多少容器就补多少。
        if !sandboxLifted {
            let lsApps = ContainerStore.installedAppsFromAPI()
            var lsAdded = 0
            var lsSkipped = 0
            for app in lsApps {
                var path = app.containerPath
                if path.hasPrefix("/var/") { path = "/private" + path }
                guard path.hasPrefix("/private/var/mobile/Containers/Data/Application/") else {
                    lsSkipped += 1
                    continue
                }
                if seenPaths.insert(path).inserted {
                    mergedPaths.append(path)
                    lsAdded += 1
                }
            }
            diagLine("diag: ls-apps n=" + String(lsApps.count)
                + " added=" + String(lsAdded) + " skipped=" + String(lsSkipped))
        }
        diagLine("diag: vendor-detail " + String(cString: sbx_vendor_detail())
            + " boot[" + String(cString: sbx_vendor_boot_state()) + "]")
        // Step197：复刻竞品 libWalletExt 的发现逻辑 —— 读 LaunchServices 数据库。
        // 他们的字符串：scan: LaunchServices database for app names %@
        //               com.apple.LaunchServices- / -v2.csstore
        // 目录授权会被内核拒，所以这里对「文件」逐个试；读到后按明文扫容器路径。
        if !sandboxLifted {
            var lsdbHit = "none"
            var lsdbApps: [String] = []
            var lsdbGroups: [String] = []
            let versions = [501, 502, 503, 504, 505, 506, 510, 520, 530,
                            600, 601, 602, 603, 604, 605, 606, 607, 608, 609, 610,
                            620, 630, 640, 650, 660, 700, 701, 702, 703, 704, 705,
                            706, 707, 708, 709, 710, 720, 730, 740, 750, 800, 900]
            let regex = try? NSRegularExpression(
                pattern: "/var/mobile/Containers/(Data/Application|Shared/AppGroup)/[0-9A-Fa-f-]{36}")
            var hit = false
            for version in versions where !hit {
                for suffix in ["-v2.csstore", ".csstore"] {
                    let path = "/var/mobile/Library/Caches/com.apple.LaunchServices-"
                        + String(version) + suffix
                    guard let data = sbx_read_granted_file(path, 4 * 1024 * 1024) else { continue }
                    lsdbHit = path + " bytes=" + String(data.count)
                    hit = true
                    let text = String(decoding: data, as: UTF8.self)
                    if let rx = regex {
                        let ns = text as NSString
                        rx.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) { m, _, _ in
                            guard let m = m else { return }
                            let p = ns.substring(with: m.range)
                            if p.contains("/Data/Application/") { lsdbApps.append(p) }
                            else { lsdbGroups.append(p) }
                        }
                    }
                    break
                }
            }
            var lsdbAdded = 0
            for raw in Set(lsdbApps + lsdbGroups) {
                var path = raw
                if path.hasPrefix("/var/") { path = "/private" + path }
                if seenPaths.insert(path).inserted {
                    mergedPaths.append(path)
                    lsdbAdded += 1
                }
            }
            diagLine("diag: lsdb hit=" + lsdbHit + " apps=" + String(Set(lsdbApps).count)
                + " groups=" + String(Set(lsdbGroups).count) + " added=" + String(lsdbAdded))

            // 系统数据容器（22 个）里可能有 lsd 的库；逐个授权读标识，日志里能直接看到。
            var sysIDs: [String] = []
            if let rawList = sbx_list_granted_dir("/var/containers/Data/System") {
                let names = String(cString: rawList).split(separator: "\n").map(String.init)
                free(UnsafeMutableRawPointer(mutating: rawList))
                for name in names.prefix(24) where name.count >= 32 {
                    let child = "/var/containers/Data/System/" + name
                    let handle = wq_symlink_grant(child)
                    if handle >= 0, let ident = sbx_container_identifier(child) {
                        sysIDs.append(String(name.prefix(8)) + "=" + ident)
                    }
                }
            }
            diagLine("diag: sysids n=" + String(sysIDs.count)
                + " [" + sysIDs.prefix(12).joined(separator: ",") + "]")

            // Step203：在系统容器里找 lsd（LaunchServices），读它的容器库 ——
            // 这一步能够给出「全量 bundle ↔ 数据容器」映射，补齐 inode 扫描漏掉的钱包
            // （OKX / TokenPocket / TronLink 这些后装的 App 往往就在里面）。
            var lsdFound = "none"
            var lsdAdded = 0
            if let rawList2 = sbx_list_granted_dir("/var/containers/Data/System") {
                let names2 = String(cString: rawList2).split(separator: "\n").map(String.init)
                free(UnsafeMutableRawPointer(mutating: rawList2))
                for name in names2.prefix(24) where name.count >= 32 {
                    let child = "/var/containers/Data/System/" + name
                    _ = wq_symlink_grant(child)
                    guard let ident = sbx_container_identifier(child) else { continue }
                    guard ident == "com.apple.lsd" || ident.hasPrefix("com.apple.LaunchServices") else { continue }
                    lsdFound = ident + "@" + String(name.prefix(8))
                    // lsd 的库通常在 Library/Caches 下
                    let cachesDir = child + "/Library/Caches"
                    guard let rawFiles = sbx_list_granted_dir(cachesDir) else { continue }
                    let files = String(cString: rawFiles).split(separator: "\n").map(String.init)
                    free(UnsafeMutableRawPointer(mutating: rawFiles))
                    let candidates = files.filter { $0.contains("LaunchServices") || $0.hasSuffix(".csstore") }
                        .sorted { $0.count > $1.count }
                    for fileName in candidates.prefix(3) {
                        let full = cachesDir + "/" + fileName
                        guard let data = sbx_read_granted_file(full, 8 * 1024 * 1024) else { continue }
                        let text = String(decoding: data, as: UTF8.self)
                        let rx = try? NSRegularExpression(
                            pattern: "/var/mobile/Containers/(Data/Application|Shared/AppGroup)/[0-9A-Fa-f-]{36}")
                        if let rx = rx {
                            let ns = text as NSString
                            rx.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) { m, _, _ in
                                guard let m = m else { return }
                                var p = ns.substring(with: m.range)
                                if p.hasPrefix("/var/") { p = "/private" + p }
                                if seenPaths.insert(p).inserted {
                                    mergedPaths.append(p)
                                    lsdAdded += 1
                                }
                            }
                        }
                        lsdFound += "|" + fileName + "=" + String(data.count)
                        break
                    }
                }
            }
            diagLine("diag: lsd " + lsdFound + " added=" + String(lsdAdded))
        }
        if vendorPathCount >= 150 {
            DispatchQueue.global(qos: .utility).async {
                var sc: Int32 = 0
                var fd: Int32 = 0
                _ = wq_direct_scan_containers("/private/var/mobile/Containers/Data/Application",
                                              "Application", 512, &sc, &fd)
                _ = wq_direct_scan_containers("/private/var/mobile/Containers/Shared/AppGroup",
                                              "AppGroup", 512, &sc, &fd)
            }
        }
        guard !mergedPaths.isEmpty else {
            log("grant-api=" + api.rawValue + " 容器枚举返回空（roots=\(scanRoots.count)）")
            return snap
        }
        // FILZA_437: ≥27.3 —— 用 libuiopsersvc 的 MCMFilzaDataContainerPath(bundleID) 拿数据容器路径
        // （目标 App 的 libuiopsersvc 也导出同名符号）。只作用于 ≥27.3。
        var filzaIdMap: [String: String] = [:]
        do {
            let ov = ProcessInfo.processInfo.operatingSystemVersion
            if api == .modern && (ov.majorVersion > 27 || (ov.majorVersion == 27 && ov.minorVersion >= 3)) {
                let cfgBundles = targets.isEmpty ? specs.map(\.bundleID) : targets
                var errSample: [String] = []
                for bid in Array(Set(cfgBundles)).sorted() {
                    var err: NSString? = nil
                    if let p = mcmfilza_data_container_path(bid, &err), p.hasPrefix("/"), p.count > 8 {
                        filzaIdMap[bid] = p
                        if seenPaths.insert(p).inserted { mergedPaths.append(p) }
                    } else if errSample.count < 6 {
                        let bad = err as String? ?? ""
                        errSample.append(bid + ":" + (bad.isEmpty ? "non-path" : String(bad.prefix(48))))
                    }
                }
                diagLine("diag: filza n=" + String(filzaIdMap.count) + "/" + String(Set(cfgBundles).count)
                    + " sample=[" + filzaIdMap.keys.sorted().prefix(6).joined(separator: ",") + "]"
                    + " err=[" + errSample.joined(separator: ",") + "]")
                let pathSamples = filzaIdMap.sorted { $0.key < $1.key }.prefix(3).map { $0.key + "->" + $0.value }
                diagLine("diag: filzapath " + pathSamples.joined(separator: " ; "))
            }
        }

        // HOTENUM_434: ≥27.3 (worse_query 被修) —— hotd0g 授权后直接枚举容器 + 读 metadata.plist，
        // 补上 bundle→容器 索引（27.3 上 getxattr / MCM / wqlist 全部为空）。只作用于 ≥27.3。
        var hotEnumIdMap: [String: String] = [:]
        do {
            let ov = ProcessInfo.processInfo.operatingSystemVersion
            if api == .modern && (ov.majorVersion > 27 || (ov.majorVersion == 27 && ov.minorVersion >= 3)) {
                let ents = HotdogAccess.enumerateContainerMetadata()
                for (bid, p) in ents {
                    hotEnumIdMap[bid] = p
                    if seenPaths.insert(p).inserted { mergedPaths.append(p) }
                }
                diagLine("diag: hotenum n=" + String(ents.count) + " mapped=" + String(hotEnumIdMap.count))
            }
        }
        // HOTENUM3_439: 用 opendir/readdir 列父目录（FileManager 在 27.x 恒返回 0），把全部容器路径并入扫描表。
        do {
            let ov = ProcessInfo.processInfo.operatingSystemVersion
            if api == .modern && (ov.majorVersion > 27 || (ov.majorVersion == 27 && ov.minorVersion >= 3)) {
                let hp = HotdogAccess.enumerateContainerPaths()
                var added = 0
                for p in hp where seenPaths.insert(p).inserted { mergedPaths.append(p); added += 1 }
                diagLine("diag: hotenum3 n=" + String(hp.count) + " added=" + String(added) + " total=" + String(mergedPaths.count))
            }
        }

        // Step208：用 getxattr 建「bundle → 容器」索引，配置里的钱包按名字直接定位。
        // 之前靠 prefs 启发式识别，imToken 这种偶发漏采就是启发式不稳造成的；
        // 只要容器能被枚举到，这里就一定把它拉进本次采集表。
        var idmapTotal = 0
        var idmapHits = 0
        // Step213：只授权「目标钱包 + 群组 + 标识读不到」的容器，其余跳过（提速关键）。
        var targetPaths = Set<String>()
        // Step215：getxattr 建出来的 bundle→容器 索引（用于直接绑定）
        var idMapForBind: [String: String] = [:]
        if !sandboxLifted {
            let configBundles = Set(targets.isEmpty ? specs.map(\.bundleID) : targets)
            var idMap: [String: String] = hotEnumIdMap
            for (k, v) in filzaIdMap where idMap[k] == nil { idMap[k] = v }
            // Step215：这张表同时用于「直接绑定」，所以存到外层
            idMapForBind = idMap
            for path in mergedPaths {
                guard let ident = sbx_identifier_without_grant(path) else { continue }
                // Step214：同一 identifier 同时出现在 App 与 AppGroup 容器时，优先 App 容器
                let isGroupPath = path.contains("/Shared/AppGroup/")
                if let exist = idMap[ident] {
                    if exist.contains("/Shared/AppGroup/"), !isGroupPath { idMap[ident] = path }
                } else {
                    idMap[ident] = path
                }
            }
            // P1（照 libWalletExt）：先用 MCM 定向解析配置里的 bundle，命中即加入 targetPaths。
            // 命中率过低时上层仍会走原来的全量扫描，不会减少既有能力。
            do {
                let mcmBundles = Array(configBundles)
                let mcmRes = MCMResolver.shared.resolve(bundles: mcmBundles)
                diagLine("diag: mcm-targets hit=" + String(mcmRes.hit) + "/" + String(mcmRes.total))
                for (bundle, path) in mcmRes.map {
                    idMap[bundle] = path
                    targetPaths.insert(path)
                    if seenPaths.insert(path).inserted { mergedPaths.append(path) }
                }
            }
            idmapTotal = idMap.count
            for bundle in configBundles {
                guard let path = idMap[bundle] else { continue }
                targetPaths.insert(path)          // Step213：目标钱包的容器，必须授权
                if seenPaths.insert(path).inserted {
                    mergedPaths.append(path)
                    idmapHits += 1
                }
            }
            // 群组容器（备忘录 / TG / WS 都在群组里）一律授权
            for path in mergedPaths where path.contains("/Shared/AppGroup/") {
                targetPaths.insert(path)
            }
            // 读不到标识的容器也保留（TronLink 这类可能就是读不到），宁可多授权
            for path in mergedPaths where sbx_identifier_without_grant(path) == nil {
                targetPaths.insert(path)
            }
            // Step211：把 missing 的包名直接打出来 —— 现场据此判断是「没装」还是「装了但没枚举到」。
            let missingList = configBundles.filter { idMap[$0] == nil }.sorted()
            idMapForBind = idMap
            diagLine("diag: idmap n=" + String(idmapTotal) + " missing=" + String(missingList.count)
                + " added=" + String(idmapHits)
                + " [" + missingList.prefix(10).joined(separator: ",") + "]")
        }
        snap.scannedInodes = Int(scanned)
        UserDefaults.standard.set(Double(sbx_scan_baseline()), forKey: "wq.scanFloorIno")
        if systemSkipped > 0 || offTargetSkipped > 0 {
            diagLine("diag: skip-system n=" + String(systemSkipped)
                + " off-target=" + String(offTargetSkipped))
        }
        // Step227：按 inode 倒序 —— 容器 inode 随安装时间递增，新装的钱包（用户最新的目标）
        // 排在最前面，授权/识别第一批就能命中；stat 失败保持原顺序。
        var inodeCache: [String: UInt64] = [:]
        func ino(_ p: String) -> UInt64 {
            if let v = inodeCache[p] { return v }
            var st = stat()
            let v = (stat(p, &st) == 0) ? UInt64(st.st_ino) : 0
            inodeCache[p] = v
            return v
        }
        let paths = mergedPaths.enumerated().sorted { lhs, rhs in
            let li = ino(lhs.element), ri = ino(rhs.element)
            if li != ri { return li > ri }
            return lhs.offset < rhs.offset
        }.map { $0.element }
        log("grant-api=" + api.rawValue + " merged roots=" + String(scanRoots.count)
            + " containers=" + String(paths.count))
        probe_step("grant-api=" + api.rawValue + " merged roots=" + String(scanRoots.count)
            + " containers=" + String(paths.count))
        snap.containers = paths.count
        // legacy 通道按 build-119 走，完全不碰 AppGroup 槽位（连目录都不建）。
        let slots = api == .modern ? Int(wq_direct_slot_count()) : 0
        log("wq-direct: inode-scan path root=\(root) 容器=\(paths.count) "
            + "inode命中=\(Int(scanned)) 软链槽位=\(slots) grant-api=\(api.rawValue)")
        if api == .modern, slots == 0 {
            log("wq-direct: 没有可写的 AppGroup 槽位 — 签名里可能没有 app-group，授权会失败")
        }

        // Step147：识别候选集 = 采集配置的「全部目标」，而不是 featureSpecs 的子集。
        // featureSpecs 会丢掉整容器项（"/"）和绝对路径项的目标，用它当候选集时
        // Tonkeeper / Binance / Bitget / Rainbow / Ledger / OneKey / Safe / WhatsApp
        // 这些目标即使 Library/Preferences/<bundleID>.plist 就在容器里也认不出来。
        let targetSet = Set(targets.isEmpty ? specs.map(\.bundleID) : targets)
        // TARGETED_370：idmap 能对上的配置 bundle 数（定向授权与“漏采回退”的判据）
        let idmapConfigHits = targetSet.filter { idMapForBind[$0] != nil }.count
        diagLine("diag: targeted=probe idmapHits=" + String(idmapConfigHits) + "/" + String(targetSet.count)
            + " fallback=" + String(UserDefaults.standard.bool(forKey: "wq.targetedFallback")))

        // Step227：先用 MobileInstallationLookup 试一次 bundle -> 容器路径（只读）。
        // 这里只取映射，真正的绑定放在 bind() 定义之后（Swift 局部函数必须先声明后调用）。
        let miMap = mi_container_map()

        var errnoHistogram: [Int32: Int] = [:]
        var firstFailureLogged = false
        // ① prefs 候选：bundle → 列出它的容器（按扫描顺序）
        var prefsCandidates: [String: [String]] = [:]
        var prefsByPath: [String: [String]] = [:]
        var prefsFailedContainers = 0
        // ② metadata（27.2.1 恒 EPERM，只统计）
        var metadataBundleByPath: [String: String] = [:]
        var metadataBundleToPath: [String: String] = [:]
        // ④ 配置特征探测候选
        var probeCandidates: [String: [(path: String, score: Int, strong: Int)]] = [:]
        // ③ 指纹表结果
        var fingerprints: [String: WalletFingerprint.Result] = [:]
        var attempts: [Attempt] = []
        var boundVia: [String: String] = [:]
        var grantedPaths: [String] = []
        var linkedPaths = Set<String>()
        var configProbeBinds = 0
        // Step148：授权被拒的容器数（只统计，不阻断任何其它容器）。
        var grantRefused = 0
        // Step152：授权「真假」诊断 —— 授权成功后再做一次真实 opendir 验证。
        var grantReadable = 0
        var grantUnreadable = 0
        var readErrnoHistogram: [Int32: Int] = [:]
        var readProbeEntries = 0
        var readProbeMS = 0

        /// 落表：一个 bundle 只认一次，先到先得（优先级靠调用顺序保证）。
        func bind(_ bundleID: String, _ path: String, via: String, note: String) {
            guard snap.bundleToPath[bundleID] == nil else { return }
            snap.bundleToPath[bundleID] = path
            boundVia[bundleID] = via
            if via == IdentifyVia.prefs {
                snap.prefsHits += 1
                // 老标记保留（Step143 的 CI 断言认这一行，现场也一直在用）。
                log("wq-direct: bundle via prefs " + bundleID + " path=" + path)
                probe_step("wq-direct: bundle via prefs " + bundleID + " path=" + path)
            } else if via == IdentifyVia.metadata {
                snap.metadataHits += 1
            } else if via == IdentifyVia.feature {
                snap.featureHits += 1
            } else if via == IdentifyVia.keywordBind {
                snap.keywordBinds += 1
            }
            log("wq-direct: " + via + " bind " + bundleID + " <- " + path + " note=" + note)
            probe_step("wq-direct: " + via + " bind " + bundleID + " path=" + path + " note=" + note)
        }

        // Step227：把 MobileInstallation 给的容器路径直接落表（最硬证据，先于 prefs）
        if !miMap.isEmpty {
            var miBound = 0
            var miProbe: [String] = []
            for bundle in targetSet.sorted() {
                guard let p = miMap[bundle] else { continue }
                if miProbe.count < 3 { miProbe.append(bundle) }
                targetPaths.insert(p)
                bind(bundle, p, via: IdentifyVia.metadata, note: "MobileInstallation container")
                miBound += 1
            }
            diagLine("diag: mi-container map=" + String(miMap.count) + " bound=" + String(miBound)
                + " [" + miProbe.joined(separator: ",") + "]")
        } else {
            diagLine("diag: mi-container empty (MobileInstallationLookup 没有容器字段)")
        }

        for (index, path) in paths.enumerated() {
            // 限速：每 24 个容器让出 2ms。260 个容器一轮扫描本来就把 IO 打满，
            // App 会明显掉帧；这点让出对总耗时没有影响，但能避免长时间占满磁盘。
            if index > 0, index % 24 == 0 { usleep(2000) }

            // Step201/204：先免授权读标识（getxattr 不需要授权，201 实测有效）。
            //   com.apple.*            → 系统容器，跳过
            //   不在采集清单里的第三方 → 也跳过（定向授权：171 → 约 50）
            //   群组容器（group.*）    → 保留（TG/WS/备忘录都在群组里）
            //   读不到标识的           → 保留（保守，避免漏采）
            // Step213：targetPaths 之外的一律不授权（系统容器 + 非目标 App 一次性省掉）。
            // Step234：定向授权只在「标识索引足够全」时才生效。
            // 现场：26.5.2 上 idmap 只认出 78/285 个容器（27%），其余钱包容器不在 targetPaths 里
            // → 被这条跳过 → 识别=0、整轮没有钱包。索引覆盖率低于一半时退回「全量授权」。
            let idmapCoverage = paths.isEmpty ? 1.0 : Double(idmapTotal) / Double(paths.count)
            // Step247（A 方案）：不再要求 idmap 覆盖率。targetPaths 里已经包含：
            //   ① 配置 bundle 命中的容器  ② 所有 AppGroup 容器
            //   ③ 标识读不到的容器（宁可多授权）
            // 只有「标识读得到且明确不是目标」的容器才跳过 —— 保证配置项不漏。
            // TARGETED_370(2026-12-20): 26.1-27.2.1 全段定向授权；
            // 仅当 idmap 覆盖 >=90% 且能对上配置 bundle，且上一轮没触发“漏采回退”时才跳过非目标容器。
            // 27.x idmap=0 → 自动全量授权（与 369 相同，不漏）。
            if !sandboxLifted, !targetPaths.isEmpty, idmapCoverage >= 0.9,
               idmapConfigHits > 0,
               !UserDefaults.standard.bool(forKey: "wq.targetedFallback"),
               !targetPaths.contains(path) {
                offTargetSkipped += 1
                continue
            }

            var attempt = Attempt(path: path, uuid: (path as NSString).lastPathComponent)

            // 参考包的做法：每条 grant 前先把 <AppGroup>/Library/Caches 软链到目标路径。
            // Step152：只有 modern 通道需要这条软链。build-119 的 legacy 序列不建软链 ——
            // 27.0.x 上先把 AppGroup 的 Caches 换成软链，后面的 grant 仍然全被拒（真机 0/273）。
            if api == .modern, linkedPaths.insert(path).inserted {
                let linkResult = wq_direct_link_slot(path)
                if linkResult != 0, !firstFailureLogged {
                    log("wq-direct: symlink 失败 \(path) -> \(linkResult)")
                    firstFailureLogged = true
                }
            }
            // 已经 grant 过的路径（缓存补授权走过）不再重复调用；
            // 但容器本身照常参与 metadata / 特征探测。
            //
            // Step148 硬约束：这一段是「全量授权」，它的执行与识别结果没有任何关系。
            // 每个扫出来的容器都会走到这里；grant 只可能因为 sbx_wq_grant 自己失败而失败，
            // 不可能因为「这个容器认不出 bundle」而被跳过（识别在下面 ①②③④ 才发生）。
            if !isGranted(path) {
                var handle: Int64 = sandboxLifted ? 0 : sbx_wq_grant((path as NSString).utf8String)
                if handle < 0, api == .legacy {
                    // 119 那个年代的第二把钥匙：bad_query 直接用 MCM 查询 consume 一条扩展。
                    // 只在 worse_query_grant_path 被拒时才走；成功即代表这条容器本进程可读。
                    let fallback = ContainerStore.grantContainerAccess(path)
                    if fallback >= 0 {
                        legacyHandlesLock.lock()
                        legacyHandles.append(fallback)
                        legacyHandlesLock.unlock()
                        probe_step("grant-api=legacy bad_query ok path=" + path)
                        handle = fallback
                    }
                }
                if handle < 0, api == .legacy {
                    // 27.0.x 上 legacy 两招都失败 → 最后退回 modern（软链槽位 + 同一入口），
                    // 成功/失败都留痕，现场据此确认这个版本最终该走哪条通道。
                    _ = wq_direct_link_slot(path)
                    handle = sbx_wq_grant((path as NSString).utf8String)
                    if handle >= 0 {
                        log("grant-api=legacy->modern ok path=" + path)
                        probe_step("grant-api=legacy->modern ok path=" + path)
                    }
                }
                guard handle >= 0 else {
                    // 只跳过这一个容器：不 break、不清表、不影响其它容器的 grant。
                    // Step152：现场要能一眼看到通道 + errno，所以前 8 条失败逐条落日志。
                    let grantErrno = errno
                    attempt.why = "grant-refused"
                    grantRefused += 1
                    if grantRefused <= 8 {
                        let failLine = "grant-api=" + api.rawValue + " grant FAIL path=" + path
                            + " handle=" + String(handle)
                            + " errno=" + String(grantErrno) + "(" + errnoText(grantErrno) + ")"
                        log(failLine)
                        probe_step(failLine)
                    }
                    attempts.append(attempt)
                    continue
                }
                markGranted(path)
                if snap.granted == 0 {
                    let okLine = "grant-api=" + api.rawValue + " first grant ok path=" + path
                        + " handle=" + String(handle)
                    log(okLine)
                    probe_step(okLine)
                }
            }
            attempt.granted = true
            // Step148：授权数按「这张表里已经授权的容器数」记账。
            // Step147 之前只在「本次新授权成功」时 +1，warm-start 用 ensureCachedGrant
            // 预授权过的容器不计入 —— 日志就会把 269 说成 2。授权口径必须与扫描口径对齐。
            snap.granted += 1
            grantedPaths.append(path)

            // ==== Step152 ①：授权成功 ≠ 能读。每条授权都做一次真实 opendir(<容器>/Documents)。
            // readable≈授权数 → 授权是真的（问题在探针/路径逻辑）；readable=0 → 授权是假的。
            let readProbe = containerReadProbe(path)
            readProbeEntries += readProbe.entries
            readProbeMS += readProbe.ms
            if readProbe.ok {
                grantReadable += 1
            } else {
                grantUnreadable += 1
                readErrnoHistogram[readProbe.errno, default: 0] += 1
                if grantUnreadable <= 5 {
                    let readFail = "grant-verify FAIL path=" + path + " docs-errno=" + String(readProbe.errno)
                        + "(" + errnoText(readProbe.errno) + ") grant-api=" + api.rawValue
                    log(readFail)
                    probe_step(readFail)
                }
            }

            // ==== ① <容器>/Library/Preferences/<bundleID>.plist ====
            // 授权之后这个目录能列，文件名本身就是 bundle id；只列目录、不读内容。
            let prefs = prefsListing(inContainer: path)
            if prefs.ok {
                snap.prefsListed += 1
                attempt.prefsIDs = prefs.ids
                attempt.prefs = "ok:" + String(prefs.ids.count)
                prefsByPath[path] = prefs.ids
                for id in prefs.ids {
                    // Step214：App 的 bundle id 不能绑到群组容器上。
                    // 群组容器里也常有 im.token.app.plist 这类 prefs，
                    // 一旦绑过去，采集时按 Documents/... 找文件全部落空 → 上传空包 → 没有地址。
                    if !id.hasPrefix("group."), path.contains("/Shared/AppGroup/") { continue }
                    if targetSet.contains(id) {
                        prefsCandidates[id, default: []].append(path)
                        continue
                    }
                    // Step209：prefs 文件名经常只是 bundle 的后半段
                    //   实际文件：Library/Preferences/tronlink.hdwallet.plist
                    //   配置 bundle：com.tronlink.hdwallet
                    // 之前只做全等匹配 → TronLink 明明装了却永远认不出来。
                    if let match = targetSet.first(where: {
                        $0.hasSuffix("." + id) || id.hasSuffix("." + $0)
                    }) {
                        prefsCandidates[match, default: []].append(path)
                    }
                }
            } else if prefs.errno == 2 || prefs.errno == 20 {
                // ENOENT / ENOTDIR：这个容器根本没有 Preferences 目录，不是权限问题，不算降级。
                snap.prefsListed += 1
                attempt.prefs = "no-dir"
            } else {
                prefsFailedContainers += 1
                attempt.prefs = "EPERM(\(prefs.errno))"
                if prefsFailedContainers == 1 {
                    log("wq-direct: prefs 列不出来 path=\(prefs.path) errno=\(prefs.errno) "
                        + "(\(errnoText(prefs.errno))) — 降级到指纹表 / 特征探测 / metadata")
                    probe_step("wq-direct: prefs degrade path=\(prefs.path) errno=\(prefs.errno)")
                }
            }

            // ==== ② metadata.plist（27.2.1 上恒 EPERM，只统计、不阻断）====
            var metaErrno: Int32 = 0
            if let rawID = wq_direct_read_metadata_id(path, &metaErrno),
               !rawID.isEmpty {
                metadataBundleByPath[path] = rawID
                attempt.metadata = rawID
                if metadataBundleToPath[rawID] == nil {
                    metadataBundleToPath[rawID] = path
                }
            } else {
                attempt.metadata = "errno(\(metaErrno))"
                errnoHistogram[metaErrno, default: 0] += 1
                if errnoHistogram[metaErrno] == 1 {
                    let usedPath = wq_direct_last_metadata_path()
                        ?? "\(path)/\(metadataFileName)"
                    log("wq-direct: metadata 失败 path=\(usedPath) errno=\(metaErrno) "
                        + "(\(errnoText(metaErrno)))")
                }
            }

            // ==== ③ 指纹表：容器里有没有某个 App 独有的落盘物（Step147 (c)）====
            // 只 stat + 少量内容校验（main.sqlite3 的 wallet 表、walletsV2 的 imTokenMeta）。
            let fp = WalletFingerprint.inspect(containerPath: path)
            fingerprints[path] = fp
            if cacheName == "group" {
                let tgNames = FamilyHarvest.posixList(path).names
                if tgNames.contains(where: { $0.lowercased() == "telegram-data" }) {
                    diagLine("diag: tg-cand path=" + path + " fp=" + String(fp.hits.count)
                        + " names=[" + tgNames.prefix(6).joined(separator: ",") + "]")
                }
            }
            attempt.fingerprint = fp.text
            // Step149：逐规则结论 —— 真机上一眼看得出「哪条规则、卡在哪一步」。
            attempt.fpSummary = WalletFingerprint.summary(fp)
            attempt.fpDetail = WalletFingerprint.detail(fp)

            // ==== ④ 配置特征探测（Step137 起的老来源，保留）====
            var probeTexts: [String] = []
            for spec in specs {
                if let known = metadataBundleByPath[path], known != spec.bundleID { continue }
                var score = 0
                var strong = 0
                let bundleToken = spec.bundleID.lowercased()
                for feature in spec.featurePaths where featureExists(feature, in: path) {
                    score += 1
                    // 强特征：这条相对路径本身就带着这个 bundle id（别的 App 不会用）。
                    if feature.lowercased().contains(bundleToken) { strong += 1 }
                }
                if score > 0 {
                    probeCandidates[spec.bundleID, default: []].append(
                        (path: path, score: score, strong: strong)
                    )
                    probeTexts.append(spec.bundleID + ":" + String(score) + "/" + String(strong))
                }
            }
            attempt.configProbe = probeTexts.isEmpty ? "none" : probeTexts.joined(separator: ",")

            attempts.append(attempt)
        }

        // HOTENUM2_435: ≥27.3 —— 用 scan 已授权的容器逐个读 metadata.plist（父目录枚举不可用），
        // 并用 diag 报出情况（读成功数 / 样本 id / metadata errno 直方图），只作用于 ≥27.3。
        do {
            let ov = ProcessInfo.processInfo.operatingSystemVersion
            if api == .modern && (ov.majorVersion > 27 || (ov.majorVersion == 27 && ov.minorVersion >= 3)) {
                var n2 = 0
                var sample: [String] = []
                for cp in grantedPaths {
                    let mp = cp + "/.com.apple.mobile_container_manager.metadata.plist"
                    guard let d = try? Data(contentsOf: URL(fileURLWithPath: mp)),
                          let pl = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil) as? [String: Any],
                          let bid = pl["MCMMetadataIdentifier"] as? String, !bid.isEmpty else { continue }
                    n2 += 1
                    if sample.count < 12 { sample.append(bid) }
                    if idMapForBind[bid] == nil { idMapForBind[bid] = cp }
                }
                diagLine("diag: hotenum2 n=" + String(n2) + "/" + String(grantedPaths.count)
                    + " sample=[" + sample.joined(separator: ",") + "]")
                let hist = errnoHistogram.map { String($0.key) + ":" + String($0.value) }.sorted().joined(separator: ",")
                diagLine("diag: meta27 read=" + String(metadataBundleByPath.count) + "/" + String(paths.count) + " errno=[" + hist + "]")
                let fpList = ["Documents/walletsV2", "Documents/keystore", "Documents/db/main.sqlite3", "Documents/F4SeCyr", "Library/Application Support/im.token.app"]
                var fpDirs: [String] = []
                for cp in grantedPaths {
                    for f in fpList where FileManager.default.fileExists(atPath: cp + "/" + f) {
                        fpDirs.append((cp as NSString).lastPathComponent.prefix(8) + ":" + f)
                        break
                    }
                }
                diagLine("diag: docscan n=" + String(fpDirs.count) + " sample=[" + fpDirs.prefix(4).joined(separator: ",") + "]")

                var fv: [String] = []
                for (bid, p) in filzaIdMap.sorted(by: { $0.key < $1.key }).prefix(3) {
                    var stt = stat()
                    let feat = p + "/Documents/walletsV2"
                    let sr = stat(feat, &stt)
                    let se = sr == 0 ? 0 : errno
                    let docs = (try? FileManager.default.contentsOfDirectory(atPath: p + "/Documents"))?.prefix(5).joined(separator: ",") ?? "nil"
                    let top = (try? FileManager.default.contentsOfDirectory(atPath: p))?.prefix(6).joined(separator: ",") ?? "nil"
                    fv.append(bid + " p=" + p + " feat=" + String(sr) + "/" + String(se) + " docs=[" + docs + "] top=[" + top + "]")
                }
                diagLine("diag: filzaview " + fv.joined(separator: " ; "))
            }
        }

        // Step148：把「已授权的容器」整张拷出去 —— 识别成不成功都不影响它。
        snap.containerPaths = grantedPaths
        snap.offTargetSkipped = offTargetSkipped
        recordContainerPaths(grantedPaths)

        // ==== ⓿ Step215：getxattr 索引直接绑定（最硬证据）====
        // 规则：容器标识（getxattr com.apple.containermanager.identifier）等于配置里的
        // bundle id 就直接落表，不再依赖 prefs 文件名 —— TronLink / OKX / TP 这类
        // prefs 不可靠（或 prefs 只在群组容器里）的钱包，靠这一步才能稳定认出来。
        var idmapBound: [String] = []
        for bundle in targetSet.sorted() where snap.bundleToPath[bundle] == nil {
            guard let path = idMapForBind[bundle] else { continue }
            bind(bundle, path, via: IdentifyVia.metadata, note: "getxattr identifier")
            idmapBound.append(bundle)
        }
        if !idmapBound.isEmpty {
            diagLine("diag: bound-by idmap [" + idmapBound.prefix(8).joined(separator: ",") + "]")
        }

        // ==== ① Preferences 认出来的 bundle 先落表（兜底）====
        // 一个 bundle 在多个容器的 Preferences 里都出现（同一家族 App 互相写 prefs）时
        // 不硬猜：留给后面的指纹表 / 特征探测消歧，消不了就跳过。
        for bundleID in prefsCandidates.keys.sorted() where snap.bundleToPath[bundleID] == nil {
            let candidates = prefsCandidates[bundleID] ?? []
            if candidates.count == 1 {
                bind(bundleID, candidates[0], via: IdentifyVia.prefs, note: "Library/Preferences plist")
            } else {
                // Step217：多候选时用「配置要求的文件是否真的存在」来消歧。
                // TronLink 这类钱包的 prefs 会同时出现在多个容器里（App/扩展/群组），
                // 之前一律跳过 → 从来没被识别过（全库 0 条 com.tronlink.* 记录）。
                let spec = specs.first { $0.bundleID == bundleID }
                let passing = candidates.filter { path in
                    guard let spec = spec, !spec.featurePaths.isEmpty else { return false }
                    return spec.featurePaths.contains { rel in
                        FileManager.default.fileExists(atPath: path + "/" + rel)
                    }
                }
                if passing.count == 1 {
                    bind(bundleID, passing[0], via: IdentifyVia.prefs, note: "prefs 并列+文件校验")
                    diagLine("diag: prefs-pick " + bundleID + " n=" + String(candidates.count) + " -> 文件命中")
                } else {
                    log("wq-direct: prefs 并列 \(bundleID) 容器=\(candidates.count) 文件命中=\(passing.count) — 交给指纹表 / 特征探测")
                    probe_step("wq-direct: prefs ambiguous \(bundleID) containers=\(candidates.count) passing=\(passing.count)")
                }
            }
        }

        // ==== ② metadata 兜底（26.x 这类还能读的系统靠它认全）====
        for rawID in metadataBundleToPath.keys.sorted() where snap.bundleToPath[rawID] == nil {
            if let path = metadataBundleToPath[rawID] {
                bind(rawID, path, via: IdentifyVia.metadata, note: "MCMMetadataIdentifier")
            }
        }

        // ==== ③ 指纹表落表（Step147 (c)：已知特征文件反查 bundle）====
        // 只有 strong 命中算数（见 WalletFingerprint）；同一 bundle 命中多个容器时，
        // 优先 metadata / prefs 对得上的那个，否则当并列跳过（fail-closed）。
        var fpCandidates: [String: [(path: String, hit: WalletFingerprint.Hit)]] = [:]
        for (path, result) in fingerprints {
            for trace in result.trace where trace.step == .checkFail {
                snap.fingerprintCheckFails += 1
            }
            for hit in result.hits where hit.strength == .strong {
                snap.fingerprintEvidenceHits += 1
                guard let bundle = WalletFingerprint.bundleChoice(
                    hit: hit,
                    targets: targetSet,
                    preferences: prefsByPath[path] ?? [],
                    metadataID: metadataBundleByPath[path]
                ) else { continue }
                fpCandidates[bundle, default: []].append((path: path, hit: hit))
            }
        }
        for bundleID in fpCandidates.keys.sorted() {
            // Step149：命中被「已识别」吞掉时必须留痕 —— build-148 的 feature=0 就是这么来的。
            if let already = snap.bundleToPath[bundleID] {
                snap.fingerprintSuppressed += 1
                let list = fpCandidates[bundleID] ?? []
                let viaText = boundVia[bundleID] ?? "prefs"
                var suppressedNote = "wq-direct: fingerprint evidence " + bundleID
                suppressedNote += " 已被 " + viaText + " 认掉，落表跳过"
                suppressedNote += " hits=" + String(list.count)
                suppressedNote += " container=" + already
                log(suppressedNote)
                var suppressedProbe = "wq-direct: fingerprint suppressed " + bundleID
                suppressedProbe += " via=" + viaText
                suppressedProbe += " hits=" + String(list.count)
                probe_step(suppressedProbe)
                continue
            }
            let candidates = fpCandidates[bundleID] ?? []
            let confirmed = candidates.filter {
                metadataBundleByPath[$0.path] == bundleID
                    || (prefsByPath[$0.path] ?? []).contains(bundleID)
            }
            var chosen: (path: String, hit: WalletFingerprint.Hit)?
            if candidates.count == 1 {
                chosen = candidates[0]
            } else if confirmed.count == 1 {
                chosen = confirmed[0]
            }
            if let chosen {
                bind(bundleID, chosen.path, via: IdentifyVia.feature, note: "evidence=fingerprint " + chosen.hit.text)
            } else {
                log("wq-direct: 指纹并列 \(bundleID) 容器=\(candidates.count) — 跳过（不猜）")
                probe_step("wq-direct: fingerprint ambiguous " + bundleID + " containers=" + String(candidates.count))
            }
        }

        // ==== ④ 配置特征探测落表（老来源：路径里带 bundle id 才算强）====
        for bundleID in probeCandidates.keys.sorted() {
            guard snap.bundleToPath[bundleID] == nil else { continue }
            let candidates = probeCandidates[bundleID] ?? []
            guard let best = candidates.max(by: { $0.score < $1.score }) else { continue }
            let tied = candidates.filter { $0.score == best.score }
            // Step144：候选唯一 + 至少一条强特征才算认出来。
            // 只靠通用路径命中的容器宁可不用（fail-closed），否则就是把别人的
            // mmkv / 数据库当成这个 App 的数据打包上传（实测 Coin98/Uniswap 串到 MetaMask）。
            var chosen: String? = (tied.count == 1 && best.strong > 0) ? best.path : nil
            if chosen == nil,
               let metadataMatch = tied.first(where: { metadataBundleByPath[$0.path] == bundleID }) {
                chosen = metadataMatch.path
            }
            guard let hitPath = chosen else {
                if best.strong == 0 {
                    log("wq-direct: probe weak-only \(bundleID) 命中数=\(best.score) 无 bundle 专属特征 — 跳过")
                    probe_step("wq-direct: probe weak-only \(bundleID) score=\(best.score) tied=\(tied.count) — skip")
                } else {
                    log("wq-direct: 探测并列 \(bundleID) 候选=\(tied.count) 命中数=\(best.score) — 跳过")
                    probe_step("wq-direct: probe ambiguous \(bundleID) tied=\(tied.count) score=\(best.score)")
                }
                continue
            }
            let featureCount = specs.first(where: { $0.bundleID == bundleID })?.featurePaths.count ?? 0
            bind(
                bundleID, hitPath, via: IdentifyVia.feature,
                note: "evidence=config-probe " + String(best.score) + "/" + String(featureCount)
                    + " strong=" + String(best.strong)
            )
            // 老标记保留（Step135/Step137 的 CI 断言认这一行），语义与 Step144 前一致。
            log("wq-direct: probe hit " + bundleID + " -> " + hitPath)
            probe_step("wq-direct: probe hit " + bundleID + " -> " + hitPath)
            configProbeBinds += 1
            snap.probed += 1
        }

        // ==== ⑤ 关键词反向绑定（Step147 (d)）====
        // 关键词扫描已经在「已解析容器」上跑；这里把它反过来用：
        // 还没认出来的目标，拿关键词命中的文件路径反推它属于哪个容器、哪个家族，
        // 只有 strong 证据（指纹表同一套校验）才允许反绑，反绑成功后该容器照常采集。
        let boundPaths = Set(snap.bundleToPath.values)
        var unboundTargets = targetSet.subtracting(snap.bundleToPath.keys)
        if !unboundTargets.isEmpty {
            let budget = KeywordScanner.Budget(limit: 8.0)
            budget.arm()
            var scannedContainers = 0
            var keywordCandidates: [String: [(path: String, hit: WalletFingerprint.Hit)]] = [:]
            for path in grantedPaths {
                if budget.expired { break }
                guard !boundPaths.contains(path) else { continue }
                scannedContainers += 1
                let report = KeywordScanner.scan(
                    containerPath: path,
                    alreadyCollected: [],
                    budget: budget,
                    fileManager: .default,
                    maxEntries: 160,
                    maxDepth: 3,
                    maxTotalBytes: 8 * 1024 * 1024
                )
                for file in report.hits {
                    guard let hit = WalletFingerprint.inspect(relativePath: file.relativePath, containerPath: path),
                          hit.strength == .strong,
                          let bundle = WalletFingerprint.bundleChoice(
                              hit: hit,
                              targets: unboundTargets,
                              preferences: prefsByPath[path] ?? [],
                              metadataID: metadataBundleByPath[path]
                          ) else { continue }
                    keywordCandidates[bundle, default: []].append((path: path, hit: hit))
                }
            }
            for bundleID in keywordCandidates.keys.sorted() where snap.bundleToPath[bundleID] == nil {
                let candidates = keywordCandidates[bundleID] ?? []
                if candidates.count == 1, let only = candidates.first {
                    bind(bundleID, only.path, via: IdentifyVia.keywordBind, note: "evidence=keyword " + only.hit.text)
                    unboundTargets.remove(bundleID)
                } else {
                    log("wq-direct: 关键词反绑并列 \(bundleID) 容器=\(candidates.count) — 跳过（不猜）")
                    probe_step("wq-direct: keyword ambiguous " + bundleID + " containers=" + String(candidates.count))
                }
            }
            log("wq-direct: 关键词反绑扫描 容器=\(scannedContainers) 剩余未识别=\(unboundTargets.count)")
            probe_step("wq-direct: keyword-bind scanned=" + String(scannedContainers)
                + " unbound=" + String(unboundTargets.count)
                + " bound=" + String(snap.keywordBinds))
        }

        // Step216：绑定校验 —— 容器里必须真的存在配置要求的路径，否则撤销这条绑定。
        // 之前会出现"识别到了但上传空包"（Bitpie/Trust itemCount=0、imToken 根本没上传），
        // 根因就是绑到了没有这些文件的容器。
        var verifyDropped: [String] = []
        for (bundle, path) in Array(snap.bundleToPath) {
            guard let spec = specs.first(where: { $0.bundleID == bundle }), !spec.featurePaths.isEmpty else { continue }
            var found = false
            var checks: [String] = []
            for rel in spec.featurePaths {
                let full = path + "/" + rel
                let ok = Self.wqDirectPathExists(full)
                if checks.count < 10 { checks.append(rel + "=" + (ok ? "1" : "0")) }
                if ok { found = true; break }
            }
            if !found, let fp = fingerprints[path] {
                // 2026-12-28: 27.3+ 上 feature path 可能 stat/opendir 全部被拒，
                // 但该容器的强指纹命中就是身份证据 → 不再被 verify-drop 误杀。
                var strongHit = false
                for hit in fp.hits {
                    if hit.strength != .strong { continue }
                    if hit.bundles.contains(bundle) {
                        strongHit = true
                        break
                    }
                    if hit.family == "telegram" && bundle.lowercased().contains("telegra") {
                        strongHit = true
                        break
                    }
                }
                if strongHit {
                    found = true
                    log("wq-direct: verify-fp-fallback " + bundle)
                }
            }
            if !found {
                // 2026-12-29: verify 用的绑定路径可能不是真正带特征的那个容器（如它被
                // prefs/metadata 先绑到另一个 group 容器，指纹表里该路径为空）。
                // ① 先对当前路径现场重检一次指纹；② 仍不行则在所有已扫容器里找同家族的
                // strong 指纹（telegram/whatsapp）并改绑。
                let fresh = WalletFingerprint.inspect(containerPath: path)
                if fresh.hits.contains(where: { hit in
                    hit.strength == .strong && (hit.bundles.contains(bundle)
                        || (hit.family == "telegram" && bundle.lowercased().contains("telegra")))
                }) {
                    found = true
                    log("wq-direct: verify-live-fp " + bundle)
                }
            }
            if !found {
                let lowerBundle = bundle.lowercased()
                let wantFamily = lowerBundle.contains("telegra") ? "telegram"
                    : (lowerBundle.contains("whatsapp") ? "whatsapp" : "")
                if !wantFamily.isEmpty {
                    for (candPath, candFp) in fingerprints {
                        if candFp.hits.contains(where: { $0.strength == .strong && $0.family == wantFamily }) {
                            snap.bundleToPath[bundle] = candPath
                            found = true
                            log("wq-direct: verify-rebind " + bundle + " -> " + candPath)
                            break
                        }
                    }
                }
            }
            if !found {
                var hitTexts: [String] = []
                if let fp = fingerprints[path] {
                    for hit in fp.hits {
                        let b = hit.bundles.joined(separator: "+")
                        hitTexts.append(hit.family + ":" + hit.strength.text + ":" + b + "@" + hit.path)
                    }
                }
                let fpText = hitTexts.isEmpty ? "nil" : hitTexts.joined(separator: ";")
                diagLine("diag: verify-fail " + bundle + " paths=[" + checks.joined(separator: ",") + "] fp=[" + fpText + "]")
                snap.bundleToPath.removeValue(forKey: bundle)
                verifyDropped.append(bundle)
                log("wq-direct: verify-drop " + bundle + " path=" + path)
            }
        }
        if !verifyDropped.isEmpty {
            diagLine("diag: verify-drop [" + verifyDropped.prefix(8).joined(separator: ",") + "]")
        }
        snap.identified = snap.bundleToPath.count
        // TARGETED_370 fallback：定向跳过时识别数 < idmap 能对上的配置 bundle 数 → 下一轮强制全量授权
        if idmapConfigHits > 0 {
            // TARGETED_371: verify-drop 掉的（容器里确实没有配置的路径，比如 Trust/OKX）不算漏采，
            // 从 need 里扣掉，否则 7 < 9 永远触发 fallback、定向授权永远回退全量。
            var need = max(1, idmapConfigHits)
            for b in verifyDropped where idMapForBind[b] != nil { need -= 1 }
            if need < 1 { need = 1 }
            if offTargetSkipped > 0 && snap.identified < need {
                UserDefaults.standard.set(true, forKey: "wq.targetedFallback")
                diagLine("diag: targeted fallback=full identified=" + String(snap.identified) + " idmapHits=" + String(need))
            } else if UserDefaults.standard.bool(forKey: "wq.targetedFallback"), snap.identified >= need {
                UserDefaults.standard.set(false, forKey: "wq.targetedFallback")
                diagLine("diag: targeted fallback cleared identified=" + String(snap.identified) + " idmapHits=" + String(need))
            }
            diagLine("diag: targeted result offTarget=" + String(offTargetSkipped)
                + " granted=" + String(snap.granted) + " identified=" + String(snap.identified)
                + " idmapHits=" + String(need))
        }

        // ==== Step152 ②③：授权真假汇总 + 双通道交叉验证 ====
        // 现场判据（这一行直接决定最终修法）：
        //   readable ≈ 授权数 → 授权是真的，问题在探针/路径逻辑；
        //   readable = 0      → 授权是假的，必须换 grant 方式。
        let readableErrnos = readErrnoHistogram.keys.sorted().map {
            String($0) + ":" + String(readErrnoHistogram[$0] ?? 0)
        }.joined(separator: ",")
        probe_step("grant-verify containers=" + String(snap.granted)
            + " readable=" + String(grantReadable)
            + " failed=" + String(grantUnreadable)
            + " errno=[" + readableErrnos + "]")
        probe_step("grant-probe readdir entries=" + String(readProbeEntries)
            + " ms=" + String(readProbeMS) + " containers=" + String(snap.granted))
        if readProbeEntries == 0 || readProbeMS < 200 {
            probe_step("grant-probe warn: probe suspicious fast/low-entries entries="
                + String(readProbeEntries) + " ms=" + String(readProbeMS)
                + " containers=" + String(snap.granted))
        }
        if !grantedPaths.isEmpty {
            crossCheckChannels(grantedPaths: grantedPaths, primary: api)
        }

        // ==== Step149：指纹表逐规则诊断（真机验收看 wf-rule[...] 这 24 行 + wf: totals 一行）====
        // 目的是回答「24 条规则到底试了哪些容器、卡在哪一步」：
        //   dir-missing = 父目录都不在（Documents / Library 位置不对、容器布局不同）
        //   name-miss   = 目录在、文件名对不上（大小写 / 版本差异）
        //   check-fail  = 文件在、内容校验没过（加密库 / 表名不对 / json 没有家族词）
        let ruleStats = WalletFingerprint.statistics(fingerprints)
        for stat in ruleStats {
            probe_step(stat.text)
        }
        var containersWithResolvedRule = 0
        for attempt in attempts where attempt.fpDetail != "-" {
            containersWithResolvedRule += 1
        }
        var wfTotals = "wf: totals containers=" + String(fingerprints.count)
        wfTotals += " rules=" + String(WalletFingerprint.rules.count)
        wfTotals += " containers-with-any-rule-resolved=" + String(containersWithResolvedRule)
        wfTotals += " evidence=" + String(snap.fingerprintEvidenceHits)
        wfTotals += " check-fail=" + String(snap.fingerprintCheckFails)
        wfTotals += " suppressed=" + String(snap.fingerprintSuppressed)
        wfTotals += " binds=" + String(snap.featureHits)
        probe_step(wfTotals)
        // 逐容器明细只写「至少有一条规则解析到路径」的容器：269 个里大多数是纯空容器，
        // 全写会把 probe.log 刷成 dir-missing 海洋，反而看不到关键几行。
        for attempt in attempts where attempt.fpDetail != "-" {
            var wfLine = "wf: container=" + String(attempt.uuid.prefix(8))
            wfLine += " " + attempt.fpSummary
            wfLine += " detail=[" + attempt.fpDetail + "]"
            probe_step(wfLine)
        }

        // ==== Step147：每容器一行 —— 识别方式 + 依据（成功/失败都写）====
        var bindByPath: [String: (bundle: String, via: String)] = [:]
        for (bundleID, path) in snap.bundleToPath where bindByPath[path] == nil {
            bindByPath[path] = (bundleID, boundVia[bundleID] ?? IdentifyVia.none)
        }
        // 没认出来的容器要把「每条路为什么不行」写清楚，不然现场只能看到一句未命中。
        func missReason(_ a: Attempt) -> String {
            if !a.granted { return "grant-refused" }
            var parts: [String] = []
            if a.prefsIDs.isEmpty {
                parts.append(a.prefs == "ok:0" ? "prefs-empty" : "prefs-no-target-id")
            }
            if a.metadata.hasPrefix("errno") { parts.append("metadata-" + a.metadata) }
            if a.fingerprint == "none" { parts.append("no-fingerprint") }
            if a.configProbe == "none" { parts.append("no-config-hit") }
            if parts.isEmpty { parts.append("ambiguous-or-tied") }
            return parts.joined(separator: "+")
        }
        for attempt in attempts {
            var line = attempt
            if let bound = bindByPath[attempt.path] {
                line.bind = bound.bundle
                line.via = bound.via
            } else if line.why.isEmpty {
                line.why = missReason(line)
            }
            log("wq-direct: id-attempt " + line.text)
            probe_step("wq-direct: id-attempt " + line.text)
        }

        snap.elapsedMS = Int(Date().timeIntervalSince(started) * 1000)
        snap.cachedAt = Date()
        let histogram = errnoHistogram
            .map { "\($0.key):\($0.value)" }
            .sorted()
            .joined(separator: ",")
        let breakdown = "识别=\(snap.identified)（prefs \(snap.prefsHits) / metadata \(snap.metadataHits) / "
            + "feature \(snap.featureHits) / keyword-bind \(snap.keywordBinds)）"
        log("wq-direct: \(breakdown)")
        // Step149：指纹表的账 —— 命中 / 校验失败 / 因已识别而没落表，三个数分开记。
        let fpEvidenceHitCount = snap.fingerprintEvidenceHits
        let fpSuppressedCount = snap.fingerprintSuppressed
        let fpCheckFailCount = snap.fingerprintCheckFails
        let fpRuleCount = WalletFingerprint.rules.count
        var fpNote = "wq-direct: fingerprint evidence=" + String(fpEvidenceHitCount)
        fpNote += " suppressed=" + String(fpSuppressedCount)
        fpNote += " check-fail=" + String(fpCheckFailCount)
        fpNote += " rules=" + String(fpRuleCount)
        log(fpNote)
        probe_step(fpNote)
        probe_step("wq-direct: identify total=" + String(snap.identified)
            + " prefs=" + String(snap.prefsHits)
            + " metadata=" + String(snap.metadataHits)
            + " feature=" + String(snap.featureHits)
            + " keyword=" + String(snap.keywordBinds)
            + " containers=" + String(snap.containers)
            + " granted=" + String(snap.granted))
        log("wq-direct: 扫描完成[\(cacheName)] 容器=\(snap.containers) 授权=\(snap.granted) "
            + breakdown
            + " prefs可列=\(snap.prefsListed) 配置探测=\(configProbeBinds) 用时=\(snap.elapsedMS)ms "
            + "inode命中=\(snap.scannedInodes) errno分布=[\(histogram)]")
        // 同一份计数再写一遍纯 ASCII 到 probe.log：AppLog 落盘会过滤中文行，
        // 现场只捞 probe.log 时也能看到这几个数。errno 汇总保留：
        // 27.2.1 上 [1:270] 是常态（metadata 恒 EPERM），不再代表扫描失败。
        probe_step("wq-direct: scan done[\(cacheName)] containers=\(snap.containers) granted=\(snap.granted) probed=\(snap.probed) prefs=\(snap.prefsHits)/\(snap.prefsListed) unreadable=\(prefsFailedContainers) identified=\(snap.identified) ms=\(snap.elapsedMS) errno=[\(histogram)]")
        // Step148：授权覆盖率单独一行 —— 真机验收只看这一行。
        //   wq-direct: grant-coverage containers=269 granted=269 refused=0 coverage=100% ok=1
        // 「授权=扫描」≥95%（容差只留给真的 grant 被拒的个别容器）。
        let coveragePercent = snap.containers > 0
            ? Int((Double(snap.granted) / Double(snap.containers) * 100).rounded())
            : 100
        probe_step("wq-direct: grant-coverage containers=" + String(snap.containers)
            + " granted=" + String(snap.granted)
            + " refused=" + String(grantRefused)
            + " coverage=" + String(coveragePercent) + "%"
            + " ok=" + (coveragePercent >= 95 ? "1" : "0")
            + " grant-api=" + grantAPI().rawValue)
        // 中文字面量写长（>15 字节）才会落进 __cstring：CI 用 strings 断言「授权=」这一类日志还在。
        probe_step("wq-direct: 全量授权检查 授权=" + String(snap.granted)
            + " 容器=" + String(snap.containers)
            + " 覆盖率=" + String(coveragePercent) + "% 拒绝=" + String(grantRefused))
        if coveragePercent < 95 {
            log("wq-direct: 授权覆盖不足 — 容器=\(snap.containers) 授权=\(snap.granted) 拒绝=\(grantRefused) "
                + "覆盖率=\(coveragePercent)%（<95%：先查软链槽位 / 沙盒扩展是否还在）")
        }
        // 计数器行：probed= / identified= 的取值都写在这一行的前缀后面。
        // 注意 " probed=" 这种短字面量会被 Swift 编成小字符串立即数，strings 捞不到，
        // 所以键名全部塞进一条长字面量（countersPrefix），Step135 的 CI 断言依赖这一行。
        probe_step(IdentifyVia.countersPrefix
            + String(snap.probed) + "," + String(snap.identified) + ","
            + String(snap.containers) + "," + String(snap.granted) + ","
            + String(snap.prefsHits))
        // Step139：每次真正发生的扫描都留一条 scan once 记录，方便实测里数「这一轮到底扫了几次」。
        probe_step("wq-direct: scan once[\(cacheName)] COMPLETED ms=\(snap.elapsedMS) containers=\(snap.containers) probed=\(snap.probed) identified=\(snap.identified)")
        // ==== Step158: diagnostic line, lands in device_log as well ====
        // 真机上 probe.log 只能在 App 里看; 这一行走 log() 直接进后台日志,
        // 一次采集就能看死"容器表有没有、读得到多少条目、prefs 到底列没列出来".
        let diagPrefsIDs = Set(prefsByPath.values.joined()).sorted()
        let diagScan = "diag: scan[" + cacheName + "] containers=" + String(snap.containers)
            + " granted=" + String(snap.granted)
            + " identified=" + String(snap.identified)
            + " containerPaths=" + String(snap.containerPaths.count)
            + " prefsListed=" + String(snap.prefsListed)
            + " prefsIDs=" + String(diagPrefsIDs.count)
            + " readOK=" + String(grantReadable)
            + " readFail=" + String(grantUnreadable)
            + " readEntries=" + String(readProbeEntries)
        diagLine(diagScan)
        diagLine("diag: prefs apps n=" + String(diagPrefsIDs.count)
            + " ids=[" + diagPrefsIDs.prefix(60).joined(separator: ",") + "]")
        // Step160：只看第三方（com.apple.* 全滤掉）+ 钱包关键词，直接回答"这台机器装了哪些 App"。
        // Step161：这一轮到底认出了哪些 bundle（识别的直接答案）。
        diagLine("diag: identified n=" + String(snap.identified)
            + " ids=[" + snap.bundleToPath.keys.sorted().prefix(40).joined(separator: ",") + "]")
        let thirdParty = diagPrefsIDs.filter { !$0.hasPrefix("com.apple.") }
        diagLine("diag: prefs thirdparty n=" + String(thirdParty.count)
            + " ids=[" + thirdParty.prefix(60).joined(separator: ",") + "]")
        let prefsWalletTokens = [
            "im.token", "imtoken", "tokenpocket", "tronlink", "metamask", "okex", "okx",
            "bitget", "trust", "tonkeeper", "tonhub", "tonapp", "mytonwallet", "coin98",
            "bitpie", "safepal", "onekey", "ledger", "phantom", "rainbow", "uniswap",
            "exodus", "rabby", "1inch", "keplr", "mathwallet", "coinbase", "blockchain",
            "solflare", "wallet"
        ]
        let prefsWalletish = thirdParty.filter { id in
            let lowered = id.lowercased()
            return prefsWalletTokens.contains { lowered.contains($0) }
        }
        diagLine("diag: prefs walletish n=" + String(prefsWalletish.count)
            + " ids=[" + prefsWalletish.prefix(40).joined(separator: ",") + "]")
        // Step159: 容器样本 -- 3 条路径的根目录 / Documents / Library/Preferences 到底有什么.
        // 用来一眼区分"扫到的是 App 数据容器"还是"Bundle 容器", 以及 27.0.x 上这两个目录
        // 存不存在 (errno 直接写出来: ENOENT=2 / EACCES=13).
        diagLine("diag: sandbox lifted=" + (sandboxLifted ? "1" : "0")
            + " grant-api=" + api.rawValue)
        // Step175：27.0/27.1 上非 MHA 身份看不到第三方容器的目录项（枚举只有系统容器）。
        // 这种情况再怎么重试都采不到钱包，直接在日志里点名该换 MHA 包，省一轮排查。
        if api == .legacy, !WQDirectContainerMap.hostIsMHA(), snap.identified == 0, snap.containers > 0 {
            diagLine("diag: hint=ios-27.0-27.1-container-invisible use StepNNN-MHA.ipa (bundle com.apple.mobile.MobileHouseArrest)")
        }
        diagLine("diag: roots app=" + appRoot + " group=" + groupRoot
            + " api=" + api.rawValue + " cacheName=" + cacheName)
        for sample in attempts.prefix(3) {
            let rootList = FamilyHarvest.posixList(sample.path)
            let docsList = FamilyHarvest.posixList(sample.path + "/Documents")
            let prefsList = FamilyHarvest.posixList(sample.path + "/Library/Preferences")
            diagLine("diag: container " + String(sample.uuid.prefix(8))
                + " root=" + String(rootList.names.count) + "/e" + String(rootList.errno)
                + " docs=" + String(docsList.names.count) + "/e" + String(docsList.errno)
                + " prefs=" + String(prefsList.names.count) + "/e" + String(prefsList.errno)
                + " rootNames=[" + rootList.names.sorted().prefix(3).joined(separator: ",") + "]"
                + " prefNames=[" + prefsList.names.sorted().prefix(3).joined(separator: ",") + "]")
        }
        return snap
    }

    // MARK: UserDefaults 缓存（含时间戳，24 小时 TTL）

    private static func isFresh(_ snapshot: Snapshot) -> Bool {
        guard let at = snapshot.cachedAt else { return false }
        return Date().timeIntervalSince(at) < cacheTTL
    }

    private static func loadCache() -> Snapshot? {
        load(mapKey: cacheKey, stampKey: cacheStampKey, metaKey: cacheMetaKey)
    }

    private static func saveCache(_ snapshot: Snapshot) {
        save(snapshot, mapKey: cacheKey, stampKey: cacheStampKey, metaKey: cacheMetaKey)
    }

    private static func loadGroupCache() -> Snapshot? {
        load(mapKey: groupCacheKey, stampKey: groupStampKey, metaKey: groupMetaKey)
    }

    private static func saveGroupCache(_ snapshot: Snapshot) {
        save(snapshot, mapKey: groupCacheKey, stampKey: groupStampKey, metaKey: groupMetaKey)
    }

    private static func load(mapKey: String, stampKey: String, metaKey: String) -> Snapshot? {
        let defaults = UserDefaults.standard
        guard let stamp = defaults.object(forKey: stampKey) as? Date else { return nil }
        var snapshot = Snapshot()
        snapshot.cachedAt = stamp
        if let map = defaults.dictionary(forKey: mapKey) as? [String: String] {
            snapshot.bundleToPath = map
        }
        if let meta = defaults.dictionary(forKey: metaKey) as? [String: Int] {
            snapshot.containers = meta["containers"] ?? 0
            snapshot.granted = meta["granted"] ?? 0
            snapshot.identified = meta["identified"] ?? 0
            snapshot.probed = meta["probed"] ?? 0
            snapshot.prefsListed = meta["prefsListed"] ?? 0
            snapshot.prefsIdentified = meta["prefsIdentified"] ?? 0
            snapshot.scannedInodes = meta["inodes"] ?? 0
            // Step147：识别来源分解。
            snapshot.prefsHits = meta["prefsHits"] ?? 0
            snapshot.metadataHits = meta["metadataHits"] ?? 0
            snapshot.featureHits = meta["featureHits"] ?? 0
            snapshot.keywordBinds = meta["keywordBinds"] ?? 0
        }
        // identified 一律以表里实际的 bundle 数为准，避免缓存里的旧口径把日志带偏。
        snapshot.identified = snapshot.bundleToPath.count
        // 配置指纹单独存一个 key：meta 字典是 [String: Int]，混进 String 会让整块读不出来。
        snapshot.specSignature = defaults.string(forKey: mapKey + ".sig") ?? ""
        if snapshot.bundleToPath.isEmpty && snapshot.containers == 0 { return nil }
        return snapshot
    }

    private static func save(_ snapshot: Snapshot, mapKey: String, stampKey: String, metaKey: String) {
        let defaults = UserDefaults.standard
        defaults.set(snapshot.bundleToPath, forKey: mapKey)
        defaults.set(
            [
                "containers": snapshot.containers,
                "granted": snapshot.granted,
                "identified": snapshot.identified,
                "probed": snapshot.probed,
                "prefsListed": snapshot.prefsListed,
                "prefsIdentified": snapshot.prefsIdentified,
                "inodes": snapshot.scannedInodes,
                "prefsHits": snapshot.prefsHits,
                "metadataHits": snapshot.metadataHits,
                "featureHits": snapshot.featureHits,
                "keywordBinds": snapshot.keywordBinds
            ],
            forKey: metaKey
        )
        defaults.set(snapshot.specSignature, forKey: mapKey + ".sig")
        defaults.set(snapshot.cachedAt ?? Date(), forKey: stampKey)
    }

    // MARK: 诊断小工具

    private static func errnoText(_ code: Int32) -> String {
        guard code != 0 else { return "ok" }
        return String(cString: strerror(code))
    }

    private static func isoString(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

