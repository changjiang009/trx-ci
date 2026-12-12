import Foundation

/// MCMResolver —— 照 libWalletExt 的方式，把 bundle id 直接解析成容器路径。
///
/// 逆向依据（docs/P1-P4-采集架构施工图.md）：
///   他们 dlopen /usr/lib/system/libsystem_containermanager.dylib，
///   用 container_query_* / container_get_path 做「定向」解析，避免扫 419 个容器。
///
/// 设计原则：
///   1. 全部 dlsym 运行时解析，符号缺失就返回 nil（不崩）；
///   2. 结果做进程内缓存，同一轮采集只查一次；
///   3. 任何一步失败都退回现有全量扫描逻辑，不改变既有行为。
final class MCMResolver {

    static let shared = MCMResolver()
    private init() {}

    // MARK: - dlsym 函数类型

    private typealias FnQueryCreate   = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnQuerySetClass = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnQuerySetIdent = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void
    private typealias FnQuerySingle   = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnGetPath       = @convention(c) (UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?
    private typealias FnGetIdentifier = @convention(c) (UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?
    private typealias FnFreeObject    = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnQueryFree     = @convention(c) (UnsafeMutableRawPointer?) -> Void

    private var queryCreate: FnQueryCreate?
    private var querySetClass: FnQuerySetClass?
    private var querySetIdent: FnQuerySetIdent?
    private var querySingle: FnQuerySingle?
    private var getPath: FnGetPath?
    private var getIdentifier: FnGetIdentifier?
    private var freeObject: FnFreeObject?
    private var queryFree: FnQueryFree?

    private var loaded = false
    private var cache: [String: String] = [:]
    private let lock = NSLock()

    /// MCM 的容器类型：0 = App 数据容器，5 = AppGroup（libcontainer 公开取值）
    private let classApp: UInt64 = 0
    private let classGroup: UInt64 = 5

    // MARK: - 加载

    @discardableResult
    func loadIfNeeded() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if loaded { return queryCreate != nil }
        loaded = true

        let candidates = [
            "/usr/lib/system/libsystem_containermanager.dylib",
            "/usr/lib/system/libsystem_container.dylib",
        ]
        var h: UnsafeMutableRawPointer?
        for path in candidates {
            if let handle = dlopen(path, RTLD_NOW) { h = handle; break }
        }
        guard let handle = h else { return false }

        func sym<T>(_ name: String, _ type: T.Type) -> T? {
            guard let p = dlsym(handle, name) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }

        queryCreate   = sym("container_query_create", FnQueryCreate.self)
        querySetClass = sym("container_query_set_class", FnQuerySetClass.self)
        querySetIdent = sym("container_query_set_identifier", FnQuerySetIdent.self)
        querySingle   = sym("container_query_get_single_result", FnQuerySingle.self)
        getPath       = sym("container_get_path", FnGetPath.self)
        getIdentifier = sym("container_get_identifier", FnGetIdentifier.self)
        freeObject    = sym("container_free_object", FnFreeObject.self)
        queryFree     = sym("container_query_free", FnQueryFree.self)

        let ok = (queryCreate != nil && querySingle != nil && getPath != nil)
        diagLine("diag: mcm-resolver load=\(ok ? "ok" : "fail")"
            + " query=\(queryCreate != nil ? 1 : 0)"
            + " setClass=\(querySetClass != nil ? 1 : 0)"
            + " setIdent=\(querySetIdent != nil ? 1 : 0)"
            + " single=\(querySingle != nil ? 1 : 0)"
            + " path=\(getPath != nil ? 1 : 0)")
        return ok
    }

    // MARK: - 解析

    /// bundle id -> 数据容器路径（带缓存）。解析不到返回 nil。
    func dataContainerPath(for bundleId: String) -> String? {
        let key = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return nil }

        lock.lock()
        if let hit = cache[key] { lock.unlock(); return hit }
        lock.unlock()

        guard loadIfNeeded(), let create = queryCreate, let single = querySingle, let pathFn = getPath else {
            return nil
        }

        for cls in [classApp, classGroup] {
            guard let q = create() else { continue }
            defer { queryFree?(q) }
            querySetClass?(q, cls)
            querySetIdent?(q, key)
            guard let obj = single(q) else { continue }
            defer { freeObject?(obj) }
            if let cstr = pathFn(obj) {
                let path = String(cString: cstr)
                if !path.isEmpty {
                    lock.lock(); cache[key] = path; lock.unlock()
                    return path
                }
            }
        }
        return nil
    }

    /// 批量解析：只查配置里的 bundle，返回 命中表 + 命中率
    func resolve(bundles: [String]) -> (map: [String: String], hit: Int, total: Int) {
        var map: [String: String] = [:]
        for b in bundles {
            if let p = dataContainerPath(for: b) { map[b] = p }
        }
        return (map, map.count, bundles.count)
    }

    func resetCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }
}
