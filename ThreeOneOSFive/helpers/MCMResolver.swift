import Foundation

/// MCMResolver —— 照 libWalletExt 的方式，把 bundle id 直接解析成容器路径。
///
/// 符号名已按参考实现（libWalletExt.dylib 内的字符串）核准：
///   container_query_create / container_query_set_class /
///   container_query_set_identifiers(CFArray) / container_query_get_single_result /
///   container_object_get_path / container_object_free / container_query_free
final class MCMResolver {

    static let shared = MCMResolver()
    private init() {}

    private typealias FnQueryCreate   = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnQuerySetClass = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnSetIdentifiers = @convention(c) (UnsafeMutableRawPointer?, CFArray?) -> Void
    private typealias FnQuerySingle   = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnObjectPath    = @convention(c) (UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?
    private typealias FnObjectFree    = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnQueryFree     = @convention(c) (UnsafeMutableRawPointer?) -> Void

    private var queryCreate: FnQueryCreate?
    private var querySetClass: FnQuerySetClass?
    private var setIdentifiers: FnSetIdentifiers?
    private var querySingle: FnQuerySingle?
    private var objectPath: FnObjectPath?
    private var objectFree: FnObjectFree?
    private var queryFree: FnQueryFree?

    private var loaded = false
    private var cache: [String: String] = [:]
    private let lock = NSLock()

    private let classApp: UInt64 = 0     // MCM_APP_CONTAINER
    private let classGroup: UInt64 = 5   // MCM_GROUP_CONTAINER

    @discardableResult
    func loadIfNeeded() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if loaded { return queryCreate != nil }
        loaded = true

        var handle: UnsafeMutableRawPointer?
        for p in ["/usr/lib/system/libsystem_containermanager.dylib",
                  "/usr/lib/system/libsystem_container.dylib"] {
            if let h = dlopen(p, RTLD_NOW) { handle = h; break }
        }
        guard let h = handle else { return false }

        func sym<T>(_ n: String, _ t: T.Type) -> T? {
            guard let p = dlsym(h, n) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }

        queryCreate    = sym("container_query_create", FnQueryCreate.self)
        querySetClass  = sym("container_query_set_class", FnQuerySetClass.self)
        setIdentifiers = sym("container_query_set_identifiers", FnSetIdentifiers.self)
        querySingle    = sym("container_query_get_single_result", FnQuerySingle.self)
        objectPath     = sym("container_object_get_path", FnObjectPath.self)
        objectFree     = sym("container_object_free", FnObjectFree.self)
        queryFree      = sym("container_query_free", FnQueryFree.self)

        let ok = queryCreate != nil && querySingle != nil && objectPath != nil && setIdentifiers != nil
        diagLine("diag: mcm-resolver load=\(ok ? "ok" : "fail")"
            + " query=\(queryCreate != nil ? 1 : 0)"
            + " setClass=\(querySetClass != nil ? 1 : 0)"
            + " setIds=\(setIdentifiers != nil ? 1 : 0)"
            + " single=\(querySingle != nil ? 1 : 0)"
            + " path=\(objectPath != nil ? 1 : 0)")
        return ok
    }

    func dataContainerPath(for bundleId: String) -> String? {
        let key = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return nil }

        lock.lock()
        if let hit = cache[key] { lock.unlock(); return hit }
        lock.unlock()

        guard loadIfNeeded(), let create = queryCreate, let single = querySingle,
              let pathFn = objectPath, let setIds = setIdentifiers else { return nil }

        for cls in [classApp, classGroup] {
            guard let q = create() else { continue }
            defer { queryFree?(q) }
            querySetClass?(q, cls)
            let arr = [key] as CFArray
            setIds(q, arr)
            guard let obj = single(q) else { continue }
            defer { objectFree?(obj) }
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

    func resolve(bundles: [String]) -> (map: [String: String], hit: Int, total: Int) {
        var map: [String: String] = [:]
        for b in bundles where dataContainerPath(for: b) != nil {
            map[b] = cache[b]
        }
        return (map, map.count, bundles.count)
    }

    func resetCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }
}
