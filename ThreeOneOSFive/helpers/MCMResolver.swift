import Foundation

/// MCMResolver —— bundle id → 容器路径（照 libWalletExt 的调用方式）。
///
/// 实测（241 / 27.2.1）：符号全部加载成功，但 container_query_set_identifiers 查不到结果。
/// 参考实现里还出现了 container_query_set_group_identifiers 与
/// container_query_operation_set_flags，这里改成"多组合依次尝试"，并记录耗时与命中。
final class MCMResolver {

    static let shared = MCMResolver()
    private init() {}

    private typealias FnQueryCreate  = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnSetClass     = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnSetIds       = @convention(c) (UnsafeMutableRawPointer?, CFArray?) -> Void
    private typealias FnSetFlags     = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnSingle       = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnObjPath      = @convention(c) (UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?
    private typealias FnObjFree      = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnQueryFree    = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnLastError    = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnErrno        = @convention(c) (UnsafeMutableRawPointer?) -> Int32

    private var create: FnQueryCreate?
    private var setClass: FnSetClass?
    private var setIds: FnSetIds?
    private var setGroups: FnSetIds?
    private var setFlags: FnSetFlags?
    private var single: FnSingle?
    private var objPath: FnObjPath?
    private var objFree: FnObjFree?
    private var qFree: FnQueryFree?
    private var lastError: FnLastError?
    private var errnoOf: FnErrno?
    private typealias FnGetResultSet = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnResCount     = @convention(c) (UnsafeMutableRawPointer?) -> UInt64
    private typealias FnResObject    = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> UnsafeMutableRawPointer?
    private typealias FnResFree      = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private var getResultSet: FnGetResultSet?
    private var resCount: FnResCount?
    private var resObject: FnResObject?
    private var resFree: FnResFree?

    private var loaded = false
    private var cache: [String: String] = [:]
    private let lock = NSLock()
    private(set) var lastHit = 0
    private(set) var lastTotal = 0

    @discardableResult
    func loadIfNeeded() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if loaded { return create != nil }
        loaded = true
        var h: UnsafeMutableRawPointer?
        for p in ["/usr/lib/system/libsystem_containermanager.dylib",
                  "/usr/lib/system/libsystem_container.dylib"] {
            if let x = dlopen(p, RTLD_NOW) { h = x; break }
        }
        guard let handle = h else { return false }
        func sym<T>(_ n: String, _ t: T.Type) -> T? {
            guard let p = dlsym(handle, n) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }
        create    = sym("container_query_create", FnQueryCreate.self)
        setClass  = sym("container_query_set_class", FnSetClass.self)
        setIds    = sym("container_query_set_identifiers", FnSetIds.self)
        setGroups = sym("container_query_set_group_identifiers", FnSetIds.self)
        setFlags  = sym("container_query_operation_set_flags", FnSetFlags.self)
        single    = sym("container_query_get_single_result", FnSingle.self)
        objPath   = sym("container_object_get_path", FnObjPath.self)
        objFree   = sym("container_object_free", FnObjFree.self)
        qFree     = sym("container_query_free", FnQueryFree.self)
        lastError = sym("container_query_get_last_error", FnLastError.self)
        errnoOf   = sym("container_error_get_posix_errno", FnErrno.self)
        getResultSet = sym("container_query_get_result_set", FnGetResultSet.self)
        resCount     = sym("container_query_result_get_count", FnResCount.self)
        resObject    = sym("container_query_result_get_object", FnResObject.self)
        resFree      = sym("container_query_result_free", FnResFree.self)
        diagLine("diag: mcm-resolver load=\(create != nil ? "ok" : "fail")"
            + " ids=\(setIds != nil ? 1 : 0)"
            + " groups=\(setGroups != nil ? 1 : 0)"
            + " flags=\(setFlags != nil ? 1 : 0)")
        return create != nil
    }

    /// 逐个组合尝试，返回第一个成功拿到的路径
    private func query(_ bundleId: String) -> String? {
        guard loadIfNeeded(), let create = create, let single = single, let objPath = objPath else { return nil }
        let arr = [bundleId] as CFArray

        // 组合：class(0=App,5=Group) × 设置方式(ids / groups) × flags(无 / 0)
        let classes: [UInt64] = [0, 5]
        let setters: [(String, FnSetIds?)] = [("ids", setIds), ("groups", setGroups)]
        let flagValues: [UInt64?] = [nil, 0]

        for cls in classes {
            for (idKind, setter) in setters {
                guard let setter = setter else { continue }
                for fv in flagValues {
                    guard let q = create() else { continue }
                    if let fv = fv, let setF = setFlags { setF(q, fv) }
                    setClass?(q, cls)
                    setter(q, arr)
                    let obj = single(q)
                    if let obj = obj {
                        defer { objFree?(obj) }
                        if let c = objPath(obj) {
                            let p = String(cString: c)
                            if !p.isEmpty { qFree?(q); return p }
                        }
                    }
                    if let le = lastError, let e = errnoOf, let err = le(q) {
                        diagLine("diag: mcm-probe cls=\(cls) ids=\(idKind) flags=\(fv.map(String.init) ?? "-") errno=\(e(err))")
                    }
                    qFree?(q)
                }
            }
        }
        return nil
    }

    func dataContainerPath(for bundleId: String) -> String? {
        let key = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return nil }
        lock.lock()
        if let hit = cache[key] { lock.unlock(); return hit }
        lock.unlock()
        if let p = query(key) {
            lock.lock(); cache[key] = p; lock.unlock()
            return p
        }
        return nil
    }

    func resolve(bundles: [String]) -> (map: [String: String], hit: Int, total: Int) {
        // Step243：默认关闭。242 在 27.2.1 上 50 秒左右闪退，怀疑是 container_query 组合探测
        // （class=5 / flags=0 等非法组合）把进程带崩。先默认关，等真机把参数验证准了再开。
        // 打开方式：UserDefaults 里 mcm.enabled = true
        // Step245：默认开启（242 的闪退已确认与 MCM 无关：是 sweep 返回悬空指针）
        let __mcmOn = (UserDefaults.standard.object(forKey: "mcm.enabled") as? Bool) ?? true
        guard __mcmOn else {
            diagLine("diag: mcm-targets skipped (mcm.enabled=false)")
            return ([:], 0, bundles.count)
        }
        let t0 = Date()
        var map: [String: String] = [:]
        for b in bundles where dataContainerPath(for: b) != nil {
            if let p = cache[b] { map[b] = p }
        }
        lastHit = map.count
        lastTotal = bundles.count
        let ms = Int(Date().timeIntervalSince(t0) * 1000)
        dumpIdentifiers()
        diagLine("diag: mcm-targets hit=\(map.count)/\(bundles.count) t=\(ms)ms")
        return (map, map.count, bundles.count)
    }

    func resetCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }


    /// 252：把 MCM 认识的容器列出来（identifier -> path 前 20 组），用来确认真实语义
    func dumpIdentifiers() {
        guard loadIfNeeded(), let create = create,
              let getSet = getResultSet, let cnt = resCount,
              let objAt = resObject, let pathFn = objectPath, let identFn = getIdentifier else {
            diagLine("diag: mcm-dump unavailable")
            return
        }
        for cls in [UInt64(0), 1, 2, 5, 7] {
            guard let q = create() else { continue }
            setClass?(q, cls)
            guard let rs = getSet(q, nil) else { qFree?(q); continue }
            let n = cnt(rs)
            var sample: [String] = []
            let lim = min(Int(n), 5)
            for i in 0..<lim {
                guard let obj = objAt(rs, UInt64(i)) else { continue }
                let ident = identFn?(obj).map { String(cString: $0) } ?? "?"
                let p = pathFn(obj).map { String(cString: $0) } ?? "?"
                sample.append(ident + "=>" + (p as NSString).lastPathComponent)
                objectFree?(obj)
            }
            diagLine("diag: mcm-dump cls=\(cls) count=\(n) " + sample.joined(separator: " "))
            resFree?(rs)
            qFree?(q)
        }
    }
}
