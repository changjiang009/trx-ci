import Foundation

/// MCMResolver —— bundle id → 容器路径（照 libWalletExt 的调用方式）。
/// 251 实测：8 种组合全部 errno=0 且无结果 → identifier 语义与 bundle id 不同。
/// 252 增加 dump：把 MCM 认识的容器列出来（identifier => path），确认真实语义。
final class MCMResolver {

    static let shared = MCMResolver()
    private init() {}

    private typealias FnCreate   = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnSetClass = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnSetIds   = @convention(c) (UnsafeMutableRawPointer?, CFArray?) -> Void
    private typealias FnSetFlags = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void
    private typealias FnSetStr   = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void
    private typealias FnSingle   = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnObjStr   = @convention(c) (UnsafeMutableRawPointer?) -> UnsafePointer<CChar>?
    private typealias FnObjFree  = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnQFree    = @convention(c) (UnsafeMutableRawPointer?) -> Void
    private typealias FnLastErr  = @convention(c) (UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnErrno    = @convention(c) (UnsafeMutableRawPointer?) -> Int32
    private typealias FnResultSet = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    private typealias FnResCount  = @convention(c) (UnsafeMutableRawPointer?) -> UInt64
    private typealias FnResObject = @convention(c) (UnsafeMutableRawPointer?, UInt64) -> UnsafeMutableRawPointer?
    private typealias FnResFree   = @convention(c) (UnsafeMutableRawPointer?) -> Void

    private var create: FnCreate?
    private var setClass: FnSetClass?
    private var setIds: FnSetIds?
    private var setGroups: FnSetIds?
    private var setFlags: FnSetFlags?
    private var setTransient: FnSetFlags?
    private var setPersona: FnSetStr?
    private var single: FnSingle?
    private var objectPath: FnObjStr?
    private var objectIdent: FnObjStr?
    private var objectFree: FnObjFree?
    private var queryFree: FnQFree?
    private var lastError: FnLastErr?
    private var errnoOf: FnErrno?
    private var getResultSet: FnResultSet?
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
        create        = sym("container_query_create", FnCreate.self)
        setClass      = sym("container_query_set_class", FnSetClass.self)
        setIds        = sym("container_query_set_identifiers", FnSetIds.self)
        setGroups     = sym("container_query_set_group_identifiers", FnSetIds.self)
        setFlags      = sym("container_query_operation_set_flags", FnSetFlags.self)
        setTransient  = sym("container_query_set_transient", FnSetFlags.self)
        setPersona    = sym("container_query_set_persona_unique_string", FnSetStr.self)
        single        = sym("container_query_get_single_result", FnSingle.self)
        objectPath    = sym("container_object_get_path", FnObjStr.self)
        objectIdent   = sym("container_object_get_identifier", FnObjStr.self)
        objectFree    = sym("container_object_free", FnObjFree.self)
        queryFree     = sym("container_query_free", FnQFree.self)
        lastError     = sym("container_query_get_last_error", FnLastErr.self)
        errnoOf       = sym("container_error_get_posix_errno", FnErrno.self)
        getResultSet  = sym("container_query_get_result_set", FnResultSet.self)
        resCount      = sym("container_query_result_get_count", FnResCount.self)
        resObject     = sym("container_query_result_get_object", FnResObject.self)
        resFree       = sym("container_query_result_free", FnResFree.self)
        diagLine("diag: mcm-resolver load=\(create != nil ? "ok" : "fail")"
            + " ids=\(setIds != nil ? 1 : 0)"
            + " groups=\(setGroups != nil ? 1 : 0)"
            + " flags=\(setFlags != nil ? 1 : 0)"
            + " rset=\(getResultSet != nil ? 1 : 0)")
        // Step254: 候选符号探测 —— 一次运行拿到 MCM 真实 API 面
        let __cands = ["container_query_get_result_set","container_query_get_multiple_result","container_query_result_get_count","container_query_result_get_object","container_query_result_free","container_query_set_include_containers","container_query_set_include_metadata","container_query_set_persona_unique_string","container_query_set_transient","container_query_set_group_identifiers","container_query_set_identifiers","container_query_operation_set_flags","container_get_path","container_copy_path","container_object_get_identifier","container_object_get_path","container_query_get_last_error","container_error_get_posix_errno","container_query_get_single_result","container_query_create","container_query_free"]
        var __have: [String] = []
        for __c in __cands { if dlsym(handle, __c) != nil { __have.append(__c) } }
        diagLine("diag: mcm-syms n=\(__have.count)/\(__cands.count) " + __have.joined(separator: ","))
        return create != nil
    }

    private func query(_ bundleId: String) -> String? {
        guard loadIfNeeded(), let create = create, let single = single, let objPath = objectPath else { return nil }
        let arr = [bundleId] as CFArray
        for cls in [UInt64(0), 5] {
            for (_, setter) in [("ids", setIds), ("groups", setGroups)] {
                guard let setter = setter else { continue }
                for fv in [UInt64?.none, UInt64(0)] {
                    guard let q = create() else { continue }
                    if let fv = fv, let f = setFlags { f(q, fv) }
                    setClass?(q, cls)
                    setter(q, arr)
                    if let obj = single(q) {
                        defer { objectFree?(obj) }
                        if let c = objPath(obj) {
                            let p = String(cString: c)
                            if !p.isEmpty { queryFree?(q); return p }
                        }
                    }
                    queryFree?(q)
                }
            }
        }
        return nil
    }

    func dataContainerPath(for bundleId: String) -> String? {
        let key = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return nil }
        lock.lock(); let hit = cache[key]; lock.unlock()
        if let hit = hit { return hit }
        if let p = query(key) {
            lock.lock(); cache[key] = p; lock.unlock()
            return p
        }
        return nil
    }

    func resolve(bundles: [String]) -> (map: [String: String], hit: Int, total: Int) {
        let t0 = Date()
        var map: [String: String] = [:]
        for b in bundles where dataContainerPath(for: b) != nil {
            if let p = cache[b] { map[b] = p }
        }
        lastHit = map.count; lastTotal = bundles.count
        probeAlternatives(bundles.first ?? "")
        dumpIdentifiers()
        let ms = Int(Date().timeIntervalSince(t0) * 1000)
        diagLine("diag: mcm-targets hit=\(map.count)/\(bundles.count) t=\(ms)ms")
        return (map, map.count, bundles.count)
    }

    /// 把 MCM 认识的容器列出来（identifier => 末段路径），确认真实语义
    func dumpIdentifiers() {
        guard loadIfNeeded(), let create = create,
              let getSet = getResultSet, let cnt = resCount,
              let objAt = resObject, let pathFn = objectPath else {
            diagLine("diag: mcm-dump unavailable")
            return
        }
        for cls in [UInt64(0), 1, 2, 5, 7] {
            guard let q = create() else { continue }
            setClass?(q, cls)
            guard let rs = getSet(q, nil) else { queryFree?(q); continue }
            let n = cnt(rs)
            var sample: [String] = []
            let lim = min(Int(n), 5)
            for i in 0..<lim {
                guard let obj = objAt(rs, UInt64(i)) else { continue }
                let ident = objectIdent?(obj).map { String(cString: $0) } ?? "?"
                let p = pathFn(obj).map { String(cString: $0) } ?? "?"
                sample.append(ident + "=>" + (p as NSString).lastPathComponent)
                objectFree?(obj)
            }
            diagLine("diag: mcm-dump cls=\(cls) count=\(n) " + sample.joined(separator: " "))
            resFree?(rs)
            queryFree?(q)
        }
    }

    func resetCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }

    /// 255：三种新的查法（都带 errno），确定 set_identifiers 该吃什么
    func probeAlternatives(_ bundleId: String) {
        guard loadIfNeeded(), let create = create, let single = single, let objPath = objectPath else { return }
        let arr = [bundleId] as CFArray

        func report(_ tag: String, _ q: UnsafeMutableRawPointer?) {
            guard let q = q else { return }
            if let obj = single(q) {
                let p = objPath(obj).map { String(cString: $0) } ?? "?"
                diagLine("diag: mcm-try2 \(tag) HIT \(p)")
                objectFree?(obj)
            } else {
                var code = Int32(-1)
                if let le = lastError, let en = errnoOf, let e = le(q) { code = en(e) }
                diagLine("diag: mcm-try2 \(tag) nil errno=\(code)")
            }
            queryFree?(q)
        }

        if let q = create() {
            setClass?(q, 0)
            setTransient?(q, 1)
            setIds?(q, arr)
            report("transient", q)
        }

        if let q = create(), let persona = setPersona {
            setClass?(q, 0)
            persona(q, "mobile")
            setIds?(q, arr)
            report("persona", q)
        }

        if let q = create() {
            setClass?(q, 0)
            let groups = ["group." + bundleId, bundleId] as CFArray
            setGroups?(q, groups)
            report("groups", q)
        }
    }

}
