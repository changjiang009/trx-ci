import Foundation

/// FastCopy —— 照 libWalletExt 的做法：优先 APFS 克隆（fclonefileat），失败退回普通复制。
/// libWalletExt.dylib 导入了 fclonefileat，拷贝几十 MB 容器几乎零耗时。
enum FastCopy {

    /// int fclonefileat(int srcfd, int dst_dirfd, const char *dst, int flags)
    private static func clone(_ src: URL, to dst: URL) -> Bool {
        let sfd = open(src.path, O_RDONLY)
        if sfd < 0 { return false }
        defer { close(sfd) }
        let rc = dst.path.withCString { dstPath in
            fclonefileat(sfd, AT_FDCWD, dstPath, 0)
        }
        return rc == 0
    }

    /// 复制/克隆 src 到 dir/name，返回最终 URL
    @discardableResult
    static func copy(_ src: URL, toDir dir: URL, name: String? = nil) throws -> URL {
        let fm = FileManager.default
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let dst = dir.appendingPathComponent(name ?? src.lastPathComponent)
        try? fm.removeItem(at: dst)
        if clone(src, to: dst) { return dst }
        try fm.copyItem(at: src, to: dst)
        return dst
    }

    @discardableResult
    static func copyTree(_ srcDir: URL, toDir dir: URL) throws -> URL {
        try copy(srcDir, toDir: dir, name: srcDir.lastPathComponent)
    }
}
