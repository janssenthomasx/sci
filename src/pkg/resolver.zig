const std = @import("std");
const builtin = @import("builtin");
pub const sio = @import("sio");
const cache_ref = @import("cache_ref.zig");
const module_locator = @import("../module_resolver/locator.zig");
const module_spec = @import("../module_resolver/spec.zig");
const tree_digest_cache = @import("tree_digest_cache.zig");
const tree_fingerprint = @import("tree_fingerprint.zig");
const warm_cache_bypass = @import("warm_cache_bypass.zig");
const build_options = if (builtin.is_test) struct {
    pub const repo_root: []const u8 = ".";
    // Unit tests exercise the generic disk/recompute path; the
    // precomputed sa_std shortcut is a CLI-only optimisation.
    pub const sa_std_tree_digest: []const u8 = "";
    pub const sa_std_tree_fingerprint: []const u8 = "";
} else @import("build_options");

fn pathHasPrecompiledArtifact(name: []const u8) bool {
    const lower = std.ascii.lowerString;
    var buf: [256]u8 = undefined;
    const slice = if (name.len <= buf.len) lower(&buf, name) else name;
    const ext = std.fs.path.extension(slice);
    return std.mem.eql(u8, ext, ".so") or
        std.mem.eql(u8, ext, ".dll") or
        std.mem.eql(u8, ext, ".dylib") or
        std.mem.eql(u8, ext, ".a") or
        std.mem.eql(u8, ext, ".lib") or
        std.mem.eql(u8, ext, ".whl") or
        std.mem.eql(u8, ext, ".node");
}

fn isIgnoredTreeDir(name: []const u8) bool {
    return std.mem.eql(u8, name, ".git") or
        std.mem.eql(u8, name, ".codex") or
        std.mem.eql(u8, name, ".mimir") or
        std.mem.eql(u8, name, ".kiro") or
        std.mem.eql(u8, name, ".code_index") or
        std.mem.eql(u8, name, ".zig-cache") or
        std.mem.eql(u8, name, "dist") or
        std.mem.eql(u8, name, "artifacts") or
        std.mem.eql(u8, name, "zig-out") or
        std.mem.eql(u8, name, "zig-cache");
}

fn isIgnoredTreePath(path: []const u8) bool {
    return std.mem.startsWith(u8, path, ".zig-cache/") or
        std.mem.startsWith(u8, path, ".code_index/") or
        std.mem.startsWith(u8, path, "dist/") or
        std.mem.startsWith(u8, path, "artifacts/") or
        std.mem.startsWith(u8, path, "zig-out/") or
        std.mem.startsWith(u8, path, "zig-cache/");
}

fn hashSourceBytes(source: []const u8) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(source);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Stat-walk the file set a packageTreeHash covers, for the disk-cache
/// fingerprint (Knife-2 option C). Paths are the walker's spellings
/// (borrowed from `entry_paths`); mtime/size come from a fresh stat.
/// Any stat failure makes the whole fingerprint unavailable (the caller
/// then skips the disk cache and computes plainly) — the cache must
/// never fail a build, and a partial fingerprint must never validate.
fn collectPackageTreeFingerprint(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    entry_paths: []const []u8,
) ![]tree_digest_cache.TreeDigestFileStat {
    const files = try allocator.alloc(tree_digest_cache.TreeDigestFileStat, entry_paths.len);
    errdefer allocator.free(files);
    for (entry_paths, 0..) |entry_path, i| {
        const full_path = try std.fs.path.join(allocator, &.{ root_dir, entry_path });
        defer allocator.free(full_path);
        const stat = try sio.cwd().statFile(full_path);
        files[i] = .{
            .path = entry_path,
            .mtime_ns = stat.mtime.toNanoseconds(),
            .size = stat.size,
        };
    }
    return files;
}

// ---- SEG-89: precomputed sa_std tree digest + in-process memoisation ----
//
// The digest itself is unchanged (sha256 over sorted relative path \0 file
// bytes \0 for the exact file set covered by the walker above). What is
// new is where the value comes from:
//
//  1. build.zig computes the digest and a (path,mtime,size) fingerprint of
//     the sa_std tree at configure time and injects both through
//     build_options (build/precomputed_tree_digest.zig).
//  2. At runtime, on a call for that exact canonical root, a cheap stat
//     walk computes the same fingerprint; if it matches, the precomputed
//     digest is returned without reading/hashing any file. The fingerprint
//     covers every file path, mtime and size, i.e. every input that can
//     change the digest under the project's existing cache rules.
//  3. Further calls in the same process reuse an in-process memo keyed by
//     canonical root (no stat walk). This is safe within one build: sa_std
//     is not mutated while imports are being resolved. The first lookup
//     of a root computes/stores the fingerprint hash; a mismatch there
//     falls back to the original disk/recompute path. Memo hits assume
//     the tree stays unchanged for the life of the process.
//  4. A dedicated read-only installed mirror may carry a marker file
//     `.sa-tree-digest` (magic + digest hex, itself read-only). When the
//     marker's digest equals the precomputed value, the mirror is trusted
//     with no stat walk at all — the mirror is immutable by construction.
//     No such marker exists in the development tree, so this path is only
//     used for an installed mirror.
//
// Under warm_cache_bypass (explicit no-cache / tests) all of these
// shortcuts are skipped: the caller recomputes from file contents.
const StdTreeMemo = struct {
    root: []u8,
    digest: [32]u8,
    fingerprint: [32]u8,
};
var std_tree_memo: ?StdTreeMemo = null;
var std_tree_memo_mutex: std.atomic.Mutex = .unlocked;

fn hexDigest(hex: []const u8) ?[32]u8 {
    if (hex.len != 64) return null;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

fn embeddedStdDigest() ?[32]u8 {
    if (builtin.is_test) return null;
    return hexDigest(build_options.sa_std_tree_digest);
}

fn embeddedStdFingerprint() ?[32]u8 {
    if (builtin.is_test) return null;
    return hexDigest(build_options.sa_std_tree_fingerprint);
}

/// Canonical path of the build-time sa_std tree (the only root for which
/// the injected digest/fingerprint are valid).
fn precomputedStdRoot(allocator: std.mem.Allocator) ?[]u8 {
    const embedded = embeddedStdDigest() orelse return null;
    _ = embedded;
    const joined = std.fs.path.join(allocator, &.{ build_options.repo_root, "sa_std" }) catch return null;
    defer allocator.free(joined);
    return sio.cwd().realpathAlloc(allocator, joined) catch null;
}

fn isPrecomputedStdRoot(root_real: []const u8) bool {
    const allocator = std.heap.page_allocator;
    const expected = precomputedStdRoot(allocator) orelse return false;
    defer allocator.free(expected);
    return std.mem.eql(u8, root_real, expected);
}

fn memoLookup(root_real: []const u8) ?[32]u8 {
    while (!std_tree_memo_mutex.tryLock()) {}
    defer std_tree_memo_mutex.unlock();
    if (std_tree_memo) |m| {
        if (std.mem.eql(u8, m.root, root_real)) return m.digest;
    }
    return null;
}

fn memoStore(root_real: []const u8, digest: [32]u8, fingerprint: [32]u8) void {
    while (!std_tree_memo_mutex.tryLock()) {}
    defer std_tree_memo_mutex.unlock();
    if (std_tree_memo) |*m| {
        if (std.mem.eql(u8, m.root, root_real)) {
            m.digest = digest;
            m.fingerprint = fingerprint;
            return;
        }
        std.heap.page_allocator.free(m.root);
    }
    std_tree_memo = .{
        .root = std.heap.page_allocator.dupe(u8, root_real) catch return,
        .digest = digest,
        .fingerprint = fingerprint,
    };
}

/// Read-only mirror marker: `<root>/.sa-tree-digest` = "sa-tree-digest-v1\n"
/// + the precomputed digest hex + "\n". The marker itself must be
/// read-only (no write bits), matching the "installed mirror is immutable"
/// contract. Any parse error, mismatch or writability is a miss.
fn readOnlyMirrorDigest(root_real: []const u8) ?[32]u8 {
    const embedded = embeddedStdDigest() orelse return null;
    const allocator = std.heap.page_allocator;
    const marker = std.fs.path.join(allocator, &.{ root_real, ".sa-tree-digest" }) catch return null;
    defer allocator.free(marker);
    const stat = sio.cwd().statFile(marker) catch return null;
    if (!stat.permissions.readOnly()) return null;
    const bytes = sio.cwd().readFileAlloc(allocator, marker, 4096) catch return null;
    defer allocator.free(bytes);
    const line = std.mem.trimEnd(u8, bytes, "\r\n");
    const nl = std.mem.indexOfScalar(u8, line, '\n') orelse return null;
    if (!std.mem.eql(u8, line[0..nl], "sa-tree-digest-v1")) return null;
    const digest = hexDigest(std.mem.trimEnd(u8, line[nl + 1 ..], "\r\n")) orelse return null;
    if (!std.mem.eql(u8, &digest, &embedded)) return null;
    return digest;
}

fn hashDelimiter(writer: anytype) !void {
    try writer.writeByte(0);
}

fn normalizedPath(path: []const u8) []u8 {
    return std.mem.replaceOwned(u8, std.heap.page_allocator, path, std.fs.path.sep_str, "/") catch unreachable;
}

pub fn pathEndsWithPortable(path: []const u8, suffix: []const u8) bool {
    if (suffix.len > path.len) return false;
    const tail = path[path.len - suffix.len ..];
    for (tail, suffix) |actual, expected| {
        if (std.fs.path.isSep(actual) and std.fs.path.isSep(expected)) continue;
        if (actual != expected) return false;
    }
    return true;
}

fn appendPathComponent(writer: anytype, path: []const u8) !void {
    for (path) |c| {
        try writer.writeByte(if (std.fs.path.isSep(c)) '/' else c);
    }
}

pub fn packageTreeHash(allocator: std.mem.Allocator, root_dir: []const u8) ResolveError![32]u8 {
    const bypassed = warm_cache_bypass.warmCacheBypassed();
    const root_real: ?[]u8 = sio.cwd().realpathAlloc(allocator, root_dir) catch null;
    defer if (root_real) |r| allocator.free(r);

    if (!bypassed) {
        if (root_real) |real| {
            // Read-only installed mirror: marker digest covers the whole
            // tree; no stat walk, no content reads.
            if (readOnlyMirrorDigest(real)) |digest| return digest;
            // Build-time sa_std root: the memo remembers the fingerprint
            // hash from the first lookup, so later imports in this build
            // pay neither a stat walk nor a hash.
            if (isPrecomputedStdRoot(real)) {
                if (memoLookup(real)) |digest| return digest;
            }
        }
    }

    var entries = std.array_list.Managed([]u8).init(allocator);
    defer {
        for (entries.items) |entry| allocator.free(entry);
        entries.deinit();
    }

    var root = sio.cwd().openDir(root_dir, .{ .iterate = true }) catch return error.PackageNotResolved;
    defer root.close();

    var walker = try root.walk(allocator);
    defer walker.deinit();

    while (walker.next() catch return error.PackageNotResolved) |entry| {
        switch (entry.kind) {
            .directory => {
                if (isIgnoredTreeDir(entry.basename)) continue;
            },
            .file => {
                if (isIgnoredTreePath(entry.path)) continue;
                if (pathHasPrecompiledArtifact(entry.basename)) continue;
                const copied = try allocator.dupe(u8, entry.path);
                errdefer allocator.free(copied);
                try entries.append(copied);
            },
            .sym_link, .unknown, .block_device, .character_device, .named_pipe, .unix_domain_socket, .whiteout, .door, .event_port => continue,
        }
    }

    std.mem.sort([]u8, entries.items, {}, struct {
        fn lessThan(_: void, lhs: []u8, rhs: []u8) bool {
            return std.mem.order(u8, lhs, rhs) == .lt;
        }
    }.lessThan);

    const fingerprint = collectPackageTreeFingerprint(allocator, root_dir, entries.items) catch null;
    defer if (fingerprint) |files| allocator.free(files);
    const precomputed_root = !bypassed and root_real != null and isPrecomputedStdRoot(root_real.?);

    // Precomputed digest: the build-time fingerprint covers every file
    // (path + mtime + size) in this tree. A mismatch is a miss and uses
    // the original disk/compute path below.
    if (precomputed_root) {
        if (fingerprint) |files| {
            if (embeddedStdDigest()) |embedded| {
                if (embeddedStdFingerprint()) |fp| {
                    const fresh = tree_fingerprint.hashFiles(files);
                    if (std.mem.eql(u8, &fresh, &fp)) {
                        memoStore(root_real.?, embedded, fresh);
                        return embedded;
                    }
                }
            }
        }
    }

    // Knife-2 option C (tree 摘要落盘复用): the disk cache is keyed by
    // the canonical root and validated against the exact file set this
    // digest covers (sorted relative paths + mtime + size, stat-walked
    // above). A hit skips every content read and hash below. The cache
    // is best-effort: any failure here falls through to the plain
    // compute, and a failed compute never stores (see the store below).
    if (root_real) |real| {
        if (fingerprint) |files| {
            if (tree_digest_cache.treeDigestDiskLookup(allocator, tree_digest_cache.tree_digest_namespace_package, real, files)) |digest| {
                if (precomputed_root) {
                    memoStore(real, digest, tree_fingerprint.hashFiles(files));
                }
                return digest;
            }
        }
    }

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (entries.items) |entry_path| {
        const full_path = try std.fs.path.join(allocator, &.{ root_dir, entry_path });
        defer allocator.free(full_path);
        const file_bytes = readFileAlloc(allocator, full_path, 16 * 1024 * 1024) catch return error.PackageNotResolved;
        defer allocator.free(file_bytes);

        var normalized = std.array_list.Managed(u8).init(allocator);
        defer normalized.deinit();
        for (entry_path) |c| {
            try normalized.append(if (std.fs.path.isSep(c)) '/' else c);
        }
        hasher.update(normalized.items);
        hasher.update(&[_]u8{0});
        hasher.update(file_bytes);
        hasher.update(&[_]u8{0});
    }

    var out: [32]u8 = undefined;
    hasher.final(&out);
    // Only a successfully computed digest is stored. A failed compute
    // (PackageNotResolved, e.g. a file over the 16MB cap) returns early
    // inside the loop above and never reaches this store: the fallback
    // single-file hash is per-import, not per-root, and must not be
    // recorded under the root.
    if (root_real) |real| {
        if (fingerprint) |files| {
            tree_digest_cache.treeDigestDiskStore(allocator, tree_digest_cache.tree_digest_namespace_package, real, files, out);
            if (precomputed_root) memoStore(real, out, tree_fingerprint.hashFiles(files));
        }
    }
    return out;
}

pub const ResolveError = error{
    OutOfMemory,
    InvalidPath,
    InvalidImportPath,
    PackageNotResolved,
    AmbiguousPackageVersion,
    PrecompiledArtifactRejected,
    UpstreamShaMismatch,
};

pub const Dependency = struct {
    url: []const u8,
    ref: []const u8,
    source_sha256: ?[32]u8 = null,
};

/// Sink for non-fatal resolution diagnostics (for example an
/// ambiguous bare plugin import that several plugins provide). The
/// resolver formats one message per diagnostic and hands it to the
/// callback; the CLI wires it to stderr.
pub const DiagnosticFn = *const fn (ctx: ?*anyopaque, message: []const u8) void;

pub const ResolveOptions = struct {
    project_root: ?[]const u8 = null,
    home_dir: ?[]const u8 = null,
    offline: bool = false,
    entry_candidates: []const []const u8 = &.{ "index.sa", "main.sa" },
    std_root: ?[]const u8 = null,
    plugin_import_roots: []const []const u8 = &.{},
    stable_import_roots: []const []const u8 = &.{},
    max_local_file_bytes: usize = 16 * 1024 * 1024,
    diagnostics: ?DiagnosticFn = null,
    diagnostics_ctx: ?*anyopaque = null,
};

pub const ResolvedImport = struct {
    entry_path: []u8,
    entry_path_owned: bool = true,
    root_dir: ?[]u8 = null,
    package_identity: ?[]u8 = null,
    source_sha256: ?[32]u8 = null,
    source: []const u8,
    owned_source: ?[]u8 = null,
    mapped: ?[]align(std.heap.page_size_min) u8 = null,
    is_global: bool = false,

    pub fn deinit(self: *ResolvedImport, allocator: std.mem.Allocator) void {
        if (self.mapped) |mapped| {
            if (builtin.os.tag == .windows) {
                std.heap.page_allocator.free(mapped);
            } else {
                std.posix.munmap(mapped);
            }
        } else if (self.owned_source) |owned_source| {
            allocator.free(owned_source);
        }
        if (self.entry_path_owned) allocator.free(self.entry_path);
        if (self.root_dir) |root_dir| allocator.free(root_dir);
        if (self.package_identity) |package_identity| allocator.free(package_identity);
        self.* = undefined;
    }
};

fn trim(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t\r\n");
}

fn validateImportPath(path: []const u8) ResolveError!void {
    const trimmed = trim(path);
    if (trimmed.len == 0) return error.InvalidImportPath;
    if (std.mem.indexOfScalar(u8, trimmed, '\x00') != null) return error.InvalidImportPath;
    if (std.mem.indexOfScalar(u8, trimmed, '\n') != null or std.mem.indexOfScalar(u8, trimmed, '\r') != null) return error.InvalidImportPath;
}

fn validateIdentity(identity: []const u8) ResolveError!void {
    const trimmed = trim(identity);
    if (trimmed.len == 0) return error.InvalidImportPath;
    if (trimmed[0] == '-') return error.InvalidImportPath;
    if (std.mem.indexOfScalar(u8, trimmed, '\x00') != null) return error.InvalidImportPath;
    if (std.mem.indexOfScalar(u8, trimmed, '\n') != null or std.mem.indexOfScalar(u8, trimmed, '\r') != null) return error.InvalidImportPath;
    if (std.mem.startsWith(u8, trimmed, "/") or std.mem.startsWith(u8, trimmed, "./") or std.mem.startsWith(u8, trimmed, "../")) {
        return error.InvalidImportPath;
    }
    if (std.mem.containsAtLeast(u8, trimmed, 1, "../")) return error.InvalidImportPath;
}

fn isPackageIdentity(import_path: []const u8) bool {
    const trimmed = trim(import_path);
    if (trimmed.len == 0) return false;
    if (std.fs.path.isAbsolute(trimmed)) return false;
    if (std.mem.startsWith(u8, trimmed, "./") or std.mem.startsWith(u8, trimmed, "../")) return false;
    return !std.mem.endsWith(u8, trimmed, ".sa") and
        !std.mem.endsWith(u8, trimmed, ".sai") and
        !std.mem.endsWith(u8, trimmed, ".sal");
}

pub fn isPluginInterfaceImportPath(import_path: []const u8) bool {
    const trimmed = trim(import_path);
    if (trimmed.len == 0) return false;
    if (std.fs.path.isAbsolute(trimmed)) return false;
    if (std.mem.startsWith(u8, trimmed, "./") or std.mem.startsWith(u8, trimmed, "../")) return false;
    if (!std.mem.endsWith(u8, trimmed, ".sa") and
        !std.mem.endsWith(u8, trimmed, ".sai") and
        !std.mem.endsWith(u8, trimmed, ".sal")) return false;

    var parts = std.mem.splitScalar(u8, trimmed, '/');
    while (parts.next()) |part| {
        if (part.len == 0) return false;
        if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

pub fn pathWithinRoot(root_dir: []const u8, entry_path: []const u8) bool {
    if (std.mem.eql(u8, root_dir, entry_path)) return true;
    if (!std.mem.startsWith(u8, entry_path, root_dir)) return false;
    if (entry_path.len <= root_dir.len) return false;
    return std.fs.path.isSep(entry_path[root_dir.len]);
}

fn projectRootPath(allocator: std.mem.Allocator, options: ResolveOptions) ResolveError![]u8 {
    if (options.project_root) |project_root| {
        return allocator.dupe(u8, project_root);
    }
    return sio.cwd().realpathAlloc(allocator, ".") catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidPath,
    };
}

fn homeDirPath(allocator: std.mem.Allocator, options: ResolveOptions) ResolveError![]u8 {
    if (options.home_dir) |home_dir| {
        return allocator.dupe(u8, home_dir);
    }
    return sio.getEnvVarOwned(allocator, "HOME") catch {
        return sio.getEnvVarOwned(allocator, "USERPROFILE") catch return error.InvalidPath;
    };
}

pub fn pathJoin(allocator: std.mem.Allocator, parts: []const []const u8) ResolveError![]u8 {
    return try std.fs.path.join(allocator, parts);
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ResolveError![]u8 {
    var file = sio.cwd().openFile(path, .{}) catch return error.PackageNotResolved;
    defer file.close();

    return file.readToEndAlloc(allocator, max_bytes) catch error.PackageNotResolved;
}

fn mapFileReadOnly(path: []const u8, max_bytes: usize) ResolveError!struct { mapped: []align(std.heap.page_size_min) u8, source: []u8 } {
    if (builtin.os.tag == .windows) {
        var file = sio.cwd().openFile(path, .{}) catch return error.PackageNotResolved;
        defer file.close();
        const end_pos = file.getEndPos() catch return error.PackageNotResolved;
        const len = std.math.cast(usize, end_pos) orelse return error.PackageNotResolved;
        if (len == 0 or len > max_bytes) return error.PackageNotResolved;
        const source = file.readToEndAlloc(std.heap.page_allocator, len) catch return error.PackageNotResolved;
        const mapped = try std.heap.page_allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(std.heap.page_size_min), source.len);
        @memcpy(mapped, source);
        std.heap.page_allocator.free(source);
        return .{ .mapped = mapped, .source = mapped };
    }

    var file = sio.cwd().openFile(path, .{}) catch return error.PackageNotResolved;
    defer file.close();

    const end_pos = file.getEndPos() catch return error.PackageNotResolved;
    const len = std.math.cast(usize, end_pos) orelse return error.PackageNotResolved;
    if (len == 0 or len > max_bytes) return error.PackageNotResolved;

    const mapped = std.posix.mmap(
        null,
        len,
        .{ .READ = true },
        .{ .TYPE = .SHARED },
        file.inner.handle,
        0,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.PackageNotResolved,
    };
    return .{ .mapped = mapped, .source = mapped };
}

pub fn computeResolvedSourceHash(
    allocator: std.mem.Allocator,
    entry_path: []const u8,
    root_dir: ?[]const u8,
    source: []const u8,
) ResolveError![32]u8 {
    _ = entry_path;
    if (root_dir) |dir| {
        return packageTreeHash(allocator, dir) catch |err| switch (err) {
            error.PackageNotResolved => hashSourceBytes(source),
            else => return err,
        };
    }
    return hashSourceBytes(source);
}

/// 相对导入先试 Phase 2 的 Locator.locateRelative（base_dir 为基准，含 `..`
/// 消解与无扩展名试探；std_root 无关）；未命中返回 null，走既有逐段回退循环。
fn locateRelativeImport(allocator: std.mem.Allocator, base_dir: []const u8, import_path: []const u8, max_bytes: usize) ResolveError!?ResolvedImport {
    if (std.fs.path.isAbsolute(import_path)) return null;
    var spec = module_spec.parseImportSpec(allocator, import_path) catch return null;
    defer spec.deinit(allocator);
    if (spec.package.len != 0) return null;
    const locator = module_locator.Locator.init(allocator, "");
    const info = locator.locateRelative(spec, base_dir) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer allocator.free(info.fs_path); defer allocator.free(info.id.path);
    const canonical = sio.cwd().realpathAlloc(allocator, info.fs_path) catch return null;
    errdefer allocator.free(canonical);
    const source = try readFileAlloc(allocator, canonical, max_bytes);
    errdefer allocator.free(source);
    const source_hash = try computeResolvedSourceHash(allocator, canonical, null, source);
    return .{ .entry_path = canonical, .source = source, .owned_source = source, .source_sha256 = source_hash };
}

fn resolveRelativeImport(
    allocator: std.mem.Allocator,
    base_dir: []const u8,
    import_path: []const u8,
    max_bytes: usize,
) ResolveError!?ResolvedImport {
    // Phase 3（P3C）接线：相对导入先走 Locator.locateRelative（base_dir 为基准，定位器内解析）；
    // 未命中则走既有逐段回退循环（行为不变）。
    if (try locateRelativeImport(allocator, base_dir, import_path, max_bytes)) |resolved| {
        return resolved;
    }
    var current_path = import_path;
    while (true) {
        const candidate = if (std.fs.path.isAbsolute(current_path))
            try allocator.dupe(u8, current_path)
        else
            try pathJoin(allocator, &.{ base_dir, current_path });
        defer allocator.free(candidate);

        const canonical = sio.cwd().realpathAlloc(allocator, candidate) catch {
            if (std.mem.indexOfScalar(u8, current_path, '/')) |slash| {
                current_path = current_path[slash + 1 ..];
                continue;
            }
            return null;
        };
        errdefer allocator.free(canonical);

        const source = try readFileAlloc(allocator, canonical, max_bytes);
        const source_hash = try computeResolvedSourceHash(allocator, canonical, null, source);
        return .{
            .entry_path = canonical,
            .source = source,
            .owned_source = source,
            .source_sha256 = source_hash,
        };
    }
}

fn findRequireEntry(entries: []const Dependency, identity: []const u8) ResolveError!?Dependency {
    var matched: ?Dependency = null;
    for (entries) |entry| {
        if (!std.mem.eql(u8, entry.url, identity)) continue;
        if (matched != null) return error.AmbiguousPackageVersion;
        matched = entry;
    }
    return matched;
}

fn requireEntryForIdentity(entries: []const Dependency, identity: []const u8) ResolveError!?Dependency {
    if (entries.len == 0) return null;
    return try findRequireEntry(entries, identity);
}

fn verifyPinnedSourceHash(expected: ?[32]u8, actual: ?[32]u8) ResolveError!void {
    const wanted = expected orelse return;
    const got = actual orelse return error.UpstreamShaMismatch;
    if (!std.mem.eql(u8, wanted[0..], got[0..])) return error.UpstreamShaMismatch;
}

fn resolveFromPackageRoot(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    package_identity: ?[]const u8,
    entry_candidates: []const []const u8,
    global: bool,
    max_bytes: usize,
) ResolveError!?ResolvedImport {
    const canonical_root = sio.cwd().realpathAlloc(allocator, root_dir) catch return null;
    errdefer allocator.free(canonical_root);

    var root_dir_handle = sio.cwd().openDir(canonical_root, .{ .iterate = true }) catch return null;
    defer root_dir_handle.close();

    for (entry_candidates) |entry_name| {
        const candidate = try pathJoin(allocator, &.{ canonical_root, entry_name });
        defer allocator.free(candidate);

        const canonical_entry = sio.cwd().realpathAlloc(allocator, candidate) catch continue;
        errdefer allocator.free(canonical_entry);
        if (!pathWithinRoot(canonical_root, canonical_entry)) return error.InvalidImportPath;

        if (global) {
            const mapped = try mapFileReadOnly(canonical_entry, max_bytes);
            const source_hash = try computeResolvedSourceHash(allocator, canonical_entry, canonical_root, mapped.source);
            var resolved: ResolvedImport = .{
                .entry_path = canonical_entry,
                .root_dir = canonical_root,
                .source = mapped.source,
                .owned_source = null,
                .mapped = mapped.mapped,
                .is_global = true,
                .source_sha256 = source_hash,
            };
            if (package_identity) |identity| {
                resolved.package_identity = try allocator.dupe(u8, identity);
            }
            return resolved;
        }

        const source = try readFileAlloc(allocator, canonical_entry, max_bytes);
        const source_hash = try computeResolvedSourceHash(allocator, canonical_entry, canonical_root, source);
        var resolved: ResolvedImport = .{
            .entry_path = canonical_entry,
            .root_dir = canonical_root,
            .source = source,
            .owned_source = source,
            .source_sha256 = source_hash,
        };
        if (package_identity) |identity| {
            resolved.package_identity = try allocator.dupe(u8, identity);
        }
        return resolved;
    }

    return null;
}

pub fn resolveFromPluginImportRoot(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    import_path: []const u8,
    max_bytes: usize,
) ResolveError!?ResolvedImport {
    const canonical_root = sio.cwd().realpathAlloc(allocator, root_dir) catch return null;
    errdefer allocator.free(canonical_root);

    const candidate = try pathJoin(allocator, &.{ canonical_root, import_path });
    defer allocator.free(candidate);

    const canonical_entry = sio.cwd().realpathAlloc(allocator, candidate) catch {
        allocator.free(canonical_root);
        return null;
    };
    errdefer allocator.free(canonical_entry);
    if (!pathWithinRoot(canonical_root, canonical_entry)) return error.InvalidImportPath;

    const source = try readFileAlloc(allocator, canonical_entry, max_bytes);
    errdefer allocator.free(source);
    const source_hash = try computeResolvedSourceHash(allocator, canonical_entry, canonical_root, source);

    return .{
        .entry_path = canonical_entry,
        .root_dir = canonical_root,
        .source = source,
        .owned_source = source,
        .source_sha256 = source_hash,
        .is_global = true,
    };
}

/// The plugin name an import root belongs to. Roots are built as
/// <home>/installed/<name>/current/sa (the workspace staging mirrors
/// that layout), so the name is the segment between "installed" and
/// "current". Roots of any other shape are not addressable by a
/// qualified plugin import.
pub fn pluginNameForImportRoot(root_dir: []const u8) ?[]const u8 {
    var parts = std.mem.tokenizeAny(u8, root_dir, "/\\");
    var prev: ?[]const u8 = null;
    var prev2: ?[]const u8 = null;
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, "sa")) {
            if (prev) |p1| {
                if (std.mem.eql(u8, p1, "current")) {
                    if (prev2) |name| {
                        if (name.len != 0) return name;
                    }
                }
            }
        }
        prev2 = prev;
        prev = part;
    }
    return null;
}

/// Existence-only counterpart of resolveFromPluginImportRoot: same
/// canonicalization and root-containment rules, without reading the
/// file. Used to detect that a later root also provides an import a
/// bare-name search already resolved in an earlier root.
pub fn pluginImportRootHasImport(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    import_path: []const u8,
) bool {
    const canonical_root = sio.cwd().realpathAlloc(allocator, root_dir) catch return false;
    defer allocator.free(canonical_root);
    const candidate = pathJoin(allocator, &.{ canonical_root, import_path }) catch return false;
    defer allocator.free(candidate);
    const canonical_entry = sio.cwd().realpathAlloc(allocator, candidate) catch return false;
    defer allocator.free(canonical_entry);
    return pathWithinRoot(canonical_root, canonical_entry);
}

/// Reports an ambiguous bare plugin import through the diagnostics
/// sink: the first root still wins (legacy behavior), but the choice
/// is no longer silent. Diagnostics never fail the resolution itself,
/// so every allocation here is best-effort.
pub fn noteAmbiguousPluginImport(
    allocator: std.mem.Allocator,
    import_path: []const u8,
    options: ResolveOptions,
    winner_root: []const u8,
    later_roots: []const []const u8,
) void {
    const callback = options.diagnostics orelse return;
    var names = std.array_list.Managed([]const u8).init(allocator);
    defer names.deinit();
    for (later_roots) |root_dir| {
        if (pluginImportRootHasImport(allocator, root_dir, import_path)) {
            names.append(pluginNameForImportRoot(root_dir) orelse root_dir) catch return;
        }
    }
    if (names.items.len == 0) return;
    const joined = std.mem.join(allocator, ", ", names.items) catch return;
    defer allocator.free(joined);
    const winner = pluginNameForImportRoot(winner_root) orelse winner_root;
    const message = std.fmt.allocPrint(
        allocator,
        "ambiguous plugin import '{s}': provided by multiple plugins; using {s}, shadowed: {s}. Qualify the import as plugin/<plugin-name>/{s} to choose the provider explicitly.",
        .{ import_path, winner, joined, import_path },
    ) catch return;
    defer allocator.free(message);
    callback(options.diagnostics_ctx, message);
}

pub fn resolveFromPluginImportRoots(
    allocator: std.mem.Allocator,
    import_path: []const u8,
    options: ResolveOptions,
) ResolveError!?ResolvedImport {
    if (!isPluginInterfaceImportPath(import_path)) return null;
    // Qualified plugin import: plugin/<name>/<relative interface path>
    // resolves inside that one plugin's import root only. A qualified
    // import never falls through to another plugin or to the bare-name
    // search: when the named plugin is absent or does not ship the
    // file, the import is explicitly unresolved.
    if (std.mem.startsWith(u8, import_path, "plugin/")) {
        const rest = import_path["plugin/".len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return error.PackageNotResolved;
        const wanted = rest[0..slash];
        const rel = rest[slash + 1 ..];
        if (wanted.len == 0 or !isPluginInterfaceImportPath(rel)) return error.PackageNotResolved;
        for (options.plugin_import_roots) |root_dir| {
            const name = pluginNameForImportRoot(root_dir) orelse continue;
            if (!std.mem.eql(u8, name, wanted)) continue;
            if (try resolveFromPluginImportRoot(allocator, root_dir, rel, options.max_local_file_bytes)) |resolved| {
                return resolved;
            }
            return error.PackageNotResolved;
        }
        return error.PackageNotResolved;
    }
    for (options.plugin_import_roots, 0..) |root_dir, index| {
        if (try resolveFromPluginImportRoot(allocator, root_dir, import_path, options.max_local_file_bytes)) |resolved| {
            noteAmbiguousPluginImport(allocator, import_path, options, root_dir, options.plugin_import_roots[index + 1 ..]);
            return resolved;
        }
    }
    return null;
}

fn localVendorRoot(allocator: std.mem.Allocator, project_root: []const u8, identity: []const u8) ResolveError![]u8 {
    return pathJoin(allocator, &.{ project_root, "sa_vendor", identity });
}

fn globalCacheRoot(allocator: std.mem.Allocator, home_dir: []const u8, identity: []const u8, ref: []const u8) ResolveError![]u8 {
    if (!cache_ref.valid(ref)) return error.InvalidImportPath;
    const leaf = try std.fmt.allocPrint(allocator, "{s}@{s}", .{ identity, ref });
    errdefer allocator.free(leaf);
    const root = try pathJoin(allocator, &.{ home_dir, ".sa", "pkg", leaf });
    allocator.free(leaf);
    return root;
}

fn sourceRepoRoot(allocator: std.mem.Allocator) ResolveError![]u8 {
    const source_path = @src().file;
    var current: []const u8 = source_path;
    var i: usize = 0;
    while (i < 3) : (i += 1) {
        current = std.fs.path.dirname(current) orelse return error.InvalidPath;
    }
    return allocator.dupe(u8, current);
}

fn resolveRootedImport(
    allocator: std.mem.Allocator,
    root_path: []const u8,
    import_rel: []const u8,
    max_bytes: usize,
) ResolveError!?ResolvedImport {
    const candidate = try std.fs.path.join(allocator, &.{ root_path, import_rel });
    defer allocator.free(candidate);

    const canonical_entry = sio.cwd().realpathAlloc(allocator, candidate) catch return null;
    errdefer allocator.free(canonical_entry);
    const canonical_root = sio.cwd().realpathAlloc(allocator, root_path) catch return null;
    errdefer allocator.free(canonical_root);

    const source = sio.cwd().readFileAlloc(allocator, canonical_entry, max_bytes) catch return null;
    errdefer allocator.free(source);

    const source_hash = try computeResolvedSourceHash(allocator, canonical_entry, canonical_root, source);

    var resolved: ResolvedImport = .{
        .entry_path = canonical_entry,
        .root_dir = canonical_root,
        .source = source,
        .owned_source = source,
        .source_sha256 = source_hash,
        .is_global = true,
    };

    if (isPackageIdentity(import_rel)) {
        resolved.package_identity = try allocator.dupe(u8, import_rel);
    }

    return resolved;
}

/// parseImportSpec 的 AmbiguousImport 回退（P3B 裁決一：优先文件）：
/// 文件侧与目录 prelude 并存只是分类歧义，定位本身是确定性的
/// （规范路径优先），故用 kind=.symbol 重试；package 取字面量 "sa_std"。
/// 注：spec.zig 接线后 classifyImport 不再对 .both 报 AmbiguousImport，
/// 本回退目前不可达；保留作纵深防御，万一歧义重现仍按文件优先处理。
fn fallbackModuleSpec(allocator: std.mem.Allocator, import_path: []const u8) ResolveError!module_spec.ImportSpec {
    const raw = try allocator.dupe(u8, import_path);
    errdefer allocator.free(raw);
    const path = try allocator.dupe(u8, import_path);
    return .{ .raw = raw, .kind = .symbol, .package = "sa_std", .path = path, .symbol = null, .version = null };
}

/// 经 Locator.locate 定位后复用既有 resolveRootedImport 读文件并算哈希，
/// ResolvedImport 形状与现行手工路径分支一致；定位未命中返回 null。
fn locateStandardImport(allocator: std.mem.Allocator, spec: module_spec.ImportSpec, std_root: []const u8, max_bytes: usize) ResolveError!?ResolvedImport {
    const locator = module_locator.Locator.init(allocator, std_root);
    const info = locator.locate(spec) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null, // 含 ModuleNotFound/InvalidImportSpec；其余变体 Phase 2 不触发。
    };
    defer allocator.free(info.fs_path); defer allocator.free(info.id.path);
    // id.path 为 "sa_std/<rel>"，去包名前缀得相对 std_root 的路径。
    const rel = info.id.path["sa_std/".len..];
    return resolveRootedImport(allocator, std_root, rel, max_bytes) catch null;
}

fn resolveStandardImport(
    allocator: std.mem.Allocator,
    import_path: []const u8,
    options: ResolveOptions,
) ResolveError!?ResolvedImport {
    if (!std.mem.startsWith(u8, import_path, "sa_std/") and !std.mem.eql(u8, import_path, "sa_std")) return null;

    // Phase 3（P3C）接线：sa_std/ 前缀分支改走 Phase 2 的 Locator.locate
    // （经 parseImportSpec 解析），替代现行手工拼路径；失败返回 null，走既有回退链。
    // 口径：sa_std/<非域名>（如 sa_std/vec）先试顶层 shim，shim 不存在才报未命中。
    var spec = module_spec.parseImportSpec(allocator, import_path) catch |err| switch (err) {
        error.AmbiguousImport => try fallbackModuleSpec(allocator, import_path),
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer spec.deinit(allocator);
    if (options.std_root) |std_root| {
        if (try locateStandardImport(allocator, spec, std_root, options.max_local_file_bytes)) |resolved| return resolved;
    }

    const repo_std_root = try std.fs.path.join(allocator, &.{ build_options.repo_root, "sa_std" });
    defer allocator.free(repo_std_root);
    if (try locateStandardImport(allocator, spec, repo_std_root, options.max_local_file_bytes)) |resolved| return resolved;

    if (projectRootPath(allocator, options) catch null) |project_root| {
        defer allocator.free(project_root);
        if (resolveRootedImport(allocator, project_root, import_path, options.max_local_file_bytes) catch null) |resolved| {
            return resolved;
        }
    }

    return null;
}

pub fn resolveImport(
    allocator: std.mem.Allocator,
    dependencies: []const Dependency,
    base_dir: []const u8,
    import_path: []const u8,
    options: ResolveOptions,
) ResolveError!ResolvedImport {
    if (try resolveStandardImport(allocator, import_path, options)) |resolved| {
        return resolved;
    }
    try validateImportPath(import_path);

    if (try resolveRelativeImport(allocator, base_dir, import_path, options.max_local_file_bytes)) |resolved| {
        return resolved;
    }

    if (try resolveFromPluginImportRoots(allocator, import_path, options)) |resolved| {
        return resolved;
    }

    if (!isPackageIdentity(import_path)) return error.PackageNotResolved;

    const pinned_dependency = try requireEntryForIdentity(dependencies, import_path);
    if (pinned_dependency) |entry| {
        try validateIdentity(entry.url);
        if (!cache_ref.valid(entry.ref)) return error.InvalidImportPath;
    }

    const project_root = try projectRootPath(allocator, options);
    defer allocator.free(project_root);

    const local_root = try localVendorRoot(allocator, project_root, import_path);
    defer allocator.free(local_root);

    if (try resolveFromPackageRoot(allocator, local_root, import_path, options.entry_candidates, false, options.max_local_file_bytes)) |resolved| {
        errdefer {
            var owned = resolved;
            owned.deinit(allocator);
        }
        if (pinned_dependency) |entry| try verifyPinnedSourceHash(entry.source_sha256, resolved.source_sha256);
        return resolved;
    } else {
        // unreachable because it throws
    }

    if (options.offline) return error.PackageNotResolved;

    const require_entry = pinned_dependency orelse return error.PackageNotResolved;
    try validateIdentity(require_entry.url);

    const home_dir = try homeDirPath(allocator, options);
    defer allocator.free(home_dir);

    const global_root = try globalCacheRoot(allocator, home_dir, require_entry.url, require_entry.ref);
    defer allocator.free(global_root);

    if (try resolveFromPackageRoot(allocator, global_root, import_path, options.entry_candidates, true, options.max_local_file_bytes)) |resolved| {
        errdefer {
            var owned = resolved;
            owned.deinit(allocator);
        }
        try verifyPinnedSourceHash(require_entry.source_sha256, resolved.source_sha256);
        return resolved;
    }

    return error.PackageNotResolved;
}

test "resolveImport prefers a relative source file" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, "src");
    var source_file = try tmp.dir.createFile(std.testing.io, "src/module.sa", .{ .truncate = true });
    defer source_file.close(sio.io());
    {
        var wbuf: [8192]u8 = undefined;
        var wfb = source_file.writer(sio.io(), &wbuf);
        try wfb.interface.writeAll("@main() -> i32:\n    return 0\n");
        try wfb.interface.flush();
    }

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);

    const resolved = try resolveImport(
        std.testing.allocator,
        &.{},
        root,
        "src/module.sa",
        .{},
    );
    defer {
        var owned = resolved;
        owned.deinit(std.testing.allocator);
    }

    try std.testing.expect(pathEndsWithPortable(resolved.entry_path, "src/module.sa"));
    try std.testing.expectEqualStrings("@main() -> i32:\n    return 0\n", resolved.source);
    try std.testing.expect(resolved.root_dir == null);
}

test "resolveImport falls back to local vendor package roots" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, "sa_vendor/github.com/example/pkg");
    var index = try tmp.dir.createFile(std.testing.io, "sa_vendor/github.com/example/pkg/index.sa", .{ .truncate = true });
    defer index.close(sio.io());
    {
        var wbuf: [8192]u8 = undefined;
        var wfb = index.writer(sio.io(), &wbuf);
        try wfb.interface.writeAll("@pkg() -> i32:\n    return 123\n");
        try wfb.interface.flush();
    }

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);

    const resolved = try resolveImport(
        std.testing.allocator,
        &.{},
        root,
        "github.com/example/pkg",
        .{ .project_root = root },
    );
    defer {
        var owned = resolved;
        owned.deinit(std.testing.allocator);
    }

    try std.testing.expect(resolved.root_dir != null);
    try std.testing.expect(pathEndsWithPortable(resolved.entry_path, "sa_vendor/github.com/example/pkg/index.sa"));
    try std.testing.expectEqualStrings("@pkg() -> i32:\n    return 123\n", resolved.source);
    try std.testing.expect(!resolved.is_global);
}

test "resolveImport maps global cache entries read-only" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, ".sa/pkg/github.com/example/pkg@v1");
    var index = try tmp.dir.createFile(std.testing.io, ".sa/pkg/github.com/example/pkg@v1/index.sa", .{ .truncate = true });
    defer index.close(sio.io());
    {
        var wbuf: [8192]u8 = undefined;
        var wfb = index.writer(sio.io(), &wbuf);
        try wfb.interface.writeAll("@global() -> i32:\n    return 7\n");
        try wfb.interface.flush();
    }

    const home = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(home);

    const dependency = Dependency{
        .url = "github.com/example/pkg",
        .ref = "v1",
    };

    const resolved = try resolveImport(
        std.testing.allocator,
        &.{dependency},
        home,
        "github.com/example/pkg",
        .{ .project_root = home, .home_dir = home },
    );
    defer {
        var owned = resolved;
        owned.deinit(std.testing.allocator);
    }

    try std.testing.expect(resolved.is_global);
    try std.testing.expect(resolved.mapped != null);
    try std.testing.expect(pathEndsWithPortable(resolved.entry_path, ".sa/pkg/github.com/example/pkg@v1/index.sa"));
    try std.testing.expectEqualStrings("@global() -> i32:\n    return 7\n", resolved.source);
}

test "resolveImport rejects package source when pinned sha mismatches" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, ".sa/pkg/github.com/example/pkg@v1");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".sa/pkg/github.com/example/pkg@v1/index.sa", .data = "@global() -> i32:\n    return 7\n" });

    const home = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(home);
    const pkg_root = try tmp.dir.realPathFileAlloc(std.testing.io, ".sa/pkg/github.com/example/pkg@v1", std.testing.allocator);
    defer std.testing.allocator.free(pkg_root);

    var pinned_hash = try packageTreeHash(std.testing.allocator, pkg_root);
    pinned_hash[0] ^= 0xff;
    const dependency = Dependency{
        .url = "github.com/example/pkg",
        .ref = "v1",
        .source_sha256 = pinned_hash,
    };

    try std.testing.expectError(
        error.UpstreamShaMismatch,
        resolveImport(
            std.testing.allocator,
            &.{dependency},
            home,
            "github.com/example/pkg",
            .{ .project_root = home, .home_dir = home },
        ),
    );
}

test "resolveImport accepts package source matching pinned sha" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, ".sa/pkg/github.com/example/pkg@v1");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".sa/pkg/github.com/example/pkg@v1/index.sa", .data = "@global() -> i32:\n    return 7\n" });

    const home = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(home);
    const pkg_root = try tmp.dir.realPathFileAlloc(std.testing.io, ".sa/pkg/github.com/example/pkg@v1", std.testing.allocator);
    defer std.testing.allocator.free(pkg_root);

    const dependency = Dependency{
        .url = "github.com/example/pkg",
        .ref = "v1",
        .source_sha256 = try packageTreeHash(std.testing.allocator, pkg_root),
    };

    const resolved = try resolveImport(
        std.testing.allocator,
        &.{dependency},
        home,
        "github.com/example/pkg",
        .{ .project_root = home, .home_dir = home },
    );
    defer {
        var owned = resolved;
        owned.deinit(std.testing.allocator);
    }

    try std.testing.expect(resolved.is_global);
}

test "resolveImport rejects package entry symlinks escaping the package root" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, ".sa/pkg/github.com/example/pkg@v1");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "outside.sa", .data = "@outside() -> i32:\n    return 9\n" });
    const outside_abs = try tmp.dir.realPathFileAlloc(std.testing.io, "outside.sa", std.testing.allocator);
    defer std.testing.allocator.free(outside_abs);
    try tmp.dir.symLink(std.testing.io, outside_abs, ".sa/pkg/github.com/example/pkg@v1/index.sa", .{});

    const home = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(home);
    const dependency = Dependency{
        .url = "github.com/example/pkg",
        .ref = "v1",
    };

    try std.testing.expectError(
        error.InvalidImportPath,
        resolveImport(
            std.testing.allocator,
            &.{dependency},
            home,
            "github.com/example/pkg",
            .{ .project_root = home, .home_dir = home },
        ),
    );
}

test "resolveImport returns PackageNotResolved when cache misses" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);

    try std.testing.expectError(
        error.PackageNotResolved,
        resolveImport(
            std.testing.allocator,
            &.{},
            root,
            "github.com/example/missing",
            .{ .project_root = root, .offline = true },
        ),
    );
}

test "resolveImport falls back to declared plugin interface roots" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, "plugins/installed/deno/current/sa");
    var layout = try tmp.dir.createFile(std.testing.io, "plugins/installed/deno/current/sa/deno.sal", .{ .truncate = true });
    defer layout.close(sio.io());
    {
        var wbuf: [8192]u8 = undefined;
        var wfb = layout.writer(sio.io(), &wbuf);
        try wfb.interface.writeAll("@const DENO_OK: u64 = 1\n");
        try wfb.interface.flush();
    }

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);
    const plugin_root = try tmp.dir.realPathFileAlloc(std.testing.io, "plugins/installed/deno/current/sa", std.testing.allocator);
    defer std.testing.allocator.free(plugin_root);

    const resolved = try resolveImport(
        std.testing.allocator,
        &.{},
        root,
        "deno.sal",
        .{ .project_root = root, .plugin_import_roots = &.{plugin_root} },
    );
    defer {
        var owned = resolved;
        owned.deinit(std.testing.allocator);
    }

    try std.testing.expect(resolved.is_global);
    try std.testing.expect(pathEndsWithPortable(resolved.entry_path, "plugins/installed/deno/current/sa/deno.sal"));
    try std.testing.expectEqualStrings("@const DENO_OK: u64 = 1\n", resolved.source);
}

test "resolveImport bounds globally mapped source size" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, ".sa/pkg/github.com/example/large@v1");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".sa/pkg/github.com/example/large@v1/index.sa",
        .data = "@large() -> i32:\n    return 123456789\n",
    });

    const home = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(home);
    const dependency = Dependency{ .url = "github.com/example/large", .ref = "v1" };

    try std.testing.expectError(
        error.PackageNotResolved,
        resolveImport(
            std.testing.allocator,
            &.{dependency},
            home,
            "github.com/example/large",
            .{ .project_root = home, .home_dir = home, .max_local_file_bytes = 8 },
        ),
    );
}

test "resolveImport resolves qualified plugin imports inside the named plugin only" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, "plugins/installed/deno/current/sa");
    try tmp.dir.createDirPath(std.testing.io, "plugins/installed/node/current/sa");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "plugins/installed/deno/current/sa/shared.sal",
        .data = "@const ORIGIN: u64 = 1\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "plugins/installed/node/current/sa/shared.sal",
        .data = "@const ORIGIN: u64 = 2\n",
    });

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);
    const deno_root = try tmp.dir.realPathFileAlloc(std.testing.io, "plugins/installed/deno/current/sa", std.testing.allocator);
    defer std.testing.allocator.free(deno_root);
    const node_root = try tmp.dir.realPathFileAlloc(std.testing.io, "plugins/installed/node/current/sa", std.testing.allocator);
    defer std.testing.allocator.free(node_root);
    const roots = [_][]const u8{ deno_root, node_root };

    // Bare imports keep the legacy first-root-wins behavior.
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "shared.sal", .{ .project_root = root, .plugin_import_roots = &roots });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 1\n", resolved.source);
    }
    // A qualified import names its plugin and resolves there even
    // when an earlier root ships the same relative path.
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "plugin/node/shared.sal", .{ .project_root = root, .plugin_import_roots = &roots });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 2\n", resolved.source);
        try std.testing.expect(pathEndsWithPortable(resolved.entry_path, "plugins/installed/node/current/sa/shared.sal"));
    }
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "plugin/deno/shared.sal", .{ .project_root = root, .plugin_import_roots = &roots });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 1\n", resolved.source);
    }
    // Qualified imports never fall through: unknown plugin names and
    // files the named plugin does not ship are explicit failures.
    try std.testing.expectError(error.PackageNotResolved, resolveImport(std.testing.allocator, &.{}, root, "plugin/missing/shared.sal", .{ .project_root = root, .plugin_import_roots = &roots }));
    try std.testing.expectError(error.PackageNotResolved, resolveImport(std.testing.allocator, &.{}, root, "plugin/deno/absent.sal", .{ .project_root = root, .plugin_import_roots = &roots }));
}

test "resolveImport reports ambiguous bare plugin imports through the diagnostics sink" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try tmp.dir.createDirPath(std.testing.io, "plugins/installed/deno/current/sa");
    try tmp.dir.createDirPath(std.testing.io, "plugins/installed/node/current/sa");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "plugins/installed/deno/current/sa/shared.sal",
        .data = "@const ORIGIN: u64 = 1\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "plugins/installed/node/current/sa/shared.sal",
        .data = "@const ORIGIN: u64 = 2\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "plugins/installed/deno/current/sa/only_deno.sal",
        .data = "@const ORIGIN: u64 = 3\n",
    });

    const root = try tmp.dir.realPathFileAlloc(std.testing.io, ".", std.testing.allocator);
    defer std.testing.allocator.free(root);
    const deno_root = try tmp.dir.realPathFileAlloc(std.testing.io, "plugins/installed/deno/current/sa", std.testing.allocator);
    defer std.testing.allocator.free(deno_root);
    const node_root = try tmp.dir.realPathFileAlloc(std.testing.io, "plugins/installed/node/current/sa", std.testing.allocator);
    defer std.testing.allocator.free(node_root);
    const roots = [_][]const u8{ deno_root, node_root };

    const Capture = struct {
        messages: std.array_list.Managed([]u8),

        fn onDiagnostic(ctx: ?*anyopaque, message: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const copy = std.testing.allocator.dupe(u8, message) catch return;
            self.messages.append(copy) catch std.testing.allocator.free(copy);
        }
    };
    var capture = Capture{ .messages = std.array_list.Managed([]u8).init(std.testing.allocator) };
    defer {
        for (capture.messages.items) |message| std.testing.allocator.free(message);
        capture.messages.deinit();
    }

    // Bare import provided by both roots: first root still wins, and
    // exactly one diagnostic names the winner and the shadowed plugin.
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "shared.sal", .{
            .project_root = root,
            .plugin_import_roots = &roots,
            .diagnostics = &Capture.onDiagnostic,
            .diagnostics_ctx = &capture,
        });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 1\n", resolved.source);
    }
    try std.testing.expectEqual(@as(usize, 1), capture.messages.items.len);
    const message = capture.messages.items[0];
    try std.testing.expect(std.mem.indexOf(u8, message, "ambiguous plugin import 'shared.sal'") != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "using deno") != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "shadowed: node") != null);

    // A bare import only one root provides stays quiet.
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "only_deno.sal", .{
            .project_root = root,
            .plugin_import_roots = &roots,
            .diagnostics = &Capture.onDiagnostic,
            .diagnostics_ctx = &capture,
        });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 3\n", resolved.source);
    }
    try std.testing.expectEqual(@as(usize, 1), capture.messages.items.len);

    // A qualified import is explicit by construction: no diagnostic.
    {
        const resolved = try resolveImport(std.testing.allocator, &.{}, root, "plugin/node/shared.sal", .{
            .project_root = root,
            .plugin_import_roots = &roots,
            .diagnostics = &Capture.onDiagnostic,
            .diagnostics_ctx = &capture,
        });
        defer {
            var owned = resolved;
            owned.deinit(std.testing.allocator);
        }
        try std.testing.expectEqualStrings("@const ORIGIN: u64 = 2\n", resolved.source);
    }
    try std.testing.expectEqual(@as(usize, 1), capture.messages.items.len);
}
