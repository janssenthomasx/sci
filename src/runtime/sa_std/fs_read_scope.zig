//! Host-owned path capabilities for metadata and single-entry removal.
//! Never reopen the original grant pathname for a scoped operation.
const std = @import("std");
const builtin = @import("builtin");
const sa_policy = @import("../sa_policy.zig");
const linux = std.os.linux;
const Grant = struct { label: []const u8, fd: i32, directory: bool };
const Grants = std.array_list.Managed(Grant);
const Reader = struct { fd: i32, identity: Identity };
const Scope = struct { grants: Grants, write_dirs: Grants, readers: std.array_list.Managed(Reader) };
const Identity = struct {
    dev_major: u32,
    dev_minor: u32,
    mount: u64,
    inode: u64,
};
const How = extern struct { flags: u64, mode: u64 = 0, resolve: u64 };
// Linux UAPI openat2.h. Root acquisition may cross trusted mount boundaries;
// descendant lookup may not cross a mount, follow links or escape its dirfd.
const no_xdev: u64 = 0x01;
const no_magic: u64 = 0x02;
const no_symlinks: u64 = 0x04;
const beneath: u64 = 0x08;

fn callsafe(rc: usize) !usize {
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .NOENT => error.FileNotFound,
        .NOTDIR => error.NotDir,
        .NOMEM => error.OutOfMemory,
        .MFILE, .NFILE => error.ProcessFdQuotaExceeded,
        // Kernel missing required constraints, unsuitable root or denied
        // resolution: do not fall back to a fresh name-based ambient lookup.
        else => error.PolicyDenied,
    };
}

fn openatFd(dir: i32, name: []const u8, flags: linux.O, resolve: u64, a: std.mem.Allocator) !i32 {
    const z = try a.dupeSentinel(u8, name, 0);
    defer a.free(z);
    const how = How{ .flags = @as(u32, @bitCast(flags)), .resolve = resolve };
    return @intCast(try callsafe(linux.syscall4(.openat2, @bitCast(@as(isize, dir)), @intFromPtr(z.ptr), @intFromPtr(&how), @sizeOf(How))));
}

fn metaFd(dir: i32, name: []const u8, resolve: u64, a: std.mem.Allocator) !i32 {
    return openatFd(dir, name, .{ .PATH = true, .CLOEXEC = true }, resolve, a);
}

/// A real readable description for positional reads. Never O_PATH, and never
/// named from the ambient cwd: the parent is always a pinned grant fd.
fn readFd(dir: i32, name: []const u8, resolve: u64, a: std.mem.Allocator) !i32 {
    return openatFd(dir, name, .{ .CLOEXEC = true }, resolve, a);
}

fn fileInfo(fd: i32) !linux.Statx {
    var st: linux.Statx = undefined;
    _ = try callsafe(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true }, &st));
    if (!st.mask.TYPE or !st.mask.SIZE) return error.PolicyDenied;
    if (!linux.S.ISDIR(st.mode) and !linux.S.ISREG(st.mode)) return error.PolicyDenied;
    return st;
}

fn release(a: std.mem.Allocator, object: *anyopaque) void {
    const scope: *Scope = @ptrCast(@alignCast(object));
    if (comptime builtin.os.tag == .linux) {
        for (scope.grants.items) |g| _ = linux.close(g.fd);
        for (scope.write_dirs.items) |g| _ = linux.close(g.fd);
        for (scope.readers.items) |r| _ = linux.close(r.fd);
    }
    scope.grants.deinit();
    scope.write_dirs.deinit();
    scope.readers.deinit();
    a.destroy(scope);
}

fn saneLabel(label: []const u8) bool {
    if (label.len == 0 or std.mem.indexOfScalar(u8, label, 0) != null) return false;
    var parts = std.mem.splitScalar(u8, label, '/');
    while (parts.next()) |part| if (std.mem.eql(u8, part, "..")) return false;
    return true;
}

fn rootKey(label: []const u8) []const u8 {
    if (std.mem.eql(u8, label, "/")) return label;
    return std.mem.trimEnd(u8, label, "/");
}

/// Trusted bootstrap only, before publication. Labels borrow from the
/// context's immutable policy; the scope (including FDs) dies before it.
pub fn install(a: std.mem.Allocator, ctx: *sa_policy.PolicyContext) !void {
    const host_fds = @import("sio").getEnvVarOwned(a, "SA_POLICY_READ_FDS") catch |err| switch (err) {
        error.EnvironmentVariableNotFound => null,
        else => return err,
    };
    defer if (host_fds) |v| a.free(v);
    if (comptime builtin.os.tag != .linux) {
        if (host_fds != null) return error.HostReadersRequireScopedLinux;
        return;
    }
    if (ctx.policy.fs.mode != .allow_list) {
        if (host_fds != null) return error.HostReadersRequireScopedLinux;
        return;
    }
    if (ctx.native_metadata_scope != null) return error.AlreadyInstalled;
    const scope = try a.create(Scope);
    scope.* = .{ .grants = .init(a), .write_dirs = .init(a), .readers = .init(a) };
    errdefer release(a, scope);
    try bindList(a, &scope.grants, ctx.policy.fs.read, false);
    try bindList(a, &scope.write_dirs, ctx.policy.fs.write, true);
    if (host_fds) |list| try bindHostReaders(scope, list);
    ctx.native_metadata_scope = .{ .object = scope, .release = release };
}

fn bindList(a: std.mem.Allocator, grants: *Grants, labels: []const []const u8, directories_only: bool) !void {
    for (labels) |raw| {
        const label = rootKey(raw);
        if (!saneLabel(label)) continue;
        // Unavailable roots grant nothing. Never bind a later request to a
        // previously nonexistent or newly substituted root automatically.
        const fd = metaFd(linux.AT.FDCWD, label, no_magic | no_symlinks, a) catch |err| switch (err) {
            error.OutOfMemory, error.ProcessFdQuotaExceeded => return err,
            else => continue,
        };
        errdefer _ = linux.close(fd);
        const info = fileInfo(fd) catch {
            _ = linux.close(fd);
            continue;
        };
        const directory = linux.S.ISDIR(info.mode);
        if (directories_only and !directory) {
            _ = linux.close(fd);
            continue;
        }
        try grants.append(.{ .label = label, .fd = fd, .directory = directory });
    }
}

fn suffix(label: []const u8, path: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, label, path)) return "";
    if (std.mem.eql(u8, label, "/")) {
        if (path.len != 0 and path[0] == '/') return path[1..];
        return null;
    }
    if (path.len > label.len and path[label.len] == '/' and std.mem.startsWith(u8, path, label))
        return path[label.len + 1 ..];
    return null;
}

/// On Linux the checked object itself is stat'ed. A matching label alone is
/// never enough, and a token with no matching installed object is not a path
/// capability. The nearest explicitly granted root wins.
pub fn boundSize(a: std.mem.Allocator, ctx: *sa_policy.PolicyContext, path: []const u8) !u64 {
    if (comptime builtin.os.tag != .linux) return error.PolicyDenied;
    if (!saneLabel(path)) return error.PolicyDenied;
    const installed = ctx.native_metadata_scope orelse return error.PolicyDenied;
    const scope: *const Scope = @ptrCast(@alignCast(installed.object));
    var best: ?Grant = null;
    var tail: []const u8 = "";
    for (scope.grants.items) |g| {
        const rest = suffix(g.label, path) orelse continue;
        if (best != null and best.?.label.len >= g.label.len) continue;
        if (rest.len > 0 and !g.directory) continue;
        best = g;
        tail = rest;
    }
    const g = best orelse return error.PolicyDenied;
    if (tail.len == 0) {
        if (path.len > g.label.len and !g.directory) return error.NotDir;
        return (try fileInfo(g.fd)).size;
    }
    // An absolute suffix or unsupported resolution is never ambient-authorized.
    if (tail[0] == '/') return error.PolicyDenied;
    const fd = try metaFd(g.fd, tail, beneath | no_magic | no_symlinks | no_xdev, a);
    defer _ = linux.close(fd);
    return (try fileInfo(fd)).size;
}

/// Remove one named entry in an authorized directory, never the grant itself.
/// Authorization is on the directory/child-name pair, not the target inode.
/// unlinkat does not follow the leaf and the parent never comes from cwd.
pub fn unlinkEntry(a: std.mem.Allocator, ctx: *sa_policy.PolicyContext, path: []const u8, empty_directory: bool) !void {
    if (comptime builtin.os.tag != .linux) return error.PolicyDenied;
    if (!saneLabel(path)) return error.PolicyDenied;
    const installed = ctx.native_metadata_scope orelse return error.PolicyDenied;
    const scope: *const Scope = @ptrCast(@alignCast(installed.object));
    var best: ?Grant = null;
    var tail: []const u8 = "";
    for (scope.write_dirs.items) |g| {
        const rest = suffix(g.label, path) orelse continue;
        if (best != null and best.?.label.len >= g.label.len) continue;
        best = g;
        tail = rest;
    }
    const anchor = best orelse return error.PolicyDenied;
    if (tail.len == 0 or tail[0] == '/' or tail[tail.len - 1] == '/') return error.PolicyDenied;
    const slash = std.mem.lastIndexOfScalar(u8, tail, '/');
    const leaf = if (slash) |i| tail[i + 1 ..] else tail;
    if (std.mem.eql(u8, leaf, ".")) return error.PolicyDenied;
    const parent = if (slash) |i|
        try metaFd(anchor.fd, tail[0..i], beneath | no_magic | no_symlinks | no_xdev, a)
    else
        anchor.fd;
    defer if (slash != null) {
        _ = linux.close(parent);
    };
    if (!linux.S.ISDIR((try fileInfo(parent)).mode)) return error.NotDir;
    const component = try a.dupeSentinel(u8, leaf, 0);
    defer a.free(component);
    const rc = linux.unlinkat(parent, component.ptr, if (empty_directory) linux.AT.REMOVEDIR else 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        .NOTDIR => return error.NotDir,
        .ISDIR => return error.IsDir,
        .NOTEMPTY => return error.DirNotEmpty,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.InputOutput,
    }
}

fn regularIdentity(fd: i32) !Identity {
    var st: linux.Statx = undefined;
    _ = try callsafe(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true, .MNT_ID = true }, &st));
    if (!st.mask.TYPE or !st.mask.INO or !st.mask.MNT_ID or !linux.S.ISREG(st.mode))
        return error.PolicyDenied;
    return .{ .dev_major = st.dev_major, .dev_minor = st.dev_minor, .mount = st.mnt_id, .inode = st.ino };
}

/// The trusted launcher passes ordinary readable files explicitly. An integer
/// alone is not authorization: the two live FDs must identify the same exact
/// already authorized regular file. Guest code cannot call this bootstrap.
fn bindHostReaders(scope: *Scope, raw: []const u8) !void {
    if (raw.len == 0 or raw.len > 384) return error.InvalidHostReadFds;
    var parts = std.mem.splitScalar(u8, raw, ',');
    var count: usize = 0;
    while (parts.next()) |part| {
        if (part.len == 0 or count >= 32) return error.InvalidHostReadFds;
        for (part) |ch| if (ch < '0' or ch > '9') return error.InvalidHostReadFds;
        const source = std.fmt.parseInt(i32, part, 10) catch return error.InvalidHostReadFds;
        if (source < 3) return error.InvalidHostReadFds;
        const fd: i32 = @intCast(try callsafe(linux.fcntl(source, linux.F.DUPFD_CLOEXEC, 3)));
        errdefer _ = linux.close(fd);
        const fl: linux.O = @bitCast(@as(u32, @truncate(try callsafe(linux.fcntl(fd, linux.F.GETFL, 0)))));
        if (fl.PATH or fl.ACCMODE != .RDONLY) return error.InvalidHostReadFds;
        const id = try regularIdentity(fd);
        var permitted = false;
        for (scope.grants.items) |g| {
            if (g.directory) continue;
            const other = regularIdentity(g.fd) catch continue;
            if (std.meta.eql(other, id)) {
                permitted = true;
                break;
            }
        }
        if (!permitted) return error.InvalidHostReadFds;
        for (scope.readers.items) |r| if (std.meta.eql(r.identity, id)) return error.InvalidHostReadFds;
        // The launcher keeps its own FD and offset; do not leak it across exec.
        _ = try callsafe(linux.fcntl(source, linux.F.SETFD, linux.FD_CLOEXEC));
        try scope.readers.append(.{ .fd = fd, .identity = id });
        count += 1;
    }
}

/// Positional whole-file read over an already checked descriptor. Explicit
/// offsets mean a read never moves the launcher's description or shares a
/// cursor between two independent requests.
fn readFdBytes(a: std.mem.Allocator, fd: i32, cap: usize) ![]u8 {
    var result = std.array_list.Managed(u8).init(a);
    errdefer result.deinit();
    var buf: [8192]u8 = undefined;
    while (true) {
        const remaining = cap - result.items.len;
        const want = if (remaining == 0) 1 else @min(buf.len, remaining);
        const pos = std.math.cast(linux.off_t, result.items.len) orelse return error.StreamTooLong;
        const rc = linux.pread(fd, &buf, want, pos);
        if (linux.errno(rc) == .INTR) continue;
        const n = try callsafe(rc);
        if (n == 0) break;
        if (n > remaining) return error.StreamTooLong;
        try result.appendSlice(buf[0..n]);
    }
    return result.toOwnedSlice();
}

pub fn readBoundBytes(a: std.mem.Allocator, ctx: *sa_policy.PolicyContext, path: []const u8, cap: usize) ![]u8 {
    if (comptime builtin.os.tag != .linux) return error.PolicyDenied;
    if (!saneLabel(path)) return error.PolicyDenied;
    const installed = ctx.native_metadata_scope orelse return error.PolicyDenied;
    const scope: *const Scope = @ptrCast(@alignCast(installed.object));

    // An exact-file grant keeps its original contract: a label alone never
    // authorizes reading, a broker fd must identify that live object, and a
    // missing broker still denies. An exact match wins over any directory
    // grant so the pre-existing behavior and error semantics stay intact.
    for (scope.grants.items) |g| {
        if (g.directory or !std.mem.eql(u8, g.label, path)) continue;
        const id = try regularIdentity(g.fd);
        for (scope.readers.items) |reader| {
            if (std.meta.eql(id, reader.identity)) return readFdBytes(a, reader.fd, cap);
        }
        return error.PolicyDenied;
    }

    // A granted directory root is a path capability for its descendants.
    // Resolve the suffix with the same openat2 constraints metadata uses:
    // beneath the pinned fd, no links, no mounts, no parent escape. The
    // nearest granted root wins. A fresh read-only description is opened on
    // the resolved object, so no per-file launcher handle is needed and a
    // later host rename of the root cannot retarget the capability.
    var best: ?Grant = null;
    var tail: []const u8 = "";
    for (scope.grants.items) |g| {
        if (!g.directory) continue;
        const rest = suffix(g.label, path) orelse continue;
        if (best != null and best.?.label.len >= g.label.len) continue;
        best = g;
        tail = rest;
    }
    const anchor = best orelse return error.PolicyDenied;
    // The grant itself is a directory, not a readable regular file; an
    // empty or absolute suffix is never an authorized descendant.
    if (tail.len == 0 or tail[0] == '/') return error.PolicyDenied;
    const fd = try readFd(anchor.fd, tail, beneath | no_magic | no_symlinks | no_xdev, a);
    defer _ = linux.close(fd);
    _ = try regularIdentity(fd);
    return readFdBytes(a, fd, cap);
}
