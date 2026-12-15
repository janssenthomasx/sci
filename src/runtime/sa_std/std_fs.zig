const std = @import("std");
const sa_std = @import("../sa_std.zig");
const SA_STD_ERR_INVALID_ARGUMENT = @import("../sa_std.zig").SA_STD_ERR_INVALID_ARGUMENT;
const SA_STD_ERR_INVALID_HANDLE = @import("../sa_std.zig").SA_STD_ERR_INVALID_HANDLE;
const SA_STD_ERR_PERMISSION_DENIED = @import("../sa_std.zig").SA_STD_ERR_PERMISSION_DENIED;
const SA_STD_ERR_TRUNCATED = @import("../sa_std.zig").SA_STD_ERR_TRUNCATED;
const SA_STD_OK = @import("../sa_std.zig").SA_STD_OK;
const constBytes = @import("../sa_std.zig").constBytes;
const fileGetPos = @import("../sa_std.zig").fileGetPos;
const filePread = @import("../sa_std.zig").filePread;
const filePreadAll = @import("../sa_std.zig").filePreadAll;
const filePwrite = @import("../sa_std.zig").filePwrite;
const filePwriteAll = @import("../sa_std.zig").filePwriteAll;
const fileSeekBy = @import("../sa_std.zig").fileSeekBy;
const fileSeekFromEnd = @import("../sa_std.zig").fileSeekFromEnd;
const finish = @import("../sa_std.zig").finish;
const finishErr = @import("../sa_std.zig").finishErr;
const getResourceLocked = @import("../sa_std.zig").getResourceLocked;
const mutBytes = @import("../sa_std.zig").mutBytes;
const pathBytes = @import("../sa_std.zig").pathBytes;
const policyAllows = @import("../sa_std.zig").policyAllows;
const registerResource = @import("../sa_std.zig").registerResource;
const registerResourceLocked = @import("../sa_std.zig").registerResourceLocked;
const saFsOpenFile = @import("../sa_std.zig").saFsOpenFile;
const sa_fs_metadata = @import("../sa_std.zig").sa_fs_metadata;
const sa_fs_metadata_json = @import("../sa_std.zig").sa_fs_metadata_json;
const sa_fs_read_dir_entries = @import("../sa_std.zig").sa_fs_read_dir_entries;
const sa_fs_read_dir_json = @import("../sa_std.zig").sa_fs_read_dir_json;
const sa_fs_read_file = @import("../sa_std.zig").sa_fs_read_file;
const sa_fs_read_file_base64 = @import("../sa_std.zig").sa_fs_read_file_base64;
const sa_fs_read_to_string = @import("../sa_std.zig").sa_fs_read_to_string;
const sa_std_close = @import("../sa_std.zig").sa_std_close;
const sa_std_read = @import("../sa_std.zig").sa_std_read;
const sa_std_write = @import("../sa_std.zig").sa_std_write;
const sio = @import("../sa_std.zig").sio;

pub export fn sa_std_fs_open_read(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    if (!policyAllows(.{ .fs = .{ .path = path, .write = false } })) return finish(SA_STD_ERR_PERMISSION_DENIED);
    const file = sio.cwd().openFile(path, .{ .mode = .read_only }) catch |err| return finishErr(err);
    errdefer file.close();
    const handle = registerResource(.{ .file = file }) catch |err| return finishErr(err);
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_open_write(path_ptr: ?[*]const u8, path_len: u64, truncate: u32, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    if (!policyAllows(.{ .fs = .{ .path = path, .write = true } })) return finish(SA_STD_ERR_PERMISSION_DENIED);
    const file = sio.cwd().createFile(path, .{ .read = true, .truncate = truncate != 0 }) catch |err| return finishErr(err);
    errdefer file.close();
    const handle = registerResource(.{ .file = file }) catch |err| return finishErr(err);
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_remove(path_ptr: ?[*]const u8, path_len: u64) i32 {
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    removePath(path, .file) catch |err| return finishErr(err);
    return finish(SA_STD_OK);
}

pub const RemoveKind = enum { file, empty_dir, recursive };

pub fn removePath(path: []const u8, kind: RemoveKind) !void {
    const ctx = try fsPathContext(path, true);
    switch (ctx.policy.fs.mode) {
        .allow, .audit => switch (kind) {
            .file => try sio.cwd().deleteFile(path),
            .empty_dir => try sio.cwd().deleteDir(path),
            .recursive => try sio.cwd().deleteTree(path),
        },
        else => {
            // A cwd-based tree walker is not a directory capability. Refuse
            // to broaden scoped grants until a descriptor-based walker exists.
            if (kind == .recursive) return error.PolicyDenied;
            try @import("fs_read_scope.zig").unlinkEntry(std.heap.page_allocator, ctx, path, kind == .empty_dir);
        },
    }
}

fn fsPathContext(path: []const u8, write: bool) !*@import("../sa_policy.zig").PolicyContext {
    const p = @import("../sa_policy.zig");
    if (comptime @import("builtin").cpu.arch.isWasm()) @import("policy.zig").policyBootstrap();
    const ctx = p.active_context orelse return error.PolicyDenied;
    const now: i64 = @intCast(std.Io.Clock.awake.now(sio.io()).toNanoseconds());
    if (!p.gateInContext(ctx, std.heap.page_allocator, .{ .fs = .{ .path = path, .write = write } }, now))
        return error.PolicyDenied;
    return ctx;
}

pub fn readWholeFile(path: []const u8, cap: usize) ![]u8 {
    const ctx = try fsPathContext(path, false);
    // smp, not page: per-file buffers must not mmap a page each;
    // callers record this allocator in the buffer resource.
    const a = std.heap.smp_allocator;
    switch (ctx.policy.fs.mode) {
        .allow, .audit => {
            const file = try sio.cwd().openFile(path, .{ .mode = .read_only });
            defer file.close();
            return file.readToEndAlloc(a, cap);
        },
        else => return @import("fs_read_scope.zig").readBoundBytes(a, ctx, path, cap),
    }
}

/// Muse 54353: below this size the mmap/munmap fixed cost
/// (~15us/file measured) beats the kernel copy it saves
/// (break-even ~14KiB); small files keep the copy path.
pub const mmap_read_threshold: usize = 64 * 1024;

/// readWholeFile variant returning a registry BufferHandle:
/// regular files at/above mmap_read_threshold under an
/// allow/audit policy are mmap'd MAP_PRIVATE zero-copy instead
/// of read-copied (84ms/100MB copy vs ~23ms fault-in measured).
/// Scoped policies, small/empty files, directories and other
/// non-regular files, oversize files, and mmap failures all
/// keep the exact copy path and error semantics of
/// readWholeFile. A file truncated by another process while
/// mapped can SIGBUS on access, the same exposure rg accepts.
pub fn readWholeFileBuffer(path: []const u8, cap: usize) !sa_std.BufferHandle {
    const ctx = try fsPathContext(path, false);
    const a = std.heap.smp_allocator;
    switch (ctx.policy.fs.mode) {
        .allow, .audit => {
            const file = try sio.cwd().openFile(path, .{ .mode = .read_only });
            defer file.close();
            if (comptime @import("builtin").os.tag == .linux) {
                if (file.stat()) |st| {
                    const size: usize = @intCast(st.size);
                    if (st.kind == .file and size >= mmap_read_threshold and size <= cap) {
                        if (std.posix.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE }, file.inner.handle, 0)) |mapped| {
                            return .{ .allocator = a, .bytes = mapped[0..size], .mapped = true };
                        } else |_| {}
                    }
                } else |_| {}
            }
            return .{ .allocator = a, .bytes = try file.readToEndAlloc(a, cap) };
        },
        else => return .{ .allocator = a, .bytes = try @import("fs_read_scope.zig").readBoundBytes(a, ctx, path, cap) },
    }
}

// Returns metadata only for the authorized object. Global fs.allow/audit
// deliberately remains an unconfined host grant, with its usual semantics.
fn metadataSize(path: []const u8) !u64 {
    const ctx = try fsPathContext(path, false);
    const a = std.heap.page_allocator;
    return switch (ctx.policy.fs.mode) {
        .allow, .audit => (try sio.cwd().statFile(path)).size,
        else => @import("fs_read_scope.zig").boundSize(a, ctx, path),
    };
}

pub export fn sa_std_fs_exists(path_ptr: ?[*]const u8, path_len: u64) i32 {
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    _ = metadataSize(path) catch |err| return finishErr(err);
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_try_exists(path_ptr: ?[*]const u8, path_len: u64, out_exists: ?*u8) i32 {
    const exists_ptr = out_exists orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    exists_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    _ = metadataSize(path) catch |err| switch (err) {
        error.FileNotFound => return finish(SA_STD_OK),
        else => return finishErr(err),
    };
    exists_ptr.* = 1;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_len(path_ptr: ?[*]const u8, path_len: u64, out_len: ?*u64) i32 {
    const len_ptr = out_len orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    len_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    len_ptr.* = metadataSize(path) catch |err| return finishErr(err);
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_open_options(path_ptr: ?[*]const u8, path_len: u64, flags: u32, create_mode: u32, custom_flags: u32, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    // Flags 2/4/8/16 (write/create/truncate/append) mutate the file;
    // a read-only open (flags == 1) is a read. Same central gate as
    // sa_std_fs_open_read / sa_std_fs_open_write.
    const wants_write = (flags & (2 | 4 | 8 | 16)) != 0;
    if (!policyAllows(.{ .fs = .{ .path = path, .write = wants_write } })) return finish(SA_STD_ERR_PERMISSION_DENIED);
    const file = saFsOpenFile(path, flags, create_mode, custom_flags) catch |err| return finishErr(err);
    const handle = registerResource(.{ .file = file }) catch |err| {
        file.close();
        return finishErr(err);
    };
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_open_create_excl(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    if (!policyAllows(.{ .fs = .{ .path = path, .write = true } })) return finish(SA_STD_ERR_PERMISSION_DENIED);
    const file = saFsOpenFile(path, 1 | 2 | 4, 0o666, 128) catch |err| return finishErr(err);
    const handle = registerResource(.{ .file = file }) catch |err| {
        file.close();
        return finishErr(err);
    };
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_file_from_raw_fd(fd: i32, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    if (!sa_std.sa_policy.allowsUnconfinedHostInterop()) return finish(sa_std.SA_STD_ERR_PERMISSION_DENIED);
    if (fd < 0) return finish(SA_STD_ERR_INVALID_ARGUMENT);

    const file = sio.File{ .inner = .{ .handle = @as(std.posix.fd_t, @intCast(fd)), .flags = .{ .nonblocking = false } } };
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const handle = registerResourceLocked(.{ .file = file }) catch |err| {
        file.close();
        return finishErr(err);
    };
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_file_read(handle: u64, out: ?[*]u8, cap: u64, out_read: ?*u64) i32 {
    return sa_std_read(handle, out, cap, out_read);
}

pub export fn sa_std_fs_file_read_at(handle: u64, out: ?[*]u8, cap: u64, offset: u64, out_read: ?*u64) i32 {
    if (out_read) |ptr| ptr.* = 0;
    const out_ptr = out_read orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    const buffer = mutBytes(out, cap) catch |err| return finishErr(err);
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .file => |f| {
            const read_len = filePread(f, buffer, offset) catch |err| return finishErr(err);
            out_ptr.* = @as(u64, @intCast(read_len));
            return finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_file_read_exact_at(handle: u64, out: ?[*]u8, len: u64, offset: u64) i32 {
    const buffer = mutBytes(out, len) catch |err| return finishErr(err);
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .file => |f| {
            const read_len = filePreadAll(f, buffer, offset) catch |err| return finishErr(err);
            if (read_len != buffer.len) return finish(SA_STD_ERR_TRUNCATED);
            return finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_file_write(handle: u64, out: ?[*]const u8, len: u64, out_written: ?*u64) i32 {
    return sa_std_write(handle, out, len, out_written);
}

pub export fn sa_std_fs_file_write_at(handle: u64, out: ?[*]const u8, len: u64, offset: u64, out_written: ?*u64) i32 {
    if (out_written) |ptr| ptr.* = 0;
    const out_ptr = out_written orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    const buffer = constBytes(out, len) catch |err| return finishErr(err);
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .file => |f| {
            const write_len = filePwrite(f, buffer, offset) catch |err| return finishErr(err);
            out_ptr.* = @as(u64, @intCast(write_len));
            return finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_file_write_all_at(handle: u64, out: ?[*]const u8, len: u64, offset: u64) i32 {
    const buffer = constBytes(out, len) catch |err| return finishErr(err);
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .file => |f| {
            filePwriteAll(f, buffer, offset) catch |err| return finishErr(err);
            return finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_file_seek(handle: u64, whence: u32, offset: i64, out_pos: ?*u64) i32 {
    const pos_ptr = out_pos orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    pos_ptr.* = 0;
    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .file => |f| {
            const seek_result = switch (whence) {
                0 => f.seekTo(@as(u64, @intCast(offset))),
                1 => fileSeekBy(f, offset),
                2 => fileSeekFromEnd(f, offset),
                else => return finish(SA_STD_ERR_INVALID_ARGUMENT),
            };
            seek_result catch |err| return finishErr(err);
            pos_ptr.* = fileGetPos(f) catch |err| return finishErr(err);
            return finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_read_file(path_ptr: ?[*]const u8, path_len: u64, max_bytes: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_read_file(path_ptr, path_len, max_bytes);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_read_to_string(path_ptr: ?[*]const u8, path_len: u64, max_bytes: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_read_to_string(path_ptr, path_len, max_bytes);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_read_file_base64(path_ptr: ?[*]const u8, path_len: u64, max_bytes: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_read_file_base64(path_ptr, path_len, max_bytes);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_read_dir_json(path_ptr: ?[*]const u8, path_len: u64, max_entries: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_read_dir_json(path_ptr, path_len, max_entries);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_read_dir_entries(path_ptr: ?[*]const u8, path_len: u64, max_entries: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_read_dir_entries(path_ptr, path_len, max_entries);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_dir_entries_get(handle: u64, index: u64, out_entry_handle: ?*u64) i32 {
    const out_handle_ptr = out_entry_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    out_handle_ptr.* = 0;

    while (!sa_std.registry_mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer sa_std.registry_mutex.unlock();
    const resource = getResourceLocked(handle) orelse return finish(SA_STD_ERR_INVALID_HANDLE);
    return switch (resource.*) {
        .dir_entries => |*entries| blk: {
            const idx = std.math.cast(usize, index) orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
            if (idx >= entries.entries.len) return finish(SA_STD_ERR_INVALID_ARGUMENT);
            const snapshot = entries.entries[idx];
            const owned_name = std.heap.smp_allocator.dupe(u8, snapshot.name) catch |err| return finishErr(err);
            const entry_handle = registerResourceLocked(.{ .dir_entry = .{
                .allocator = std.heap.smp_allocator,
                .name = owned_name,
                .kind = snapshot.kind,
                .ino = snapshot.ino,
            } }) catch |err| {
                std.heap.smp_allocator.free(owned_name);
                return finishErr(err);
            };
            out_handle_ptr.* = entry_handle;
            break :blk finish(SA_STD_OK);
        },
        else => finish(SA_STD_ERR_INVALID_HANDLE),
    };
}

pub export fn sa_std_fs_metadata(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_metadata(path_ptr, path_len);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_metadata_json(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const result = sa_fs_metadata_json(path_ptr, path_len);
    if (result.status != SA_STD_OK) return finish(result.status);
    handle_ptr.* = result.value;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_metadata_free(handle: u64) i32 {
    return sa_std_close(handle);
}

pub export fn sa_std_fs_canonicalize(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    const bytes = sio.cwd().realpathAlloc(std.heap.page_allocator, path) catch |err| return finishErr(err);
    const handle = registerResource(.{ .buffer = .{ .allocator = std.heap.page_allocator, .bytes = bytes } }) catch |err| {
        std.heap.page_allocator.free(bytes);
        return finishErr(err);
    };
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}

pub export fn sa_std_fs_read_link(path_ptr: ?[*]const u8, path_len: u64, out_handle: ?*u64) i32 {
    const handle_ptr = out_handle orelse return finish(SA_STD_ERR_INVALID_ARGUMENT);
    handle_ptr.* = 0;
    const path = pathBytes(path_ptr, path_len) catch |err| return finishErr(err);
    var stack_buf: [sio.max_path_bytes]u8 = undefined;
    const target = sio.cwd().readLink(path, stack_buf[0..]) catch |err| return finishErr(err);
    const bytes = std.heap.page_allocator.dupe(u8, target) catch |err| return finishErr(err);
    const handle = registerResource(.{ .buffer = .{ .allocator = std.heap.page_allocator, .bytes = bytes } }) catch |err| {
        std.heap.page_allocator.free(bytes);
        return finishErr(err);
    };
    handle_ptr.* = handle;
    return finish(SA_STD_OK);
}
