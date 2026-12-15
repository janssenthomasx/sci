const std = @import("std");
const sio = @import("sio");
const inst = @import("common/instruction.zig");
const cacheCompilerVersion = @import("cli/cache_hash.zig").cacheCompilerVersion;
const stdFlattenCacheDir = @import("cli/cache.zig").stdFlattenCacheDir;
const writeFileAtomic = @import("cli/cache.zig").writeFileAtomic;
const enforceStdFlattenCacheBudget = @import("cli/cache.zig").enforceStdFlattenCacheBudget;
const warm_cache_bypass = @import("pkg/warm_cache_bypass.zig");

// Incremental-verification cache.
//
// Phase B-A: verdict-only cache keyed by the instruction stream. A hit
// records a previous successful check, not a VerifyOk for this request.
// Ordinary text checking and compilation still run the verifier on a hit.
//
// Phase B-B (fully-owned result snapshot cache) has been removed: its writer
// lost its last callers at opt1 (LINE-OPT-INCR-SNAPSHOT-FIX) and no reader ever
// existed, so the verdict cache below is the only live cache.
//
// 口径② c 片 (persistent verdict cache): the in-memory map below is joined
// by a disk layer under the toolchain-level std-flatten cache root
// (`stdFlattenCacheDir`, outside `clear_sa_cache` / `sa cache clean`).
// A verdict file is an empty marker: `<root>/verdicts/<disk-key-hex>`,
// presence + size 0 is a hit. Writes are best-effort (tmp file + atomic
// rename); reads treat any damage as a miss, never a crash. The disk key
// folds in the compiler version and the pipeline tag, so a toolchain
// upgrade or a build-exe/check mix can never revive a stale verdict.

var mutex: std.atomic.Mutex = .unlocked;
var passed_map: ?std.AutoHashMap([32]u8, void) = null;

pub var hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var disk_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var disk_misses: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

fn hashOperand(hasher: *std.crypto.hash.sha2.Sha256, op: inst.Operand) void {
    hasher.update(&.{@backingInt(op)});
    switch (op) {
        .none => {},
        .reg => |v| hasher.update(std.mem.asBytes(&v)),
        .symbol => |v| hasher.update(std.mem.asBytes(&v)),
        .label => |v| hasher.update(std.mem.asBytes(&v)),
        .func => |v| hasher.update(std.mem.asBytes(&v)),
        .imm_i64 => |v| hasher.update(std.mem.asBytes(&v)),
        .imm_u64 => |v| hasher.update(std.mem.asBytes(&v)),
        .imm_int => |v| hasher.update(std.mem.asBytes(&v)),
        .imm_float => |v| hasher.update(std.mem.asBytes(&v)),
        .op_code => |v| hasher.update(&.{@backingInt(v)}),
        .cap_prefix => |v| hasher.update(&.{@backingInt(v)}),
        .offset => |v| hasher.update(std.mem.asBytes(&v)),
        .ty => |v| hasher.update(std.mem.asBytes(&v)),
        .text => |v| hasher.update(v),
        .native_text => |v| hasher.update(v),
    }
}

/// Sound content hash over verification-relevant instruction fields.
/// Line numbers are excluded so identical code at different locations can hit.
pub fn hashInstructions(instructions: []const inst.Instruction) [32]u8 {
    return hashInstructionsMode(instructions, 0);
}

/// Same as `hashInstructions`, with the verification mode folded into the
/// digest. The mode changes what the verifier accepts (for example the
/// Rust-style immutable default), so verdicts must not be shared across modes.
pub fn hashInstructionsMode(instructions: []const inst.Instruction, mode: u8) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("sa-incr-verify-v1");
    hasher.update(&.{mode});
    for (instructions) |item| {
        const kind_u: u8 = @backingInt(item.kind);
        hasher.update(&.{kind_u});
        if (item.op_kind) |ok| {
            hasher.update(&.{ 1, @backingInt(ok) });
        } else {
            hasher.update(&.{0});
        }
        for (item.operands) |op| hashOperand(&hasher, op);
        hasher.update(item.raw_text);
        if (item.package_identity) |id| {
            hasher.update(id);
        } else {
            hasher.update(&.{0});
        }
        if (item.package_source_sha256) |sha| {
            hasher.update(&sha);
        } else {
            hasher.update(&.{0});
        }
        if (item.atomic_value_ty) |ty| hasher.update(std.mem.asBytes(&ty));
        if (item.atomic_ordering) |ord| hasher.update(&.{@backingInt(ord)});
        if (item.atomic_second_ordering) |ord| hasher.update(&.{@backingInt(ord)});
        if (item.atomic_rmw_op) |op| hasher.update(&.{@backingInt(op)});
        if (item.atomic_expected_text) |t| hasher.update(t);
        if (item.atomic_new_text) |t| hasher.update(t);
        for (item.native_reg_names) |n| hasher.update(n);
        hasher.update(&.{0xff});
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Disk key for the persistent verdict cache:
/// sha256("sa-verdict-v1" || compiler_version || pipeline_tag || stream_hash).
/// Stack-only, zero allocation; the 0 bytes separate the two variable-length
/// fields (cacheBytes convention). The pipeline tag keeps build-exe
/// (proof-elim ran) and check verdicts in separate namespaces even if
/// their streams ever collide; the version keeps a toolchain upgrade from
/// reviving stale verdicts. The version is a parameter (rather than read
/// inside) so tests can prove version sensitivity directly.
pub fn persistentVerdictKey(stream_hash: [32]u8, pipeline_tag: []const u8, compiler_version: []const u8) [64]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("sa-verdict-v1");
    hasher.update(compiler_version);
    hasher.update(&.{0});
    hasher.update(pipeline_tag);
    hasher.update(&.{0});
    hasher.update(&stream_hash);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.fmt.bytesToHex(out, .lower);
}

fn verdictDiskPath(allocator: std.mem.Allocator, key_hex: [64]u8) ?[]u8 {
    const root = stdFlattenCacheDir(allocator) orelse return null;
    defer allocator.free(root);
    return std.fs.path.join(allocator, &.{ root, "verdicts", key_hex[0..] }) catch null;
}

fn loadPersistedVerdict(stream_hash: [32]u8, pipeline_tag: []const u8) bool {
    // Contract §3 rule 7: under the warm-cache bypass every lookup is
    // a miss, so the caller re-verifies the stream.
    if (warm_cache_bypass.warmCacheBypassed()) return false;
    const key = persistentVerdictKey(stream_hash, pipeline_tag, cacheCompilerVersion());
    const path = verdictDiskPath(std.heap.page_allocator, key) orelse return false;
    defer std.heap.page_allocator.free(path);
    const stat = sio.cwd().statFile(path) catch return false;
    // A verdict file is an empty marker: presence + size 0 is a hit.
    // A non-empty file (corrupt / partial write) is a miss, never a crash.
    return stat.kind == .file and stat.size == 0;
}

fn persistVerifiedDisk(stream_hash: [32]u8, pipeline_tag: []const u8) void {
    // Contract §3 rule 7: under the warm-cache bypass stores are
    // skipped, so a bypassed run leaves no marker behind for later
    // (non-bypassed) builds to hit.
    if (warm_cache_bypass.warmCacheBypassed()) return;
    const key = persistentVerdictKey(stream_hash, pipeline_tag, cacheCompilerVersion());
    const path = verdictDiskPath(std.heap.page_allocator, key) orelse return;
    defer std.heap.page_allocator.free(path);
    writeFileAtomic(std.heap.page_allocator, path, "") catch return;
    enforceStdFlattenCacheBudget(std.heap.page_allocator);
}

pub fn hashStream(bytes: []const u8) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(bytes);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn verdictMap() *std.AutoHashMap([32]u8, void) {
    if (passed_map == null) {
        passed_map = std.AutoHashMap([32]u8, void).init(std.heap.page_allocator);
    }
    return &passed_map.?;
}

fn acquireMutex() void {
    while (!mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
}

pub fn isVerified(digest: [32]u8, pipeline_tag: []const u8) bool {
    acquireMutex();
    const mem_hit = verdictMap().contains(digest);
    if (mem_hit) {
        _ = hits.fetchAdd(1, .monotonic);
        mutex.unlock();
        return true;
    }
    mutex.unlock();
    // Memory missed: try the disk layer (no lock held during file I/O).
    // A disk hit is admitted into the memory map so the next lookup is free.
    if (loadPersistedVerdict(digest, pipeline_tag)) {
        acquireMutex();
        verdictMap().put(digest, {}) catch {};
        mutex.unlock();
        _ = disk_hits.fetchAdd(1, .monotonic);
        _ = hits.fetchAdd(1, .monotonic);
        return true;
    }
    _ = disk_misses.fetchAdd(1, .monotonic);
    _ = misses.fetchAdd(1, .monotonic);
    return false;
}

pub fn recordVerified(digest: [32]u8, pipeline_tag: []const u8) void {
    acquireMutex();
    verdictMap().put(digest, {}) catch {};
    mutex.unlock();
    // Disk write is best-effort and runs outside the lock.
    persistVerifiedDisk(digest, pipeline_tag);
}

pub fn clear() void {
    while (!mutex.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer mutex.unlock();
    if (passed_map) |*m| m.clearRetainingCapacity();
    hits.store(0, .monotonic);
    misses.store(0, .monotonic);
    disk_hits.store(0, .monotonic);
    disk_misses.store(0, .monotonic);
}

pub fn stats() struct { hits: u64, misses: u64, disk_hits: u64, disk_misses: u64 } {
    return .{
        .hits = hits.load(.monotonic),
        .misses = misses.load(.monotonic),
        .disk_hits = disk_hits.load(.monotonic),
        .disk_misses = disk_misses.load(.monotonic),
    };
}

test "verdict cache records and detects by content hash" {
    // Isolate disk writes: recordVerified persists a marker under the
    // flatten cache dir, and a marker leaked into the real dir would make
    // this test's opening !isVerified fail on every repeat run.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("instr-stream-A");
    const b = hashStream("instr-stream-B");
    try std.testing.expect(!isVerified(a, "build-exe"));
    // isVerified counts miss
    recordVerified(a, "build-exe");
    try std.testing.expect(isVerified(a, "build-exe"));
    try std.testing.expect(!isVerified(b, "build-exe"));
    try std.testing.expect(isVerified(hashStream("instr-stream-A"), "build-exe"));
}

test "hashStream is deterministic and change-sensitive" {
    const h1 = hashStream("x");
    const h2 = hashStream("x");
    const h3 = hashStream("y");
    try std.testing.expect(std.mem.eql(u8, &h1, &h2));
    try std.testing.expect(!std.mem.eql(u8, &h1, &h3));
}

test "hashInstructions ignores source lines and sees raw_text" {
    clear();
    const a = inst.makeInstruction(.return_, 1, 1, null, "return 0");
    const b = inst.makeInstruction(.return_, 99, 99, null, "return 0");
    const c = inst.makeInstruction(.return_, 1, 1, null, "return 1");
    const ha = hashInstructions(&.{a});
    const hb = hashInstructions(&.{b});
    const hc = hashInstructions(&.{c});
    try std.testing.expect(std.mem.eql(u8, &ha, &hb));
    try std.testing.expect(!std.mem.eql(u8, &ha, &hc));
}

// --- persistent verdict cache tests (口径② c 片) ---------------------------
// The disk dir is pointed at a fresh tmp dir per test via
// SA_STD_FLATTEN_CACHE_DIR and restored afterwards, so no test touches
// the real ~/.cache and no two tests share disk state.

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

fn setFlattenCacheDirForTest(allocator: std.mem.Allocator, dir: []const u8) !?[]u8 {
    const old = sio.getEnvVarOwned(allocator, "SA_STD_FLATTEN_CACHE_DIR") catch |err| switch (err) {
        error.EnvironmentVariableNotFound => null,
        else => return err,
    };
    const name_z = try allocator.dupeSentinel(u8, "SA_STD_FLATTEN_CACHE_DIR", 0);
    defer allocator.free(name_z);
    const value_z = try allocator.dupeSentinel(u8, dir, 0);
    defer allocator.free(value_z);
    if (setenv(name_z, value_z, 1) != 0) return error.SetEnvFailed;
    return old;
}

fn restoreFlattenCacheDirForTest(allocator: std.mem.Allocator, old: ?[]u8) void {
    const name_z = allocator.dupeSentinel(u8, "SA_STD_FLATTEN_CACHE_DIR", 0) catch return;
    defer allocator.free(name_z);
    if (old) |value| {
        const value_z = allocator.dupeSentinel(u8, value, 0) catch return;
        defer allocator.free(value_z);
        _ = setenv(name_z, value_z, 1);
        allocator.free(value);
    } else {
        _ = unsetenv(name_z);
    }
}

fn verdictDiskPathForTest(allocator: std.mem.Allocator, stream_hash: [32]u8, pipeline_tag: []const u8) ![]u8 {
    const key = persistentVerdictKey(stream_hash, pipeline_tag, cacheCompilerVersion());
    const root = stdFlattenCacheDir(allocator) orelse return error.TestUnexpectedResult;
    defer allocator.free(root);
    return try std.fs.path.join(allocator, &.{ root, "verdicts", key[0..] });
}

test "persistent verdict key is deterministic and field-sensitive" {
    const h = hashStream("stream");
    const k1 = persistentVerdictKey(h, "build-exe", "v1");
    const k2 = persistentVerdictKey(h, "build-exe", "v1");
    try std.testing.expect(std.mem.eql(u8, &k1, &k2));
    try std.testing.expect(!std.mem.eql(u8, &k1, &persistentVerdictKey(h, "check", "v1")));
    try std.testing.expect(!std.mem.eql(u8, &k1, &persistentVerdictKey(h, "build-exe", "v2")));
    try std.testing.expect(!std.mem.eql(u8, &k1, &persistentVerdictKey(hashStream("other"), "build-exe", "v1")));
}

test "persistent verdict cache round-trips through disk" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("persist-A");
    try std.testing.expect(!isVerified(a, "build-exe"));
    recordVerified(a, "build-exe");
    // The verdict file must exist on disk and be empty.
    const path = try verdictDiskPathForTest(std.testing.allocator, a, "build-exe");
    defer std.testing.allocator.free(path);
    const stat = try sio.cwd().statFile(path);
    try std.testing.expectEqual(@as(u64, 0), stat.size);

    // Drop only the memory map: the next lookup must hit the disk layer.
    clear();
    try std.testing.expect(isVerified(a, "build-exe"));
    try std.testing.expectEqual(@as(u64, 1), stats().disk_hits);
    // A changed stream still misses (and counts a disk miss).
    try std.testing.expect(!isVerified(hashStream("persist-B"), "build-exe"));
    try std.testing.expectEqual(@as(u64, 1), stats().disk_misses);
}

test "persistent verdict cache treats a non-empty marker as a miss, not a crash" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("corrupt-A");
    recordVerified(a, "build-exe");
    // Corrupt the marker: write a byte into it.
    const path = try verdictDiskPathForTest(std.testing.allocator, a, "build-exe");
    defer std.testing.allocator.free(path);
    {
        var file = try sio.cwd().createFile(path, .{ .truncate = true });
        defer file.close();
        try file.writeAll("x");
    }
    clear();
    try std.testing.expect(!isVerified(a, "build-exe"));
    try std.testing.expectEqual(@as(u64, 0), stats().disk_hits);
}

test "persistent verdict cache misses after the marker file is deleted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("deleted-A");
    recordVerified(a, "build-exe");
    const path = try verdictDiskPathForTest(std.testing.allocator, a, "build-exe");
    defer std.testing.allocator.free(path);
    try sio.cwd().deleteFile(path);
    clear();
    try std.testing.expect(!isVerified(a, "build-exe"));
}

test "persistent verdict cache separates pipeline tags on disk" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("tag-A");
    recordVerified(a, "build-exe");
    // Drop memory: the "check" namespace must not see the build-exe verdict.
    clear();
    try std.testing.expect(!isVerified(a, "check"));
    try std.testing.expect(isVerified(a, "build-exe"));
    try std.testing.expectEqual(@as(u64, 1), stats().disk_hits);
}

test "persistent verdict cache separates compiler versions on disk" {
    // Version separation is proven at the key level (the disk lookup
    // always uses the live compiler version, so no second on-disk
    // version can be minted from inside one test binary): two versions
    // mint different keys, hence different marker files.
    const h = hashStream("version-A");
    const k_old = persistentVerdictKey(h, "build-exe", "0.1.11-test");
    const k_new = persistentVerdictKey(h, "build-exe", "0.1.12-test");
    try std.testing.expect(!std.mem.eql(u8, &k_old, &k_new));
}

test "persistent verdict cache honors the warm-cache bypass (contract §3 rule 7)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tdir: sio.Dir = .{ .inner = tmp.dir };
    const cache_dir = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(cache_dir);
    const old_env = try setFlattenCacheDirForTest(std.testing.allocator, cache_dir);
    defer restoreFlattenCacheDirForTest(std.testing.allocator, old_env);

    clear();
    const a = hashStream("bypass-A");
    recordVerified(a, "build-exe");
    // Drop memory: the marker on disk makes the next lookup a disk hit.
    clear();
    try std.testing.expect(isVerified(a, "build-exe"));
    try std.testing.expectEqual(@as(u64, 1), stats().disk_hits);

    // Under the bypass the same lookup must miss (and not count a hit),
    // even though the marker is still on disk.
    warm_cache_bypass.setWarmCacheBypass();
    defer warm_cache_bypass.bypassed.store(false, .release);
    clear();
    try std.testing.expect(!isVerified(a, "build-exe"));
    try std.testing.expectEqual(@as(u64, 0), stats().disk_hits);
    try std.testing.expectEqual(@as(u64, 1), stats().disk_misses);

    // A record under the bypass must leave no marker behind: delete the
    // marker, record under the bypass, then a plain lookup (bypass
    // lifted, memory dropped) must still miss.
    const path = try verdictDiskPathForTest(std.testing.allocator, a, "build-exe");
    defer std.testing.allocator.free(path);
    try sio.cwd().deleteFile(path);
    recordVerified(a, "build-exe");
    try std.testing.expectError(error.FileNotFound, sio.cwd().openFile(path, .{}));
    warm_cache_bypass.bypassed.store(false, .release);
    clear();
    try std.testing.expect(!isVerified(a, "build-exe"));
}
