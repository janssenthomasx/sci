const std = @import("std");
const builtin = @import("builtin");
pub const EnvVarJson = @import("../sa_std.zig").EnvVarJson;
pub const JsonWriterHandle = @import("../sa_std.zig").JsonWriterHandle;
const SA_JSON_KIND_ARRAY = @import("consts.zig").SA_JSON_KIND_ARRAY;
const SA_JSON_KIND_BOOL = @import("../sa_std.zig").SA_JSON_KIND_BOOL;
const SA_JSON_KIND_FLOAT = @import("consts.zig").SA_JSON_KIND_FLOAT;
const SA_JSON_KIND_INTEGER = @import("consts.zig").SA_JSON_KIND_INTEGER;
const SA_JSON_KIND_NULL = @import("consts.zig").SA_JSON_KIND_NULL;
const SA_JSON_KIND_NUMBER_STRING = @import("consts.zig").SA_JSON_KIND_NUMBER_STRING;
const SA_JSON_KIND_OBJECT = @import("consts.zig").SA_JSON_KIND_OBJECT;
const SA_JSON_KIND_STRING = @import("consts.zig").SA_JSON_KIND_STRING;
const SA_JSON_TOKEN_ALLOCATED_NUMBER = @import("../sa_std.zig").SA_JSON_TOKEN_ALLOCATED_NUMBER;
const SA_JSON_TOKEN_ALLOCATED_STRING = @import("consts.zig").SA_JSON_TOKEN_ALLOCATED_STRING;
const SA_JSON_TOKEN_ARRAY_BEGIN = @import("consts.zig").SA_JSON_TOKEN_ARRAY_BEGIN;
const SA_JSON_TOKEN_ARRAY_END = @import("consts.zig").SA_JSON_TOKEN_ARRAY_END;
const SA_JSON_TOKEN_END_OF_DOCUMENT = @import("consts.zig").SA_JSON_TOKEN_END_OF_DOCUMENT;
const SA_JSON_TOKEN_FALSE = @import("consts.zig").SA_JSON_TOKEN_FALSE;
const SA_JSON_TOKEN_NULL = @import("consts.zig").SA_JSON_TOKEN_NULL;
const SA_JSON_TOKEN_NUMBER = @import("consts.zig").SA_JSON_TOKEN_NUMBER;
const SA_JSON_TOKEN_OBJECT_BEGIN = @import("../sa_std.zig").SA_JSON_TOKEN_OBJECT_BEGIN;
const SA_JSON_TOKEN_OBJECT_END = @import("consts.zig").SA_JSON_TOKEN_OBJECT_END;
const SA_JSON_TOKEN_PARTIAL_NUMBER = @import("../sa_std.zig").SA_JSON_TOKEN_PARTIAL_NUMBER;
const SA_JSON_TOKEN_PARTIAL_STRING = @import("consts.zig").SA_JSON_TOKEN_PARTIAL_STRING;
const SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_1 = @import("consts.zig").SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_1;
const SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_2 = @import("consts.zig").SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_2;
const SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_3 = @import("consts.zig").SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_3;
const SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_4 = @import("consts.zig").SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_4;
const SA_JSON_TOKEN_STRING = @import("consts.zig").SA_JSON_TOKEN_STRING;
const SA_JSON_TOKEN_TRUE = @import("consts.zig").SA_JSON_TOKEN_TRUE;
pub const constBytes = @import("../sa_std.zig").constBytes;

// Copies text into an owned NUL-terminated buffer, rejecting embedded NUL
// bytes exactly like regexMatchHandle does.
// Runs regexec over the byte range [start, end) of an owned NUL-terminated
// text using REG_STARTEND, so reported offsets stay absolute and `^` / `$`
// keep whole-text semantics. Returns the raw regcomp-family status code.
// Collects every non-overlapping match in text_z (an owned NUL-terminated
// copy), in left-to-right order. After an empty match the search advances
// one byte — the byte-level form of the JS global-exec loop (JS advances
// one code point; this engine is byte-oriented). Caller owns the returned
// outer slice and every inner groups slice.
// Appends the JS-style substitution of `replacement` for one match:
// $$ is a literal $, $& the whole match, $` the text before the match,
// $' the text after it, and $n / $nn capture groups (a group that did not
// participate expands to nothing; an out-of-range $n stays literal).
// $<name> passes through literally: POSIX ERE has no named groups.
// Builds the replaced text. With `global` false only the first match is
// replaced (JS String.replace without /g); with true every match from the
// global iteration is replaced (JS /g and replaceAll). The result is an
// owned slice; when nothing matches it is a copy of the input text.
// Builds the piece list for JS String.split semantics over text_z. Pieces
// are (start, end) ranges into text_z; non-participating capture groups
// keep rm_so < 0. `limit` caps the TOTAL piece count (groups included);
// limit == 0 means no limit in this API (JS limit 0 returns [] — a
// deliberate divergence, documented in regex.sai).

pub fn jsonKindOf(value: std.json.Value) u32 {
    return switch (value) {
        .null => SA_JSON_KIND_NULL,
        .bool => SA_JSON_KIND_BOOL,
        .integer => SA_JSON_KIND_INTEGER,
        .float => SA_JSON_KIND_FLOAT,
        .number_string => SA_JSON_KIND_NUMBER_STRING,
        .string => SA_JSON_KIND_STRING,
        .array => SA_JSON_KIND_ARRAY,
        .object => SA_JSON_KIND_OBJECT,
    };
}

pub fn jsonValueAsF64(value: std.json.Value) !f64 {
    return switch (value) {
        .integer => |inner| @as(f64, @floatFromInt(inner)),
        .float => |inner| {
            if (!std.math.isFinite(inner)) return error.InvalidArgument;
            return inner;
        },
        .number_string => |text| blk: {
            const parsed = std.fmt.parseFloat(f64, text) catch return error.InvalidArgument;
            if (!std.math.isFinite(parsed)) break :blk error.InvalidArgument;
            break :blk parsed;
        },
        else => error.InvalidArgument,
    };
}

pub fn jsonValueAsI64(value: std.json.Value) !i64 {
    return switch (value) {
        .integer => |inner| inner,
        .float => |inner| blk: {
            if (!std.math.isFinite(inner)) break :blk error.InvalidArgument;
            if (@round(inner) != inner) break :blk error.InvalidArgument;
            if (inner > @as(f64, @floatFromInt(std.math.maxInt(i64)))) break :blk error.InvalidArgument;
            if (inner < @as(f64, @floatFromInt(std.math.minInt(i64)))) break :blk error.InvalidArgument;
            break :blk @as(i64, @intFromFloat(inner));
        },
        .number_string => |text| std.fmt.parseInt(i64, text, 10) catch |err| switch (err) {
            error.Overflow, error.InvalidCharacter => return error.InvalidArgument,
        },
        else => error.InvalidArgument,
    };
}

pub fn jsonValueAsBool(value: std.json.Value) !bool {
    return switch (value) {
        .bool => |inner| inner,
        else => error.InvalidArgument,
    };
}

// Walks `path` from the document root and returns a pointer to the live
// tree value. The pointer is only valid until the next tree mutation.
// Deep-copies a JSON value into `allocator` (the target document's arena),
// duplicating every string, array and object so the copy shares no storage
// with the source tree.

pub fn jsonValueClone(allocator: std.mem.Allocator, value: std.json.Value) !std.json.Value {
    return switch (value) {
        .null => .null,
        .bool => |inner| .{ .bool = inner },
        .integer => |inner| .{ .integer = inner },
        .float => |inner| .{ .float = inner },
        .number_string => |text| .{ .number_string = try allocator.dupe(u8, text) },
        .string => |text| .{ .string = try allocator.dupe(u8, text) },
        .array => |array| blk: {
            var cloned = std.json.Array.init(allocator);
            errdefer cloned.deinit();
            for (array.items) |item| {
                try cloned.append(try jsonValueClone(allocator, item));
            }
            break :blk .{ .array = cloned };
        },
        .object => |object| blk: {
            var cloned: std.json.ObjectMap = .empty;
            var it = object.iterator();
            while (it.next()) |entry| {
                const key_copy = try allocator.dupe(u8, entry.key_ptr.*);
                try cloned.put(allocator, key_copy, try jsonValueClone(allocator, entry.value_ptr.*));
            }
            break :blk .{ .object = cloned };
        },
    };
}

pub fn jsonWriterObjectFieldLocked(writer_handle: *JsonWriterHandle, key: []const u8) !void {
    if (writer_handle.result_buffer != null) return error.InvalidHandle;
    if (writer_handle.open_depth == 0) return error.InvalidArgument;
    try writer_handle.stream.objectField(key);
}

pub fn tokenTypeOf(token: std.json.Token) u32 {
    return switch (token) {
        .object_begin => SA_JSON_TOKEN_OBJECT_BEGIN,
        .object_end => SA_JSON_TOKEN_OBJECT_END,
        .array_begin => SA_JSON_TOKEN_ARRAY_BEGIN,
        .array_end => SA_JSON_TOKEN_ARRAY_END,
        .true => SA_JSON_TOKEN_TRUE,
        .false => SA_JSON_TOKEN_FALSE,
        .null => SA_JSON_TOKEN_NULL,
        .number => SA_JSON_TOKEN_NUMBER,
        .partial_number => SA_JSON_TOKEN_PARTIAL_NUMBER,
        .allocated_number => SA_JSON_TOKEN_ALLOCATED_NUMBER,
        .string => SA_JSON_TOKEN_STRING,
        .partial_string => SA_JSON_TOKEN_PARTIAL_STRING,
        .partial_string_escaped_1 => SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_1,
        .partial_string_escaped_2 => SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_2,
        .partial_string_escaped_3 => SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_3,
        .partial_string_escaped_4 => SA_JSON_TOKEN_PARTIAL_STRING_ESCAPED_4,
        .allocated_string => SA_JSON_TOKEN_ALLOCATED_STRING,
        .end_of_document => SA_JSON_TOKEN_END_OF_DOCUMENT,
    };
}

pub fn tokenTextSlice(token: std.json.Token) ?[]const u8 {
    return switch (token) {
        .number => |slice| slice,
        .partial_number => |slice| slice,
        .string => |slice| slice,
        .partial_string => |slice| slice,
        else => null,
    };
}

// ---------------------------------------------------------------------------
// 0.17 compat: portable file metadata. Linux keeps statx; other targets use
// the Io vtable stat (which maps to lstat/stat internally).
// ---------------------------------------------------------------------------

pub fn formatInteger(value: anytype, base: u32) ![]u8 {
    const actual_base: u8 = switch (base) {
        2, 8, 10 => @as(u8, @intCast(base)),
        16, 17 => 16,
        else => return error.InvalidArgument,
    };
    const case: std.fmt.Case = if (base == 17) .upper else .lower;
    var buf: [128]u8 = undefined;
    const n = std.fmt.printInt(&buf, value, actual_base, case, .{});
    const text = buf[0..n];
    return std.heap.page_allocator.dupe(u8, text);
}

pub fn formatFloat(value: f64, precision: u32) ![]u8 {
    var buf: [256]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "{d:.[1]}", .{ value, @as(usize, @intCast(precision)) });
    return std.heap.page_allocator.dupe(u8, text);
}

// G1: shortest round-trip f64 printing (Erlang/CPython style).
// Zig `{d}` with no precision is already shortest round-trip; whole
// numbers just need the ".0" suffix (77 -> "77.0"). inf/nan pass through.
pub fn formatFloatShortestBuf(value: f64, buf: []u8) ![]u8 {
    if (std.math.isInf(value) or std.math.isNan(value)) {
        return std.fmt.bufPrint(buf, "{d}", .{value});
    }
    const text = try std.fmt.bufPrint(buf, "{d}", .{value});
    if (std.mem.indexOfScalar(u8, text, '.') == null and std.mem.indexOfScalar(u8, text, 'e') == null and std.mem.indexOfScalar(u8, text, 'E') == null) {
        if (text.len + 2 > buf.len) return error.NoSpaceLeft;
        buf[text.len] = '.';
        buf[text.len + 1] = '0';
        return buf[0 .. text.len + 2];
    }
    return text;
}

pub fn formatFloatShortest(value: f64) ![]u8 {
    var buf: [512]u8 = undefined;
    const text = try formatFloatShortestBuf(value, &buf);
    return std.heap.page_allocator.dupe(u8, text);
}

pub fn formatBool(value: bool) ![]u8 {
    return std.heap.page_allocator.dupe(u8, if (value) "true" else "false");
}

pub fn formatBytes(bytes: []const u8) ![]u8 {
    return std.heap.page_allocator.dupe(u8, bytes);
}

pub fn jsonStringValue(value: ?std.json.Value) []const u8 {
    const actual = value orelse return "";
    return switch (actual) {
        .string => |text| text,
        else => "",
    };
}

pub fn appendEnvVarJson(pairs: *std.array_list.Managed(EnvVarJson), entry: []const u8) !void {
    const eq = std.mem.indexOfScalar(u8, entry, '=') orelse return;
    if (eq == 0) return;
    try pairs.append(.{ .key = entry[0..eq], .value = entry[eq + 1 ..] });
}

// SIMD hex decoder: native bulk-decode fast path (mirrors the sa_hexdec
// JS host-codec shim contract). Decodes ASCII hex pairs into bytes at
// 32 input chars per vector iteration with a scalar tail. Stops at the
// first invalid char or odd trailing nibble and returns the bytes
// written so far; clean even-length input of n chars yields exactly
// n/2. Caller must provide at least n/2 bytes of output.

fn hexSimdNibbleVal(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    return null;
}

pub export fn sa_hexdec_simd(in_ptr: ?[*]const u8, in_len: u64, out_ptr: ?[*]u8) u64 {
    const input = constBytes(in_ptr, in_len) catch return 0;
    const n = input.len;
    if (n == 0) return 0;
    const out_p = out_ptr orelse return 0;
    const out = out_p[0 .. n / 2];
    const V32 = @Vector(32, u8);
    const z0: V32 = @splat(@as(u8, '0'));
    const z9: V32 = @splat(@as(u8, '9'));
    const zA: V32 = @splat(@as(u8, 'A'));
    const zF: V32 = @splat(@as(u8, 'F'));
    const za: V32 = @splat(@as(u8, 'a'));
    const zf: V32 = @splat(@as(u8, 'f'));
    const ten: V32 = @splat(@as(u8, 10));
    const one: V32 = @splat(@as(u8, 1));
    const zero: V32 = @splat(@as(u8, 0));
    const four: @Vector(16, u8) = @splat(@as(u8, 4));
    const even_idx: [16]i32 = .{ 0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30 };
    const odd_idx: [16]i32 = .{ 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31 };
    var i: usize = 0;
    var w: usize = 0;
    while (i + 32 <= n) {
        const chunk: V32 = input[i..][0..32].*;
        const in09 = @select(u8, chunk >= z0, @select(u8, chunk <= z9, one, zero), zero);
        const inAF = @select(u8, chunk >= zA, @select(u8, chunk <= zF, one, zero), zero);
        const inaf = @select(u8, chunk >= za, @select(u8, chunk <= zf, one, zero), zero);
        const valid = in09 | inAF | inaf;
        if (@reduce(.Min, valid) == 0) break;
        const nib = in09 * (chunk -% z0) + inAF * (chunk -% (zA -% ten)) + inaf * (chunk -% (za -% ten));
        const evens = @shuffle(u8, nib, @as(V32, undefined), even_idx);
        const odds = @shuffle(u8, nib, @as(V32, undefined), odd_idx);
        const joined: @Vector(16, u8) = (evens << four) | odds;
        out[w..][0..16].* = joined;
        i += 32;
        w += 16;
    }
    while (i + 2 <= n) {
        const hi = hexSimdNibbleVal(input[i]) orelse break;
        const lo = hexSimdNibbleVal(input[i + 1]) orelse break;
        out[w] = (hi << 4) | lo;
        i += 2;
        w += 1;
    }
    return @intCast(w);
}

// Bulk substring search for native peers (mirrors the sa_mfind_u8 JS
// fused shim contract): returns the first index of needle in haystack,
// or hay_len on miss (one-past-end sentinel, always representable).
// Empty needle matches at 0 (memmem semantics). Delegates to the Zig
// standard library search (library-grade, memchr-class).

pub export fn sa_mfind_u8(hay_ptr: ?[*]const u8, hay_len: u64, ndl_ptr: ?[*]const u8, ndl_len: u64) u64 {
    const hay = constBytes(hay_ptr, hay_len) catch return hay_len;
    const ndl = constBytes(ndl_ptr, ndl_len) catch return hay.len;
    if (ndl.len == 0) return 0;
    if (ndl.len > hay.len) return hay.len;
    if (std.mem.indexOf(u8, hay, ndl)) |idx| return @intCast(idx);
    return hay.len;
}

/// Zero-padded decimal append. (std.fmt `{d:04}` on 0.14 misplaces the
/// sign, emitting `+` for positives, so ISO dates pad manually instead.)

fn appendPadded(out: *std.array_list.Managed(u8), val: i64, width: usize) !void {
    if (val < 0) {
        try out.append('-');
        const rest = if (width > 0) width - 1 else 0;
        // Years never approach minInt; negation is safe here.
        return appendPadded(out, -val, rest);
    }
    var tmp: [32]u8 = undefined;
    const s = try std.fmt.bufPrint(&tmp, "{d}", .{val});
    var i: usize = s.len;
    while (i < width) : (i += 1) try out.append('0');
    try out.appendSlice(s);
}

/// UTC `YYYY-MM-DDTHH:MM:SS.sssZ` append shared by the ISO formatters.

pub fn appendIsoUtc(out: *std.array_list.Managed(u8), year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, milli: i64) !void {
    try appendPadded(out, year, 4);
    try out.append('-');
    try appendPadded(out, month, 2);
    try out.append('-');
    try appendPadded(out, day, 2);
    try out.append('T');
    try appendPadded(out, hour, 2);
    try out.append(':');
    try appendPadded(out, minute, 2);
    try out.append(':');
    try appendPadded(out, second, 2);
    try out.append('.');
    try appendPadded(out, milli, 3);
    try out.append('Z');
}

pub fn appendTwo(out: *std.array_list.Managed(u8), val: i64) !void {
    var tmp: [32]u8 = undefined;
    const s = try std.fmt.bufPrint(&tmp, "{d}", .{val});
    var i: usize = s.len;
    while (i < 2) : (i += 1) try out.append('0');
    try out.appendSlice(s);
}

pub fn appendFour(out: *std.array_list.Managed(u8), val: i64) !void {
    var tmp: [32]u8 = undefined;
    const s = try std.fmt.bufPrint(&tmp, "{d}", .{val});
    var i: usize = s.len;
    while (i < 4) : (i += 1) try out.append('0');
    try out.appendSlice(s);
}

pub fn formatIpv6Segments(buffer: []u8, segments: *const [8]u16) ![]u8 {
    var longest_start: usize = 8;
    var longest_len: usize = 0;
    var current_start: usize = 0;
    var current_len: usize = 0;
    for (segments.*, 0..) |segment, index| {
        if (segment == 0) {
            if (current_len == 0) current_start = index;
            current_len += 1;
            if (current_len > longest_len) {
                longest_start = current_start;
                longest_len = current_len;
            }
        } else {
            current_len = 0;
        }
    }
    if (longest_len < 2) {
        longest_start = 8;
        longest_len = 0;
    }

    var w: std.Io.Writer = .fixed(buffer);
    var i: usize = 0;
    var abbreviated = false;
    while (i < segments.len) : (i += 1) {
        if (i == longest_start) {
            if (!abbreviated) {
                try w.writeAll(if (i == 0) "::" else ":");
                abbreviated = true;
            }
            i += longest_len - 1;
            continue;
        }
        if (abbreviated) abbreviated = false;
        try w.print("{x}", .{segments[i]});
        if (i != segments.len - 1) try w.writeByte(':');
    }
    return w.buffered();
}

// JS `String.prototype.padStart`: left-pad with tiled `pad` to
// `target_len` bytes. Shorter-or-equal input and empty `pad` return an
// unchanged copy (JS no-op shape). Fresh buffer handle.
// JS `String.prototype.padEnd`: mirror of padStart on the right.
// JS `String.prototype.replace` / `replaceAll` with a string pattern
// (regex forms are refused at the frontend): `all == 0` swaps the first
// occurrence, nonzero swaps all non-overlapping occurrences. Empty needle
// inserts at 0 (first) or interleaves (all), per JS. Needle absent (or
// longer than hay) returns an unchanged copy. Fresh buffer handle.
// JS `String.prototype.charCodeAt` over the subset's byte-oriented
// strings: the byte at `idx` (0-255). Out of bounds yields -1: JS NaN is
// unrepresentable in i32, and -1 is the subset's OOB sentinel (cf.
// indexOf). The reference frontend's primary path is an inline unchecked
// byte load; this checked primitive is the shared out-of-line shape.
/// JS `String.fromCodePoint`: UTF-8 encoding of one scalar value.
/// Out-of-range codes (negative, > 0x10FFFF, surrogate halves) yield the
/// U+FFFD replacement bytes: the subset has no exceptions, and a specified
/// replacement beats a silent wrong encoding. Fresh buffer handle.

/// Whole-slice UTF-8 validation with an ASCII fast path (muse 50192,
/// dense-multibyte fix muse 50373).
///
/// `std.unicode.utf8ValidateSlice` is SIMD-fast in optimized builds
/// but a scalar byte loop in Debug, and the shipped sa_std archive
/// is built Debug by default: validating a 100 MB ASCII file cost
/// ~0.36-0.43 s there, over half of `sa_fs_read_to_string`. The
/// Debug path below scans 32 bytes per iteration as four u64 words
/// (SWAR high-bit test); a word containing a non-ASCII byte jumps
/// straight to that byte (little-endian ctz) and decodes the whole
/// adjacent multibyte cluster with the same strict rules as
/// `utf8ScalarAt` (overlong forms, surrogates, and values above
/// U+10FFFF rejected), then resumes the wide scan.
///
/// Restarting the wide scan after every single sequence (the first
/// 50192 form) regressed dense multibyte text against the std
/// validator (+11% read_to_string at 62% multibyte bytes, far more
/// at higher density), and the bare decode loop is itself slower
/// than std's Debug decode ring, so sustained dense stretches are
/// delegated to `std.unicode.utf8ValidateSlice` in bounded 256 KiB
/// chunks: a cluster longer than 192 bytes, or a sampled density
/// above 70% multibyte bytes over 128 clusters. Chunk delegation
/// is bounded so an ASCII tail after a dense head keeps the wide
/// scan. Optimized builds keep the std validator throughout.
/// Semantics are identical either way: true iff the slice is
/// well-formed UTF-8.
pub fn utf8ValidateFast(bytes: []const u8) bool {
    if (comptime builtin.mode != .debug) return std.unicode.utf8ValidateSlice(bytes);
    if (comptime builtin.target.cpu.arch.endian() != .little) return std.unicode.utf8ValidateSlice(bytes);
    const p = bytes.ptr;
    const n = bytes.len;
    var i: usize = 0;
    var clusters: usize = 0;
    var cluster_bytes_sum: usize = 0;
    var sample_start: usize = 0;
    outer: while (i + 32 <= n) {
        inline for (0..4) |k| {
            const word: u64 = @as(*align(1) const u64, @ptrCast(p + i + 8 * k)).*;
            const mask = word & 0x8080_8080_8080_8080;
            if (mask != 0) {
                const hit_off = 8 * k + (@ctz(mask) >> 3);
                i += hit_off;
                const cluster_start = i;
                const w0 = utf8DecodeWidthAt(p, n, i);
                if (w0 == 0) return false;
                i += w0;
                if (i < n and p[i] >= 0x80) {
                    const limit = @min(n, cluster_start + 192);
                    while (i < limit and p[i] >= 0x80) {
                        const width = utf8DecodeWidthAt(p, n, i);
                        if (width == 0) return false;
                        i += width;
                    }
                    if (i >= limit and i < n and p[i] >= 0x80) {
                        i = utf8DelegateChunk(bytes, i) orelse return false;
                        clusters = 0;
                        cluster_bytes_sum = 0;
                        continue :outer;
                    }
                }
                const cluster_bytes = i - cluster_start;
                // A short cluster after a long ASCII gap cannot be
                // part of a dense stretch; skip the sampling
                // bookkeeping so sparse text keeps the old cost.
                if (hit_off >= 16 and cluster_bytes <= 24) {
                    clusters = 0;
                    cluster_bytes_sum = 0;
                    continue :outer;
                }
                if (clusters == 0) sample_start = cluster_start;
                clusters += 1;
                cluster_bytes_sum += cluster_bytes;
                if (clusters == 128) {
                    const cycle = i - sample_start;
                    const dense = cluster_bytes_sum * 10 > cycle * 7;
                    clusters = 0;
                    cluster_bytes_sum = 0;
                    if (dense) {
                        i = utf8DelegateChunk(bytes, i) orelse return false;
                    }
                }
                continue :outer;
            }
        }
        i += 32;
    }
    while (i < n) {
        if (p[i] < 0x80) {
            i += 1;
            continue;
        }
        const width = utf8DecodeWidthAt(p, n, i);
        if (width == 0) return false;
        i += width;
    }
    return true;
}

/// Validates a bounded chunk starting at sequence boundary `i` with
/// the std validator and returns the offset just past it, or null
/// when the chunk is not well-formed. The chunk end is trimmed back
/// to a sequence boundary so a sequence straddling the end is left
/// for the caller; an invalid sequence at the trim point is also
/// left for the caller, which rejects it on the next decode.
fn utf8DelegateChunk(bytes: []const u8, i: usize) ?usize {
    const p = bytes.ptr;
    const n = bytes.len;
    var end = @min(n, i + 262144);
    if (end < n and (p[end] & 0xc0) == 0x80) {
        var j = end;
        var back: usize = 0;
        while (back < 4 and j > i and (p[j] & 0xc0) == 0x80) {
            j -= 1;
            back += 1;
        }
        if (j > i and p[j] >= 0xc2) {
            const w = utf8DecodeWidthAt(p, n, j);
            if (w == 0 or j + w > end) end = j;
        }
    }
    if (!std.unicode.utf8ValidateSlice(bytes[i..end])) return null;
    return end;
}

/// Width of the multibyte sequence starting at `i` (caller ensures
/// `p[i] >= 0x80` and `i < n`), or 0 when it is not well-formed.
/// Mirrors the rejection rules of `utf8ScalarAt` exactly.
inline fn utf8DecodeWidthAt(p: [*]const u8, n: usize, i: usize) usize {
    const b0 = p[i];
    const width: usize = if (b0 >= 0xc2 and b0 <= 0xdf) 2 else if (b0 >= 0xe0 and b0 <= 0xef) 3 else if (b0 >= 0xf0 and b0 <= 0xf4) 4 else return 0;
    if (i + width > n) return 0;
    const b1 = p[i + 1];
    if (b1 < 0x80 or b1 > 0xbf) return 0;
    if (width == 2) return 2;
    const b2 = p[i + 2];
    if (b2 < 0x80 or b2 > 0xbf) return 0;
    if (width == 3) {
        if (b0 == 0xe0 and b1 < 0xa0) return 0;
        if (b0 == 0xed and b1 >= 0xa0) return 0;
        return 3;
    }
    const b3 = p[i + 3];
    if (b3 < 0x80 or b3 > 0xbf) return 0;
    if (b0 == 0xf0 and b1 < 0x90) return 0;
    if (b0 == 0xf4 and b1 >= 0x90) return 0;
    return 4;
}

pub fn utf8ScalarAt(bytes: []const u8, index: usize) !struct { scalar: u32, width: usize } {
    if (index >= bytes.len) return error.FileNotFound;
    const b0 = bytes[index];
    if (b0 < 0x80) return .{ .scalar = b0, .width = 1 };

    const width: usize = if (b0 >= 0xc2 and b0 <= 0xdf) 2 else if (b0 >= 0xe0 and b0 <= 0xef) 3 else if (b0 >= 0xf0 and b0 <= 0xf4) 4 else return error.InvalidArgument;
    if (index + width > bytes.len) return error.InvalidArgument;

    const b1 = bytes[index + 1];
    if (b1 < 0x80 or b1 > 0xbf) return error.InvalidArgument;
    if (width == 2) return .{ .scalar = ((@as(u32, b0) & 0x1f) << 6) | (@as(u32, b1) & 0x3f), .width = 2 };

    const b2 = bytes[index + 2];
    if (b2 < 0x80 or b2 > 0xbf) return error.InvalidArgument;
    if (width == 3) {
        if (b0 == 0xe0 and b1 < 0xa0) return error.InvalidArgument;
        if (b0 == 0xed and b1 >= 0xa0) return error.InvalidArgument;
        return .{ .scalar = ((@as(u32, b0) & 0x0f) << 12) | ((@as(u32, b1) & 0x3f) << 6) | (@as(u32, b2) & 0x3f), .width = 3 };
    }

    const b3 = bytes[index + 3];
    if (b3 < 0x80 or b3 > 0xbf) return error.InvalidArgument;
    if (b0 == 0xf0 and b1 < 0x90) return error.InvalidArgument;
    if (b0 == 0xf4 and b1 >= 0x90) return error.InvalidArgument;
    return .{ .scalar = ((@as(u32, b0) & 0x07) << 18) | ((@as(u32, b1) & 0x3f) << 12) | ((@as(u32, b2) & 0x3f) << 6) | (@as(u32, b3) & 0x3f), .width = 4 };
}

pub fn utf8LossyInvalidWidth(bytes: []const u8, index: usize) usize {
    const b0 = bytes[index];
    const expected_width: usize = if (b0 >= 0xc2 and b0 <= 0xdf) 2 else if (b0 >= 0xe0 and b0 <= 0xef) 3 else if (b0 >= 0xf0 and b0 <= 0xf4) 4 else return 1;
    var width: usize = 1;
    while (width < expected_width and index + width < bytes.len) : (width += 1) {
        const byte = bytes[index + width];
        if (byte < 0x80 or byte > 0xbf) break;
    }
    return width;
}

pub fn utf8CharRangeAt(bytes: []const u8, char_index: u64) !struct { start: usize, len: usize, scalar: u32 } {
    var byte_index: usize = 0;
    var current: u64 = 0;
    while (byte_index < bytes.len) {
        const decoded = try utf8ScalarAt(bytes, byte_index);
        if (current == char_index) return .{ .start = byte_index, .len = decoded.width, .scalar = decoded.scalar };
        byte_index += decoded.width;
        current += 1;
    }
    return error.FileNotFound;
}
