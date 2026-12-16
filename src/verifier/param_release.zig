//! R14 (SA soundness): which by-value pointer parameters a function may
//! release.
//!
//! A pointer parameter declared without a capability prefix (`p: ptr`)
//! is passed with a plain argument: the caller keeps its own binding and
//! may release it afterwards (`call @f(t)` then `!t`). The callee's own
//! `!p` is not a native free. But the callee could launder the address
//! (`a = add p, 0`, a copy, a cast) and move that into a releasing call
//! (`call @sa_mem_free(^a)`), or hand it to another such callee. Then the
//! caller's `!t` frees the same block a second time (`E/wip/r13/m2.sa`,
//! accepted by `sa check` since r7b, `free(): double free` at run time).
//!
//! Bit `i` of a function's mask is set when its body may release
//! parameter `i` that way: a `^` argument (or `transfer` value) that may
//! be the parameter through plain copies, pointer arithmetic or casts, or
//! a plain argument passed where the callee itself may release it. The
//! caller then treats its plain argument as moved into the call. This is
//! a may-release over-approximation: it only ever turns a later release
//! or read of the argument into a rejection, never a new acceptance.
const std = @import("std");
const inst = @import("../common/instruction.zig");
const sig = @import("../common/signature.zig");

pub const Mask = u64;

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '$';
}

fn bareName(tok: []const u8) []const u8 {
    var t = std.mem.trim(u8, tok, " \t\r");
    while (t.len != 0 and (t[0] == '&' or t[0] == '^' or t[0] == '%' or t[0] == '*')) t = t[1..];
    var end: usize = 0;
    while (end < t.len and isIdentChar(t[end])) end += 1;
    return t[0..end];
}

fn splitAssign(raw: []const u8) ?struct { dst: []const u8, rhs: []const u8 } {
    const line = std.mem.trim(u8, raw, " \t\r");
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
    if (eq + 1 < line.len and line[eq + 1] == '=') return null;
    const dst = bareName(line[0..eq]);
    if (dst.len == 0 or dst.len != std.mem.trim(u8, line[0..eq], " \t%").len) return null;
    return .{ .dst = dst, .rhs = std.mem.trim(u8, line[eq + 1 ..], " \t") };
}

fn forEachIdent(text: []const u8, ctx: anytype, comptime f: fn (@TypeOf(ctx), []const u8) void) void {
    var i: usize = 0;
    while (i < text.len) {
        if (isIdentChar(text[i]) and !(i > 0 and text[i - 1] == '@')) {
            var j = i;
            while (j < text.len and isIdentChar(text[j])) j += 1;
            f(ctx, text[i..j]);
            i = j;
        } else if (text[i] == '@') {
            i += 1;
            while (i < text.len and isIdentChar(text[i])) i += 1;
        } else i += 1;
    }
}

const Env = struct {
    map: *std.StringHashMap(Mask),
    acc: Mask = 0,
};

fn addIdent(env: *Env, name: []const u8) void {
    if (env.map.get(name)) |m| env.acc |= m;
}

fn bodyEnd(starts: []const usize, entry: usize, total: usize) usize {
    var end = total;
    for (starts) |s| {
        if (s > entry and s < end) end = s;
    }
    return end;
}

fn callParts(raw: []const u8) ?struct { callee: []const u8, args: []const u8 } {
    const t = std.mem.trim(u8, raw, " \t\r");
    const c = std.mem.indexOf(u8, t, "call ") orelse return null;
    const at = std.mem.indexOfScalarPos(u8, t, c, '@') orelse return null;
    const open = std.mem.indexOfScalarPos(u8, t, at, '(') orelse return null;
    const close = std.mem.lastIndexOfScalar(u8, t, ')') orelse return null;
    if (close < open) return null;
    return .{ .callee = std.mem.trim(u8, t[at + 1 .. open], " \t"), .args = t[open + 1 .. close] };
}

/// A by-value pointer parameter: plain at the call site, kept by the caller.
pub fn isPlainPointer(p: sig.ParamSpec) bool {
    return p.cap == .by_value and p.ty == .ptr;
}

/// Returns one mask per signature (same order as `sigs`). Caller frees.
pub fn compute(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    sigs: []const sig.FunctionSig,
    sig_index_by_name: *const std.StringHashMap(usize),
    function_starts: []const usize,
) ![]Mask {
    const masks = try allocator.alloc(Mask, sigs.len);
    @memset(masks, 0);
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var changed = true;
    var rounds: usize = 0;
    while (changed and rounds < 16) : (rounds += 1) {
        changed = false;
        for (sigs, 0..) |s, si| {
            if (s.kind == .external) continue;
            const entry: usize = s.entry_inst_idx;
            if (entry >= instructions.len) continue;
            const end = bodyEnd(function_starts, entry, instructions.len);
            var map = std.StringHashMap(Mask).init(arena);
            var any = false;
            for (s.params, 0..) |p, pi| {
                if (pi >= 64) break;
                if (!isPlainPointer(p)) continue;
                try map.put(p.name, @as(Mask, 1) << @intCast(pi));
                any = true;
            }
            if (!any) continue;
            var result: Mask = masks[si];
            var pass: usize = 0;
            while (pass < 2) : (pass += 1) {
                var idx = entry + 1;
                while (idx < end) : (idx += 1) {
                    const item = instructions[idx];
                    switch (item.kind) {
                        .assign, .op, .ptr_add, .raw_cast => {
                            const a = splitAssign(item.raw_text) orelse continue;
                            var env = Env{ .map = &map };
                            forEachIdent(a.rhs, &env, addIdent);
                            if (env.acc != 0) {
                                const prev = map.get(a.dst) orelse 0;
                                try map.put(a.dst, prev | env.acc);
                            }
                        },
                        .transfer => {
                            const line = std.mem.trim(u8, item.raw_text, " \t\r");
                            const comma = std.mem.indexOfScalar(u8, line, ',') orelse continue;
                            if (map.get(bareName(line[comma + 1 ..]))) |m| result |= m;
                        },
                        .call, .call_indirect => {
                            const c = callParts(item.raw_text) orelse continue;
                            const callee_mask: Mask = if (item.kind == .call)
                                (if (sig_index_by_name.get(c.callee)) |ci| masks[ci] else 0)
                            else
                                0;
                            var it = std.mem.splitScalar(u8, c.args, ',');
                            var ai: usize = 0;
                            while (it.next()) |arg| : (ai += 1) {
                                const t = std.mem.trim(u8, arg, " \t");
                                const m = map.get(bareName(t)) orelse continue;
                                if (t.len != 0 and t[0] == '^') {
                                    result |= m;
                                } else if (t.len != 0 and t[0] != '&' and t[0] != '*' and ai < 64 and
                                    (callee_mask >> @intCast(ai)) & 1 != 0)
                                {
                                    result |= m;
                                }
                            }
                        },
                        else => {},
                    }
                }
            }
            if (result != masks[si]) {
                masks[si] = result;
                changed = true;
            }
        }
    }
    return masks;
}
