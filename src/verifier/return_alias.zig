//! R9 (SA soundness): which pointer parameters a function may hand back.
//!
//! A call whose callee is declared `-> ptr` (move / by-value return) has
//! always produced a fresh Active owner at the call site. That is only
//! true when the callee returns memory it owns. A callee may instead
//! return one of its own non-owning pointer parameters unchanged (the
//! SLA `__sret` variants do exactly this with the caller's stack slot),
//! and then the caller held two "owners" of one address (double free,
//! `h = alloc; a = call @mk(h); !a; !h`) or an "owner" of a stack slot
//! (free of a stack address after a path merge, `E/wip/r8-phi/phi3.sa`).
//!
//! The summary is a may-alias over-approximation computed from the text
//! of each body: bit `i` of a function's mask is set when some `return`
//! may yield parameter `i` (a pointer parameter that the caller did not
//! move in), directly, through plain copies / pointer arithmetic / casts,
//! or through a call to a function that itself may return the argument
//! passed there. Over-approximating only turns an owner into a view at
//! the call site: never a new acceptance.
const std = @import("std");
const inst = @import("../common/instruction.zig");
const sig = @import("../common/signature.zig");

pub const Mask = u64;

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '$';
}

/// Strip a leading capability / sigil prefix from an operand token.
fn bareName(tok: []const u8) []const u8 {
    var t = std.mem.trim(u8, tok, " \t\r");
    while (t.len != 0 and (t[0] == '&' or t[0] == '^' or t[0] == '%' or t[0] == '*')) t = t[1..];
    var end: usize = 0;
    while (end < t.len and isIdentChar(t[end])) end += 1;
    return t[0..end];
}

/// Split `X = rhs` (after the leading whitespace). Null when the line is
/// not an assignment to a plain identifier.
fn splitAssign(raw: []const u8) ?struct { dst: []const u8, rhs: []const u8 } {
    const line = std.mem.trim(u8, raw, " \t\r");
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
    if (eq + 1 < line.len and line[eq + 1] == '=') return null;
    const dst = bareName(line[0..eq]);
    if (dst.len == 0 or dst.len != std.mem.trim(u8, line[0..eq], " \t%").len) return null;
    return .{ .dst = dst, .rhs = std.mem.trim(u8, line[eq + 1 ..], " \t") };
}

/// Every identifier-like token of `text`.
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
    fn add(self: *Env, name: []const u8) void {
        if (self.map.get(name)) |m| self.acc |= m;
    }
};

fn addIdent(env: *Env, name: []const u8) void {
    env.add(name);
}

fn bodyEnd(starts: []const usize, entry: usize, total: usize) usize {
    var end = total;
    for (starts) |s| {
        if (s > entry and s < end) end = s;
    }
    return end;
}

fn calleeAndArgs(rhs: []const u8) ?struct { callee: []const u8, args: []const u8 } {
    const t = std.mem.trim(u8, rhs, " \t");
    if (!std.mem.startsWith(u8, t, "call ")) return null;
    const at = std.mem.indexOfScalar(u8, t, '@') orelse return null;
    const open = std.mem.indexOfScalarPos(u8, t, at, '(') orelse return null;
    const close = std.mem.lastIndexOfScalar(u8, t, ')') orelse return null;
    if (close < open) return null;
    return .{ .callee = std.mem.trim(u8, t[at + 1 .. open], " \t"), .args = t[open + 1 .. close] };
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
            // R10: fallible `-> ptr!` returns are summarised too; the
            // call site carries the alias to the `?` unwrap.
            if (s.return_ty != .ptr) continue;
            const rc = s.return_cap orelse .move;
            if (rc == .borrow or rc == .raw) continue;
            if (s.kind == .external) continue;
            const entry: usize = s.entry_inst_idx;
            if (entry >= instructions.len) continue;
            const end = bodyEnd(function_starts, entry, instructions.len);
            var map = std.StringHashMap(Mask).init(arena);
            var any = false;
            for (s.params, 0..) |p, pi| {
                if (pi >= 64) break;
                if (p.ty != .ptr or p.cap == .move) continue;
                try map.put(p.name, @as(Mask, 1) << @intCast(pi));
                any = true;
            }
            if (!any) continue;
            var result: Mask = masks[si];
            // Two passes over the body reach loop-carried copies.
            var pass: usize = 0;
            while (pass < 2) : (pass += 1) {
                var idx = entry + 1;
                while (idx < end) : (idx += 1) {
                    const item = instructions[idx];
                    switch (item.kind) {
                        .return_ => {
                            const line = std.mem.trim(u8, item.raw_text, " \t\r");
                            if (!std.mem.startsWith(u8, line, "return")) continue;
                            const name = bareName(line["return".len..]);
                            if (map.get(name)) |m| result |= m;
                        },
                        .assign, .op, .ptr_add, .raw_cast, .assume_safe, .assume_borrow, .borrow, .move_, .try_ => {
                            const a = splitAssign(item.raw_text) orelse continue;
                            var env = Env{ .map = &map };
                            forEachIdent(a.rhs, &env, addIdent);
                            if (env.acc != 0) {
                                const prev = map.get(a.dst) orelse 0;
                                try map.put(a.dst, prev | env.acc);
                            }
                        },
                        .call => {
                            const a = splitAssign(item.raw_text) orelse continue;
                            const c = calleeAndArgs(a.rhs) orelse continue;
                            const ci = sig_index_by_name.get(c.callee) orelse continue;
                            const cm = masks[ci];
                            if (cm == 0) continue;
                            var acc: Mask = 0;
                            var it = std.mem.splitScalar(u8, c.args, ',');
                            var ai: usize = 0;
                            while (it.next()) |arg| : (ai += 1) {
                                if (ai >= 64) break;
                                if ((cm >> @intCast(ai)) & 1 == 0) continue;
                                if (map.get(bareName(arg))) |m| acc |= m;
                            }
                            if (acc != 0) {
                                const prev = map.get(a.dst) orelse 0;
                                try map.put(a.dst, prev | acc);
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
