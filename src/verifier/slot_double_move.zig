//! Same owned slot moved out twice (P0-A/B family at the SA text layer).
//!
//! A pointer read out of a container slot (`x = load P+K as ptr` or
//! `x = take P+K`) carries no allocation token of its own: a raw pointer
//! is a copy for the general move policy (collect_metadata.zig,
//! sourceDisposition). Frontends rely on that copy semantics to hand a
//! slot's pointee to an owning parameter exactly once, e.g. SLA deep drops
//! (`call @sa_mem_free(^h)`). Reading the same slot twice and handing both
//! copies to owning parameters transfers one allocation twice: a runtime
//! double free that the verifier used to accept in every mode.
//!
//! This check is deliberately one-sided. It only rejects when the two
//! reads provably observe the same slot value:
//!   * both reads and both moves sit in the same basic block (no label,
//!     branch, return or panic between the two reads or before the moves),
//!   * the container register is a fresh local `alloc` that has not escaped
//!     before the second read (only slot reads, slot writes and its own
//!     release mention it), or, failing that, no instruction that can write
//!     memory lies between the two reads,
//!   * nothing between the two reads mentions the container except another
//!     read of one of its slots (any store, block write, transfer, call
//!     argument, reassignment or derived pointer cancels the check).
//! When any of these cannot be established the program is left exactly as
//! before; this never issues a strict permit and never accepts anything.
const std = @import("std");
const inst = @import("../common/instruction.zig");
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const maskOf = @import("reg_state_change.zig").maskOf;

const max_scan = 512;

const Offset = union(enum) {
    num: u64,
    name: []const u8,

    fn of(op: inst.Operand) ?Offset {
        return switch (op) {
            .imm_u64 => |v| .{ .num = v },
            .imm_i64 => |v| if (v >= 0) .{ .num = @intCast(v) } else null,
            .imm_int => |v| if (v >= 0) .{ .num = @intCast(v) } else null,
            .offset => |v| .{ .num = v },
            .text => |t| blk: {
                const s = std.mem.trim(u8, t, " \t\r");
                if (s.len == 0) break :blk null;
                if (std.fmt.parseInt(u64, s, 0)) |v| break :blk .{ .num = v } else |_| {}
                for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) break :blk null;
                break :blk .{ .name = s };
            },
            else => null,
        };
    }

    fn eql(a: Offset, b: Offset) bool {
        return switch (a) {
            .num => |x| b == .num and b.num == x,
            .name => |x| b == .name and std.mem.eql(u8, b.name, x),
        };
    }
};

const SlotRead = struct {
    at: usize, // index of the load/take in vb.instructions
    container: u32, // global symbol id
    offset: Offset,
};

fn isBoundary(kind: inst.InstKind) bool {
    return switch (kind) {
        .label, .jmp, .br, .br_null, .try_, .early_return, .return_, .panic, .panic_msg, .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => true,
        else => false,
    };
}

fn isFunctionStart(kind: inst.InstKind) bool {
    return switch (kind) {
        .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => true,
        else => false,
    };
}

fn operandsMentionLabel(it: *const inst.Instruction, id: u32) bool {
    for (it.operands) |op| switch (op) {
        .label => |l| if (l == id) return true,
        .symbol => |l| if (l == id) return true,
        else => {},
    };
    return false;
}

/// `jmp L` immediately followed by `L:` where nothing else in the function
/// names L: the label has exactly one predecessor, so the pair is
/// straight-line code (cross-block P0-A). Any other reference to L (a
/// branch, try/early-return target, or a textual mention) keeps it a
/// boundary.
fn linearJoin(vb: *const VerifyBodyCtx, jmp_at: usize) bool {
    if (jmp_at + 1 >= vb.instructions.len) return false;
    const j = &vb.instructions[jmp_at];
    const l = &vb.instructions[jmp_at + 1];
    if (j.kind != .jmp or l.kind != .label) return false;
    if (j.operands[1] != .label or l.operands[1] != .label) return false;
    const id = l.operands[1].label;
    if (j.operands[1].label != id) return false;
    const name = vb.metadata.symbols.lookupName(id) orelse return false;
    var i = vb.current_function_start;
    while (i < vb.instructions.len) : (i += 1) {
        const it = &vb.instructions[i];
        if (i > vb.current_function_start and isFunctionStart(it.kind)) break;
        if (i == jmp_at or i == jmp_at + 1) continue;
        if (operandsMentionLabel(it, id) or mentionsName(it.raw_text, name)) return false;
    }
    return true;
}

/// Block boundary at instruction `i`, except a linear jmp/label pair.
fn boundaryAt(vb: *const VerifyBodyCtx, i: usize) bool {
    const kind = vb.instructions[i].kind;
    if (!isBoundary(kind)) return false;
    if (kind == .jmp) return !linearJoin(vb, i);
    if (kind == .label and i > vb.current_function_start) return !linearJoin(vb, i - 1);
    return true;
}

fn writesMemory(kind: inst.InstKind) bool {
    return switch (kind) {
        .store, .memcpy, .memset, .memmove, .atomic_store, .cmpxchg, .atomic_rmw, .call, .call_indirect, .transfer, .native, .va_arg, .va_start, .va_end, .assume_safe, .assume_borrow => true,
        else => false,
    };
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == '$';
}

/// Whole-token occurrence of `name` in `text`. Over-matching only cancels
/// the check (never adds a rejection).
fn mentionsName(text: []const u8, name: []const u8) bool {
    if (name.len == 0) return false;
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, text, from, name)) |at| {
        const before_ok = at == 0 or !isIdentChar(text[at - 1]);
        const end = at + name.len;
        const after_ok = end >= text.len or !isIdentChar(text[end]);
        if (before_ok and after_ok) return true;
        from = at + 1;
    }
    return false;
}

fn mentions(item: *const inst.Instruction, id: u32, name: ?[]const u8) bool {
    for (item.operands) |op| if (op == .reg and op.reg == id) return true;
    if (name) |n| if (mentionsName(item.raw_text, n)) return true;
    return false;
}

/// The instruction reads a slot of `container` without writing it.
fn readsSlotOf(item: *const inst.Instruction, container: u32) bool {
    return (item.kind == .load or item.kind == .take) and
        item.operands[1] == .reg and item.operands[1].reg == container and
        !(item.operands[0] == .reg and item.operands[0].reg == container);
}

fn definesDest(kind: inst.InstKind) bool {
    return switch (kind) {
        .alloc, .stack_alloc, .load, .take, .op, .assign, .ptr_add, .borrow, .move_, .raw_cast, .atomic_load, .cmpxchg, .atomic_rmw, .va_arg => true,
        else => false,
    };
}

fn callDest(raw: []const u8) ?[]const u8 {
    const t = std.mem.trim(u8, raw, " \t\r");
    const eq = std.mem.indexOfScalar(u8, t, '=') orelse return null;
    const lhs = std.mem.trim(u8, t[0..eq], " \t");
    if (lhs.len == 0) return null;
    for (lhs) |c| if (!isIdentChar(c)) return null;
    const rhs = std.mem.trimStart(u8, t[eq + 1 ..], " \t");
    if (!std.mem.startsWith(u8, rhs, "call")) return null;
    return lhs;
}

/// Find the slot read that defines `value` before `before`, inside the
/// current block. Anything else (another definition, a boundary, a
/// non-static offset) yields null.
fn slotSource(vb: *const VerifyBodyCtx, before: usize, value: u32, value_name: []const u8) ?SlotRead {
    return slotSourceDepth(vb, before, value, value_name, 0);
}

/// A plain register copy (`a = b`, `a = add b, 0`): the copied register.
fn copySource(vb: *const VerifyBodyCtx, it: *const inst.Instruction) ?u32 {
    if (it.kind == .assign) {
        return switch (it.operands[1]) {
            .reg => |r| r,
            .text => |t| vb.metadata.symbols.findId(std.mem.trim(u8, t, " \t")),
            else => null,
        };
    }
    if (it.kind != .op) return null;
    if (it.operands[1] != .op_code or it.operands[1].op_code != .add) return null;
    var source: ?u32 = null;
    var zero = false;
    for (it.operands[2..4]) |op| switch (op) {
        .reg => |r| {
            if (source != null) return null;
            source = r;
        },
        .imm_i64 => |v| zero = zero or v == 0,
        .imm_u64 => |v| zero = zero or v == 0,
        .imm_int => |v| zero = zero or v == 0,
        .text => |t| {
            const x = std.mem.trim(u8, t, " \t");
            if (std.mem.eql(u8, x, "0")) {
                zero = true;
            } else {
                if (source != null) return null;
                source = vb.metadata.symbols.findId(x) orelse return null;
            }
        },
        else => return null,
    };
    return if (zero) source else null;
}

fn slotSourceDepth(vb: *const VerifyBodyCtx, before: usize, value: u32, value_name: []const u8, depth: usize) ?SlotRead {
    if (depth > 8) return null;
    const start = vb.current_function_start;
    var i = before;
    var steps: usize = 0;
    while (i > start and steps < max_scan) : (steps += 1) {
        i -= 1;
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return null;
        if ((it.kind == .call or it.kind == .call_indirect)) {
            if (callDest(it.raw_text)) |d| if (std.mem.eql(u8, d, value_name)) return null;
            continue;
        }
        if (!definesDest(it.kind)) continue;
        if (it.operands[0] != .reg or it.operands[0].reg != value) continue;
        if (it.kind == .take or (it.kind == .load and it.operands[3] == .ty and isPtrTy(it.operands[3].ty))) {
            if (it.operands[1] != .reg) return null;
            const off = Offset.of(it.operands[2]) orelse return null;
            return .{ .at = i, .container = it.operands[1].reg, .offset = off };
        }
        if (copySource(vb, it)) |src| {
            if (src == value) return null;
            const name = vb.metadata.symbols.lookupName(src) orelse return null;
            return slotSourceDepth(vb, i, src, name, depth + 1);
        }
        return null;
    }
    return null;
}

fn isPtrTy(tag: u32) bool {
    const sig = @import("../common/signature.zig");
    const t = sig.primTypeFromTag(tag) orelse return false;
    return t == .ptr;
}

/// The container is a fresh local allocation whose address has not been
/// shared before `until`: only slot reads, stores into it, block writes
/// into it and its release mention it.
fn unescapedLocal(vb: *const VerifyBodyCtx, container: u32, name: ?[]const u8, until: usize) bool {
    return unescapedLocalExcept(vb, container, name, until, null);
}

fn unescapedLocalExcept(vb: *const VerifyBodyCtx, container: u32, name: ?[]const u8, until: usize, except: ?usize) bool {
    const start = vb.current_function_start;
    var defined = false;
    var i = start;
    while (i < until) : (i += 1) {
        const it = &vb.instructions[i];
        if (!mentions(it, container, name)) continue;
        if (except) |e| if (i == e) {
            if (!defined) return false;
            continue;
        };
        if (it.kind == .alloc and it.operands[0] == .reg and it.operands[0].reg == container) {
            if (defined) return false; // reassigned: a second object
            defined = true;
            continue;
        }
        if (!defined) return false;
        if (readsSlotOf(it, container)) continue;
        if (it.kind == .store and it.operands[0] == .reg and it.operands[0].reg == container) {
            // Storing the container's own address into memory escapes it.
            const v = it.operands[2];
            if (v == .reg and v.reg == container) return false;
            if (v == .text and name != null and mentionsName(v.text, name.?)) return false;
            continue;
        }
        if (it.kind == .transfer and it.operands[0] == .reg and it.operands[0].reg == container) continue;
        return false;
    }
    return defined;
}

/// Both reads observe the same slot value.
fn sameSlotValue(vb: *const VerifyBodyCtx, first: SlotRead, second: SlotRead) bool {
    if (!first.offset.eql(second.offset)) return false;
    if (first.container != second.container) return copiedSlotValue(vb, first, second) or copiedSlotValue(vb, second, first);
    const lo = @min(first.at, second.at);
    const hi = @max(first.at, second.at);
    if (lo == hi) return true; // two copies of one slot read
    const name = vb.metadata.symbols.lookupName(first.container);
    const local = unescapedLocal(vb, first.container, name, hi);
    var i = lo + 1;
    while (i < hi) : (i += 1) {
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return false;
        if (mentions(it, first.container, name) and !readsSlotOf(it, first.container)) return false;
        if (!local and writesMemory(it.kind)) return false;
    }
    return true;
}

fn byteCount(op: inst.Operand) ?u64 {
    return switch (op) {
        .imm_u64 => |v| v,
        .imm_i64 => |v| if (v > 0) @intCast(v) else null,
        .imm_int => |v| if (v > 0) @intCast(v) else null,
        .text => |t| std.fmt.parseInt(u64, std.mem.trim(u8, t, " \t\r"), 0) catch null,
        else => null,
    };
}

fn isCopyBetween(it: *const inst.Instruction, dst: u32, src: u32) bool {
    return it.kind == .memcpy and it.operands[0] == .reg and it.operands[0].reg == dst and
        it.operands[1] == .reg and it.operands[1].reg == src;
}

/// A shallow byte copy (`memcpy dst, src, n`) duplicates every pointer
/// slot it covers (P0-C at the SA layer). `source` reads src+K, `copy`
/// reads dst+K after the copy; both observe the same pointer when neither
/// container is written between the observation points and the copy.
fn copiedSlotValue(vb: *const VerifyBodyCtx, source: SlotRead, copy: SlotRead) bool {
    const k = switch (source.offset) {
        .num => |v| v,
        .name => return false,
    };
    const src = source.container;
    const dst = copy.container;
    const src_name = vb.metadata.symbols.lookupName(src);
    const dst_name = vb.metadata.symbols.lookupName(dst);
    // The nearest copy before the copied read, inside the block.
    var m = copy.at;
    var found = false;
    var steps: usize = 0;
    while (m > vb.current_function_start and steps < max_scan) : (steps += 1) {
        m -= 1;
        const it = &vb.instructions[m];
        if (boundaryAt(vb, m)) return false;
        if (isCopyBetween(it, dst, src)) {
            const n = byteCount(it.operands[2]) orelse return false;
            if (k + 8 > n) return false;
            found = true;
            break;
        }
        if (mentions(it, dst, dst_name) and !readsSlotOf(it, dst)) return false;
    }
    if (!found) return false;
    const hi = @max(source.at, copy.at);
    const local = unescapedCopyPair(vb, src, src_name, dst, dst_name, m, hi);
    // src unchanged between its read and the copy.
    const lo_s = @min(source.at, m);
    const hi_s = @max(source.at, m);
    var i = lo_s + 1;
    while (i < hi_s) : (i += 1) {
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return false;
        if (mentions(it, src, src_name) and !readsSlotOf(it, src)) return false;
        if (!local and writesMemory(it.kind)) return false;
    }
    // dst unchanged between the copy and its read.
    i = m + 1;
    while (i < copy.at) : (i += 1) {
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return false;
        if (mentions(it, dst, dst_name) and !readsSlotOf(it, dst)) return false;
        if (!local and writesMemory(it.kind)) return false;
    }
    return true;
}

/// Both containers are fresh, unescaped locals up to `until`; the copy at
/// `copy_at` is the only instruction allowed to mention both.
fn unescapedCopyPair(vb: *const VerifyBodyCtx, src: u32, src_name: ?[]const u8, dst: u32, dst_name: ?[]const u8, copy_at: usize, until: usize) bool {
    return unescapedLocalExcept(vb, src, src_name, until, copy_at) and unescapedLocalExcept(vb, dst, dst_name, until, copy_at);
}

/// Owning (`^name`) argument names of a call, split at top-level commas.
fn MoveArgs(comptime cap: usize) type {
    return struct {
        names: [cap][]const u8 = undefined,
        len: usize = 0,
    };
}

fn moveArgs(raw: []const u8) MoveArgs(16) {
    var out = MoveArgs(16){};
    const open = std.mem.indexOfScalar(u8, raw, '(') orelse return out;
    var depth: usize = 0;
    var in_str = false;
    var start = open + 1;
    var i = open + 1;
    while (i < raw.len) : (i += 1) {
        const c = raw[i];
        if (in_str) {
            if (c == '\\') i += 1 else if (c == '"') in_str = false;
            continue;
        }
        switch (c) {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                if (depth == 0) {
                    push(&out, raw[start..i]);
                    return out;
                }
                depth -= 1;
            },
            ',' => if (depth == 0) {
                push(&out, raw[start..i]);
                start = i + 1;
            },
            else => {},
        }
    }
    return out;
}

fn push(out: *MoveArgs(16), arg: []const u8) void {
    const t = std.mem.trim(u8, arg, " \t\r");
    if (t.len < 2 or t[0] != '^') return;
    const n = std.mem.trim(u8, t[1..], " \t");
    if (n.len == 0) return;
    for (n) |c| if (!isIdentChar(c)) return;
    if (out.len < out.names.len) {
        out.names[out.len] = n;
        out.len += 1;
    }
}

/// Owning sinks of an instruction: `^name` call arguments. A release
/// (`!name`) of a raw slot copy only ends that register (it is a copy for
/// the move policy and emits no free), so it is not a sink: SLA emits
/// `t = load s+K as ptr; u = t; call @sa_mem_free(^u); !t` for one drop.
fn sinkNames(vb: *const VerifyBodyCtx, it: *const inst.Instruction) MoveArgs(16) {
    _ = vb;
    if (it.kind != .call and it.kind != .call_indirect) return MoveArgs(16){};
    return moveArgs(it.raw_text);
}

/// A dereference (`load x+K` / `store x+K, v`) through a copy of a slot
/// whose value an earlier sink in the same straight-line block already
/// moved out or released: use after free through a second slot copy.
fn checkDeref(vb: *const VerifyBodyCtx, item: inst.Instruction, raw: *const inst.Instruction, at: usize) ?VerifyBodyResult {
    const base_op = if (raw.kind == .load) raw.operands[1] else raw.operands[0];
    if (base_op != .reg) return null;
    const id = base_op.reg;
    const name = vb.metadata.symbols.lookupName(id) orelse return null;
    const read = slotSource(vb, at, id, name) orelse return null;
    const symbols = &vb.metadata.symbols;
    var j = at;
    var steps: usize = 0;
    while (j > vb.current_function_start and steps < max_scan) : (steps += 1) {
        j -= 1;
        const it = &vb.instructions[j];
        if (boundaryAt(vb, j)) break;
        if (it.kind != .call and it.kind != .call_indirect) continue;
        const earlier = sinkNames(vb, it);
        for (earlier.names[0..earlier.len]) |other| {
            if (std.mem.eql(u8, other, name)) continue; // ordinary use after move: existing diagnostics
            const oid = symbols.findId(other) orelse continue;
            const prior = slotSource(vb, j, oid, other) orelse continue;
            if (sameSlotValue(vb, prior, read)) return reject(vb, item, name, other, read);
        }
    }
    return null;
}

/// Called before a call instruction at `at` is verified.
/// `transfer dst, v` where `v` was read from slot K of a container whose
/// bytes are a shallow copy (`memcpy`) of another container `src` that
/// still owns the pointer in its slot K (`store src+K, p` + `transfer
/// src, p`): one allocation would get two owners (P0-C shallow clone at
/// the SA layer, hark stage2). Same one-sided discipline as the sink
/// check: every step must sit in one block, both containers must be
/// fresh unescaped locals, and nothing may touch `src` between its fill
/// and the copy, or the copy between the copy and the read; anything
/// else leaves the program exactly as before.
fn checkTransfer(vb: *const VerifyBodyCtx, item: inst.Instruction, raw: *const inst.Instruction, at: usize) ?VerifyBodyResult {
    if (raw.operands[1] != .reg) return null;
    const symbols = &vb.metadata.symbols;
    const value = raw.operands[1].reg;
    const value_name = symbols.lookupName(value) orelse return null;
    const read = slotSource(vb, at, value, value_name) orelse return null;
    const k = switch (read.offset) {
        .num => |v| v,
        .name => return null,
    };
    const shallow = shallowCopyOf(vb, read.container, k, read.at) orelse return null;
    // Between the copy and the transfer neither container may change
    // (only slot reads of either are allowed).
    const source_name = symbols.lookupName(shallow.source);
    const copy_name = symbols.lookupName(read.container);
    var i = shallow.at + 1;
    while (i < at) : (i += 1) {
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return null;
        if (mentions(it, read.container, copy_name) and !readsSlotOf(it, read.container)) return null;
        if (mentions(it, shallow.source, source_name) and !readsSlotOf(it, shallow.source)) return null;
    }
    if (!unescapedCopyPair(vb, shallow.source, source_name, read.container, copy_name, shallow.at, at)) return null;
    if (!ownedSlotAtCopy(vb, shallow.source, k, shallow.at)) return null;
    return trapReport(
        .use_after_move,
        item,
        vb.current_function_text,
        vb.current_is_ffi_wrapper,
        value_name,
        maskOf(.active),
        maskOf(.consumed),
        "pointer read from a shallow byte copy of a container is still owned by the original container; transferring it gives one allocation two owners",
        "deep-copy the pointee into a fresh allocation before transferring it, or move it out of the original container first",
    );
}

/// `x = take copy+K` where `copy` is a shallow byte copy (`memcpy`) of a
/// container `src` that owned the pointer in slot K at the copy (P0-C
/// p0c_shallow_take, hark stage2). The pointer still belongs to `src`
/// (or to whoever took it out of `src` since); the take makes `x` a
/// second owner of the same allocation. `src` may be read or have slots
/// taken between the copy and this take (a take from `src` only moves the
/// first ownership elsewhere); `copy` must be untouched except for slot
/// reads, and both must be fresh unescaped locals. Anything else leaves
/// the program exactly as before.
fn checkShallowTake(vb: *const VerifyBodyCtx, item: inst.Instruction, raw: *const inst.Instruction, at: usize) ?VerifyBodyResult {
    if (raw.operands[0] != .reg or raw.operands[1] != .reg) return null;
    const copy = raw.operands[1].reg;
    if (raw.operands[0].reg == copy) return null;
    const off = Offset.of(raw.operands[2]) orelse return null;
    const k = switch (off) {
        .num => |v| v,
        .name => return null,
    };
    const shallow = shallowCopyOf(vb, copy, k, at) orelse return null;
    const symbols = &vb.metadata.symbols;
    const source_name = symbols.lookupName(shallow.source);
    const copy_name = symbols.lookupName(copy);
    var i = shallow.at + 1;
    while (i < at) : (i += 1) {
        const it = &vb.instructions[i];
        if (boundaryAt(vb, i)) return null;
        if (mentions(it, shallow.source, source_name) and !readsSlotOf(it, shallow.source)) return null;
    }
    if (!unescapedCopyPair(vb, shallow.source, source_name, copy, copy_name, shallow.at, at)) return null;
    if (!ownedSlotAtCopy(vb, shallow.source, k, shallow.at)) return null;
    const value_name = symbols.lookupName(raw.operands[0].reg) orelse return null;
    return trapReport(
        .use_after_move,
        item,
        vb.current_function_text,
        vb.current_is_ffi_wrapper,
        value_name,
        maskOf(.active),
        maskOf(.consumed),
        "pointer taken from a shallow byte copy of a container is still owned by the original container; the take gives one allocation two owners",
        "deep-copy the pointee into a fresh allocation, or take the pointer from the original container only",
    );
}

const ShallowCopy = struct { at: usize, source: u32 };

/// Nearest `memcpy copy, src, n` covering slot K before `read_at`, inside
/// the block, with `copy` untouched in between except for slot reads.
fn shallowCopyOf(vb: *const VerifyBodyCtx, copy: u32, k: u64, read_at: usize) ?ShallowCopy {
    const copy_name = vb.metadata.symbols.lookupName(copy);
    var m = read_at;
    var steps: usize = 0;
    while (m > vb.current_function_start and steps < max_scan) : (steps += 1) {
        m -= 1;
        const it = &vb.instructions[m];
        if (boundaryAt(vb, m)) return null;
        if (it.kind == .memcpy and it.operands[0] == .reg and it.operands[0].reg == copy and it.operands[1] == .reg) {
            const n = byteCount(it.operands[2]) orelse return null;
            if (k + 8 > n) return null;
            if (it.operands[1].reg == copy) return null;
            return .{ .at = m, .source = it.operands[1].reg };
        }
        if (mentions(it, copy, copy_name) and !readsSlotOf(it, copy)) return null;
    }
    return null;
}

/// `source` owns the pointer in slot K at the copy at `copy_at`: the
/// nearest write of slot K before the copy stores some p, and `transfer
/// source, p` follows it before the copy, with no other write of slot K
/// and nothing else (take, call, bulk write) touching `source`.
fn ownedSlotAtCopy(vb: *const VerifyBodyCtx, source: u32, k: u64, copy_at: usize) bool {
    const symbols = &vb.metadata.symbols;
    const source_name = symbols.lookupName(source);
    var j = copy_at;
    var stored: ?u32 = null;
    var transferred = false;
    var steps: usize = 0;
    while (j > vb.current_function_start and steps < max_scan) : (steps += 1) {
        j -= 1;
        const it = &vb.instructions[j];
        if (boundaryAt(vb, j)) return false;
        if (it.kind == .transfer and it.operands[0] == .reg and it.operands[0].reg == source and it.operands[1] == .reg) {
            if (stored == null and !transferred) {
                transferred = true;
                stored = it.operands[1].reg;
            }
            continue;
        }
        if (it.kind == .store and it.operands[0] == .reg and it.operands[0].reg == source) {
            const off = Offset.of(it.operands[1]) orelse return false;
            if (off != .num) return false;
            if (off.num != k) continue;
            if (!transferred) return false; // slot K rewritten after any transfer: not owned
            const v: ?u32 = switch (it.operands[2]) {
                .reg => |r| r,
                .text => |t| symbols.findId(std.mem.trim(u8, t, " \t\r")),
                else => null,
            };
            return v != null and stored != null and v.? == stored.?;
        }
        if (mentions(it, source, source_name)) {
            const plain_load = it.kind == .load and it.operands[1] == .reg and it.operands[1].reg == source and
                !(it.operands[0] == .reg and it.operands[0].reg == source);
            const other_store = it.kind == .store and it.operands[0] == .reg and it.operands[0].reg == source;
            if (!plain_load and !other_store) return false;
        }
    }
    return false;
}

pub fn check(vb: *const VerifyBodyCtx, item: inst.Instruction, at: usize) ?VerifyBodyResult {
    if (vb.current_is_ffi_wrapper) return null;
    const raw = &vb.instructions[at];
    if (item.kind == .load or item.kind == .store) return checkDeref(vb, item, raw, at);
    if (item.kind == .transfer) return checkTransfer(vb, item, raw, at);
    if (item.kind == .take) return checkShallowTake(vb, item, raw, at);
    if (item.kind != .call and item.kind != .call_indirect) return null;
    const current = sinkNames(vb, raw);
    if (current.len == 0) return null;
    const symbols = &vb.metadata.symbols;
    for (current.names[0..current.len], 0..) |name, k| {
        const id = symbols.findId(name) orelse continue;
        const read = slotSource(vb, at, id, name) orelse continue;
        // Earlier owning arguments of this same call.
        for (current.names[0..k]) |other| {
            if (std.mem.eql(u8, other, name)) continue; // ordinary double move: existing diagnostics
            const oid = symbols.findId(other) orelse continue;
            const prior = slotSource(vb, at, oid, other) orelse continue;
            if (sameSlotValue(vb, prior, read)) return reject(vb, item, name, other, read);
        }
        // Owning arguments of earlier calls in this block.
        var j = at;
        var steps: usize = 0;
        while (j > vb.current_function_start and steps < max_scan) : (steps += 1) {
            j -= 1;
            const it = &vb.instructions[j];
            if (boundaryAt(vb, j)) break;
            if (it.kind != .call and it.kind != .call_indirect) continue;
            const earlier = sinkNames(vb, it);
            for (earlier.names[0..earlier.len]) |other| {
                if (std.mem.eql(u8, other, name)) continue;
                const oid = symbols.findId(other) orelse continue;
                const prior = slotSource(vb, j, oid, other) orelse continue;
                if (sameSlotValue(vb, prior, read)) return reject(vb, item, name, other, read);
            }
        }
    }
    return null;
}

fn reject(vb: *const VerifyBodyCtx, item: inst.Instruction, name: []const u8, other: []const u8, read: SlotRead) VerifyBodyResult {
    _ = other;
    _ = read;
    return trapReport(
        .use_after_move,
        item,
        vb.current_function_text,
        vb.current_is_ffi_wrapper,
        name,
        maskOf(.active),
        maskOf(.consumed),
        "owned value read from this container slot was already moved out of the same slot",
        "read the slot once and move that value, or store a new value into the slot before moving again",
    );
}

test "slot double move: move-argument parser keeps top-level owning names" {
    const a = moveArgs("r = call @f(^q, &x, \"a,^b\", g(^z), ^r2)");
    try std.testing.expectEqual(@as(usize, 2), a.len);
    try std.testing.expectEqualStrings("q", a.names[0]);
    try std.testing.expectEqualStrings("r2", a.names[1]);
    try std.testing.expect(mentionsName("store c+0, p", "c"));
    try std.testing.expect(!mentionsName("store cc+0, p", "c"));
}

const SlotCase = struct { name: []const u8, source: []const u8, reject: bool };

const slot_sink =
    \\@sink(^x: ptr) -> u32:
    \\    !x
    \\    return 0
    \\
    \\
;
const slot_fill =
    \\    c = alloc 16
    \\    p = alloc 8
    \\    store c+0, p
    \\    transfer c, p
    \\
;

const slot_cases = [_]SlotCase{
    // Same slot read twice (raw load), both copies handed to owning params:
    // runtime "double free detected" before the fix (rc 134).
    .{ .name = "raw load twice then two sinks", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    r = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "take twice then two sinks", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    r = take c+0
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "interleaved read/sink twice", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    r = load c+0 as ptr
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "both copies in one call", .reject = true, .source = slot_sink ++
        \\@two(^x: ptr, ^y: ptr) -> u32:
        \\    !x
        \\    !y
        \\    return 0
        \\
        \\@main() -> i32:
        \\
    ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    r = load c+0 as ptr
        \\    a = call @two(^q, ^r)
        \\    !c
        \\    return 0
    },
    // P0-C at the SA layer: a shallow byte copy duplicates the slot pointer.
    .{ .name = "shallow memcpy then both slots sunk", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = take c+0
        \\    r = take d+0
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "slot read copied to another binding before both sinks", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    t = load c+0 as ptr
        \\    q = t
        \\    r = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "one slot read copied twice into two sinks", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    t = load c+0 as ptr
        \\    q = t
        \\    r = t
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    // P0-C (hark stage2): the copied slot's pointer is transferred into
    // the copy while the original still owns it (E/repro/p0c_shallow_clone).
    .{ .name = "shallow memcpy then copied slot transferred into the copy", .reject = true, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = load d+0 as ptr
        \\    transfer d, q
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "shallow memcpy then copied slot (via a register copy) transferred into a third container", .reject = true, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    e = alloc 16
        \\    q = load d+0 as ptr
        \\    r = q
        \\    store e+0, r
        \\    transfer e, r
        \\    !e
        \\    !d
        \\    !c
        \\    return 0
    },
    // P0-C p0c_shallow_take (hark stage2, E/repro/p0c_shallow_take.sa):
    // the same owned slot taken out of the original and out of its
    // shallow copy gives two owners of one allocation.
    .{ .name = "shallow memcpy then slot taken from the original and from the copy", .reject = true, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = take c+0
        \\    r = take d+0
        \\    !q
        \\    !r
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "shallow memcpy then owned slot taken from the copy while the original keeps it", .reject = true, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    r = take d+0
        \\    !r
        \\    !d
        \\    !c
        \\    return 0
    },
    // Controls: must keep verifying exactly as before.
    .{ .name = "shallow memcpy of an unowned slot then transfer", .reject = false, .source =
        \\@main() -> i32:
        \\    c = alloc 16
        \\    p = alloc 8
        \\    store c+0, p
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = load d+0 as ptr
        \\    transfer d, q
        \\    !d
        \\    !c
        \\    !p
        \\    return 0
    },
    .{ .name = "slot moved out of the original before the shallow copy, then transferred into the copy", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    x = take c+0 as ptr
        \\    !x
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = load d+0 as ptr
        \\    transfer d, q
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "shallow memcpy of an unowned slot then take from the copy", .reject = false, .source =
        \\@main() -> i32:
        \\    c = alloc 16
        \\    p = alloc 8
        \\    store c+0, p
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    r = take d+0
        \\    !r
        \\    !d
        \\    !c
        \\    !p
        \\    return 0
    },
    .{ .name = "slot moved out of the original before the shallow copy, then take from the copy", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    x = take c+0
        \\    !x
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    r = take d+0
        \\    !r
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "slot taken from the original only after a shallow copy", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    q = take c+0
        \\    !q
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "shallow memcpy, fresh pointer transferred into the copy", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    p2 = alloc 8
        \\    store d+0, p2
        \\    transfer d, p2
        \\    !d
        \\    !c
        \\    return 0
    },
    // Cross-block P0-A: `jmp L` / `L:` with L named nowhere else is
    // straight-line; runtime double free before the fix.
    .{ .name = "across linear jmp/label twice", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    jmp L_NEXT
        \\L_NEXT:
        \\    r = load c+0 as ptr
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    // `!` of a raw slot copy ends the register and emits no free
    // (runtime rc 0 observed); two of them are not a double free.
    .{ .name = "raw load twice then two releases", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    r = load c+0 as ptr
        \\    !q
        \\    !r
        \\    !c
        \\    return 0
    },
    .{ .name = "take twice then two releases", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    r = take c+0
        \\    !q
        \\    !r
        \\    !c
        \\    return 0
    },
    .{ .name = "release then sink of the same slot", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    !q
        \\    r = take c+0
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "read through second slot copy after sink", .reject = true, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    s = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    x = load s+0 as u64
        \\    !c
        \\    return 0
    },
    .{ .name = "read through slot copy before release", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    s = load c+0 as ptr
        \\    x = load s+0 as u64
        \\    !q
        \\    !c
        \\    return 0
    },
    // SLA map drop shape (corpus demos/basic/105_map_clear): one slot
    // read, a register copy moved to the free, then the original ended.
    .{ .name = "slot copy freed then original register ended", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    t = load c+0 as ptr
        \\    u = t
        \\    a = call @sink(^u)
        \\    !t
        \\    !c
        \\    return 0
    },
    .{ .name = "single take then release", .reject = false, .source = "@main() -> i32:\n" ++ slot_fill ++
        \\    q = take c+0
        \\    !q
        \\    !c
        \\    return 0
    },
    .{ .name = "single move across linear jmp/label", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    jmp L_NEXT
        \\L_NEXT:
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    !c
        \\    return 0
    },
    .{ .name = "refill across linear jmp/label", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    jmp L_NEXT
        \\L_NEXT:
        \\    p2 = alloc 8
        \\    store c+0, p2
        \\    transfer c, p2
        \\    r = load c+0 as ptr
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "single move of the slot", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    !c
        \\    return 0
    },
    .{ .name = "slot refilled between moves", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    q = load c+0 as ptr
        \\    a = call @sink(^q)
        \\    p2 = alloc 8
        \\    store c+0, p2
        \\    transfer c, p2
        \\    r = load c+0 as ptr
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
    .{ .name = "shallow memcpy, copy slot overwritten before sink", .reject = false, .source = slot_sink ++ "@main() -> i32:\n" ++ slot_fill ++
        \\    d = alloc 16
        \\    memcpy d, c, 16
        \\    p2 = alloc 8
        \\    store d+0, p2
        \\    transfer d, p2
        \\    q = take c+0
        \\    r = take d+0
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !d
        \\    !c
        \\    return 0
    },
    .{ .name = "two different fields", .reject = false, .source = slot_sink ++
        \\@main() -> i32:
        \\    c = alloc 16
        \\    p = alloc 8
        \\    p2 = alloc 8
        \\    store c+0, p
        \\    transfer c, p
        \\    store c+8, p2
        \\    transfer c, p2
        \\    q = load c+0 as ptr
        \\    r = load c+8 as ptr
        \\    a = call @sink(^q)
        \\    b = call @sink(^r)
        \\    !c
        \\    return 0
    },
};

test "slot double move: same container slot handed to two owning parameters is rejected" {
    const a = std.testing.allocator;
    const flattener = @import("../flattener.zig");
    var wrong: usize = 0;
    for (slot_cases) |case| {
        var flat = try flattener.flatten(a, case.source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            switch (result) {
                .ok => |ok| {
                    var owned = ok;
                    owned.deinit(a);
                    if (case.reject) {
                        std.debug.print("slot case accepted (jobs={d}): {s}\n", .{ jobs, case.name });
                        wrong += 1;
                    }
                },
                .trap => |report| {
                    if (!case.reject or report.trap != .use_after_move) {
                        std.debug.print("slot case trapped {s} (jobs={d}): {s}\n", .{ @tagName(report.trap), jobs, case.name });
                        wrong += 1;
                    }
                },
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 0), wrong);
}
