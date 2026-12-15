const std = @import("std");
const builtin = @import("builtin");
const sio = @import("sio");
const call = @import("../referee/call.zig");
const cap = @import("../common/capability.zig");
const atomic = @import("../common/atomic.zig");
const gas = @import("../common/gas.zig");
const const_decl = @import("../common/const_decl.zig");
const inst = @import("../common/instruction.zig");
const pkg_manifest = @import("../pkg/manifest.zig");
const sig = @import("../common/signature.zig");
const trap = @import("../common/trap.zig");
const upstream = @import("../common/upstream_loc.zig");
const classifier = @import("../flattener/line_classifier.zig");
const symbol = @import("../flattener/symbol.zig");

const AnnotatedInstruction = @import("reg_state_change.zig").AnnotatedInstruction;
const CollectResult = @import("reg_state_change.zig").CollectResult;
const ConstVTable = @import("reg_state_change.zig").ConstVTable;
const FunctionRegScope = @import("reg_state_change.zig").FunctionRegScope;
const InteriorContext = @import("reg_state_change.zig").InteriorContext;
const LabelSnapshot = @import("reg_state_change.zig").LabelSnapshot;
const LabelStateChange = @import("reg_state_change.zig").LabelStateChange;
const RegStateChange = @import("reg_state_change.zig").RegStateChange;
const RegStateDelta = @import("reg_state_change.zig").RegStateDelta;
const SaxValidationContext = @import("reg_state_change.zig").SaxValidationContext;
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;
const captureLabelSnapshot = @import("const_trap.zig").captureLabelSnapshot;
const consumeInteriorChildren = @import("snapshot_merge_state_in_scope.zig").consumeInteriorChildren;
const consumeInteriorValue = @import("snapshot_merge_state_in_scope.zig").consumeInteriorValue;
const emptyRegStateDelta = @import("reg_state_change.zig").emptyRegStateDelta;
const hasActiveBorrowRefs = @import("const_trap.zig").hasActiveBorrowRefs;
const hasInteriorPtr = @import("const_trap.zig").hasInteriorPtr;
const hasInteriorTree = @import("const_trap.zig").hasInteriorTree;
const isConstData = @import("reg_state_change.zig").isConstData;
const isDecl = @import("const_trap.zig").isDecl;
const isImmutableConst = @import("reg_state_change.zig").isImmutableConst;
const isFrameBound = @import("collect_metadata.zig").isFrameBound;
const isStackAllocated = @import("collect_metadata.zig").isStackAllocated;
const maskOf = @import("reg_state_change.zig").maskOf;
const readCheck = @import("collect_metadata.zig").readCheck;
const regFlagBranchCondition = @import("reg_state_change.zig").regFlagBranchCondition;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagImmutable = @import("reg_state_change.zig").regFlagImmutable;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const restoreLabelSnapshot = @import("const_trap.zig").restoreLabelSnapshot;
const saxReport = @import("sax_trap_report.zig").saxReport;
const setBorrowState = @import("collect_metadata.zig").setBorrowState;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const verifyBody = @import("verify_body.zig").verifyBody;
const verifyWorker = @import("free_annotated_slice.zig").verifyWorker;

pub fn clearBorrowCtx(
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
    id: u32,
    interior: *InteriorContext,
) void {
    const idx: usize = @intCast(id);
    if ((state[idx] & maskOf(.borrow_view)) == 0) return;

    if (hasInteriorPtr(state[idx])) {
        consumeInteriorValue(interior.state, interior.interior_parent, interior.interior_first_child, interior.interior_next_sibling, id);
    } else {
        consumeInteriorChildren(interior.state, interior.interior_parent, interior.interior_first_child, interior.interior_next_sibling, id);
    }

    if ((flags[idx] & regFlagRawPointer) != 0) {
        state[idx] = 0;
        flags[idx] = 0;
        origins[idx] = null;
        return;
    }
    const origin = origins[idx] orelse {
        state[idx] = 0;
        flags[idx] = 0;
        return;
    };
    const origin_idx: usize = @intCast(origin);
    if (origin_idx >= locks.len) {
        state[idx] = 0;
        flags[idx] = 0;
        origins[idx] = null;
        return;
    }
    if (locks[origin_idx] > 0) {
        locks[origin_idx] -= 1;
        if (locks[origin_idx] == 0) {
            // Restore the origin only when this borrow actually locked it.
            // setBorrowState locks the source (Locked_Read/Locked_Mut) only
            // when it was plain Active; when the source is itself a borrow
            // view (borrow-of-borrow, e.g. STRING_BUF_AS_STR over the
            // borrow produced for `&local`), its state was left untouched,
            // and resetting it to plain Active here would strip its
            // BorrowView bit. The outer view's later release would then
            // take the non-borrow path, the ultimate source's lock count
            // would never decrement, and releasing the owner would raise a
            // false BorrowConflict (expected Active, actual Locked_Read).
            const origin_state = state[origin_idx];
            if ((origin_state & maskOf(.borrow_view)) == 0 and
                (origin_state & (maskOf(.locked_read) | maskOf(.locked_mut))) != 0)
            {
                state[origin_idx] = if (isImmutableConst(state, flags, origin)) maskOf(.active) | maskOf(.immutable) else maskOf(.active);
            }
        }
    }
    state[idx] = 0;
    flags[idx] = 0;
    origins[idx] = null;
}

pub fn clearBorrow(
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
    id: u32,
    interior: *InteriorContext,
) void {
    clearBorrowCtx(state, flags, origins, locks, id, interior);
}

pub fn consumeAtContractBoundaryCtx(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
    interior_parent: []?u32,
    interior_first_child: []?u32,
    interior_next_sibling: []?u32,
    interior: *InteriorContext,
) ?VerifyBodyResult {
    if (readCheck(item, function_text, is_ffi_wrapper, name, id, state, flags)) |tr| return tr;

    const idx: usize = @intCast(id);
    if (hasActiveBorrowRefs(locks, id)) {
        return trapReport(.borrow_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), state[idx], "borrow rules reject this access", null);
    }
    if (isFrameBound(flags, origins, state, id)) {
        return trapReport(.stack_escape, item, function_text, is_ffi_wrapper, name, maskOf(.active), state[idx], "stack allocation cannot cross a native escape boundary", null);
    }

    if ((state[idx] & maskOf(.borrow_view)) != 0) {
        clearBorrowCtx(state, flags, origins, locks, id, interior);
    } else if (hasInteriorTree(state, interior_first_child, id)) {
        consumeInteriorValue(state, interior_parent, interior_first_child, interior_next_sibling, id);
    } else {
        state[idx] = maskOf(.consumed);
    }
    return null;
}

pub fn consumeAtContractBoundary(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
    interior_parent: []?u32,
    interior_first_child: []?u32,
    interior_next_sibling: []?u32,
    interior: *InteriorContext,
) ?VerifyBodyResult {
    return consumeAtContractBoundaryCtx(item, function_text, is_ffi_wrapper, name, id, state, flags, origins, locks, interior_parent, interior_first_child, interior_next_sibling, interior);
}

pub fn markBranchCondition(flags: []u8, id: u32) void {
    flags[@intCast(id)] |= regFlagBranchCondition;
}

pub fn updateLabel(
    item: inst.Instruction,
    labels: *std.AutoHashMap(u32, LabelSnapshot),
    state: []u16,
    origins: []?u32,
    locks: []u16,
    flags: []u8,
    interior_parent: []?u32,
    interior_first_child: []?u32,
    interior_next_sibling: []?u32,
    interior_root: []?u32,
    interior_offset: []u64,
    interior_offset_known: []bool,
    alloc_size: []u64,
    alloc_size_known: []bool,
    allocator: std.mem.Allocator,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
) ?VerifyBodyResult {
    const label_id = item.operands[1].label;
    if (labels.getPtr(label_id)) |entry| {
        restoreLabelSnapshot(entry, state, origins, locks, flags, interior_parent, interior_first_child, interior_next_sibling, interior_root, interior_offset, interior_offset_known, alloc_size, alloc_size_known);
        return null;
    }
    var dup = captureLabelSnapshot(allocator, state, origins, locks, flags, interior_parent, interior_first_child, interior_next_sibling, interior_root, interior_offset, interior_offset_known, alloc_size, alloc_size_known) catch {
        return trapReport(.arena_oom, item, function_text, is_ffi_wrapper, null, null, null, "unable to record label state", null);
    };
    labels.put(label_id, dup) catch {
        dup.deinit(allocator);
        return trapReport(.arena_oom, item, function_text, is_ffi_wrapper, null, null, null, "unable to record label state", null);
    };
    return null;
}

pub fn freeSigs(allocator: std.mem.Allocator, sigs: *std.array_list.Managed(sig.FunctionSig)) void {
    for (sigs.items) |*item| item.deinit(allocator);
    sigs.deinit();
}

pub fn freeConstVtables(allocator: std.mem.Allocator, const_vtables: *std.array_list.Managed(ConstVTable)) void {
    for (const_vtables.items) |*item| item.deinit(allocator);
    const_vtables.deinit();
}

pub fn freeFunctionStarts(starts: *std.array_list.Managed(usize)) void {
    starts.deinit();
}

pub fn freeAnnotated(allocator: std.mem.Allocator, annotated: *std.array_list.Managed(AnnotatedInstruction)) void {
    for (annotated.items) |item| {
        var owned = item;
        owned.deinit(allocator);
    }
    annotated.deinit();
}

pub fn diffState(allocator: std.mem.Allocator, before: []const u16, after: []const u16) !RegStateDelta {
    if (before.len != after.len) return error.InvalidOperand;

    var change_count: usize = 0;
    for (before, after) |prev, next| {
        if (next != prev) change_count += 1;
    }
    if (change_count == 0) return emptyRegStateDelta();

    var changes = try allocator.alloc(RegStateChange, change_count);
    var out_idx: usize = 0;
    errdefer allocator.free(changes);
    for (before, after, 0..) |prev, next, idx| {
        if (next == prev) continue;
        changes[out_idx] = .{ .reg = @intCast(idx), .before = prev, .after = next };
        out_idx += 1;
    }
    return .{ .changes = changes };
}

pub fn applyStateDelta(state: []u16, delta: []const RegStateChange) void {
    for (delta) |change| {
        state[change.reg] = change.after;
    }
}

pub fn resetLabels(allocator: std.mem.Allocator, labels: *std.AutoHashMap(u32, LabelSnapshot)) void {
    var it = labels.iterator();
    while (it.next()) |entry| entry.value_ptr.deinit(allocator);
    labels.clearRetainingCapacity();
}

pub const VerifierBufferPool = struct {
    allocator: std.mem.Allocator,
    state: []u16 = &.{},
    flags: []u8 = &.{},
    origins: []?u32 = &.{},
    locks: []u16 = &.{},
    consumed_in_function: []bool = &.{},
    interior_parent: []?u32 = &.{},
    interior_first_child: []?u32 = &.{},
    interior_next_sibling: []?u32 = &.{},
    interior_root: []?u32 = &.{},
    interior_offset: []u64 = &.{},
    interior_offset_known: []bool = &.{},
    alloc_size: []u64 = &.{},
    alloc_size_known: []bool = &.{},

    pub fn init(allocator: std.mem.Allocator) VerifierBufferPool {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *VerifierBufferPool) void {
        const allocator = self.allocator;
        if (self.state.len != 0) self.allocator.free(self.state);
        if (self.flags.len != 0) self.allocator.free(self.flags);
        if (self.origins.len != 0) self.allocator.free(self.origins);
        if (self.locks.len != 0) self.allocator.free(self.locks);
        if (self.consumed_in_function.len != 0) self.allocator.free(self.consumed_in_function);
        if (self.interior_parent.len != 0) self.allocator.free(self.interior_parent);
        if (self.interior_first_child.len != 0) self.allocator.free(self.interior_first_child);
        if (self.interior_next_sibling.len != 0) self.allocator.free(self.interior_next_sibling);
        if (self.interior_root.len != 0) self.allocator.free(self.interior_root);
        if (self.interior_offset.len != 0) self.allocator.free(self.interior_offset);
        if (self.interior_offset_known.len != 0) self.allocator.free(self.interior_offset_known);
        if (self.alloc_size.len != 0) self.allocator.free(self.alloc_size);
        if (self.alloc_size_known.len != 0) self.allocator.free(self.alloc_size_known);
        self.* = .{ .allocator = allocator };
    }

    pub fn ensureCapacity(self: *VerifierBufferPool, reg_count: usize) !void {
        if (self.state.len >= reg_count) return;

        var next = VerifierBufferPool.init(self.allocator);
        errdefer next.deinit();
        next.state = try self.allocator.alloc(u16, reg_count);
        next.flags = try self.allocator.alloc(u8, reg_count);
        next.origins = try self.allocator.alloc(?u32, reg_count);
        next.locks = try self.allocator.alloc(u16, reg_count);
        next.consumed_in_function = try self.allocator.alloc(bool, reg_count);
        next.interior_parent = try self.allocator.alloc(?u32, reg_count);
        next.interior_first_child = try self.allocator.alloc(?u32, reg_count);
        next.interior_next_sibling = try self.allocator.alloc(?u32, reg_count);
        next.interior_root = try self.allocator.alloc(?u32, reg_count);
        next.interior_offset = try self.allocator.alloc(u64, reg_count);
        next.interior_offset_known = try self.allocator.alloc(bool, reg_count);
        next.alloc_size = try self.allocator.alloc(u64, reg_count);
        next.alloc_size_known = try self.allocator.alloc(bool, reg_count);

        self.deinit();
        self.* = next;
    }
};

/// A slot being its own origin is a claim, not proof that the caller
/// still owns this view. A function-wide use or branch flag cannot
/// settle a live obligation on the current path. Other front ends and
/// nonordinary signatures retain their pre-existing exit policies.
const CallerBorrow = enum {
    unrelated,
    legacy,
    original,
    outstanding,

    fn classify(text: bool, signature: ?*const sig.FunctionSig, slot: usize, mask: u16, origin: ?u32, locks: u16, child: ?u32) CallerBorrow {
        if ((mask & maskOf(.borrow_view)) == 0 or origin == null or origin.? != slot) return .unrelated;
        if (!text) return .legacy;
        const decl = signature orelse return .outstanding;
        if (decl.kind != .normal or decl.is_ffi_wrapper) return .legacy;

        const seeded = maskOf(.active) | maskOf(.borrow_view) | maskOf(.locked_read);
        if (mask != seeded or locks != 1 or child != null) return .outstanding;
        // Text collection lays out the formals first, in declaration order.
        if (decl.params.len != decl.param_ids.len or slot >= decl.params.len or slot >= decl.reg_ids.len) return .outstanding;
        if (decl.param_ids[slot] != decl.reg_ids[slot] or decl.params[slot].cap != .borrow) return .outstanding;
        return .original;
    }
};

// A snapshot records more than the state mask: taking a read borrow
// of a caller's view updates the lock count without changing that mask.
// Compare only a known, live formal view against another such view.
// Locals, ended views, scalar formals and unknown origins retain the
// existing join rules. No incoming edge contributes proof to another.
fn formalViewProof(decl: *const sig.FunctionSig, view: LabelStateChange) ?bool {
    if (decl.kind != .normal or decl.is_ffi_wrapper) return null;
    if (decl.params.len != decl.param_ids.len) return null;
    const live = maskOf(.active) | maskOf(.borrow_view);
    const mask = view.state orelse return null;
    if ((mask & live) != live or ((view.flags orelse 0) & ~regFlagBranchCondition) != 0) return null;
    const origin = view.origins orelse return null;
    for ([_]u32{ view.reg, origin }) |slot| {
        if (slot >= decl.params.len or slot >= decl.reg_ids.len or decl.param_ids[slot] != decl.reg_ids[slot]) return null;
        const param = decl.params[slot];
        if (param.cap != .borrow or (param.nominal == null and sig.isScalarPrimType(param.ty))) return null;
    }
    return CallerBorrow.classify(true, decl, view.reg, mask, origin, view.locks orelse 0, view.interior_first_child) == .original;
}

pub fn originalReadView(vb: *const VerifyBodyCtx, at: u32) bool {
    if (!vb.isOrdinaryTextBody() or at >= vb.state.len or vb.flags[at] != 0 or
        vb.interior_parent[at] != null or vb.interior_root[at] != null or vb.interior_next_sibling[at] != null or
        vb.interior_offset_known[at] or vb.alloc_size_known[at]) return false;
    return formalViewProof(&vb.current_sig.?, liveBinding(vb, at)) == true;
}

fn formalViewConflict(decl: *const sig.FunctionSig, saved: LabelStateChange, incoming: LabelStateChange) bool {
    if (saved.reg != incoming.reg) return false;
    const first = formalViewProof(decl, saved) orelse return false;
    const other = formalViewProof(decl, incoming) orelse return false;
    return first != other;
}

// Compare the actual local binding both at a join and at an exit.
// Never infer identity from a name or the recorded allocation size.
pub fn liveBinding(vb: *const VerifyBodyCtx, id: u32) LabelStateChange {
    return .{
        .reg = id,
        .state = vb.state[id],
        .origins = vb.origins[id],
        .locks = vb.locks[id],
        .flags = vb.flags[id],
        .interior_parent = vb.interior_parent[id],
        .interior_first_child = vb.interior_first_child[id],
        .interior_root = vb.interior_root[id],
    };
}

/// Called only after the usual label-state compatibility check succeeds.
/// Do not mutate the saved snapshot or choose a proof by predecessor order.
pub fn checkCallerBorrowJoin(vb: *const VerifyBodyCtx, item: inst.Instruction, entry: *const LabelSnapshot) ?VerifyBodyResult {
    if (!vb.metadata.text_borrow_params or vb.current_is_ffi_wrapper) return null;
    const decl = if (vb.current_sig) |*d| d else return null;
    if (decl.kind != .normal or decl.params.len == 0) return null;
    for (entry.changes) |change| {
        const idx = change.reg;
        if (idx >= decl.params.len or idx >= vb.state.len or decl.params[idx].cap != .borrow) continue;
        if (formalViewConflict(decl, change, liveBinding(vb, idx))) return trapReport(.phi_state_conflict, item, vb.current_function_text, false, decl.params[idx].name, null, null, "incoming paths disagree on the original caller borrow", "keep the same caller view and end any extra borrows before joining");
    }
    return null;
}

pub const ExitKind = enum { ordinary, early, other_block_end };

fn plainValueExit(exit: ExitKind, decl: *const sig.FunctionSig) bool {
    if (exit == .other_block_end or (exit == .early and !decl.return_fallible)) return false;
    return (decl.return_cap orelse .by_value) == .by_value and decl.return_nominal == null and sig.isScalarPrimType(decl.return_ty);
}

/// Only an actual scalar binding on a complete local path qualifies.
/// Scanning the legacy register state is still mandatory; a missing
/// projection cannot certify either a release or an exit.
pub fn localValueExit(vb: *const VerifyBodyCtx, id: u32, kind: ExitKind) @import("ownership_ledger.zig").Ledger.Exit {
    if (!vb.isOrdinaryTextBody() or !vb.check_exit_leaks or vb.local_owners.incomplete) return .unverified;
    if (!plainValueExit(kind, &vb.current_sig.?) or id >= vb.state.len) return .unverified;
    if (vb.local_owners.current(id) != null or vb.origins[id] != null or vb.locks[id] != 0) return .unverified;
    if (vb.interior_parent[id] != null or vb.interior_root[id] != null or vb.interior_first_child[id] != null) return .unverified;
    const mask = if (kind == .early) maskOf(.fallible) else maskOf(.active);
    if (vb.flags[id] & ~regFlagBranchCondition != regFlagEphemeralScalar or vb.state[id] != mask) return .unverified;
    return vb.local_owners.exit();
}

// An allocation that is still owned here must be accounted for on
// this path (R4/R20). No exact identity means unknown, never consumed.
fn currentLocalOwner(exit: ExitKind, decl: *const sig.FunctionSig, state: *const @import("ownership_ledger.zig").Ledger, owner: LabelStateChange) bool {
    return plainValueExit(exit, decl) and @import("text_effects.zig").localOwner(state, decl, owner) != null;
}

// R4/R5/R18: a scalar return cannot carry either side of a current
// local loan. A function-wide consumption bit says nothing about when
// this view was bound. Require evidence from BOTH live slots; the
// declaration alone does not establish that this is the entry value.
fn currentOwnerLoan(exit: ExitKind, decl: *const sig.FunctionSig, view: LabelStateChange, owner: LabelStateChange) bool {
    if (!plainValueExit(exit, decl)) return false;
    if (decl.params.len != decl.param_ids.len or owner.reg >= decl.params.len or owner.reg >= decl.reg_ids.len) return false;
    if (view.reg < decl.params.len or view.reg >= decl.reg_ids.len or view.origins != owner.reg) return false;
    if (decl.param_ids[owner.reg] != decl.reg_ids[owner.reg] or decl.reg_ids[view.reg] == decl.reg_ids[owner.reg]) return false;
    const param = decl.params[owner.reg];
    if (param.cap != .move or param.ty != .ptr or param.nominal != null) return false;
    // Only a plain local view of a singly locked, direct owner.
    // Nested views, raw/stack values, and derived addresses keep their
    // separate existing rules; do not infer a proof across aliases.
    for ([_]LabelStateChange{ view, owner }) |binding| {
        if (binding.flags != 0 or binding.interior_parent != null or binding.interior_root != null or binding.interior_first_child != null) return false;
    }
    if (view.state != (maskOf(.active) | maskOf(.borrow_view)) or view.locks != 0) return false;
    if (owner.origins != null or owner.locks != 1) return false;
    return owner.state == maskOf(.locked_read) or owner.state == maskOf(.locked_mut);
}

/// A plain, unaliased owner (no view, FFI loan, interior link, raw or
/// stack flag) whose current path state is exactly Active. At an early
/// (`?`) exit such a register still carries its release duty.
fn earlyExitPlainOwnerLive(vb: *const VerifyBodyCtx, idx: usize, mask: u16, flags: u8) bool {
    if (mask != maskOf(.active) or flags != 0) return false;
    if (vb.origins[idx] != null or vb.locks[idx] != 0) return false;
    if (vb.interior_parent[idx] != null or vb.interior_root[idx] != null or vb.interior_first_child[idx] != null) return false;
    return true;
}

/// Use the same live register, declaration, lock count and child links
/// at both exits. Keep the existing path-specific exceptions explicit.
pub fn exitRegisterSettled(vb: *const VerifyBodyCtx, idx: usize, exit: ExitKind) bool {
    const mask = vb.state[idx];
    if (mask == 0 or mask == maskOf(.consumed) or mask == maskOf(.untracked)) return true;
    if (exit == .early and (mask & (maskOf(.active) | maskOf(.locked_read) | maskOf(.locked_mut))) == 0) return true;

    // Hard const data, ephemeral scalars and raw pointers carry no
    // ownership. An immutable binding is NOT necessarily hard const.
    const flags = vb.flags[idx];
    if ((flags & (regFlagImmutable | regFlagEphemeralScalar | regFlagRawPointer)) != 0) return true;
    if ((mask & maskOf(.borrow_view)) != 0) {
        const origin = vb.origins[idx];
        if (origin) |id| {
            if (isConstData(vb.flags, id)) return true;
            if (id < vb.flags.len and (vb.flags[id] & regFlagEphemeralScalar) != 0) return true;
        }
        // DEF-1012-BORROW-REBIND: a store can read a caller parameter
        // without consuming it. Only its original state qualifies; a
        // separate local borrow of an owner remains subject to the scan.
        const proof = CallerBorrow.classify(
            vb.metadata.text_borrow_params,
            if (vb.current_sig) |*decl| decl else null,
            idx,
            mask,
            origin,
            vb.locks[idx],
            vb.interior_first_child[idx],
        );
        switch (proof) {
            .outstanding => return false,
            .original => if (exit != .early or flags == 0) return true,
            .legacy => if (exit != .early) return true,
            .unrelated => {},
        }
    }
    if (exit != .early and (flags & regFlagBranchCondition) != 0) return true;
    if (isStackAllocated(vb.flags, vb.origins, vb.state, @intCast(idx))) return true;
    if (idx >= vb.consumed_in_function.len or !vb.consumed_in_function[idx]) return false;
    // ERR-PATH CLEANUP (hark stage2 item 4): consumed_in_function is a
    // whole-function pre-scan, so a `!owner` written AFTER a `?` marked
    // the owner settled at the `?` itself, and the failure edge returned
    // with the allocation still live (a real leak at runtime). A plain
    // owner that is still Active at this early exit has not been
    // released, moved or returned on this path; function history cannot
    // discharge it.
    if (exit == .early and earlyExitPlainOwnerLive(vb, idx, mask, flags)) return false;
    // Only narrow the legacy fallback. A settled or exempt register
    // above must never acquire an obligation from function history.
    if (!vb.isOrdinaryTextBody()) return true;
    if (currentLocalOwner(exit, &vb.current_sig.?, &vb.local_owners, liveBinding(vb, @intCast(idx)))) return false;
    if ((mask & maskOf(.borrow_view)) != 0) {
        if (vb.origins[idx]) |origin| {
            if (origin < vb.state.len and currentOwnerLoan(exit, &vb.current_sig.?, liveBinding(vb, @intCast(idx)), liveBinding(vb, origin))) return false;
        }
    }
    return true;
}

/// Scan one finished function's exit state for live owned registers.
///
/// HOST-VERIFIER-SCOPE: this used to run only once, at the end of
/// `verifyBody`, over the LAST function's state — so a leak in any
/// earlier function was silently dropped (the `chunk_index + 1 ==
/// chunks.len` gate in `verifyWorker` had the same effect on the
/// parallel path). It is now called at every function boundary (see
/// the `isDecl` arm) and at end of stream, so every function is
/// checked. Returns the trap result on the first live register, or
/// null when the function exits clean.
pub fn checkExitLeaks(vb: *const VerifyBodyCtx, location: inst.Instruction) ?VerifyBodyResult {
    // A trailing jump/loop boundary is not an actual scalar return.
    const exit: ExitKind = if (location.kind == .return_) .ordinary else .other_block_end;
    for (vb.state, 0..) |mask, idx| {
        if (exitRegisterSettled(vb, idx, exit)) continue;
        const scope = &vb.current_scope.?;
        const metadata = vb.metadata;
        const function_text = vb.current_function_text;
        const is_ffi_wrapper = vb.current_is_ffi_wrapper;
        const leak_name = scope.nameOf(&metadata.symbols, @intCast(idx)) orelse metadata.symbols.lookupName(scope.globalId(@intCast(idx)));
        if (vb.sax_context) |ctx| {
            if (is_ffi_wrapper and function_text != null and std.mem.containsAtLeast(u8, function_text.?, 1, "destroy")) {
                return saxReport(ctx, .sax_state_leak, location, leak_name, null, mask, "live state remains at component teardown", null);
            }
        }
        return trapReport(.memory_leak, location, function_text, is_ffi_wrapper, leak_name, null, mask, "live registers remain at function exit", null);
    }
    return null;
}

/// TRAP-PRECEDENCE: true when a trap report came from the
/// function-exit leak scan (checkExitLeaks). Within this file that
/// scan is the only producer of .memory_leak and .sax_state_leak
/// reports, so the trap kind alone classifies it.
pub fn isExitLeakReport(report: trap.TrapReport) bool {
    return report.trap == .memory_leak or report.trap == .sax_state_leak;
}

test "text exit: current owner loan needs two agreeing live bindings" {
    const expect = std.testing.expect;
    var params = [_]sig.ParamSpec{.{ .name = "parcel", .ty = .ptr, .cap = .move }};
    var decl: sig.FunctionSig = .{
        .id = 0,
        .name = "quote",
        .kind = .normal,
        .params = &params,
        .return_cap = null,
        .return_ty = .u64,
        .return_fallible = true,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{11},
        .reg_ids = &.{ 11, 14, 19 },
    };
    var local = LabelStateChange{ .reg = 2, .state = maskOf(.active), .flags = 0, .locks = 0 };
    const ledger = @import("ownership_ledger.zig");
    var session: ledger.Session = .{};
    var state = session.start(std.testing.allocator);
    defer state.deinit();
    try expect(!currentLocalOwner(.ordinary, &decl, &state, local));
    const root = (try state.apply(.{ .acquire = .{ .at = local.reg, .origin = .heap } })).?;
    try expect(currentLocalOwner(.ordinary, &decl, &state, local));
    try expect(!currentLocalOwner(.other_block_end, &decl, &state, local));
    local.state = maskOf(.active) | maskOf(.immutable);
    try expect(currentLocalOwner(.early, &decl, &state, local));
    local.state = maskOf(.active) | maskOf(.owns_children);
    try expect(!currentLocalOwner(.ordinary, &decl, &state, local));
    const child = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    _ = try state.apply(.{ .handoff = .{ .from = child, .recipient = .{ .container = root } } });
    try expect(currentLocalOwner(.ordinary, &decl, &state, local));
    try expect(currentLocalOwner(.early, &decl, &state, local));
    local.state = maskOf(.consumed);
    try expect(!currentLocalOwner(.ordinary, &decl, &state, local));

    const view = LabelStateChange{ .reg = 1, .state = maskOf(.active) | maskOf(.borrow_view), .flags = 0, .origins = 0, .locks = 0 };
    var owner = LabelStateChange{ .reg = 0, .state = maskOf(.locked_read), .flags = 0, .locks = 1 };
    for ([_]ExitKind{ .ordinary, .early }) |exit| {
        try expect(currentOwnerLoan(exit, &decl, view, owner));
        var other = view;
        other.origins = 2;
        try expect(!currentOwnerLoan(exit, &decl, other, owner));
        other = view;
        other.state = 0;
        try expect(!currentOwnerLoan(exit, &decl, other, owner));
        var released = owner;
        released.locks = 0;
        try expect(!currentOwnerLoan(exit, &decl, view, released));
        released = owner;
        released.state = maskOf(.active);
        try expect(!currentOwnerLoan(exit, &decl, view, released));
    }
    owner.state = maskOf(.locked_mut);
    try expect(currentOwnerLoan(.ordinary, &decl, view, owner));
    try expect(!currentOwnerLoan(.other_block_end, &decl, view, owner));
    for ([_]u8{ regFlagRawPointer, regFlagEphemeralScalar, regFlagImmutable, regFlagBranchCondition, @import("reg_state_change.zig").regFlagStackAlloc }) |flag| {
        owner.flags = flag;
        try expect(!currentOwnerLoan(.ordinary, &decl, view, owner));
    }
    owner.flags = 0;
    owner.interior_root = 2;
    try expect(!currentOwnerLoan(.ordinary, &decl, view, owner));
    owner.interior_root = null;
    decl.return_fallible = false;
    try expect(!currentOwnerLoan(.early, &decl, view, owner));
    params[0].cap = .borrow;
    try expect(!currentOwnerLoan(.ordinary, &decl, view, owner));
    params[0].cap = .move;
    decl.param_ids = &.{19};
    try expect(!currentOwnerLoan(.ordinary, &decl, view, owner));
    decl.param_ids = &.{11};
    decl.return_cap = .move;
    decl.return_ty = .ptr;
    try expect(!currentOwnerLoan(.ordinary, &decl, view, owner));
}

test "text try: only the declared caller borrow in its entry state qualifies" {
    const expect = std.testing.expect;
    const seeded = maskOf(.active) | maskOf(.locked_read) | maskOf(.borrow_view);
    var params = [_]sig.ParamSpec{.{ .name = "catalog", .ty = .i32, .nominal = "Catalog", .cap = .borrow }};
    var decl: sig.FunctionSig = .{
        .id = 0,
        .name = "quote",
        .kind = .normal,
        .params = &params,
        .return_cap = null,
        .return_ty = .i64,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{11},
        .reg_ids = &.{ 11, 12 },
    };
    const check = CallerBorrow.classify;
    try expect(check(true, &decl, 0, seeded, 0, 1, null) == .original);
    try expect(check(true, &decl, 0, maskOf(.active), 0, 1, null) == .unrelated);
    try expect(check(true, &decl, 0, seeded | maskOf(.owns_children), 0, 1, null) == .outstanding);
    try expect(check(true, &decl, 0, seeded, 1, 1, null) == .unrelated);
    try expect(check(true, &decl, 0, seeded, null, 1, null) == .unrelated);
    try expect(check(true, &decl, 0, seeded, 0, 2, null) == .outstanding);
    try expect(check(true, &decl, 0, seeded, 0, 1, 1) == .outstanding);
    try expect(check(true, &decl, 1, seeded, 1, 1, null) == .outstanding);
    try expect(check(true, null, 0, seeded, 0, 1, null) == .outstanding);
    decl.param_ids = &.{12};
    try expect(check(true, &decl, 0, seeded, 0, 1, null) == .outstanding);
    decl.param_ids = &.{11};
    params[0].cap = .move;
    try expect(check(true, &decl, 0, seeded, 0, 1, null) == .outstanding);
    params[0].cap = .by_value;
    try expect(check(true, &decl, 0, seeded, 0, 1, null) == .outstanding);
}

test "text try: both incoming known formal views must agree on original status" {
    const expect = std.testing.expect;
    const catalog = sig.ParamSpec{ .name = "catalog", .ty = .i32, .nominal = "Catalog", .cap = .borrow };
    var params = [_]sig.ParamSpec{ catalog, catalog };
    params[1].name = "second";
    var decl: sig.FunctionSig = .{
        .id = 0,
        .name = "quote",
        .kind = .normal,
        .params = &params,
        .return_cap = null,
        .return_ty = .i64,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{ 11, 12 },
        .reg_ids = &.{ 11, 12, 25 },
    };
    const original = LabelStateChange{
        .reg = 0,
        .state = maskOf(.active) | maskOf(.locked_read) | maskOf(.borrow_view),
        .origins = 0,
        .locks = 1,
    };
    var second = original;
    second.origins = 1;
    var nested = original;
    nested.locks = 2;
    var child = original;
    child.interior_first_child = 2;
    for ([_]LabelStateChange{ second, nested, child }) |other| {
        try expect(formalViewConflict(&decl, original, other));
        try expect(formalViewConflict(&decl, other, original));
        try expect(!formalViewConflict(&decl, other, other));
    }
    try expect(!formalViewConflict(&decl, original, original));
    var branch = original;
    branch.flags = regFlagBranchCondition;
    try expect(!formalViewConflict(&decl, branch, original));
    // This predicate does not decide the generic join.
    var local = original;
    local.origins = 2;
    try expect(formalViewProof(&decl, local) == null);
    local.origins = null;
    try expect(formalViewProof(&decl, local) == null);
    local.reg = 2;
    local.origins = 0;
    try expect(formalViewProof(&decl, local) == null);
    var ended = original;
    ended.state = maskOf(.consumed);
    try expect(formalViewProof(&decl, ended) == null);
    params[0].nominal = null;
    try expect(formalViewProof(&decl, original) == null);
    params[0] = catalog;
    decl.param_ids = &.{ 12, 11 };
    try expect(formalViewProof(&decl, original) == null);
}
