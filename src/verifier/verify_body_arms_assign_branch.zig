const std = @import("std");
const inst = @import("../common/instruction.zig");
const classifier = @import("../flattener/line_classifier.zig");
const LabelSnapshot = @import("reg_state_change.zig").LabelSnapshot;
const mergeFrameAddresses = @import("collect_metadata.zig").mergeFrameAddresses;
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const assignValue = @import("collect_metadata.zig").assignValue;
const captureLabelSnapshot = @import("const_trap.zig").captureLabelSnapshot;
const checkCallerBorrowJoin = @import("clear_borrow_ctx.zig").checkCallerBorrowJoin;
const constTrap = @import("const_trap.zig").constTrap;
const consumeAtContractBoundary = @import("clear_borrow_ctx.zig").consumeAtContractBoundary;
const consumeSourceValue = @import("collect_metadata.zig").consumeSourceValue;
const isConstData = @import("reg_state_change.zig").isConstData;
const isIdentLike = @import("reg_state_change.zig").isIdentLike;
const markBranchCondition = @import("clear_borrow_ctx.zig").markBranchCondition;
const maskOf = @import("reg_state_change.zig").maskOf;
const phiStateConflictReport = @import("snapshot_merge_state_in_scope.zig").phiStateConflictReport;
const readCheck = @import("collect_metadata.zig").readCheck;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const releaseSourceValue = @import("collect_metadata.zig").releaseSourceValue;
const resolveScopedRegId = @import("sax_trap_report.zig").resolveScopedRegId;
const setBorrowState = @import("collect_metadata.zig").setBorrowState;
const snapshotFirstMismatch = @import("const_trap.zig").snapshotFirstMismatch;
const snapshotFirstMismatchInScope = @import("const_trap.zig").snapshotFirstMismatchInScope;
const snapshotMergeCompatible = @import("const_trap.zig").snapshotMergeCompatible;
const snapshotMergeState = @import("const_trap.zig").snapshotMergeState;
const snapshotMergeStateInScope = @import("snapshot_merge_state_in_scope.zig").snapshotMergeStateInScope;
const snapshotStatesCompatible = @import("const_trap.zig").snapshotStatesCompatible;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;

pub fn armAssign(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    const dst_id = item.operands[0].reg;
    _ = vb.pass_views.remove(dst_id);
    _ = vb.dead_views.remove(dst_id);
    // R14: a copy of a laundered address holds the same root's address.
    const laundered_src = if (item.operands[1] == .reg) vb.laundered.get(item.operands[1].reg) else null;
    _ = vb.laundered.remove(dst_id);
    defer if (laundered_src) |l| if (l.root != dst_id) vb.laundered.put(dst_id, l) catch {};
    const derived = if (item.operands[1] == .reg) vb.derivedAddress(item.operands[1].reg) else 0;
    const source_is_ephemeral = switch (item.operands[1]) {
        .imm_i64, .imm_u64, .imm_int, .imm_float => true,
        // VERIFIER-BFULL (G4b): an untracked source (op result, raw
        // cast) is a scalar temporary: the copy inherits scalar status
        // instead of becoming a fresh owned register that would 1012
        // at function exit unless explicitly released.
        .reg => |src| (vb.flags[@intCast(src)] & regFlagEphemeralScalar) != 0 or
            (vb.state[@intCast(src)] & maskOf(.untracked)) != 0,
        else => false,
    };
    if (item.operands[1] == .reg and item.operands[1].reg != dst_id) {
        if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    }
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], dst_id, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    if (item.operands[1] == .reg) {
        const src_flags = vb.flags[@intCast(item.operands[1].reg)];
        if ((src_flags & regFlagRawPointer) != 0) {
            vb.flags[@intCast(dst_id)] |= regFlagRawPointer;
        }
    }
    if (source_is_ephemeral) {
        vb.flags[@intCast(dst_id)] = regFlagEphemeralScalar;
    }
    vb.flags[dst_id] |= derived;
    if (item.operands[1] == .reg and item.operands[1].reg != dst_id) {
        // R9: copying a view moves the view; it never mints an owner.
        // Before, `b = a` ended view `a` and left `b` plain Active, so a
        // later `!b` was a free (native: of a stack slot or of memory
        // another register still owns) and `b` joined an owner on
        // another path without a PhiStateConflict.
        const src = item.operands[1].reg;
        const src_state = vb.state[@intCast(src)];
        const src_origin = vb.origins[@intCast(src)];
        const origin_state: u16 = if (src_origin) |o| (if (o < vb.state.len) vb.state[@intCast(o)] else 0) else 0;
        // R13: a moved pass-through view stays a pass-through view.
        const src_pass = vb.pass_views.get(src);
        if (consumeSourceValue(vb, item, classified.parts[1], src, .assignment)) |tr| return tr;
        if ((src_state & maskOf(.borrow_view)) != 0 and !source_is_ephemeral) {
            const kept_flags = vb.flags[dst_id];
            if (src_origin) |o| if (o < vb.locks.len and o != dst_id) {
                const is_ffi = (src_state & maskOf(.ffi_borrow)) != 0;
                const is_mut = (src_state & maskOf(.locked_mut)) != 0 or (origin_state & maskOf(.locked_mut)) != 0;
                @import("collect_metadata.zig").setBorrowState(vb.state, vb.flags, vb.origins, vb.locks, dst_id, o, is_mut, is_ffi);
                if (src_pass == o and !is_ffi) {
                    _ = vb.pass_views.remove(src);
                    try vb.pass_views.put(dst_id, o);
                }
                vb.state[dst_id] |= src_state & ~maskOf(.consumed);
                vb.flags[dst_id] |= kept_flags;
                return null;
            };
            vb.state[dst_id] = src_state & ~maskOf(.consumed);
            vb.origins[dst_id] = null;
        }
    }
    return null;
}

pub fn armRelease(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    return releaseSourceValue(vb, item, classified.parts[0], item.operands[0].reg);
}

pub fn armRawCast(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (!vb.current_is_ffi_wrapper) return trapReport(.illegal_unsafe_context, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "raw pointer and assume_* instructions are only legal inside @ffi_wrapper", null);
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.untracked), &vb.interior)) |tr| return tr;
    return null;
}

pub fn armAssumeSafe(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (!vb.current_is_ffi_wrapper) return trapReport(.illegal_unsafe_context, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "raw pointer and assume_* instructions are only legal inside @ffi_wrapper", null);
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    // A safe pointer carries no more ownership than the raw
    // pointer it reinterprets: propagate the raw-pointer flag
    // from the input, like .assign does. A load of .ptr is
    // flagged regFlagRawPointer, so the db bench shape (f =
    // load vt+0 as ptr; s = assume_safe f) leaves s exempt
    // from the exit scan; assume_safe of an owned value stays
    // tracked (alloc never sets the flag), so the
    // move-while-aliased backstop is preserved.
    if ((vb.flags[@intCast(item.operands[1].reg)] & regFlagRawPointer) != 0) {
        vb.flags[@intCast(item.operands[0].reg)] |= regFlagRawPointer;
    }
    return null;
}

pub fn armAssumeBorrow(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (!vb.current_is_ffi_wrapper) return trapReport(.illegal_unsafe_context, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "raw pointer and assume_* instructions are only legal inside @ffi_wrapper", null);
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    const is_mut = item.operands[2] == .text and std.mem.eql(u8, item.operands[2].text, "mut");
    if (is_mut and isConstData(vb.flags, item.operands[1].reg)) {
        return constTrap(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], vb.state[@intCast(item.operands[1].reg)], "immutable registers cannot be exclusively borrowed");
    }
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active) | maskOf(.borrow_view), &vb.interior)) |tr| return tr;
    setBorrowState(vb.state, vb.flags, vb.origins, vb.locks, item.operands[0].reg, item.operands[1].reg, is_mut, true);
    return null;
}

pub fn armNative(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    _ = classified;
    for (item.native_reg_names) |name| {
        if (!isIdentLike(name)) continue;
        if (vb.current_scope) |scope| {
            if (resolveScopedRegId(&scope, &vb.metadata.symbols, name)) |id| {
                if (consumeAtContractBoundary(item, vb.current_function_text, vb.current_is_ffi_wrapper, name, id, vb.state, vb.flags, vb.origins, vb.locks, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, &vb.interior)) |tr| return tr;
            }
        }
    }
    return null;
}

/// A forward successor has not been visited yet. Keep the stricter
/// lifetime if any incoming live address belongs to this frame. Only
/// the address bit joins: ownership, cleanup and borrow origins do not.
fn checkTextJoin(vb: *const VerifyBodyCtx, item: inst.Instruction, entry: *LabelSnapshot, target: u32) ?VerifyBodyResult {
    if (@import("const_trap.zig").ownerJoinsUntracked(entry, vb.state, vb.flags)) |reg| {
        const name = if (vb.current_scope) |scope| scope.nameOf(&vb.metadata.symbols, reg) orelse vb.metadata.symbols.lookupName(reg) orelse "?" else vb.metadata.symbols.lookupName(reg) orelse "?";
        const snap = @import("const_trap.zig").snapshotMaskAt(entry, reg);
        return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, .{ .name = name, .expected = vb.state[reg], .actual = snap }, &vb.metadata.symbols);
    }
    if (checkCallerBorrowJoin(vb, item, entry)) |tr| return tr;
    if (vb.isOrdinaryTextBody() and !vb.defined_labels.contains(target)) {
        mergeFrameAddresses(entry.changes, vb.state, vb.flags);
    }
    return null;
}

pub fn armJmp(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    _ = classified;
    const target = item.operands[1].label;
    if (vb.defined_labels.contains(target)) {
        vb.has_unbounded_loop = true;
        vb.backedge_labels.put(target, {}) catch {};
    }
    if (vb.labels.getPtr(target)) |entry| {
        if (vb.defined_labels.contains(target)) {
            if (!snapshotStatesCompatible(entry, vb.state)) {
                const mismatch = if (vb.current_scope) |scope|
                    snapshotFirstMismatchInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                else
                    snapshotFirstMismatch(entry, vb.state, &vb.metadata.symbols);
                return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
            }
        } else {
            if (!snapshotMergeCompatible(entry, vb.state)) {
                const mismatch = if (vb.current_scope) |scope|
                    snapshotMergeStateInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                else
                    snapshotMergeState(entry, vb.state, &vb.metadata.symbols);
                return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
            }
        }
        if (checkTextJoin(vb, item, entry, target)) |tr| return tr;
    } else {
        var snapshot = captureLabelSnapshot(vb.allocator, vb.state, vb.origins, vb.locks, vb.flags, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, vb.interior_root, vb.interior_offset, vb.interior_offset_known, vb.alloc_size, vb.alloc_size_known) catch {
            return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
        };
        vb.labels.put(target, snapshot) catch {
            snapshot.deinit(vb.allocator);
            return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
        };
    }
    vb.terminated = true;
    return null;
}

pub fn armBr(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags)) |tr| return tr;
    markBranchCondition(vb.flags, item.operands[0].reg);
    for ([_]u32{ item.operands[1].label, item.operands[3].label }) |target| {
        if (vb.labels.getPtr(target)) |entry| {
            if (vb.defined_labels.contains(target)) {
                if (!snapshotStatesCompatible(entry, vb.state)) {
                    const mismatch = if (vb.current_scope) |scope|
                        snapshotFirstMismatchInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                    else
                        snapshotFirstMismatch(entry, vb.state, &vb.metadata.symbols);
                    return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
                }
            } else {
                if (!snapshotMergeCompatible(entry, vb.state)) {
                    const mismatch = if (vb.current_scope) |scope|
                        snapshotMergeStateInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                    else
                        snapshotMergeState(entry, vb.state, &vb.metadata.symbols);
                    return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
                }
            }
            if (checkTextJoin(vb, item, entry, target)) |tr| return tr;
        } else {
            var snapshot = captureLabelSnapshot(vb.allocator, vb.state, vb.origins, vb.locks, vb.flags, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, vb.interior_root, vb.interior_offset, vb.interior_offset_known, vb.alloc_size, vb.alloc_size_known) catch {
                return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
            };
            vb.labels.put(target, snapshot) catch {
                snapshot.deinit(vb.allocator);
                return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
            };
        }
        if (vb.defined_labels.contains(target)) {
            vb.has_unbounded_loop = true;
            vb.backedge_labels.put(target, {}) catch {};
        }
    }
    vb.terminated = true;
    return null;
}

pub fn armBrNull(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags)) |tr| return tr;
    markBranchCondition(vb.flags, item.operands[0].reg);
    for ([_]u32{ item.operands[1].label, item.operands[3].label }) |target| {
        if (vb.labels.getPtr(target)) |entry| {
            if (vb.defined_labels.contains(target)) {
                if (!snapshotStatesCompatible(entry, vb.state)) {
                    const mismatch = if (vb.current_scope) |scope|
                        snapshotFirstMismatchInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                    else
                        snapshotFirstMismatch(entry, vb.state, &vb.metadata.symbols);
                    return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
                }
            } else {
                if (!snapshotMergeCompatible(entry, vb.state)) {
                    const mismatch = if (vb.current_scope) |scope|
                        snapshotMergeStateInScope(entry, vb.state, &scope, &vb.metadata.symbols)
                    else
                        snapshotMergeState(entry, vb.state, &vb.metadata.symbols);
                    return phiStateConflictReport(item, vb.current_function_text, vb.current_is_ffi_wrapper, target, vb.last_seen_label, mismatch, &vb.metadata.symbols);
                }
            }
            if (checkTextJoin(vb, item, entry, target)) |tr| return tr;
        } else {
            var snapshot = captureLabelSnapshot(vb.allocator, vb.state, vb.origins, vb.locks, vb.flags, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, vb.interior_root, vb.interior_offset, vb.interior_offset_known, vb.alloc_size, vb.alloc_size_known) catch {
                return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
            };
            vb.labels.put(target, snapshot) catch {
                snapshot.deinit(vb.allocator);
                return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label state", null);
            };
        }
        if (vb.defined_labels.contains(target)) {
            vb.has_unbounded_loop = true;
            vb.backedge_labels.put(target, {}) catch {};
        }
    }
    vb.terminated = true;
    return null;
}
