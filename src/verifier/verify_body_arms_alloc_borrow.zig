const std = @import("std");
const inst = @import("../common/instruction.zig");
const sig = @import("../common/signature.zig");
const classifier = @import("../flattener/line_classifier.zig");
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const allocDefaultMask = @import("reg_state_change.zig").allocDefaultMask;
const assignValue = @import("collect_metadata.zig").assignValue;
const attachInteriorChild = @import("snapshot_merge_state_in_scope.zig").attachInteriorChild;
const checkAtomicOrdering = @import("const_trap.zig").checkAtomicOrdering;
const checkStaticOffsetInBounds = @import("snapshot_merge_state_in_scope.zig").checkStaticOffsetInBounds;
const constTrap = @import("const_trap.zig").constTrap;
const consumeSourceValue = @import("collect_metadata.zig").consumeSourceValue;
const hasActiveBorrowRefs = @import("const_trap.zig").hasActiveBorrowRefs;
const hasInteriorTree = @import("const_trap.zig").hasInteriorTree;
const hasOverlappingInteriorBorrow = @import("snapshot_merge_state_in_scope.zig").hasOverlappingInteriorBorrow;
const isConstData = @import("reg_state_change.zig").isConstData;
const isIdentLike = @import("reg_state_change.zig").isIdentLike;
const isImmutableConst = @import("reg_state_change.zig").isImmutableConst;
const maskOf = @import("reg_state_change.zig").maskOf;
const parseAllocSizeOperand = @import("snapshot_merge_state_in_scope.zig").parseAllocSizeOperand;
const readCheck = @import("collect_metadata.zig").readCheck;
const recordAllocSize = @import("snapshot_merge_state_in_scope.zig").recordAllocSize;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const regFlagStackAlloc = @import("reg_state_change.zig").regFlagStackAlloc;
const resolveScopedRegId = @import("sax_trap_report.zig").resolveScopedRegId;
const saxReport = @import("sax_trap_report.zig").saxReport;
const setBorrowState = @import("collect_metadata.zig").setBorrowState;
const setInteriorOffsetFromBase = @import("snapshot_merge_state_in_scope.zig").setInteriorOffsetFromBase;
const staticByteOffset = @import("snapshot_merge_state_in_scope.zig").staticByteOffset;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const writeCheck = @import("collect_metadata.zig").writeCheck;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;

pub fn armAlloc(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, allocDefaultMask(vb.default_immutable), &vb.interior)) |tr| return tr;
    vb.flags[@intCast(item.operands[0].reg)] = 0;
    recordAllocSize(&vb.interior, item.operands[0].reg, parseAllocSizeOperand(item.operands[1]));
    vb.gas_alloc_bytes += switch (item.operands[1]) {
        .imm_u64 => |v| v,
        .imm_i64 => |v| if (v > 0) @as(u64, @intCast(v)) else 0,
        .text => |t| std.fmt.parseInt(u64, t, 10) catch 0,
        else => 0,
    };
    return null;
}

pub fn armStackAlloc(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, allocDefaultMask(vb.default_immutable), &vb.interior)) |tr| return tr;
    vb.flags[@intCast(item.operands[0].reg)] = regFlagStackAlloc;
    recordAllocSize(&vb.interior, item.operands[0].reg, parseAllocSizeOperand(item.operands[1]));
    vb.gas_alloc_bytes += switch (item.operands[1]) {
        .imm_u64 => |v| v,
        .imm_i64 => |v| if (v > 0) @as(u64, @intCast(v)) else 0,
        .text => |t| std.fmt.parseInt(u64, t, 10) catch 0,
        else => 0,
    };
    return null;
}

pub fn armLoad(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (checkStaticOffsetInBounds(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], &vb.interior, vb.origins, vb.state, item.operands[1].reg, staticByteOffset(item.operands[2]))) |tr| return tr;
    const loaded_ty: sig.PrimType = if (item.operands[3] == .ty) blk: {
        break :blk sig.primTypeFromTag(item.operands[3].ty) orelse if (item.kind == .take) .ptr else .i64;
    } else if (item.kind == .take) .ptr else .i64;
    const source_idx: usize = @intCast(item.operands[1].reg);
    const source_mask = vb.state[source_idx];
    // R13: a (non-FFI) view of this frame's own stack slot, such as the
    // pass-through result of an sret call `o = call @f__sret(slot, ..)`,
    // reads exactly what a load from the slot itself reads: the stored
    // pointer value, not an address borrowed from another owner. It is
    // not an interior pointer (spsla decl_sse_http: `h = load o+8 as ptr;
    // call @sa_http_client_sse_free(h)` was an InteriorPtrEscape once the
    // sret result became a view of its slot).
    const view_of_own_slot = (source_mask & maskOf(.ffi_borrow)) == 0 and
        (source_mask & maskOf(.borrow_view)) != 0 and
        (vb.flags[source_idx] & regFlagStackAlloc) == 0 and
        @import("collect_metadata.zig").isStackAllocated(vb.flags, vb.origins, vb.state, item.operands[1].reg);
    const load_is_borrowed_ptr =
        loaded_ty == .ptr and !view_of_own_slot and
        ((source_mask & (maskOf(.borrow_view) | maskOf(.ffi_borrow))) != 0);
    const new_mask = maskOf(.active) | if (load_is_borrowed_ptr) maskOf(.interior_ptr) else 0;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, new_mask, &vb.interior)) |tr| return tr;
    // VERIFIER-BFULL (suggestion 3): a load's scalar status follows the
    // loaded type - a blob_handle load is owning, not an ephemeral
    // scalar (isScalarPrimType says blob_handle is owning).
    // VERIFIER-BFULL (scalar-move): a `take` of a scalar likewise yields
    // a freely droppable value; ptr/owning takes stay tracked exactly
    // as before (take of ptr keeps flags 0, take of a handle keeps
    // flags 0).
    vb.flags[@intCast(item.operands[0].reg)] = if (item.kind == .load and loaded_ty == .ptr)
        regFlagRawPointer
    else if (sig.isScalarPrimType(loaded_ty))
        regFlagEphemeralScalar
    else
        0;
    if (item.kind == .take and ((source_mask & (maskOf(.borrow_view) | maskOf(.ffi_borrow) | maskOf(.interior_ptr))) != 0 or hasInteriorTree(vb.state, vb.interior_first_child, item.operands[1].reg))) {
        attachInteriorChild(vb.state, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, item.operands[1].reg, item.operands[0].reg);
        setInteriorOffsetFromBase(&vb.interior, item.operands[1].reg, item.operands[0].reg, staticByteOffset(item.operands[2]));
    }
    return null;
}

/// The ledger and the typed read must use the very same scoped value.
pub fn storeValue(vb: *const VerifyBodyCtx, item: *const inst.Instruction) ?u32 {
    const value = item.operands[2];
    if (value != .text or !isIdentLike(value.text)) return null;
    const scope = if (vb.current_scope) |*s| s else return null;
    return resolveScopedRegId(scope, &vb.metadata.symbols, value.text);
}

pub fn armStore(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine, resolved: ?u32) !?VerifyBodyResult {
    if (vb.sax_context) |ctx| {
        const trimmed = std.mem.trim(u8, item.raw_text, " \t\r");
        if (std.mem.startsWith(u8, trimmed, "store state+") and !vb.current_is_ffi_wrapper) {
            return saxReport(ctx, .sax_state_write_from_outside, item, classified.parts[0], null, null, "state slot written from outside component", null);
        }
    }
    if (writeCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, vb.origins, vb.locks)) |tr| return tr;
    if (checkStaticOffsetInBounds(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], &vb.interior, vb.origins, vb.state, item.operands[0].reg, staticByteOffset(item.operands[1]))) |tr| return tr;
    const dst_idx: usize = @intCast(item.operands[0].reg);
    if ((vb.state[dst_idx] & maskOf(.borrow_view)) != 0) {
        const origin_id = vb.origins[dst_idx] orelse unreachable;
        const origin_idx: usize = @intCast(origin_id);
        if (origin_idx < vb.state.len and vb.state[origin_idx] == maskOf(.locked_read)) {
            vb.state[origin_idx] = maskOf(.locked_mut);
        }
    }
    if (resolved) |value_id| {
        if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, item.operands[2].text, value_id, vb.state, vb.flags)) |tr| return tr;
        if (vb.isOrdinaryTextBody()) {
            vb.checked_store = @import("text_effects.zig").CheckedStore.capture(&vb.local_owners, &item, value_id, vb.flags);
        }
    }
    return null;
}

/// Validate the localized operand shape before the existing address arms
/// use it. The flattener represents a register count and fill value as
/// .reg, just like the two addresses. Check all scalar reads before any
/// write-side loan upgrade. This is not a proof of the dynamic byte range.
fn checkTextBlockInputs(vb: *const VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) ?VerifyBodyResult {
    if (!vb.isOrdinaryTextBody()) return null;
    const addresses: usize = if (item.kind == .memset) 1 else 2;
    for (item.operands[0..addresses], 0..) |op, i| {
        if (op != .reg or op.reg >= vb.state.len) {
            return trapReport(.forbidden_syntax, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[i], null, null, "block operation requires a resolved address register", null);
        }
    }
    for (item.operands[addresses..3], addresses..) |op, i| {
        switch (op) {
            .reg => |id| {
                if (id >= vb.state.len) return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[i], null, null, "block input is not a local register", null);
                if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[i], id, vb.state, vb.flags)) |tr| return tr;
            },
            .imm_int, .imm_u64, .imm_i64 => {},
            else => return trapReport(.forbidden_syntax, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[i], null, null, "block input requires an integer or a register", null),
        }
    }
    return null;
}

/// Bulk byte copy `memcpy <dst>, <src>, <n>`: writes n bytes through dst
/// and reads n bytes through src. No ownership moves (both are pointers,
/// the byte count is a scalar). Verifier effect mirrors a store into dst
/// plus a read of src, including the locked_read -> locked_mut upgrade
/// that store performs on a borrow-view destination.
pub fn armMemcpy(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (checkTextBlockInputs(vb, item, classified)) |tr| return tr;
    if (writeCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, vb.origins, vb.locks)) |tr| return tr;
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    const dst_idx: usize = @intCast(item.operands[0].reg);
    if ((vb.state[dst_idx] & maskOf(.borrow_view)) != 0) {
        const origin_id = vb.origins[dst_idx] orelse unreachable;
        const origin_idx: usize = @intCast(origin_id);
        if (origin_idx < vb.state.len and vb.state[origin_idx] == maskOf(.locked_read)) {
            vb.state[origin_idx] = maskOf(.locked_mut);
        }
    }
    return null;
}

/// Bulk byte fill `memset <dst>, <val>, <n>`: writes n bytes through dst.
/// No ownership moves (dst is a pointer, val/n are scalars). Verifier effect
/// mirrors a store into dst, including the locked_read -> locked_mut upgrade
/// that store performs on a borrow-view destination; a register-held val is
/// read-checked like store's value operand.
pub fn armMemset(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (checkTextBlockInputs(vb, item, classified)) |tr| return tr;
    if (writeCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, vb.origins, vb.locks)) |tr| return tr;
    const dst_idx: usize = @intCast(item.operands[0].reg);
    if ((vb.state[dst_idx] & maskOf(.borrow_view)) != 0) {
        const origin_id = vb.origins[dst_idx] orelse unreachable;
        const origin_idx: usize = @intCast(origin_id);
        if (origin_idx < vb.state.len and vb.state[origin_idx] == maskOf(.locked_read)) {
            vb.state[origin_idx] = maskOf(.locked_mut);
        }
    }
    if (item.operands[1] == .text and isIdentLike(item.operands[1].text)) {
        if (vb.current_scope) |scope| {
            if (resolveScopedRegId(&scope, &vb.metadata.symbols, item.operands[1].text)) |value_id| {
                if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, item.operands[1].text, value_id, vb.state, vb.flags)) |tr| return tr;
            }
        }
    }
    return null;
}

/// Overlap-safe bulk byte copy `memmove <dst>, <src>, <n>`. Its verifier
/// effect is identical to memcpy: write n bytes through dst, read n bytes
/// through src, and upgrade a borrow-view destination from locked_read to
/// locked_mut. Overlap-safety is a codegen concern (read-all-before-write),
/// not a borrow-state one. No ownership moves.
pub fn armMemmove(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    return armMemcpy(vb, item, classified);
}

pub fn armAtomicLoad(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.untracked), &vb.interior)) |tr| return tr;
    // VERIFIER-BFULL (suggestion 3): the atomic result's scalar status
    // follows its value type (inst.atomic_value_ty, e.g. `as i32`),
    // like armLoad - a ptr result is a raw pointer, a scalar result is
    // ephemeral, anything else (e.g. blob_handle) stays owning.
    const atomic_ty: sig.PrimType = if (item.atomic_value_ty) |t| (sig.primTypeFromTag(t) orelse .i64) else .i64;
    vb.flags[@intCast(item.operands[0].reg)] = if (atomic_ty == .ptr)
        regFlagRawPointer
    else if (sig.isScalarPrimType(atomic_ty))
        regFlagEphemeralScalar
    else
        0;
    return null;
}

pub fn armAtomicStore(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[0].reg, vb.state, vb.flags)) |tr| return tr;
    if (item.operands[2] == .text and isIdentLike(item.operands[2].text)) {
        if (vb.current_scope) |scope| {
            if (resolveScopedRegId(&scope, &vb.metadata.symbols, item.operands[2].text)) |value_id| {
                if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, item.operands[2].text, value_id, vb.state, vb.flags)) |tr| return tr;
            }
        }
    }
    return null;
}

pub fn armCmpxchg(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (checkAtomicOrdering(item, vb.current_function_text, vb.current_is_ffi_wrapper, &vb.atomic_history)) |tr| return tr;
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[2].reg, vb.state, vb.flags)) |tr| return tr;
    if (item.operands[3] == .imm_u64) {
        _ = item.operands[3].imm_u64;
    }
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    vb.flags[@intCast(item.operands[0].reg)] = 0;
    vb.flags[@intCast(item.operands[1].reg)] = 0;
    return null;
}

pub fn armAtomicRmw(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (checkAtomicOrdering(item, vb.current_function_text, vb.current_is_ffi_wrapper, &vb.atomic_history)) |tr| return tr;
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (item.operands[3] == .text and isIdentLike(item.operands[3].text)) {
        if (vb.current_scope) |scope| {
            if (resolveScopedRegId(&scope, &vb.metadata.symbols, item.operands[3].text)) |value_id| {
                if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, item.operands[3].text, value_id, vb.state, vb.flags)) |tr| return tr;
            }
        }
    }
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    // VERIFIER-BFULL (suggestion 3): same type-driven flag as
    // armAtomicLoad - the RMW result is Active, so a non-scalar
    // value type must stay owning instead of being wrongly exempted.
    const rmw_ty: sig.PrimType = if (item.atomic_value_ty) |t| (sig.primTypeFromTag(t) orelse .i64) else .i64;
    vb.flags[@intCast(item.operands[0].reg)] = if (rmw_ty == .ptr)
        regFlagRawPointer
    else if (sig.isScalarPrimType(rmw_ty))
        regFlagEphemeralScalar
    else
        0;
    return null;
}

pub fn armOp(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    inline for ([_]usize{ 1, 2, 3 }) |op_idx| {
        if (op_idx >= item.operands.len) break;
        const part_idx = op_idx + 1;
        if (part_idx >= classified.part_count) break;
        switch (item.operands[op_idx]) {
            .reg => |id| if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[part_idx], id, vb.state, vb.flags)) |tr| return tr,
            .text => |text| if (isIdentLike(text)) {
                if (vb.current_scope) |scope| {
                    if (resolveScopedRegId(&scope, &vb.metadata.symbols, text)) |id| {
                        if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, text, id, vb.state, vb.flags)) |tr| return tr;
                    } else {
                        return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, text, null, null, "register is not declared in the current scope", null);
                    }
                } else {
                    return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, text, null, null, "register is not declared in the current scope", null);
                }
            },
            else => {},
        }
    }
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.untracked), &vb.interior)) |tr| return tr;
    vb.flags[@intCast(item.operands[0].reg)] = 0;
    try noteOpLaundered(vb, item);
    return null;
}

fn opOperandSlot(vb: *const VerifyBodyCtx, operand: inst.Operand) ?u32 {
    return switch (operand) {
        .reg => |id| id,
        .text => |text| if (isIdentLike(text)) blk: {
            const scope = if (vb.current_scope) |sc| sc else break :blk null;
            break :blk resolveScopedRegId(&scope, &vb.metadata.symbols, text);
        } else null,
        else => null,
    };
}

fn isZeroOperand(operand: inst.Operand) bool {
    return switch (operand) {
        .imm_i64, .imm_int => |v| v == 0,
        .imm_u64 => |v| v == 0,
        .text => |t| std.mem.eql(u8, std.mem.trim(u8, t, " \t"), "0"),
        else => false,
    };
}

/// R14: integer arithmetic on a tracked pointer leaves its address in an
/// untracked register (see collect_metadata.releaseThroughCall).
fn noteOpLaundered(vb: *VerifyBodyCtx, item: inst.Instruction) !void {
    const dst = item.operands[0].reg;
    const k = item.op_kind orelse {
        _ = vb.laundered.remove(dst);
        return;
    };
    const keeps = switch (k) {
        .bitcast => true,
        .add, .@"or", .xor => isZeroOperand(item.operands[2]) or isZeroOperand(item.operands[1]),
        .sub => isZeroOperand(item.operands[2]),
        else => false,
    };
    const srcs = [_]?u32{ opOperandSlot(vb, item.operands[1]), opOperandSlot(vb, item.operands[2]) };
    try @import("collect_metadata.zig").noteLaundered(vb, dst, &srcs, keeps);
}

pub fn armPtrAdd(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (item.operands[2] == .reg) {
        if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], item.operands[2].reg, vb.state, vb.flags)) |tr| return tr;
    } else if (item.operands[2] == .text and isIdentLike(item.operands[2].text)) {
        if (vb.current_scope) |scope| {
            if (resolveScopedRegId(&scope, &vb.metadata.symbols, item.operands[2].text)) |value_id| {
                if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, item.operands[2].text, value_id, vb.state, vb.flags)) |tr| return tr;
            }
        }
    }
    const src_idx: usize = @intCast(item.operands[1].reg);
    const derived = vb.derivedAddress(item.operands[1].reg);
    const has_field_identity = (vb.state[src_idx] & (maskOf(.active) | maskOf(.borrow_view) | maskOf(.locked_read) | maskOf(.locked_mut) | maskOf(.interior_ptr))) != 0;
    const has_borrow_lifetime = (vb.state[src_idx] & (maskOf(.borrow_view) | maskOf(.ffi_borrow) | maskOf(.interior_ptr))) != 0 or hasInteriorTree(vb.state, vb.interior_first_child, item.operands[1].reg);
    // Static OOB check before linking the child: forming an
    // out-of-bounds derived pointer is rejected even if it is
    // never dereferenced.
    if (checkStaticOffsetInBounds(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], &vb.interior, vb.origins, vb.state, item.operands[1].reg, staticByteOffset(item.operands[2]))) |tr| return tr;
    const dst_mask: u16 = if (has_borrow_lifetime) maskOf(.active) | maskOf(.interior_ptr) else maskOf(.active);
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, dst_mask, &vb.interior)) |tr| return tr;
    if (has_borrow_lifetime) {
        attachInteriorChild(vb.state, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, item.operands[1].reg, item.operands[0].reg);
    }
    if (has_field_identity) {
        setInteriorOffsetFromBase(&vb.interior, item.operands[1].reg, item.operands[0].reg, staticByteOffset(item.operands[2]));
    }
    vb.flags[@intCast(item.operands[0].reg)] = derived;
    return null;
}

pub fn armBorrow(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    const source_reg: u32 = blk: {
        if (item.operands[1] == .reg) break :blk item.operands[1].reg;
        if (item.operands[2] == .reg) break :blk item.operands[2].reg;
        return trapReport(.forbidden_syntax, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "invalid borrow syntax", null);
    };
    const mode_text: []const u8 = blk: {
        if (item.operands[1] == .text) break :blk item.operands[1].text;
        if (item.operands[2] == .text) break :blk item.operands[2].text;
        return trapReport(.forbidden_syntax, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "invalid borrow syntax", null);
    };
    const is_mut = std.mem.eql(u8, mode_text, "mut");
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], source_reg, vb.state, vb.flags)) |tr| return tr;
    if (is_mut) {
        const source_idx: usize = @intCast(source_reg);
        if (isConstData(vb.flags, source_reg)) {
            return constTrap(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], vb.state[source_idx], "immutable registers cannot be exclusively borrowed");
        }
        if ((vb.state[source_idx] & maskOf(.borrow_view)) != 0 or vb.locks[source_idx] != 0) {
            return trapReport(.read_write_conflict, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], maskOf(.active), vb.state[source_idx], "cannot borrow mut while shared borrows are active", null);
        }
        if (hasOverlappingInteriorBorrow(&vb.interior, vb.locks, source_reg)) {
            return trapReport(.read_write_conflict, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], maskOf(.active), vb.state[source_idx], "cannot borrow mut while overlapping field borrows are active", null);
        }
        if ((vb.state[source_idx] & maskOf(.locked_mut)) != 0) {
            return trapReport(.double_mutable_borrow, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[2], maskOf(.active), vb.state[source_idx], "cannot borrow mut more than once", null);
        }
    }
    const derived = vb.derivedAddress(source_reg);
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active) | maskOf(.borrow_view), &vb.interior)) |tr| return tr;
    setBorrowState(vb.state, vb.flags, vb.origins, vb.locks, item.operands[0].reg, source_reg, is_mut, false);
    vb.flags[item.operands[0].reg] |= derived;
    return null;
}

pub fn armMove(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    // R14: the block was released through a call; a standalone `^x`
    // giving up the binding (no native effect) is accepted once.
    const mid = item.operands[0].reg;
    if (mid < vb.state.len and vb.state[mid] == maskOf(.consumed) and vb.released_roots.remove(mid)) return null;
    if (consumeSourceValue(vb, item, classified.parts[0], item.operands[0].reg, .explicit)) |tr| return tr;
    return null;
}

pub fn armTransfer(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    // `transfer <container>, <value>`: ownership of `value` moves
    // into `container`. Verifier-visible annotation (runtime
    // no-op); the preceding `store` already did the data move.
    if (item.operands[0] != .reg or item.operands[1] != .reg) {
        return trapReport(.transfer_into_borrow, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "transfer requires register operands", null);
    }
    const ci: usize = @intCast(item.operands[0].reg);
    // Destination must be a live OWNED root. Transferring into a
    // borrow view / interior pointer would leak the value when the
    // borrow ends -- this is the check the old bare `^` marker
    // (emitForgetMovedValue) could never perform.
    const cmask = vb.state[ci];
    if ((cmask & (maskOf(.borrow_view) | maskOf(.ffi_borrow) | maskOf(.interior_ptr))) != 0 or
        hasInteriorTree(vb.state, vb.interior_first_child, item.operands[0].reg))
    {
        return trapReport(.transfer_into_borrow, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], maskOf(.active), cmask, "cannot transfer ownership into a borrowed container", null);
    }
    // Use the combined predicate: an @const hard constant (flag)
    // OR a Rust-style immutable binding (capability bit 0x0100).
    // A transfer writes ownership into the container, so an
    // immutable binding must reject it just as const data does.
    if (isImmutableConst(vb.state, vb.flags, item.operands[0].reg)) {
        return trapReport(.transfer_into_immutable, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], maskOf(.active), cmask, "cannot transfer ownership into an immutable container", null);
    }
    if ((cmask & maskOf(.active)) == 0) {
        return trapReport(.use_after_move, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], maskOf(.active), cmask, "cannot transfer into a consumed container", null);
    }
    if (hasActiveBorrowRefs(vb.locks, item.operands[0].reg)) {
        return trapReport(.borrow_conflict, item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], maskOf(.active), cmask, "container has active borrows", null);
    }
    // Value retires exactly like a `^` move-out -> Consumed, so
    // the function-exit leak check is satisfied without an
    // opaque emitter-side marker.
    if (consumeSourceValue(vb, item, classified.parts[1], item.operands[1].reg, .explicit)) |tr| return tr;
    // Separate from the local ledger's exact receiver, retain the
    // existing register annotation for downstream consumers.
    // Record the obligation on the container with a single
    // `owns_children` bit. This is deliberately a boolean, not a
    // count: deep-drop pairing is NOT implemented and is not
    // planned for the verifier. The deep-drop sequence lives in
    // sa_std macros whose register-level effects the Referee
    // cannot observe (see sala SAB whitepaper §4.1 / DESIGN §4.5),
    // so a child counter would be a value with no consumer. A
    // count would also have to be threaded through label
    // snapshots, join merges and parallel workers -- a wide,
    // regression-prone change for data nothing reads. The bit is
    // sufficient for v1 diagnostics ("this container received an
    // ownership transfer"); pairing belongs to the SLA/codegen
    // layer, which owns the DropPlan and can see the drops.
    vb.state[ci] |= maskOf(.owns_children);
    return null;
}
