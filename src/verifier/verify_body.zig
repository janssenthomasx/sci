const std = @import("std");
const FallibleAlias = @import("verify_body_ctx.zig").FallibleAlias;
const const_decl = @import("../common/const_decl.zig");
const inst = @import("../common/instruction.zig");
const pkg_manifest = @import("../pkg/manifest.zig");
const sig = @import("../common/signature.zig");
const classifier = @import("../flattener/line_classifier.zig");
const AnnotatedInstruction = @import("reg_state_change.zig").AnnotatedInstruction;
const CollectResult = @import("reg_state_change.zig").CollectResult;
const FunctionRegScope = @import("reg_state_change.zig").FunctionRegScope;
const InteriorContext = @import("reg_state_change.zig").InteriorContext;
const LabelSnapshot = @import("reg_state_change.zig").LabelSnapshot;
const SaxValidationContext = @import("reg_state_change.zig").SaxValidationContext;
const VerifierBufferPool = @import("clear_borrow_ctx.zig").VerifierBufferPool;
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const checkExitLeaks = @import("clear_borrow_ctx.zig").checkExitLeaks;
const computeFunctionConsumedRegs = @import("snapshot_merge_state_in_scope.zig").computeFunctionConsumedRegs;
const diffState = @import("clear_borrow_ctx.zig").diffState;
const freeAnnotated = @import("clear_borrow_ctx.zig").freeAnnotated;
const isDecl = @import("const_trap.zig").isDecl;
const legacyIsExecKind = @import("const_trap.zig").isExecKind;
const text_effects = @import("text_effects.zig");
const schedule = @import("text_schedule.zig");
const forward = @import("text_forward.zig");
const localizeInstructionRegs = @import("sax_trap_report.zig").localizeInstructionRegs;
const maskOf = @import("reg_state_change.zig").maskOf;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const resetLabels = @import("clear_borrow_ctx.zig").resetLabels;
const seedConstSymbols = @import("const_trap.zig").seedConstSymbols;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const trapReportFromText = @import("sax_trap_report.zig").trapReportFromText;
const updateLabel = @import("clear_borrow_ctx.zig").updateLabel;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;
const armAlloc = @import("verify_body_arms_alloc_borrow.zig").armAlloc;
const armStackAlloc = @import("verify_body_arms_alloc_borrow.zig").armStackAlloc;
const armLoad = @import("verify_body_arms_alloc_borrow.zig").armLoad;
const armStore = @import("verify_body_arms_alloc_borrow.zig").armStore;
const armMemcpy = @import("verify_body_arms_alloc_borrow.zig").armMemcpy;
const armMemset = @import("verify_body_arms_alloc_borrow.zig").armMemset;
const armMemmove = @import("verify_body_arms_alloc_borrow.zig").armMemmove;
const armAtomicLoad = @import("verify_body_arms_alloc_borrow.zig").armAtomicLoad;
const armAtomicStore = @import("verify_body_arms_alloc_borrow.zig").armAtomicStore;
const armCmpxchg = @import("verify_body_arms_alloc_borrow.zig").armCmpxchg;
const armAtomicRmw = @import("verify_body_arms_alloc_borrow.zig").armAtomicRmw;
const armOp = @import("verify_body_arms_alloc_borrow.zig").armOp;
const armPtrAdd = @import("verify_body_arms_alloc_borrow.zig").armPtrAdd;
const armBorrow = @import("verify_body_arms_alloc_borrow.zig").armBorrow;
const armMove = @import("verify_body_arms_alloc_borrow.zig").armMove;
const armTransfer = @import("verify_body_arms_alloc_borrow.zig").armTransfer;
const armAssign = @import("verify_body_arms_assign_branch.zig").armAssign;
const armRelease = @import("verify_body_arms_assign_branch.zig").armRelease;
const armRawCast = @import("verify_body_arms_assign_branch.zig").armRawCast;
const armAssumeSafe = @import("verify_body_arms_assign_branch.zig").armAssumeSafe;
const armAssumeBorrow = @import("verify_body_arms_assign_branch.zig").armAssumeBorrow;
const armNative = @import("verify_body_arms_assign_branch.zig").armNative;
const armJmp = @import("verify_body_arms_assign_branch.zig").armJmp;
const armBr = @import("verify_body_arms_assign_branch.zig").armBr;
const armBrNull = @import("verify_body_arms_assign_branch.zig").armBrNull;
const armCall = @import("verify_body_arms_call_return.zig").armCallWithReadArgument;
const armTry = @import("verify_body_arms_call_return.zig").armTryWithReadExits;
const armReturn = @import("verify_body_arms_call_return.zig").armReturn;
const armVaStart = @import("verify_body_arms_call_return.zig").armVaStart;
const armVaArg = @import("verify_body_arms_call_return.zig").armVaArg;
const armVaEnd = @import("verify_body_arms_call_return.zig").armVaEnd;

pub fn verifyBody(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    classified_lines: []const classifier.ClassifiedLine,
    const_decls: []const const_decl.ConstDecl,
    metadata: *const CollectResult,
    sig_index_start: usize,
    check_exit_leaks: bool,
    package_grants: []const pkg_manifest.RequireEntry,
    sax_context: ?SaxValidationContext,
    default_immutable: bool,
) !VerifyBodyResult {
    // const_decls no longer used here: const ids now ride metadata.const_ids
    // (OPTIMIZE-IMPL-1 step 2). Kept in the signature to avoid churning the
    // three verifyBody call sites and the parallel context.
    _ = const_decls;
    // OPTIMIZE-VERIFY-FIX: one reusable snapshot scratch instead of
    // allocator.dupe() per exec instruction (timer probe: dupe was ~94%
    // of snapshot_diff, ~5.9us per 40B alloc @100k serial). Grown on
    // demand; the delta diffState computes is unchanged, so the
    // annotated stream and all output bytes are identical.
    var session: @import("ownership_ledger.zig").Session = .{};
    var vb: VerifyBodyCtx = .{
        .local_owners = session.start(allocator),
        .snapshot_scratch = &.{},
        .sig_index = sig_index_start,
        .state = &.{},
        .flags = &.{},
        .origins = &.{},
        .locks = &.{},
        .consumed_in_function = &.{},
        .interior_parent = &.{},
        .interior_first_child = &.{},
        .interior_next_sibling = &.{},
        .interior_root = &.{},
        .interior_offset = &.{},
        .interior_offset_known = &.{},
        .alloc_size = &.{},
        .alloc_size_known = &.{},
        .buffers = VerifierBufferPool.init(allocator),
        .current_scope = null,
        .interior = InteriorContext{
            .state = &.{},
            .interior_parent = &.{},
            .interior_first_child = &.{},
            .interior_next_sibling = &.{},
            .interior_root = &.{},
            .interior_offset = &.{},
            .interior_offset_known = &.{},
            .alloc_size = &.{},
            .alloc_size_known = &.{},
        },
        .atomic_history = std.AutoHashMap(u64, u8).init(allocator),
        .fallible_alias = std.AutoHashMap(u32, FallibleAlias).init(allocator),
        .pass_views = std.AutoHashMap(u32, u32).init(allocator),
        .dead_views = std.AutoHashMap(u32, void).init(allocator),
        .laundered = std.AutoHashMap(u32, @import("verify_body_ctx.zig").Laundered).init(allocator),
        .released_roots = std.AutoHashMap(u32, void).init(allocator),
        .labels = std.AutoHashMap(u32, LabelSnapshot).init(allocator),
        .defined_labels = std.AutoHashMap(u32, void).init(allocator),
        .backedge_labels = std.AutoHashMap(u32, void).init(allocator),
        .annotated = std.array_list.Managed(AnnotatedInstruction).init(allocator),
        .current_function_text = null,
        .current_is_ffi_wrapper = false,
        .current_sig = null,
        .body_seen = false,
        .terminated = false,
        .fatal_terminated = false,
        .gas_alloc_bytes = 0,
        .gas_steps = 0,
        .has_unbounded_loop = false,
        .last_seen_label = null,
        .current_function_start = 0,
        // TRAP-PRECEDENCE: an exit leak is the LAST event of its function
        // in execution order (its return). A trap raised anywhere the
        // program reaches before that return must win over it, even when
        // the leaking function is declared (and therefore verified)
        // earlier in the stream. So a boundary exit leak is recorded
        // here and only reported once the whole stream has been verified
        // with no other trap.
        .deferred_exit_leak = null,
        .allocator = allocator,
        .instructions = instructions,
        .classified_lines = classified_lines,
        .metadata = metadata,
        .check_exit_leaks = check_exit_leaks,
        .package_grants = package_grants,
        .sax_context = sax_context,
        .default_immutable = default_immutable,
    };
    defer vb.allocator.free(vb.snapshot_scratch);
    defer vb.local_owners.deinit();
    std.debug.assert(vb.classified_lines.len == vb.instructions.len);
    defer vb.buffers.deinit();
    defer {
        if (vb.current_scope) |*scope| scope.deinit();
    }
    defer vb.atomic_history.deinit();
    defer vb.fallible_alias.deinit();
    defer vb.pass_views.deinit();
    defer vb.dead_views.deinit();
    defer vb.laundered.deinit();
    defer vb.released_roots.deinit();
    defer {
        var it = vb.labels.iterator();
        while (it.next()) |entry| entry.value_ptr.deinit(allocator);
        vb.labels.deinit();
    }
    defer vb.defined_labels.deinit();
    defer vb.backedge_labels.deinit();
    var completed = false;
    defer {
        if (!completed) {
            freeAnnotated(allocator, &vb.annotated);
        }
    }

    // MEM-EXT soundness (53b): the eviction of forward-only label snapshots
    // must not evict loop headers. `backedge_labels` cannot be discovered by
    // the main single-pass walk: a backedge branch sits *after* its target
    // label definition in the linear stream, so at definition time the set
    // was always empty and every loop header snapshot was released — the
    // backedge then created a fresh snapshot with no compatibility check.
    // Pre-scan the whole module once: a branch target whose label definition
    // occurs earlier in the stream is a backedge. Label ids are interned
    // module-wide, so the set stays valid across function boundaries (do not
    // clear it on a function boundary below).
    {
        var label_pos = std.AutoHashMap(u32, usize).init(allocator);
        defer label_pos.deinit();
        for (instructions, 0..) |item, idx| {
            if (item.kind == .label) {
                const target = item.operands[1].label;
                if (!label_pos.contains(target)) try label_pos.put(target, idx);
            }
        }
        for (instructions, 0..) |item, idx| {
            for (forward.destinations(&item)) |slot| {
                const target = slot orelse continue;
                if (label_pos.get(target)) |def_idx| {
                    if (def_idx < idx) try vb.backedge_labels.put(target, {});
                }
            }
        }
    }

    var joins: forward.Blocks = .{};
    defer joins.deinit(allocator);
    const call_depth: u16 = 0;
    var walk = schedule.Walk.start(metadata, instructions);
    var next_container_store: ?ContainerStore = null;
    for (vb.instructions, 0..) |*raw_item, inst_idx| {
        if (metadata.text_borrow_params and text_effects.site(raw_item.kind) == .declaration)
            walk.endBody(joins.closed(), activeExitScope(&vb, &joins));
        var event: schedule.Event = .boundary;
        if (try verifyBodyStep(&vb, &joins, raw_item.*, inst_idx, &event, &walk, &next_container_store)) |r| return r;
        if (metadata.text_borrow_params) walk.accept(raw_item, event);
    }
    if (metadata.text_borrow_params) walk.endBody(joins.closed(), activeExitScope(&vb, &joins));

    if (vb.body_seen and !vb.terminated) {
        // ROUTE-B (S4 trap 1014): a trailing `while true` with no `break`
        // lowers to an empty, provably unreachable exit-label block; the
        // checker accepts the source, so the verifier must accept the
        // same shape instead of trapping here. Any other shape still
        // traps; the function is then treated as terminated so the
        // exit-leak check below runs as it would for a return-ended
        // function.
        if (!trailingLoopExitUnreachable(&vb, instructions.len - 1)) {
            return trapReport(.fallthrough_forbidden, instructions[instructions.len - 1], vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "function body ended without a terminator", "end the last block with jmp, br, br_null, or return");
        }
        vb.terminated = true;
    }

    const current_is_bodyless_extern = vb.current_sig != null and vb.current_sig.?.kind == .external and !vb.body_seen;
    if (check_exit_leaks and !vb.fatal_terminated and !current_is_bodyless_extern) {
        rememberExitLeak(&vb, instructions[instructions.len - 1]);
    }

    // TRAP-PRECEDENCE: no other trap fired anywhere in the stream, so
    // the deferred exit leak (if any) is the verdict.
    if (vb.deferred_exit_leak) |report| {
        return .{ .trap = report };
    }

    if (vb.current_scope) |*scope| {
        scope.deinit();
        vb.current_scope = null;
    }

    const annotated_slice = vb.annotated.toOwnedSlice() catch {
        return .{ .trap = trapReportFromText(.arena_oom, 1, 1, instructions[instructions.len - 1].raw_text, "unable to finalize annotations", null) };
    };
    completed = true;

    return .{ .ok = .{
        .annotated = annotated_slice,
        .schedule = if (metadata.text_borrow_params) walk.finish() else null,
        .gas = .{
            .max_alloc_bytes = vb.gas_alloc_bytes,
            .max_instruction_steps = if (vb.has_unbounded_loop) .{ .unbounded = .{ .bounded_prefix = vb.gas_steps } } else .{ .bounded = vb.gas_steps },
            .call_depth = call_depth,
            .has_unbounded_loop = vb.has_unbounded_loop,
        },
        .has_unbounded_loop = vb.has_unbounded_loop,
    } };
}

// ROUTE-B (S4 trap 1014, Muse DM 42568): the SLA frontend lowers a
// trailing `while true` with no `break` to a loop whose exit label is the
// function's last block and is empty:
//
//   L_WHILE_HEAD: tmp = 1; br tmp -> BODY, COND_FALSE
//   ...
//   L_WHILE_COND_FALSE: !tmp; jmp L_WHILE_EXIT
//   L_WHILE_EXIT:            <- end of function, no terminator
//
// The checker accepts the source because the loop provably never exits
// normally; the verifier must accept the same shape instead of trapping
// FallthroughForbidden. Suppression is deliberately narrow: the trailing
// block must be empty (a lone label) AND provably unreachable, proven by
// a constant-aware reachability fixpoint over the function's blocks. A
// `br` on a register assigned a nonzero integer literal in its own block
// never takes its false edge; a `br` on literal zero never takes its
// true edge; anything unknown keeps both edges live. Any doubt — an
// unresolvable label, a non-empty trailing block, a non-literal
// condition — returns false and the trap stands. This runs only on the
// fallthrough-error path, never on the hot path.
const TrailingBlock = struct {
    label: ?u32,
    start: usize,
    end: usize,
};

const TrailingCond = enum { zero, nonzero };

fn trailingLoopExitUnreachable(vb: *VerifyBodyCtx, fn_end: usize) bool {
    const instructions = vb.instructions;
    if (vb.current_function_start >= instructions.len) return false;
    if (!isDecl(instructions[vb.current_function_start].kind)) return false;
    const start = vb.current_function_start + 1;
    if (fn_end < start or fn_end >= instructions.len) return false;
    // The trailing block must be a lone label: an empty block.
    if (instructions[fn_end].kind != .label) return false;
    const exit_label = instructions[fn_end].operands[1].label;

    // Split the function into blocks. A block starts at the function
    // entry and at every label.
    var blocks = std.array_list.Managed(TrailingBlock).init(vb.allocator);
    defer blocks.deinit();
    var cur: TrailingBlock = .{ .label = null, .start = start, .end = start };
    var i: usize = start;
    while (i <= fn_end) : (i += 1) {
        const item = instructions[i];
        if (item.kind == .label) {
            if (i != start) {
                cur.end = i - 1;
                blocks.append(cur) catch return false;
                cur = .{ .label = item.operands[1].label, .start = i, .end = i };
            } else {
                cur.label = item.operands[1].label;
            }
        }
        cur.end = i;
    }
    blocks.append(cur) catch return false;
    if (blocks.items.len < 2) return false;
    const last = blocks.items[blocks.items.len - 1];
    if (last.start != last.end) return false; // trailing block not empty
    if (last.label == null or last.label.? != exit_label) return false;

    // label -> block index.
    var by_label = std.AutoHashMap(u32, usize).init(vb.allocator);
    defer by_label.deinit();
    for (blocks.items, 0..) |b, idx| {
        if (b.label) |lab| {
            by_label.put(lab, idx) catch return false;
        }
    }

    // Constant-aware reachability fixpoint. `reachable[0]` is the entry
    // block; a round that marks no new block ends the fixpoint. The cap
    // (blocks + 1 rounds) is defensive: reachability over N blocks
    // converges within N rounds, and exceeding it returns false so the
    // trap stands.
    var reachable = vb.allocator.alloc(bool, blocks.items.len) catch return false;
    defer vb.allocator.free(reachable);
    @memset(reachable, false);
    reachable[0] = true;
    var rounds: usize = 0;
    while (true) {
        var changed = false;
        rounds += 1;
        if (rounds > blocks.items.len + 1) return false;
        for (blocks.items, 0..) |_, idx| {
            if (!reachable[idx]) continue;
            if (!markTrailingSuccessors(instructions, blocks.items, idx, &by_label, reachable, &changed)) return false;
        }
        if (!changed) break;
    }
    return !reachable[blocks.items.len - 1];
}

// The `br` condition's known value at the block's terminator, from
// integer-literal assignments in the same block only. Cross-block
// constants are not tracked: the `while true` pattern materializes its
// literal in the loop-head block, so same-block tracking is enough, and
// anything else stays unknown (both edges live).
fn trailingBrCond(instructions: []const inst.Instruction, b: TrailingBlock) ?TrailingCond {
    const term = instructions[b.end];
    if (term.kind != .br) return null;
    if (term.operands[0] != .reg) return null;
    const cond = term.operands[0].reg;
    var val: ?TrailingCond = null;
    var i: usize = b.start;
    while (i < b.end) : (i += 1) {
        const item = instructions[i];
        if (item.kind == .label) continue;
        // Any write to the condition register other than a literal
        // assignment clears the known value; clearing is always safe
        // (it only keeps an edge live).
        if (item.operands[0] == .reg and item.operands[0].reg == cond) {
            if (item.kind == .assign) {
                val = switch (item.operands[1]) {
                    .imm_i64 => |v| if (v == 0) TrailingCond.zero else TrailingCond.nonzero,
                    .imm_int => |v| if (v == 0) TrailingCond.zero else TrailingCond.nonzero,
                    .imm_u64 => |v| if (v == 0) TrailingCond.zero else TrailingCond.nonzero,
                    else => null,
                };
            } else {
                val = null;
            }
        }
    }
    return val;
}

fn markTrailingReachable(by_label: *const std.AutoHashMap(u32, usize), label: u32, reachable: []bool, changed: *bool) bool {
    const t = by_label.get(label) orelse return false;
    if (!reachable[t]) {
        reachable[t] = true;
        changed.* = true;
    }
    return true;
}

fn markTrailingSuccessors(
    instructions: []const inst.Instruction,
    blocks: []const TrailingBlock,
    idx: usize,
    by_label: *const std.AutoHashMap(u32, usize),
    reachable: []bool,
    changed: *bool,
) bool {
    const b = blocks[idx];
    const term = instructions[b.end];
    switch (term.kind) {
        .jmp => {
            if (term.operands[1] != .label) return false;
            return markTrailingReachable(by_label, term.operands[1].label, reachable, changed);
        },
        .br => {
            if (term.operands[1] != .label or term.operands[3] != .label) return false;
            const cond = trailingBrCond(instructions, b);
            if (cond == null or cond.? == .nonzero) {
                if (!markTrailingReachable(by_label, term.operands[1].label, reachable, changed)) return false;
            }
            if (cond == null or cond.? == .zero) {
                if (!markTrailingReachable(by_label, term.operands[3].label, reachable, changed)) return false;
            }
            return true;
        },
        .br_null => {
            // Null-ness of a pointer is never a known constant here;
            // both targets stay live.
            if (term.operands[1] != .label or term.operands[3] != .label) return false;
            if (!markTrailingReachable(by_label, term.operands[1].label, reachable, changed)) return false;
            return markTrailingReachable(by_label, term.operands[3].label, reachable, changed);
        },
        .return_, .panic, .panic_msg => return true,
        else => {
            // An unterminated block falls through to the next block in
            // layout order, matching the verifier's own model. Only
            // the trailing block may legitimately be unterminated.
            if (idx + 1 < blocks.len) {
                if (!reachable[idx + 1]) {
                    reachable[idx + 1] = true;
                    changed.* = true;
                }
            }
            return true;
        },
    }
}

// An exit diagnostic is deferred until all other instructions have been
// checked. Retain the first such diagnostic in stream order.
fn rememberExitLeak(vb: *VerifyBodyCtx, location: inst.Instruction) void {
    if (vb.deferred_exit_leak != null) return;
    const result = checkExitLeaks(vb, location) orelse return;
    vb.deferred_exit_leak = switch (result) {
        .trap => |report| report,
        .ok => null,
    };
}

fn returnBeforeBlock(text: bool, kind: ?sig.FunctionKind, wrapper: bool, next: ?inst.InstKind) bool {
    // A following declaration and end of stream already scan this state.
    // A label, in contrast, will restore a different predecessor's state.
    return text and kind == .normal and !wrapper and next == .label;
}

test "text try: collect ordinary return state before a new block, not twice at the boundary" {
    const expect = std.testing.expect;
    try expect(returnBeforeBlock(true, .normal, false, .label));
    try expect(!returnBeforeBlock(true, .normal, false, .func_decl));
    try expect(!returnBeforeBlock(true, .normal, false, null));
    try expect(!returnBeforeBlock(false, .normal, false, .label));
    try expect(!returnBeforeBlock(true, .external, false, .label));
    try expect(!returnBeforeBlock(true, .normal, true, .label));
    try expect(!returnBeforeBlock(true, null, false, .label));
}

/// The terminal walk binds the batch and its exact instruction slice.
/// Only the worker can still compare the scope that resolved the operands
/// with the *original* declaration: the signature array may move at join.
/// No scope escapes this check and a mismatch cannot discharge a body.
fn activeExitScope(vb: *const VerifyBodyCtx, joins: *const forward.Blocks) ?text_effects.ExitPlan.Scope {
    const sealed = joins.seal() orelse return null;
    const gate = if (joins.exits) |*value| value else return null;
    const current = if (vb.current_sig) |*decl| decl else return null;
    const locals = if (vb.current_scope) |*scope| scope else return null;
    if (vb.sig_index == 0 or vb.current_function_start >= vb.instructions.len) return null;

    // sig_index is a module ordinal even when instructions is a worker
    // slice. Never compare the worker-relative offset to a source line.
    const ordinal = vb.sig_index - 1;
    if (ordinal >= vb.metadata.sigs.items.len or ordinal >= vb.metadata.exit_plans.len) return null;
    const original = &vb.metadata.sigs.items[ordinal];
    const selected = &vb.metadata.exit_plans[ordinal];
    if (gate.plan != selected or !std.meta.eql(sealed, selected.scope) or
        sealed.input.len == 0 or &sealed.input[0] != &vb.instructions[vb.current_function_start] or
        original.id != ordinal or !std.meta.eql(current.*, original.*) or
        locals.owns_reg_ids or !std.meta.eql(locals.reg_ids, original.reg_ids) or
        locals.reg_ids.len != vb.state.len) return null;
    return sealed;
}

/// Bind the real release operand to the receiving declaration while its
/// local slot map is live. A ledger can prove this holder was released,
/// but its issuer-local numbers cannot identify a formal in another body.
const FormalRelease = struct {
    const ledger = @import("ownership_ledger.zig");
    owner: ledger.Ledger.Single,
    formal: ledger.Formal,

    fn capture(vb: *const VerifyBodyCtx, joins: *const forward.Blocks, raw: *const inst.Instruction, item: *const inst.Instruction) !?FormalRelease {
        const gate = if (joins.exits) |*value| value else return null;
        const goal = gate.plan;
        if (!goal.receivesParameter() or goal.readOnly() or goal.send != null) return null;
        const receiver = if (goal.receive) |*edge| edge else return error.MissingTextReceiver;
        if (receiver.relay != null) return null;
        const decl = if (vb.current_sig) |*d| d else return error.MissingTextReceiver;
        if (decl.return_fallible or decl.return_nominal != null or
            (decl.return_cap orelse .by_value) != .by_value or !sig.isScalarPrimType(decl.return_ty)) return null;
        const scope = if (vb.current_scope) |*s| s else return error.MissingTextReceiver;
        if (decl.params.len != 1 or decl.param_ids.len != 1 or
            decl.params[0].cap != .move or decl.params[0].ty != .ptr or
            raw.kind != .release or raw.operands[0] != .reg or item.operands[0] != .reg)
            return error.WrongTextReceiver;
        const formal = ledger.Formal{ .declaration = decl.id, .symbol = decl.param_ids[0] };
        const at = item.operands[0].reg;
        if (!std.meta.eql(receiver.target, formal) or raw.operands[0].reg != formal.symbol or
            scope.slotOf(formal.symbol) != at or at >= decl.reg_ids.len or decl.reg_ids[at] != formal.symbol)
            return error.WrongTextReceiver;
        const owner = ledger.Ledger.Single.captureAt(&vb.local_owners, .owned_parameter, at) orelse
            return error.MissingTextReceiver;
        return .{ .owner = owner, .formal = formal };
    }

    fn committed(self: FormalRelease, vb: *const VerifyBodyCtx, plan: text_effects.LocalPlan, edits: []const @import("reg_state_change.zig").RegStateChange) bool {
        if (plan != .action or plan.action != .release or !self.owner.ref.same(plan.action.release) or
            edits.len != 1 or edits[0].reg != self.owner.ref.place or
            edits[0].before != maskOf(.active) or edits[0].after != maskOf(.consumed)) return false;
        return self.owner.ended(&vb.local_owners, self.formal);
    }
};

/// Worker-local, adjacent store -> transfer consistency. Only a real
/// checked store with a known local field start can supply this record.
/// Neither a full field width nor container cleanup is inferred here.
const ContainerStore = struct {
    const ledger = @import("ownership_ledger.zig");
    const byteOffset = @import("snapshot_merge_state_in_scope.zig").staticByteOffset;
    const storeValue = @import("verify_body_arms_alloc_borrow.zig").storeValue;

    header: *const inst.Instruction,
    raw: *const inst.Instruction,
    annotation: usize,
    offset: u64,
    size: u64,
    owners: ledger.Ledger.StoredOwners,

    fn capture(vb: *const VerifyBodyCtx, item: *const inst.Instruction, index: usize, stored: ?u32) ?ContainerStore {
        if (vb.checked_store == null or item.operands[0] != .reg) return null;
        const parent = item.operands[0].reg;
        const field = byteOffset(item.operands[1]) orelse return null;
        if (parent >= vb.interior.alloc_size_known.len or !vb.interior.alloc_size_known[parent] or
            parent >= vb.interior.alloc_size.len or field >= vb.interior.alloc_size[parent]) return null;
        const owners = ledger.Ledger.StoredOwners.capture(&vb.local_owners, parent, stored orelse return null) orelse return null;
        return .{
            .header = &vb.instructions[vb.current_function_start],
            .raw = &vb.instructions[index],
            .annotation = vb.annotated.items.len,
            .offset = field,
            .size = vb.interior.alloc_size[parent],
            .owners = owners,
        };
    }

    fn committed(self: ContainerStore, vb: *const VerifyBodyCtx, item: *const inst.Instruction, index: usize, action: ledger.Action) bool {
        if (index == 0 or self.header != &vb.instructions[vb.current_function_start] or
            self.raw != &vb.instructions[index - 1] or self.raw.kind != .store or
            vb.annotated.items.len == 0 or self.annotation != vb.annotated.items.len - 1) return false;
        // The prior append may have grown the annotation array. Locate it
        // by its original index instead of retaining a pointer across it.
        const saved = &vb.annotated.items[self.annotation].base;
        const parent = self.owners.receiver.place;
        const value = self.owners.child.place;
        if (saved.kind != .store or saved.operands[0] != .reg or saved.operands[0].reg != parent or
            byteOffset(saved.operands[1]) != self.offset or storeValue(vb, saved) != value or
            item.operands[0] != .reg or item.operands[0].reg != parent or
            item.operands[1] != .reg or item.operands[1].reg != value or
            parent >= vb.interior.alloc_size_known.len or !vb.interior.alloc_size_known[parent] or
            parent >= vb.interior.alloc_size.len or vb.interior.alloc_size[parent] != self.size) return false;
        return self.owners.committed(&vb.local_owners, action);
    }
};

// A selected plain-value write still needs live metadata evidence.
// The existing commit and dependency proof own the exact typed delta,
// source type and eventual return. This adds no signature or result.
const PlainIntegerWrite = struct {
    result: u32,
    copy_source: ?u32 = null,

    fn begin(vb: *const VerifyBodyCtx, item: *const inst.Instruction, plan: ?text_effects.LocalPlan) !?PlainIntegerWrite {
        const step = plan orelse return null;
        const write: PlainIntegerWrite = switch (step) {
            .plain_call => |call| .{ .result = call.result.at },
            .scalar_access => |access| copy: {
                if (access.op != .copy) return null;
                if (item.kind != .assign or item.operands[0] != .reg or
                    item.operands[0].reg != access.scalar.at or item.operands[1] != .reg) return error.WrongTextPlainScalarWrite;
                break :copy .{ .result = access.scalar.at, .copy_source = item.operands[1].reg };
            },
            else => return null,
        };
        try write.require(vb, .vacant);
        return write;
    }

    fn confirm(self: PlainIntegerWrite, vb: *const VerifyBodyCtx, step: text_effects.LocalPlan) !void {
        const matches = if (self.copy_source != null)
            step == .scalar_access and step.scalar_access.op == .copy and step.scalar_access.scalar.at == self.result
        else
            step == .plain_call and step.plain_call.result.at == self.result;
        if (!matches) return error.WrongTextPlainScalarWrite;
        try self.require(vb, .value);
    }

    fn require(self: PlainIntegerWrite, vb: *const VerifyBodyCtx, state: schedule.ScalarUse) !void {
        if (!schedule.independentScalar(vb, self.result, state)) return error.WrongTextPlainScalarWrite;
        if (self.copy_source) |source| {
            if (!schedule.independentScalar(vb, source, .value)) return error.WrongTextPlainScalarWrite;
        }
    }
};

fn verifyBodyStep(vb: *VerifyBodyCtx, joins: *forward.Blocks, raw_item: inst.Instruction, inst_idx: usize, event: *schedule.Event, walk: *schedule.Walk, next_container_store: *?ContainerStore) !?VerifyBodyResult {
    const read_exits = &walk.read_window;
    var item = raw_item;
    // Consume all adjacent evidence even on skipped or non-body steps.
    // A typed fresh integer copy alone may forward an initialized field.
    const question = joins.next_question;
    joins.next_question = null;
    const previous_number = joins.next_number;
    joins.next_number = null;
    const previous_field = joins.next_field;
    joins.next_field = null;
    const previous_store = vb.checked_store;
    vb.checked_store = null;
    const container_store = next_container_store.*;
    next_container_store.* = null;
    const classified = vb.classified_lines[inst_idx];

    const site = if (vb.metadata.text_borrow_params) text_effects.site(item.kind) else null;
    const declaration = if (site) |s| s == .declaration else isDecl(item.kind);
    const label = if (site) |s| s == .label else item.kind == .label;
    if (declaration) {
        if (vb.body_seen and !vb.terminated and vb.current_function_text != null) {
            // ROUTE-B (S4 trap 1014): see trailingLoopExitUnreachable.
            // `inst_idx -| 1` is the just-finished function's last
            // instruction; saturating subtraction guards inst_idx == 0,
            // where body_seen cannot be set and the helper returns
            // false on its range check anyway.
            if (!trailingLoopExitUnreachable(vb, inst_idx -| 1)) {
                return trapReport(.fallthrough_forbidden, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "basic blocks must end with jmp, br, br_null, or return", "insert an explicit terminator before the next declaration");
            }
            vb.terminated = true;
        }

        // HOST-VERIFIER-SCOPE: check the just-finished function's
        // exit state here, before its registers are reset for the
        // next function. The end-of-stream check below only ever
        // sees the last function; without this, a leak in any
        // earlier function is silently dropped. The trap location
        // is the previous function's terminator (the instruction
        // just before this declaration).
        if (vb.check_exit_leaks and vb.body_seen and vb.terminated and !vb.fatal_terminated) {
            rememberExitLeak(vb, vb.instructions[inst_idx - 1]);
        }

        vb.current_function_text = item.raw_text;
        vb.current_is_ffi_wrapper = item.kind == .ffi_wrapper_decl;
        vb.current_function_start = inst_idx;
        vb.local_owners.restartProjection();
        vb.last_seen_label = null;
        vb.terminated = false;
        vb.fatal_terminated = false;
        vb.body_seen = false;
        resetLabels(vb.allocator, &vb.labels);

        if (vb.sig_index < vb.metadata.sigs.items.len) {
            vb.current_sig = vb.metadata.sigs.items[vb.sig_index];
            vb.sig_index += 1;
        } else {
            vb.current_sig = null;
        }

        if (vb.current_scope) |*scope| scope.deinit();
        vb.current_scope = null;
        vb.state = &.{};
        vb.flags = &.{};
        vb.origins = &.{};
        vb.locks = &.{};
        vb.consumed_in_function = &.{};
        vb.interior_parent = &.{};
        vb.interior_first_child = &.{};
        vb.interior_next_sibling = &.{};
        vb.interior_root = &.{};
        vb.interior_offset = &.{};
        vb.interior_offset_known = &.{};
        vb.alloc_size = &.{};
        vb.alloc_size_known = &.{};

        if (vb.current_sig) |decl_sig| {
            var next_scope = try FunctionRegScope.initBorrowed(vb.allocator, decl_sig.reg_ids);
            errdefer next_scope.deinit();
            const reg_count = next_scope.reg_ids.len;
            vb.buffers.ensureCapacity(reg_count) catch {
                vb.current_scope = null;
                return .{ .trap = trapReportFromText(.arena_oom, 1, 1, item.raw_text, "unable to allocate verifier state", null) };
            };
            vb.state = vb.buffers.state[0..reg_count];
            @memset(vb.state, 0);
            vb.flags = vb.buffers.flags[0..reg_count];
            @memset(vb.flags, 0);
            vb.origins = vb.buffers.origins[0..reg_count];
            @memset(vb.origins, null);
            vb.locks = vb.buffers.locks[0..reg_count];
            @memset(vb.locks, 0);
            vb.consumed_in_function = vb.buffers.consumed_in_function[0..reg_count];
            @memset(vb.consumed_in_function, false);
            vb.interior_parent = vb.buffers.interior_parent[0..reg_count];
            @memset(vb.interior_parent, null);
            vb.interior_first_child = vb.buffers.interior_first_child[0..reg_count];
            @memset(vb.interior_first_child, null);
            vb.interior_next_sibling = vb.buffers.interior_next_sibling[0..reg_count];
            @memset(vb.interior_next_sibling, null);
            vb.interior_root = vb.buffers.interior_root[0..reg_count];
            @memset(vb.interior_root, null);
            vb.interior_offset = vb.buffers.interior_offset[0..reg_count];
            @memset(vb.interior_offset, 0);
            vb.interior_offset_known = vb.buffers.interior_offset_known[0..reg_count];
            @memset(vb.interior_offset_known, false);
            vb.alloc_size = vb.buffers.alloc_size[0..reg_count];
            @memset(vb.alloc_size, 0);
            vb.alloc_size_known = vb.buffers.alloc_size_known[0..reg_count];
            @memset(vb.alloc_size_known, false);
            vb.interior = .{
                .state = vb.state,
                .interior_parent = vb.interior_parent,
                .interior_first_child = vb.interior_first_child,
                .interior_next_sibling = vb.interior_next_sibling,
                .interior_root = vb.interior_root,
                .interior_offset = vb.interior_offset,
                .interior_offset_known = vb.interior_offset_known,
                .alloc_size = vb.alloc_size,
                .alloc_size_known = vb.alloc_size_known,
            };
            vb.current_scope = next_scope;
            computeFunctionConsumedRegs(vb.allocator, vb.instructions, inst_idx, &vb.metadata.symbols, &vb.current_scope.?, vb.consumed_in_function);
            errdefer {
                if (vb.current_scope) |*scope| scope.deinit();
                vb.current_scope = null;
            }

            // A corrupted artifact (e.g. a hand-edited or truncated .sab) may carry
            // a signature whose param_ids do not line up with its params or whose
            // param register ids are not declared in the function scope. Both
            // are reported as structured traps; the old `orelse unreachable`
            // panicked and the bare `param_ids[pidx]` indexing could read out
            // of bounds.
            if (decl_sig.param_ids.len < decl_sig.params.len) {
                return trapReport(
                    .corrupted_signature,
                    item,
                    vb.current_function_text,
                    vb.current_is_ffi_wrapper,
                    null,
                    null,
                    null,
                    "corrupted function signature: parameter count exceeds param_ids count",
                    "rebuild the module from source; the artifact's signature metadata is inconsistent",
                );
            }
            for (decl_sig.params, 0..) |param, pidx| {
                const reg_id = decl_sig.param_ids[pidx];
                const reg_slot = vb.current_scope.?.slotOf(reg_id) orelse {
                    return trapReport(
                        .corrupted_signature,
                        item,
                        vb.current_function_text,
                        vb.current_is_ffi_wrapper,
                        param.name,
                        null,
                        null,
                        "corrupted function signature: parameter references a register id that is not declared in this function scope",
                        "rebuild the module from source; the artifact's param_ids are inconsistent with its register scope",
                    );
                };
                const reg_idx: usize = @intCast(reg_slot);
                vb.state[reg_idx] = switch (param.cap) {
                    .by_value, .move => maskOf(.active),
                    .borrow => maskOf(.active) | maskOf(.borrow_view) | maskOf(.locked_read),
                    .raw => maskOf(.untracked),
                };
                // VERIFIER-BFULL (G1): owning-ness is decided by the SA
                // signature TYPE, not by the parameter role. A scalar
                // parameter (int/float/v128, no nominal wrapper) carries
                // no obligation: flag it ephemeral so the exit scan, the
                // early-return scan, copy-consume and `!` release all
                // treat it as freely copyable/droppable. A nominal
                // wrapper (`Fd(i32)`) or a non-scalar type
                // (`blob_handle`, `ptr` by value/move) stays owning.
                vb.flags[reg_idx] = if (param.cap == .raw)
                    regFlagRawPointer
                else if (param.nominal == null and sig.isScalarPrimType(param.ty))
                    regFlagEphemeralScalar
                else
                    0;
                if (param.cap == .borrow) {
                    vb.origins[reg_idx] = reg_slot;
                    vb.locks[reg_idx] = 1;
                }
            }
        } else {
            vb.current_scope = null;
        }

        vb.atomic_history.clearRetainingCapacity();
        vb.fallible_alias.clearRetainingCapacity();
        vb.pass_views.clearRetainingCapacity();
        vb.dead_views.clearRetainingCapacity();
        vb.laundered.clearRetainingCapacity();
        vb.released_roots.clearRetainingCapacity();
        vb.defined_labels.clearRetainingCapacity();
        // Do NOT clear backedge_labels here: 53b pre-scans it for the whole
        // module above. Label ids are module-wide interned, so entries for
        // later functions cannot collide with this function's labels.
        if (vb.current_scope) |scope| {
            seedConstSymbols(vb.state, vb.flags, &scope, &vb.metadata.const_ids);
        }
        try joins.begin(vb, vb.instructions[inst_idx + 1 ..]);
        if (@import("builtin").is_test) {
            vb.observed_frame = if (vb.metadata.observed_call) |batch| text_effects.TestValueEdge.Frame.begin(batch, vb) else null;
        }
        if (vb.isOrdinaryTextBody()) event.* = if (vb.local_owners.incomplete) .needs else .enter;

        try vb.annotated.append(.{
            .base = item,
            .delta = .{ .changes = &.{} },
            .gas_step_cost = 0,
        });
        return null;
    }

    if (vb.fatal_terminated and !label) {
        return null;
    }

    const terminated = vb.terminated;
    if (vb.terminated) {
        if (!label) {
            return trapReport(.fallthrough_forbidden, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "basic blocks must end with jmp, br, br_null, or return", "insert an explicit terminator before the next declaration");
        }
        vb.terminated = false;
        vb.fatal_terminated = false;
    }

    if (vb.current_scope) |*scope| {
        if (localizeInstructionRegs(&item, scope, &vb.metadata.symbols, vb.current_function_text, vb.current_is_ffi_wrapper)) |tr| {
            return tr;
        }
    }

    if (label) {
        vb.last_seen_label = item.operands[1].label;
        vb.local_owners.restartProjection();
        // R14: the no-op `!x` / `^x` after a release through a call is
        // only recognised in the block of that call.
        vb.released_roots.clearRetainingCapacity();
        // R15: a laundered address is tracked within its block only. The
        // SLA smart-pointer drop (Arc/Rc/Box) frees the box through a
        // laundered copy on the last-reference path alone and gives the
        // binding up after the join; carrying the root's release across
        // the branch made the paths disagree. Across blocks the address
        // is untracked again, as before R14.
        vb.laundered.clearRetainingCapacity();
        if (vb.defined_labels.contains(item.operands[1].label)) {
            return trapReport(.duplicate_label, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "label is already defined", "rename the label or merge the blocks");
        }
        if (updateLabel(item, &vb.labels, vb.state, vb.origins, vb.locks, vb.flags, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, vb.interior_root, vb.interior_offset, vb.interior_offset_known, vb.alloc_size, vb.alloc_size_known, vb.allocator, vb.current_function_text, vb.current_is_ffi_wrapper)) |tr| {
            return tr;
        }
        try joins.enter(vb, &vb.instructions[inst_idx], item.operands[1].label, terminated);
        // A trial or paired release is conditional on the later checked
        // successor; endBody will not finalize an open obligation.
        if (vb.isOrdinaryTextBody()) event.* = if (!vb.local_owners.incomplete or joins.ready) .label else .needs;
        // MEM-EXT: the snapshot has now been restored into the live state.
        // A label with no backward edge can never be branched to again past
        // this point in the linear scan, so retain nothing for it; otherwise
        // a push-unrolled function keeps one full register snapshot per
        // branch (O(pushes^2) memory). Loop headers keep their snapshot.
        if (!vb.backedge_labels.contains(item.operands[1].label)) {
            if (vb.labels.fetchRemove(item.operands[1].label)) |removed| {
                if (removed.value.changes.len != 0) vb.allocator.free(removed.value.changes);
            }
        }
        vb.defined_labels.put(item.operands[1].label, {}) catch {
            return trapReport(.arena_oom, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "unable to record label definition", null);
        };
        try vb.annotated.append(.{
            .base = item,
            .delta = .{ .changes = &.{} },
            .gas_step_cost = 0,
        });
        return null;
    }

    // Only normal and exported text bodies use the closed partition.
    // Other verification modes keep their existing independent contract.
    const executable = if (vb.isOrdinaryTextBody()) site == .execute else legacyIsExecKind(item.kind);
    if (!executable) {
        try vb.annotated.append(.{
            .base = item,
            .delta = .{ .changes = &.{} },
            .gas_step_cost = 0,
        });
        return null;
    }

    vb.body_seen = true;
    vb.gas_steps += 1;
    if (vb.snapshot_scratch.len < vb.state.len) {
        const grown = try vb.allocator.alloc(u16, vb.state.len);
        vb.allocator.free(vb.snapshot_scratch);
        vb.snapshot_scratch = grown;
    }
    const snapshot_before = vb.snapshot_scratch[0..vb.state.len];
    @memcpy(snapshot_before, vb.state);

    const returns = @import("verify_body_arms_call_return.zig");
    const operand: returns.ReturnOperand = if (item.kind == .return_) returns.resolveReturn(vb, &item) else .literal;
    const stored = if (item.kind == .store) @import("verify_body_arms_alloc_borrow.zig").storeValue(vb, &item) else null;
    // Capture the current result and obligations before typed consumption.
    // A literal and a binding must both settle this exact path.
    const account = text_effects.ScalarResult.observe(vb, &item, operand, previous_number);
    const frozen = if (item.kind == .op and joins.exits != null)
        joins.exits.?.plan.calculation orelse return error.WrongTextCalculation
    else
        null;
    var plain = if (item.kind == .call and joins.exits != null)
        try text_effects.PlainCall.begin(&joins.exits.?, vb, &vb.instructions[inst_idx], &joins.integers)
    else
        null;
    var evidence = text_effects.LocalEvidence{
        .plain = if (plain) |*binding_edge| binding_edge else null,
        .frozen = frozen,
        // Trial-local names may be rebound. Only their enclosing
        // acquisition and terminal release are stable direct sites.
        .strict_owner = if (joins.exits != null and joins.exits.?.plan.stableDispositionSite(&vb.instructions[inst_idx]))
            .{
                .item = &item,
                .before = snapshot_before,
                .default_immutable = vb.default_immutable,
                .direct_dispositions = joins.exits.?.plan.direct != null,
                .sink = if (joins.exits.?.plan.direct != null)
                    .{ .gate = &joins.exits.?, .raw = &vb.instructions[inst_idx] }
                else
                    null,
            }
        else
            null,
        .visit = if (joins.exits) |*gate| try gate.visit(vb, &item, &joins.integers, previous_field, .before) else null,
        .one_way = if (joins.exits) |*gate| gate.one_way else null,
        .previous_field = previous_field,
        .scalar_access = if ((item.kind == .load or item.kind == .store or item.kind == .assign or item.kind == .op) and vb.isOrdinaryTextBody() and
            joins.targets.count() == 0 and vb.defined_labels.count() == 0)
            text_effects.ScalarAccess.capture(vb, &joins.integers, &item, stored, .before, frozen)
        else
            null,
        .loop_decl = if (vb.local_owners.trial != null) &vb.current_sig.? else null,
        .alternatives = joins.forRelease(),
        .previous_store = previous_store,
        .scalar_result = if (account == .settled) account.settled else null,
        .result = if (operand == .binding and vb.isOrdinaryTextBody())
            text_effects.ResultSite.capture(
                &vb.local_owners,
                &vb.current_sig.?,
                @import("clear_borrow_ctx.zig").liveBinding(vb, operand.binding.id),
                operand.binding.name,
                if (inst_idx + 1 < vb.instructions.len) vb.instructions[inst_idx + 1].kind else null,
            )
        else
            null,
        .scope = if (vb.current_sig) |*decl| decl.id else null,
        .origins = vb.origins,
        .locks = vb.locks,
    };
    var plan = if (vb.isOrdinaryTextBody())
        text_effects.planLocal(&vb.local_owners, &item, vb.state, vb.flags, evidence) catch
            return trapReport(.forbidden_syntax, item, vb.current_function_text, false, null, null, null, "cannot resolve the local ownership action", null)
    else
        null;

    // Only the already selected non-fallible plain-value caller uses
    // this check. Never infer a plan from a scalar result after writing.
    const plain_write = if (joins.exits != null and joins.exits.?.plan.plain != null)
        try PlainIntegerWrite.begin(vb, &item, plan)
    else
        null;

    // Capture before the typed arm mutates any live register metadata.
    const checked_body = if (vb.metadata.check_read_bodies.len != 0)
        schedule.CheckReadBody.begin(vb, inst_idx, if (operand == .binding) operand.binding.id else null)
    else
        null;
    var formal_release: ?FormalRelease = null;
    var borrowed_argument: ?schedule.ReadTrail.Argument = null;
    var direct_writes: ?returns.DirectWriteSet = null;
    var pending_input: schedule.PendingReadExits.Attempt = .none;
    const original_view = if (joins.exits) |*gate|
        try schedule.ReadTrail.begin(vb, gate.plan, &vb.instructions[inst_idx])
    else
        null;

    // Same container slot handed to two owning parameters (P0-A/B).
    if (@import("slot_double_move.zig").check(vb, item, inst_idx)) |r| return r;

    // R14: a register rebound by anything but a copy or arithmetic no
    // longer holds a laundered address.
    switch (item.kind) {
        .alloc, .stack_alloc, .load, .take, .borrow, .raw_cast, .assume_safe, .assume_borrow, .atomic_load, .ptr_add, .va_arg => {
            if (item.operands[0] == .reg) _ = vb.laundered.remove(item.operands[0].reg);
        },
        else => {},
    }

    switch (item.kind) {
        .alloc => {
            if (try armAlloc(vb, item, classified)) |r| return r;
        },
        .stack_alloc => {
            if (try armStackAlloc(vb, item, classified)) |r| return r;
        },
        .load, .take => {
            if (try armLoad(vb, item, classified)) |r| return r;
        },
        .store => {
            if (try armStore(vb, item, classified, stored)) |r| return r;
            if (vb.checked_store != null) next_container_store.* = ContainerStore.capture(vb, &item, inst_idx, stored);
        },
        .memcpy => {
            if (try armMemcpy(vb, item, classified)) |r| return r;
        },
        .memset => {
            if (try armMemset(vb, item, classified)) |r| return r;
        },
        .memmove => {
            if (try armMemmove(vb, item, classified)) |r| return r;
        },
        .atomic_load => {
            if (try armAtomicLoad(vb, item, classified)) |r| return r;
        },
        .atomic_store => {
            if (try armAtomicStore(vb, item, classified)) |r| return r;
        },
        .cmpxchg => {
            if (try armCmpxchg(vb, item, classified)) |r| return r;
        },
        .atomic_rmw => {
            if (try armAtomicRmw(vb, item, classified)) |r| return r;
        },
        .op => {
            if (try armOp(vb, item, classified)) |r| return r;
        },
        .ptr_add => {
            if (try armPtrAdd(vb, item, classified)) |r| return r;
        },
        .borrow => {
            if (try armBorrow(vb, item, classified)) |r| return r;
        },
        .move_ => {
            if (try armMove(vb, item, classified)) |r| return r;
        },
        .transfer => {
            if (try armTransfer(vb, item, classified)) |r| return r;
        },
        .assign => {
            if (try armAssign(vb, item, classified)) |r| return r;
        },
        .release => {
            const before_release = FormalRelease.capture(vb, joins, &vb.instructions[inst_idx], &item);
            if (try armRelease(vb, item, classified)) |r| return r;
            // Preserve the typed arm's diagnostic priority.
            formal_release = try before_release;
        },
        .raw_cast => {
            if (try armRawCast(vb, item, classified)) |r| return r;
        },
        .assume_safe => {
            if (try armAssumeSafe(vb, item, classified)) |r| return r;
        },
        .assume_borrow => {
            if (try armAssumeBorrow(vb, item, classified)) |r| return r;
        },
        .native => {
            if (try armNative(vb, item, classified)) |r| return r;
        },
        .jmp => {
            if (joins.partialOwner(vb, item.operands[1].label)) |ref| {
                const name = vb.current_scope.?.nameOf(&vb.metadata.symbols, ref.place);
                return trapReport(.phi_state_conflict, item, vb.current_function_text, false, name, null, null, "PartialOwner: only one incoming arm owns a local resource", "settle the duty on its path or establish ownership on both paths before the join");
            }
            if (try armJmp(vb, item, classified)) |r| return r;
        },
        .br => {
            if (try armBr(vb, item, classified)) |r| return r;
        },
        .br_null => {
            if (try armBrNull(vb, item, classified)) |r| return r;
        },
        .call, .call_indirect, .panic, .panic_msg => {
            const next = if (plan != null and inst_idx + 1 < vb.instructions.len) &vb.instructions[inst_idx + 1] else null;
            var returned: ?text_effects.ReturnedInput = null;
            const capture = if (joins.exits) |*gate| schedule.ReadTrail.sends(gate.plan) else false;
            const observe_prefix = inst_idx == vb.current_function_start + 1 and next != null and
                text_effects.rule(next.?.kind) == .success_or_early_exit and schedule.PendingReadExits.eligible(vb);
            if (try armCall(vb, item, classified, next, &joins.next_question, &returned, evidence.visit, evidence.plain,
                if (capture) &borrowed_argument else null, if (observe_prefix) &pending_input else null,
                &vb.instructions[inst_idx], &direct_writes)) |r| return r;
            if (joins.next_question) |pair| plan = .{ .scalar_call = pair };
            if (returned) |direct| plan = .{ .returned_input = direct };
        },
        .try_, .early_return => {
            const exits = if (joins.exits) |*gate| gate else null;
            if (try armTry(vb, item, classified, question, exits, &vb.instructions[inst_idx], read_exits)) |r| return r;
            if (question) |pair| plan = .{ .scalar_unwrap = pair };
        },
        .return_ => {
            if (read_exits.* == .observed)
                read_exits.returning(vb, if (operand == .binding) operand.binding.id else null);
            if (armReturn(vb, item, operand, account)) |r| return r;
            // The result has now been handed off. Scan any remaining
            // obligations while this return's own registers are still live.
            if (vb.check_exit_leaks and returnBeforeBlock(
                vb.metadata.text_borrow_params,
                if (vb.current_sig) |*decl| decl.kind else null,
                vb.current_is_ffi_wrapper,
                if (inst_idx + 1 < vb.instructions.len) vb.instructions[inst_idx + 1].kind else null,
            )) rememberExitLeak(vb, item);
        },
        .va_start => {
            if (try armVaStart(vb, item, classified)) |r| return r;
        },
        .va_arg => {
            if (try armVaArg(vb, item, classified)) |r| return r;
        },
        .va_end => {
            if (try armVaEnd(vb, item, classified)) |r| return r;
        },
        .fence => {},
        .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => {},
        .label => {},
    }

    var delta = try diffState(vb.allocator, snapshot_before, vb.state);
    errdefer delta.deinit(vb.allocator);
    if (direct_writes) |writes| try writes.require(vb, &item, snapshot_before, delta.changes);
    if (plan) |step| {
        // Only a selected access must re-prove its typed bindings. A
        // mismatch here fails at commit; it cannot become an unknown.
        if (step == .inspect) evidence.visit = try joins.exits.?.visit(vb, &item, &joins.integers, previous_field, .after);
        if (step == .scalar_access) evidence.scalar_access = text_effects.ScalarAccess.capture(vb, &joins.integers, &item, stored, .after, frozen);
        step.commit(evidence, &vb.local_owners, vb.state, delta.changes) catch |err| {
            if (err == error.OutOfMemory) return err;
            delta.deinit(vb.allocator);
            return switch (err) {
                error.Occupied => trapReport(.register_redefinition, item, vb.current_function_text, false, null, null, null, "destination still holds a local owner", null),
                error.BorrowConflict => trapReport(.borrow_conflict, item, vb.current_function_text, false, null, null, null, "local owner is still borrowed", null),
                else => trapReport(.forbidden_syntax, item, vb.current_function_text, false, null, null, null, "local ownership transition lacks matching evidence", null),
            };
        };
        if (formal_release) |release| {
            if (!release.committed(vb, step, delta.changes)) return error.WrongTextReceiver;
        }
        // Only check a selected, already committed local handoff. Missing
        // field evidence and all container actions remain unsignable.
        if (item.kind == .transfer and step == .action and step.action == .handoff) {
            if (container_store) |field| {
                if (previous_store == null or !field.committed(vb, &item, inst_idx, step.action)) {
                    delta.deinit(vb.allocator);
                    return trapReport(.forbidden_syntax, item, vb.current_function_text, false, null, null, null, "local transfer does not match its checked store and receiver", null);
                }
            }
        }
        if (plain_write) |write| try write.confirm(vb, step);
        if (joins.exits) |*gate| try gate.committedEndpoint(vb, &vb.instructions[inst_idx], step, snapshot_before, delta.changes);
        if (@import("builtin").is_test) if (vb.observed_frame) |*frame| {
            frame.committed(vb.metadata.observed_call.?, vb, &vb.instructions[inst_idx], step, delta.changes, if (operand == .binding) operand.binding.id else null);
        };
        event.* = try joins.step(vb, &vb.instructions[inst_idx], &item, step, previous_field);
        if (original_view) |pending| try pending.committed(
            vb, step, event.*, &item, if (operand == .binding) operand.binding.id else null, delta.changes,
        );
        if (borrowed_argument) |arg| try arg.committed(vb, inst_idx, step, event.*, &item, delta.changes);
    }
    if (checked_body) |cursor| cursor.committed(vb, &item, plan, pending_input, delta.changes);
    if (pending_input != .none) walk.readCall(vb, inst_idx, pending_input, delta.changes);
    if (read_exits.* == .observed)
        read_exits.afterAction(vb, inst_idx, if (operand == .binding) operand.binding.id else null, delta.changes);
    try vb.annotated.append(.{
        .base = item,
        .delta = delta,
        .gas_step_cost = 1,
    });
    return null;
}
