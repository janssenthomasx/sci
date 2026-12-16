//! Internal inventory for ordinary text. One rule per flattened instruction;
//! a rule can require additional proof. Classification is not a verdict.
//! Local heap transitions require a checked plan before annotation. This
//! projection is neither a whole-body proof nor a generator input.
const std = @import("std");
const is_test = @import("builtin").is_test;
const isa = @import("../common/instruction.zig");
const sig = @import("../common/signature.zig");
const text = @import("../flattener/line_classifier.zig");
const mapInstKind = @import("../flattener/renderwithtokenreplacements.zig").mapInstKind;
const ledger = @import("ownership_ledger.zig");

pub const Rule = enum {
    function,
    foreign_declaration,
    other_declaration,
    join,
    acquire,
    frame,
    read,
    write,
    take,
    read_write,
    no_resource,
    lend,
    handoff,
    into_container,
    end_or_release,
    copy_or_move,
    operation,
    projection,
    jump,
    branch,
    call,
    indirect_call,
    success_or_early_exit,
    normal_exit,
    abnormal_exit,
    unsupported_boundary,
};

/// No default. Extending the ISA must first select an explicit rule here.
/// Never equate an absent transfer with an absence of access obligations.
pub fn rule(kind: isa.InstKind) Rule {
    return switch (kind) {
        .func_decl, .export_decl => .function,
        .ffi_wrapper_decl, .extern_decl => .foreign_declaration,
        .test_decl, .gpu_decl => .other_declaration,
        .label => .join,
        .alloc => .acquire,
        .stack_alloc => .frame,
        .load, .atomic_load => .read,
        .store, .atomic_store, .memset => .write,
        .take => .take,
        .cmpxchg, .atomic_rmw, .memcpy, .memmove => .read_write,
        .fence => .no_resource, // ordering is still checked separately
        .borrow => .lend,
        .move_ => .handoff,
        .transfer => .into_container,
        .release => .end_or_release,
        .assign => .copy_or_move,
        .op => .operation,
        .ptr_add => .projection,
        .jmp => .jump,
        .br, .br_null => .branch,
        .call => .call,
        .call_indirect => .indirect_call,
        .try_, .early_return => .success_or_early_exit,
        .return_ => .normal_exit,
        .panic, .panic_msg => .abnormal_exit,
        .raw_cast, .assume_safe, .assume_borrow, .native, .va_start, .va_arg, .va_end => .unsupported_boundary,
    };
}

pub const Site = enum { declaration, label, execute };

/// Ordinary text body dispatch and instruction accounting share this
/// partition. An unsupported *ledger* boundary is still executable: it
/// must reach its own verifier arm, never a successful empty annotation.
pub fn site(kind: isa.InstKind) Site {
    return switch (rule(kind)) {
        .function, .foreign_declaration, .other_declaration => .declaration,
        .join => .label,
        .acquire, .frame, .read, .write, .take, .read_write, .no_resource => .execute,
        .lend, .handoff, .into_container, .end_or_release, .copy_or_move => .execute,
        .operation, .projection, .jump, .branch, .call, .indirect_call => .execute,
        .success_or_early_exit, .normal_exit, .abnormal_exit, .unsupported_boundary => .execute,
    };
}

pub const Operation = enum { typed_operands, conversion, preserve_origin };

pub fn operation(kind: isa.OpKind) Operation {
    return switch (kind) {
        .add, .sub, .mul, .sdiv, .udiv, .srem, .urem, .neg => .typed_operands,
        .@"and", .@"or", .xor, .shl, .lshr, .ashr, .not => .typed_operands,
        .eq, .ne, .slt, .sle, .sgt, .sge, .ult, .ule, .ugt, .uge => .typed_operands,
        .div, .rem, .gt, .lt, .shr => .typed_operands,
        .fadd, .fsub, .fmul, .fdiv, .fneg => .typed_operands,
        .fcmp_eq, .fcmp_ne, .fcmp_lt, .fcmp_le, .fcmp_gt, .fcmp_ge => .typed_operands,
        .add_v128, .sub_v128, .mul_v128, .shuffle_v128, .extract_lane, .insert_lane => .typed_operands,
        .trunc, .zext, .sext, .fptosi, .sitofp, .uitofp, .fptrunc, .fpext => .conversion,
        .bitcast => .preserve_origin,
    };
}

pub const Parameter = enum { scalar, owner, incoming_loan, unsupported_boundary };

/// Scalar status is proved, not presumed from a missing ledger binding.
pub fn parameter(p: sig.ParamSpec) Parameter {
    return switch (p.cap) {
        .by_value => if (p.nominal == null and sig.isScalarPrimType(p.ty)) .scalar else .owner,
        .borrow => .incoming_loan,
        .move => .owner,
        .raw => .unsupported_boundary,
    };
}

pub const Line = union(enum) {
    emitted: isa.InstKind,
    directive,
    expand_first,
    constant,
};

/// Inventory only. The flattener remains authoritative for encoding. A
/// directive is not an instruction or a licence to skip its expansion.
pub fn classifyLine(kind: text.LineKind, form: ?text.InstructionForm) !Line {
    if (kind != .instruction and form != null) return error.UnexpectedForm;
    return switch (kind) {
        .blank_or_comment, .version, .def, .import_decl, .loc_hint, .npm_bind => .directive,
        .const_decl => .constant,
        .macro_start, .macro_end, .rep_start, .rep_end, .if_start, .else_, .if_end, .expand => .expand_first,
        .func_decl => .{ .emitted = .func_decl },
        .ffi_wrapper_decl => .{ .emitted = .ffi_wrapper_decl },
        .extern_decl => .{ .emitted = .extern_decl },
        .export_decl => .{ .emitted = .export_decl },
        .test_decl => .{ .emitted = .test_decl },
        .gpu_decl => .{ .emitted = .gpu_decl },
        .label => .{ .emitted = .label },
        .native => .{ .emitted = .native },
        .instruction => .{ .emitted = try instruction(form orelse return error.MissingForm) },
        .unknown => error.UnknownLine,
    };
}

fn instruction(form: text.InstructionForm) !isa.InstKind {
    // Reject the sentinel before any conversion to a backend tag.
    return switch (form) {
        .unknown => error.UnknownForm,
        .alloc, .stack_alloc, .load, .store => mapInstKind(form),
        .atomic_load, .atomic_store, .cmpxchg, .atomic_rmw, .fence => mapInstKind(form),
        .borrow, .move_, .release, .assign, .op, .ptr_add => mapInstKind(form),
        .jmp, .br, .br_null => mapInstKind(form),
        .call, .call_indirect, .try_, .panic, .panic_msg, .return_, .take => mapInstKind(form),
        .raw_cast, .assume_safe, .assume_borrow => mapInstKind(form),
        .va_start, .va_arg, .va_end => mapInstKind(form),
        .transfer, .memcpy, .memset, .memmove => mapInstKind(form),
    };
}

fn place(operand: isa.Operand) !ledger.Place {
    return if (operand == .reg) operand.reg else error.MissingPlace;
}

fn borrowAccess(ops: [4]isa.Operand) ?ledger.Access {
    if (ops[2] != .text or ops[3] != .cap_prefix or ops[3].cap_prefix != .borrow) return null;
    if (std.mem.eql(u8, ops[2].text, "read")) return .shared;
    if (std.mem.eql(u8, ops[2].text, "mut")) return .exclusive;
    return null;
}

/// Project a verified local operand shape into the ledger's action type.
/// Null is reserved for the explicit no-resource rule. Control flow,
/// contracts, access/type checks and external boundaries have named proof
/// requirements and cannot be mistaken for a successful empty transition.
pub fn localAction(
    state: *const ledger.Ledger,
    item: *const isa.Instruction,
    evidence: LocalEvidence,
) !?ledger.Action {
    const ops = item.operands;
    switch (rule(item.kind)) {
        .no_resource => return null,
        .acquire => return .{ .acquire = .{ .at = try place(ops[0]), .origin = .heap } },
        .lend => {
            const source = try place(ops[1]);
            const current = state.current(source) orelse return error.MissingBinding;
            const access = borrowAccess(ops) orelse return error.MissingBorrowMode;
            return .{ .lend = .{
                .from = current.ref,
                .to = try place(ops[0]),
                .access = access,
                .scope = evidence.scope orelse return error.MissingScope,
            } };
        },
        .copy_or_move => {
            if (ops[1] != .reg) return error.NeedsValueProof;
            const current = state.current(ops[1].reg) orelse return error.NeedsValueProof;
            if (current.is_loan) return error.NeedsAliasProof;
            return .{ .move = .{ .from = current.ref, .to = try place(ops[0]) } };
        },
        .end_or_release => {
            const current = state.current(try place(ops[0])) orelse return error.NeedsValueProof;
            return if (current.is_loan) .{ .end = current.ref } else .{ .release = current.ref };
        },
        .operation => return switch (operation(item.op_kind orelse return error.MissingOperation)) {
            .typed_operands, .conversion => error.NeedsValueProof,
            .preserve_origin => error.NeedsAliasProof,
        },
        .frame, .projection => return error.NeedsAliasProof,
        .read, .write, .read_write, .take => return error.NeedsAccessProof,
        .handoff => return error.NeedsReceiver,
        .into_container => {
            const pair = evidence.previous_store orelse return error.NeedsReceiver;
            if (!pair.matches(item)) return error.NeedsReceiver;
            return .{ .handoff = .{ .from = pair.from, .recipient = .{ .container = pair.into } } };
        },
        .function, .indirect_call => return error.NeedsContract,
        .call => {
            const argument = evidence.argument orelse return error.NeedsContract;
            if (argument.scope != evidence.scope) return error.MissingScope;
            return .{ .handoff = .{ .from = argument.from, .recipient = .{ .callee = argument.target } } };
        },
        .normal_exit => {
            const result = evidence.result orelse return error.NeedsSuccessors;
            if (result.scope != evidence.scope) return error.MissingScope;
            if (!result.matches(ops[0])) return error.MissingBinding;
            return .{ .handoff = .{ .from = result.from, .recipient = .caller } };
        },
        .jump, .branch, .join, .success_or_early_exit => return error.NeedsSuccessors,
        .abnormal_exit, .foreign_declaration, .other_declaration, .unsupported_boundary => return error.UnsupportedBoundary,
    }
}

const regs = @import("reg_state_change.zig");
const maskOf = regs.maskOf;

/// Both ordinary result handoff and the scalar exit scan require this
/// same current, local, direct heap owner. A register bit cannot stand
/// in for the receiving resource of a checked container transfer.
pub fn localOwner(state: *const ledger.Ledger, decl: *const sig.FunctionSig, owner: regs.LabelStateChange) ?ledger.Ref {
    if (owner.reg < decl.params.len or owner.reg >= decl.reg_ids.len) return null;
    if (owner.flags != 0 or owner.locks != 0 or owner.origins != null) return null;
    if (owner.interior_parent != null or owner.interior_root != null or owner.interior_first_child != null) return null;
    if (state.localHeap(owner.reg) == null) return null;
    if (owner.state == (maskOf(.active) | maskOf(.owns_children))) {
        if (!state.receivedAt(owner.reg)) return null;
    } else if (owner.state != maskOf(.active) and owner.state != regs.allocDefaultMask(true)) return null;
    return state.current(owner.reg).?.ref;
}

/// Strict callers resolve only the preflight made for this very leaf in
/// the selected batch. Compatibility has its own name directory. Neither
/// a spelling nor a capability prefix is evidence of a checked body.
pub const Receivers = struct {
    pub const Read = struct { formal: ledger.Formal, offset: u64, ty: sig.PrimType };
    pub const Proof = union(enum) { owned: ledger.Formal, returns_input: ledger.Formal, scalar: ledger.Formal, read: Read };
    entries: std.StringHashMapUnmanaged(?Proof) = .empty,
    undecided: ?std.ArrayList([]const u8) = null,
    strict: ?[]const ExitPlan = null,

    // Parsing precedes selection. Keep only the already allocated callee
    // bytes until then; do not look up names, reparse or intern new symbols.
    pub fn remember(self: *Receivers, allocator: std.mem.Allocator, parsed: *@import("../referee/call.zig").ParsedCall) !void {
        const pending = if (self.undecided) |*q| q else return self.request(allocator, parsed.callee);
        try pending.append(allocator, parsed.callee);
        parsed.callee = &.{};
    }

    pub fn discard(self: *Receivers, allocator: std.mem.Allocator) void {
        const pending = if (self.undecided) |*q| q else return;
        for (pending.items) |name| allocator.free(name);
        pending.deinit(allocator);
        self.undecided = null;
    }

    pub fn compatibility(self: *Receivers, allocator: std.mem.Allocator) !void {
        if (self.strict != null) return error.WrongTextReceiver;
        const pending = if (self.undecided) |*q| q else return;
        defer self.discard(allocator);
        for (pending.items) |*name| {
            const entry = try self.entries.getOrPut(allocator, name.*);
            if (entry.found_existing) continue;
            entry.value_ptr.* = null;
            name.* = &.{}; // Transferred to the existing compatibility map.
        }
    }

    fn find(self: *const Receivers, decl: *const sig.FunctionSig) ?Proof {
        const plans = self.strict orelse return self.entries.get(decl.name) orelse null;
        if (decl.id >= plans.len) return null;
        const slot = plans[decl.id].receiverSlot() orelse return null;
        const checked = slot.prior orelse return null;
        // The final signature slice may have moved: the declaration's
        // owned name bytes move with it. Never visit the old decl pointer.
        return if (slot.node.definition == decl.id and std.meta.eql(checked.name, decl.name)) checked.proof else null;
    }

    pub fn request(self: *Receivers, allocator: std.mem.Allocator, name: []const u8) !void {
        if (self.entries.contains(name)) return;
        const key = try allocator.dupe(u8, name);
        errdefer allocator.free(key);
        try self.entries.put(allocator, key, null);
    }

    pub fn deinit(self: *Receivers, allocator: std.mem.Allocator) void {
        self.discard(allocator);
        var keys = self.entries.keyIterator();
        while (keys.next()) |key| allocator.free(key.*);
        self.entries.deinit(allocator);
    }

    pub fn formal(decl: *const sig.FunctionSig) ?ledger.Formal {
        return pointerFormal(decl, .move);
    }

    fn pointerFormal(decl: *const sig.FunctionSig, cap: isa.CapPrefix) ?ledger.Formal {
        if (decl.kind != .normal or decl.is_ffi_wrapper or decl.is_variadic or decl.ignored or decl.return_fallible) return null;
        if (decl.params.len != 1 or decl.param_ids.len != 1 or decl.reg_ids.len == 0) return null;
        const p = decl.params[0];
        if (p.cap != cap or p.ty != .ptr or p.nominal != null or decl.param_ids[0] != decl.reg_ids[0]) return null;
        return .{ .declaration = decl.id, .symbol = decl.param_ids[0] };
    }

    /// This is one typed load immediately returned by value, not a
    /// function-wide promise of purity or evidence of a caller's field.
    pub fn readProof(decl: *const sig.FunctionSig, body: []const regs.AnnotatedInstruction) ?Proof {
        const target = pointerFormal(decl, .borrow) orelse return null;
        if (decl.reg_ids.len != 2 or decl.return_nominal != null or (decl.return_cap orelse .by_value) != .by_value or
            IntegerBinding.width(decl.return_ty) == null or body.len != 3 or body[0].base.kind != .func_decl or
            body[0].delta.changes.len != 0 or body[1].base.kind != .load or body[2].base.kind != .return_) return null;
        const field = FieldShape.decode(&body[1].base) orelse return null;
        if (field.root != 0 or field.ty != decl.return_ty or body[1].base.operands[0] != .reg or
            body[1].base.operands[0].reg != 1 or !ReadVisit.change(body[1], 1, 0, maskOf(.active)) or
            !ReadVisit.change(body[2], 1, maskOf(.active), maskOf(.consumed))) return null;
        return .{ .read = .{ .formal = target, .offset = field.offset, .ty = field.ty } };
    }

    /// A checked scalar leaf cannot alias, receive or create a resource.
    /// A declaration alone, even of this exact type, is not the proof.
    pub fn scalar(decl: *const sig.FunctionSig) ?ledger.Formal {
        if (decl.kind != .normal or decl.is_ffi_wrapper or decl.is_variadic or decl.ignored or !decl.return_fallible) return null;
        if (decl.params.len != 1 or decl.param_ids.len != 1 or decl.reg_ids.len == 0) return null;
        const p = decl.params[0];
        if (parameter(p) != .scalar or decl.param_ids[0] != decl.reg_ids[0]) return null;
        if ((decl.return_cap orelse .by_value) != .by_value or decl.return_nominal != null or decl.return_ty != p.ty) return null;
        return .{ .declaration = decl.id, .symbol = decl.param_ids[0] };
    }

    pub fn scalarResult(body: []const regs.AnnotatedInstruction) bool {
        if (body.len != 2 or body[0].base.kind != .func_decl or body[1].base.kind != .return_) return false;
        const delta = body[1].delta.changes;
        return delta.len == 1 and delta[0].reg == 0 and delta[0].before == maskOf(.active) and delta[0].after == maskOf(.consumed);
    }

    /// No call graph or speculative forward-summary assumption here.
    /// Only straight-line ordinary leaves ending in one normal return.
    pub fn leaf(body: []const isa.Instruction) bool {
        if (body.len < 2 or body[0].kind != .func_decl or body[body.len - 1].kind != .return_) return false;
        for (body[1 .. body.len - 1]) |inst| switch (rule(inst.kind)) {
            .read, .write, .read_write, .operation, .no_resource, .acquire, .copy_or_move, .lend, .end_or_release => {},
            else => return false,
        };
        return true;
    }

    /// Given an already successful typed body, require one confirmed
    /// disposition of the original formal, not a later reuse of slot 0.
    pub fn ownedProof(decl: *const sig.FunctionSig, target: ledger.Formal, body: []const regs.AnnotatedInstruction) ?Proof {
        if (!std.meta.eql(target, formal(decl) orelse return null)) return null;
        var done = false;
        for (body) |step| for (step.delta.changes) |delta| {
            if (delta.reg != 0) continue;
            if (done or delta.before != maskOf(.active) or delta.after != maskOf(.consumed)) return null;
            switch (rule(step.base.kind)) {
                .end_or_release => {},
                .normal_exit => if (decl.return_cap != .move or decl.return_ty != .ptr or decl.return_nominal != null) return null,
                else => return null,
            }
            done = true;
        };
        if (!done) return null;

        // Only a complete, typed identity body proves the result is this
        // formal. There is no intervening instruction to form another alias,
        // no other input, and exactly one change to the resolved formal.
        if (body.len == 2 and body[0].base.kind == .func_decl and body[0].delta.changes.len == 0 and
            body[1].base.kind == .return_ and body[1].delta.changes.len == 1)
        {
            const same = switch (body[1].base.operands[0]) {
                .reg => |slot| slot == 0,
                .text => |name| std.mem.eql(u8, decl.params[0].name, name),
                else => false,
            };
            if (same) return .{ .returns_input = target };
        }
        return .{ .owned = target };
    }
};

/// A single-use witness for one adjacent call and question. No resource
/// identity or general summary travels across a call. The two destinations
/// are fresh, distinct and local to the checked scalar-input declaration.
pub const ScalarPair = struct {
    scope: u32,
    input: u32,
    target: ledger.Formal,
    source: u32,
    payload: u32,
    // Local slot numbers are not symbols. Preserve the concrete bindings
    // and type checked when this call and its two exits were planned.
    symbols: struct { input: u32, source: u32, payload: u32 },
    ty: sig.PrimType,

    pub fn direct(parsed: *const @import("../referee/call.zig").ParsedCall) bool {
        return !parsed.is_indirect and parsed.args.len == 1 and parsed.args[0].prefix == .by_value and
            !std.mem.startsWith(u8, parsed.callee, "sys_") and @import("sax_trap_report.zig").builtinArgSpec(parsed.callee) == null;
    }

    // Structural expectation only. It cannot substitute for the separate
    // receiver proof checked at the actual call site below.
    fn contract(caller: *const sig.FunctionSig, input: u32, callee: *const sig.FunctionSig, source: u32, payload: u32) ?ScalarPair {
        if (caller.id == callee.id or !caller.return_fallible or source == payload) return null;
        if ((caller.return_cap orelse .by_value) != .by_value or caller.return_nominal != null or caller.return_ty != callee.return_ty) return null;
        if (input >= caller.params.len or input >= caller.param_ids.len or input >= caller.reg_ids.len) return null;
        if (caller.param_ids[input] != caller.reg_ids[input] or parameter(caller.params[input]) != .scalar or caller.params[input].ty != callee.return_ty) return null;
        for ([_]u32{ source, payload }) |id| if (id < caller.params.len or id >= caller.reg_ids.len) return null;
        return .{
            .scope = caller.id,
            .input = input,
            .target = Receivers.scalar(callee) orelse return null,
            .source = source,
            .payload = payload,
            .symbols = .{ .input = caller.param_ids[input], .source = caller.reg_ids[source], .payload = caller.reg_ids[payload] },
            .ty = caller.return_ty,
        };
    }

    pub fn capture(caller: *const sig.FunctionSig, input: u32, checked: *const Receivers, callee: *const sig.FunctionSig, source: u32, payload: u32) ?ScalarPair {
        const pair = contract(caller, input, callee, source, payload) orelse return null;
        const proof = checked.find(callee) orelse return null;
        if (proof != .scalar or !std.meta.eql(proof.scalar, pair.target)) return null;
        return pair;
    }

    fn confirm(self: ScalarPair, unwrap: bool, scope: ?u32, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        if (self.scope != scope or state.incomplete) return error.MissingProof;
        if (self.source == self.payload or self.source >= after.len or self.payload >= after.len) return error.MissingPlace;
        if (state.current(self.source) != null or state.current(self.payload) != null) return error.Occupied;
        const dest = if (unwrap) self.payload else self.source;
        if (after[self.source] != maskOf(.fallible) or after[self.payload] != (if (unwrap) maskOf(.active) else @as(u16, 0))) return error.MissingDestination;
        if (changes.len != 1 or changes[0].reg != dest or changes[0].before != 0 or changes[0].after != after[dest]) return error.UnexpectedChange;
    }
};

pub const ArgumentSite = struct {
    scope: u32,
    from: ledger.Ref,
    target: ledger.Formal,
    returned_by: ?struct { formal: ledger.Formal, destination: u32 } = null,

    pub fn direct(parsed: *const @import("../referee/call.zig").ParsedCall) bool {
        return !parsed.is_indirect and parsed.args.len == 1 and parsed.args[0].prefix == .move and
            !std.mem.startsWith(u8, parsed.callee, "sys_") and @import("sax_trap_report.zig").builtinArgSpec(parsed.callee) == null;
    }

    // The actual argument arm must transfer to its *immediate* formal.
    // A linked relay has no proof in the verified leaf table. A pending
    // edge is usable only inside this batch, and cannot grant admission
    // until the worker join validates the actual relay and sink receipts.
    pub fn resolved(vb: *const @import("verify_body_ctx.zig").VerifyBodyCtx, owner: regs.LabelStateChange, callee: *const sig.FunctionSig, dest: ?u32) ?ArgumentSite {
        const table = vb.metadata.checked_receivers orelse return null;
        const caller = &vb.current_sig.?;
        const state = &vb.local_owners;
        const plans = vb.metadata.exit_plans;
        if (plans.len == 0) return capture(state, caller, owner, table, callee, dest);
        if (caller.id >= plans.len) return null;
        const plan = &plans[caller.id];
        const edge = plan.endpoint(plans, caller.id) orelse return null;
        const next = edge.leaf orelse return null;
        if (edge.relay == null and next.relay == null) return capture(state, caller, owner, table, callee, dest);
        const point = edge.point orelse return null;
        const sink = if (next.relay != null) next.leaf orelse return null else next;
        if (sink.caller != null or sink.read_offset != null or plan.scope.issuer != @as(*const anyopaque, vb.metadata) or
            !std.meta.eql(plan.scope.decl.*, caller.*) or !std.meta.eql(edge.target, Receivers.formal(callee) orelse return null) or
            callee.id >= plans.len or callee != plans[callee.id].scope.decl or
            sink.target.declaration >= plans.len or sink.prechecked(table, plans[sink.target.declaration].scope.decl) == null or
            point.root != owner.reg or dest != point.result or point.root == point.result) return null;
        const token = ledger.Ledger.Single.capture(state, edge.sourceOrigin()) orelse return null;
        if (edge.relay) |via| {
            if (!plainFormal(owner) or !std.meta.eql(Receivers.formal(caller) orelse return null, via.formal)) return null;
        } else if (!token.ref.same(localOwner(state, caller, owner) orelse return null)) return null;
        return .{ .scope = caller.id, .from = token.ref, .target = edge.target };
    }

    fn plainFormal(owner: regs.LabelStateChange) bool {
        return owner.reg == 0 and owner.state == maskOf(.active) and owner.flags == 0 and owner.origins == null and
            owner.locks == 0 and owner.interior_parent == null and owner.interior_first_child == null and owner.interior_root == null;
    }

    pub fn capture(state: *const ledger.Ledger, caller: *const sig.FunctionSig, owner: regs.LabelStateChange, receivers: *const Receivers, callee: *const sig.FunctionSig, dest: ?u32) ?ArgumentSite {
        if (caller.id == callee.id or dest == owner.reg) return null;
        const checked = receivers.find(callee) orelse return null;
        const target = Receivers.formal(callee) orelse return null;
        const proof = switch (checked) {
            .owned, .returns_input => |f| f,
            .scalar, .read => return null,
        };
        if (!std.meta.eql(proof, target)) return null;
        const ref = localOwner(state, caller, owner) orelse return null;
        const identity = checked == .returns_input and !state.incomplete and
            dest != null and dest.? >= caller.params.len and dest.? < caller.reg_ids.len and
            owner.state == maskOf(.active) and !state.receivedAt(owner.reg) and
            callee.return_cap == .move and callee.return_ty == .ptr and callee.return_nominal == null;
        return .{
            .scope = caller.id,
            .from = ref,
            .target = target,
            .returned_by = if (identity) .{ .formal = proof, .destination = dest.? } else null,
        };
    }
};

/// One resolved call only. Until the typed result agrees, the original
/// resource still has its one duty. Commit the handoff and direct return
/// together as a move, not a settled argument plus a fresh acquisition.
pub const ReturnedInput = struct {
    site: ArgumentSite,
    root: ledger.ResourceId,
    to: u32,

    fn confirm(self: ReturnedInput, scope: ?u32, state: *ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        const source = self.site.from.place;
        const target = self.site.returned_by orelse return error.MissingProof;
        if (scope != self.site.scope or !std.meta.eql(self.site.target, target.formal)) return error.MissingProof;
        if (target.destination != self.to) return error.MissingDestination;
        if (state.incomplete or state.localHeap(source) != self.root or state.receivedAt(source)) return error.StaleBinding;
        if (self.to == source or self.to >= after.len or state.current(self.to) != null) return error.MissingDestination;
        try LocalPlan.expectConsumed(after, source);
        if (after[self.to] != maskOf(.active) or changes.len != 2) return error.UnexpectedChange;
        // diffState is sorted by local slot, not by argument order.
        const a = changes[@intFromBool(source > self.to)];
        const b = changes[@intFromBool(source < self.to)];
        if (a.reg != source or a.before != maskOf(.active) or a.after != after[source] or
            b.reg != self.to or b.before != 0 or b.after != after[self.to]) return error.UnexpectedChange;
        _ = try state.apply(.{ .move = .{ .from = self.site.from, .to = self.to } });
    }
};

/// A final result slot, not a claim about the caller's own bindings.
/// The name cross-checks the typed operand but never identifies a resource.
pub const ResultSite = struct {
    scope: u32,
    from: ledger.Ref,
    name: []const u8,

    pub fn capture(state: *const ledger.Ledger, decl: *const sig.FunctionSig, owner: regs.LabelStateChange, name: []const u8, next: ?isa.InstKind) ?ResultSite {
        if (next) |kind| if (site(kind) != .declaration) return null;
        if (decl.is_ffi_wrapper or (decl.kind != .normal and decl.kind != .exported)) return null;
        if (decl.return_cap != .move or decl.return_fallible or decl.return_ty != .ptr or decl.return_nominal != null) return null;
        const ref = localOwner(state, decl, owner) orelse return null;
        return .{ .scope = decl.id, .from = ref, .name = name };
    }

    fn matches(self: ResultSite, operand: isa.Operand) bool {
        return switch (operand) {
            .reg => |id| id == self.from.place,
            .text => |name| std.mem.eql(u8, self.name, name),
            else => false,
        };
    }
};

/// One typed pointer store already checked by the ordinary address and
/// value arms. The witness is consumed by the very next instruction.
/// This records a register-level relation, not a heap layout or drop plan.
pub const CheckedStore = struct {
    into: ledger.Ref,
    from: ledger.Ref,

    pub fn capture(state: *const ledger.Ledger, item: *const isa.Instruction, value: u32, flags: []const u8) ?CheckedStore {
        const ops = item.operands;
        if (item.kind != .store or ops[0] != .reg or ops[2] != .text or ops[3] != .ty or
            sig.primTypeFromTag(ops[3].ty) != .ptr) return null;
        const dest = ops[0].reg;
        if (dest >= flags.len or value >= flags.len or flags[dest] != 0 or flags[value] != 0) return null;
        const parent = state.localHeap(dest) orelse return null;
        const child = state.localHeap(value) orelse return null;
        if (parent == child) return null;
        return .{ .into = state.current(dest).?.ref, .from = state.current(value).?.ref };
    }

    fn matches(self: CheckedStore, item: *const isa.Instruction) bool {
        const ops = item.operands;
        return item.kind == .transfer and ops[0] == .reg and ops[1] == .reg and
            ops[0].reg == self.into.place and ops[1].reg == self.from.place;
    }
};

/// Static operand shape shared by preselection and typed capture. The
/// latter must still supply the current owner, extent and store proof.
const FieldShape = struct {
    root: u32,
    offset: u64,
    ty: sig.PrimType,

    fn decode(item: *const isa.Instruction) ?FieldShape {
        const base: usize = switch (item.kind) {
            .load => 1,
            .store => 0,
            else => return null,
        };
        const ops = item.operands;
        if (ops[base] != .reg or ops[base + 1] != .imm_u64 or ops[3] != .ty) return null;
        return .{
            .root = ops[base].reg,
            .offset = ops[base + 1].imm_u64,
            .ty = sig.primTypeFromTag(ops[3].ty) orelse return null,
        };
    }

    fn fits(self: FieldShape, extent: u64) bool {
        const width = IntegerBinding.width(self.ty) orelse return false;
        return self.offset <= extent and width <= extent - self.offset and self.offset % width == 0;
    }
};

/// A store and a load can be separated only by ordinary register copies.
/// This is a shape filter shared by preselection and the typed walk, not
/// a proof of copying: only a committed fresh integer copy can carry it.
fn fieldTransparent(item: *const isa.Instruction) bool {
    const ops = item.operands;
    return item.kind == .assign and ops[0] == .reg and ops[1] == .reg and
        ops[0].reg != ops[1].reg and ops[2] == .none and ops[3] == .none;
}

/// An initialized integer field is a property of this binding generation,
/// not of its address, byte count or register. It has one consumer in the
/// same straight-line block and is never stored in the CFG or emitted.
pub const IntegerField = struct {
    scope: u32,
    owner: ledger.Ref,
    token: ledger.ResourceId,
    extent: u64,
    offset: u64,
    ty: sig.PrimType,

    fn same(self: IntegerField, other: IntegerField) bool {
        return self.owner.same(other.owner) and self.token == other.token and self.scope == other.scope and
            self.extent == other.extent and self.offset == other.offset and self.ty == other.ty;
    }

    fn current(self: IntegerField, state: *const ledger.Ledger) bool {
        if (state.incomplete or state.trial != null or state.localHeap(self.owner.place) != self.token or
            state.receivedAt(self.owner.place)) return false;
        return (state.directCount(self.owner) catch return false) == 0;
    }
};

/// Not a resource ID: this names a checked, by-value integer in one
/// declaration and verifier domain. Neither an ephemeral flag nor an
/// untracked temporary can mint a binding. Only loop controls admit i1.
const IntegerBinding = struct {
    domain: *const ledger.Session,
    scope: u32,
    at: u32,
    symbol: u32,
    ty: sig.PrimType,

    fn width(ty: sig.PrimType) ?u32 {
        return switch (ty) {
            .i8, .u8, .i16, .u16, .i32, .u32, .i64, .u64 => sig.primTypeBytes(ty),
            else => null,
        };
    }

    fn named(state: *const ledger.Ledger, decl: *const sig.FunctionSig, at: u32, ty: sig.PrimType) ?IntegerBinding {
        if (at >= decl.reg_ids.len or (ty != .i1 and width(ty) == null)) return null;
        return .{ .domain = state.session, .scope = decl.id, .at = at, .symbol = decl.reg_ids[at], .ty = ty };
    }

    fn formalSymbol(decl: *const sig.FunctionSig, at: u32) ?u32 {
        if (at >= decl.params.len or at >= decl.param_ids.len or at >= decl.reg_ids.len) return null;
        if (decl.param_ids[at] != decl.reg_ids[at] or parameter(decl.params[at]) != .scalar) return null;
        return decl.param_ids[at];
    }

    fn formal(state: *const ledger.Ledger, decl: *const sig.FunctionSig, at: u32) ?IntegerBinding {
        _ = formalSymbol(decl, at) orelse return null;
        return named(state, decl, at, decl.params[at].ty);
    }

    // Only used for a fresh straight-line projection. Even a spent
    // resource/view binding precludes treating that slot as single-use.
    fn current(self: IntegerBinding, state: *const ledger.Ledger, scope: ?u32) bool {
        return self.domain == state.session and self.scope == scope and width(self.ty) != null and
            !state.incomplete and state.trial == null and !state.bindings.contains(self.at);
    }
};

/// Compile-only experiment for exactly two declarations and two by-value
/// inputs. One frame per worker body, one write per declaration, no global
/// sampler. An observed value is never an exit receipt or a call authority.
pub const TestValueEdge = if (!is_test) void else struct {
    const Self = @This();
    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
    const Projection = ExitPlan.LocalDeclaration.Projection;
    const Argument = struct { actual: u32, symbol: u32, ty: sig.PrimType, formal: u32 };
    const Call = struct {
        target: u32,
        args: [2]Argument,
        created: regs.RegStateChange,
    };
    const End = struct {
        issuer: *const anyopaque,
        signature: sig.FunctionSig,
        input: []const isa.Instruction,
        terminal: *const isa.Instruction,
        returned: regs.RegStateChange,
        evidence: union(enum) { caller: Call, leaf: Projection },

        fn matches(self: End, scope: ExitPlan.Scope, out: []const regs.AnnotatedInstruction) bool {
            if (!ExitPlan.CallProof.matchesScope(&self, scope) or out.len != self.input.len or
                out[0].delta.changes.len != 0 or self.terminal.kind != .return_) return false;
            const last = out[out.len - 1];
            if (last.base.kind != .return_ or last.delta.changes.len != 1 or
                !std.meta.eql(self.returned, last.delta.changes[0])) return false;
            switch (self.evidence) {
                .leaf => |leaf| return out.len == 2 and self.returned.reg == leaf.result_slot,
                .caller => |call| return out.len == 3 and self.input[1].kind == .call and
                    out[1].base.kind == .call and out[1].delta.changes.len == 1 and
                    std.meta.eql(call.created, out[1].delta.changes[0]) and call.created.reg == self.returned.reg,
            }
        }
    };

    // The mapping is observed at the actual argument loop, not inferred
    // from equal types or a caller/leaf slot number coincidence.
    fn source(call: Call, leaf: Projection, caller: *const sig.FunctionSig, target: *const sig.FunctionSig) ?u32 {
        if (target.id == caller.id or call.target != target.id or leaf.declaration != target.id or
            leaf.formal >= 2 or leaf.copied_at != null or leaf.result_slot != leaf.formal or
            leaf.symbol != leaf.result_symbol or leaf.ty != target.return_ty or leaf.ty != caller.return_ty or
            target.params.len != 2 or caller.params.len != 2 or call.args[0].actual == call.args[1].actual) return null;
        for (call.args, 0..) |arg, i| {
            if (arg.actual >= 2 or arg.symbol != (IntegerBinding.formalSymbol(caller, arg.actual) orelse return null) or
                arg.formal != (IntegerBinding.formalSymbol(target, @intCast(i)) orelse return null) or
                arg.ty != caller.params[arg.actual].ty or arg.ty != target.params[i].ty or IntegerBinding.width(arg.ty) == null)
                return null;
        }
        const picked = call.args[leaf.formal];
        if (picked.formal != leaf.symbol or picked.ty != leaf.ty) return null;
        return picked.actual;
    }

    const Slot = union(enum) {
        empty,
        observed: End,
        duplicate,

        fn put(self: *Slot, end: End) void {
            self.* = if (self.* == .empty) .{ .observed = end } else .duplicate;
        }

        fn get(self: *const Slot) ?*const End {
            return if (self.* == .observed) &self.observed else null;
        }
    };

    issuer: *const regs.CollectResult,
    input: []const isa.Instruction,
    caller: u32,
    ends: [2]Slot = @splat(.empty),

    pub fn read(self: *const Self, metadata: *const regs.CollectResult, input: []const isa.Instruction, result: *const regs.VerifyOk) ?u32 {
        const starts = metadata.function_starts.items;
        if (metadata != self.issuer or metadata.exit_plans.len != 0 or !std.meta.eql(self.input, input) or
            self.caller >= 2 or starts.len != 2 or starts[0] != 0 or starts[1] >= input.len or
            result.function_sigs.len != 2 or result.annotated.len != input.len) return null;
        for (&self.ends, starts, 0..) |*entry, start, i| {
            const limit = if (i == 0) starts[1] else input.len;
            const decl = &result.function_sigs[i];
            if (start >= limit or decl.id != i or !(entry.get() orelse return null).matches(.{
                .issuer = metadata,
                .input = input[start..limit],
                .decl = decl,
            }, result.annotated[start..limit])) return null;
        }
        const other = 1 - self.caller;
        const a = self.ends[self.caller].observed.evidence;
        const b = self.ends[other].observed.evidence;
        if (a != .caller or b != .leaf) return null;
        return source(a.caller, b.leaf, &result.function_sigs[self.caller], &result.function_sigs[other]);
    }

    pub const Frame = struct {
        scope: ExitPlan.Scope,
        initial: [2]IntegerBinding,
        args: [2]Argument = undefined,
        seen: usize = 0,
        target_id: ?u32 = null,
        call: ?Call = null,

        pub fn begin(batch: *const Self, vb: *const Context) ?Frame {
            const decl = if (vb.current_sig) |*d| d else return null;
            if (vb.metadata != batch.issuer or !vb.isOrdinaryTextBody() or !vb.check_exit_leaks or
                vb.metadata.exit_plans.len != 0 or vb.metadata.sigs.items.len != 2 or decl.id >= 2 or
                decl.params.len != 2 or decl.is_variadic or decl.ignored or decl.should_panic or
                decl.return_fallible or decl.return_nominal != null or (decl.return_cap orelse .by_value) != .by_value or
                IntegerBinding.width(decl.return_ty) == null) return null;
            const caller = decl.id == batch.caller;
            const n: usize = if (caller) 3 else 2;
            const parent = &vb.metadata.sigs.items[decl.id];
            const rest = vb.instructions[vb.current_function_start..];
            if (!std.meta.eql(parent.*, decl.*) or rest.len < n or decl.reg_ids.len != n or
                (!caller and decl.kind != .normal)) return null;
            const facts = IntegerFacts{};
            return .{
                .scope = .{ .issuer = vb.metadata, .decl = parent, .input = rest[0..n] },
                .initial = .{ facts.source(vb, 0) orelse return null, facts.source(vb, 1) orelse return null },
            };
        }

        pub fn argument(self: *Frame, vb: *const Context, target: ?*const sig.FunctionSig, position: usize, actual: u32, dest: ?u32) void {
            const index = self.seen;
            self.seen = 3; // any dropped, repeated or reordered observation stays unproved
            const callee = target orelse return;
            if (self.scope.input.len != 3 or position != index or index >= 2 or actual >= 2 or dest != 2 or callee.params.len != 2 or
                callee.id != 1 - self.scope.decl.id or callee != &vb.metadata.sigs.items[callee.id] or
                !IntegerFacts.typed(vb, 2, .fresh)) return;
            const facts = IntegerFacts{};
            const current = facts.source(vb, actual) orelse return;
            if (!std.meta.eql(current, self.initial[actual]) or current.ty != callee.params[index].ty) return;
            self.target_id = callee.id;
            self.args[index] = .{
                .actual = actual,
                .symbol = current.symbol,
                .ty = current.ty,
                .formal = IntegerBinding.formalSymbol(callee, @intCast(index)) orelse return,
            };
            self.seen = index + 1;
        }

        pub fn committed(self: *Frame, batch: *Self, vb: *const Context, raw: *const isa.Instruction, plan: LocalPlan, changes: []const regs.RegStateChange, returned: ?u32) void {
            const decl = self.scope.decl;
            const body = self.scope.input;
            if (changes.len != 1 or self.scope.issuer != @as(*const anyopaque, vb.metadata) or
                !std.meta.eql(decl.*, vb.current_sig.?)) return;
            const change = changes[0];
            if (raw == &body[1] and raw.kind == .call and body.len == 3 and plan == .boundary and
                plan.boundary == .call and self.seen == 2 and change.reg == 2 and change.before == 0 and
                change.after == maskOf(.active) and IntegerFacts.typed(vb, 2, .active))
            {
                self.call = .{ .args = self.args, .target = self.target_id orelse return, .created = change };
                return;
            }
            if (raw != &body[body.len - 1] or raw.kind != .return_ or !vb.terminated or returned != change.reg or
                change.before != maskOf(.active) or change.after != maskOf(.consumed) or
                !IntegerFacts.typed(vb, change.reg, .returned)) return;
            var end = End{
                .issuer = vb.metadata,
                .signature = decl.*,
                .input = body,
                .terminal = raw,
                .returned = change,
                .evidence = undefined,
            };
            if (decl.id == batch.caller) {
                // Observe only the typed return. Never turn the ordinary
                // call boundary back into a locally settled projection.
                if (!vb.local_owners.incomplete or plan != .needs or plan.needs != .normal_exit or change.reg != 2) return;
                end.evidence = .{ .caller = self.call orelse return };
            } else {
                if (plan != .scalar_result or change.reg >= 2) return;
                const facts = IntegerFacts{ .initial = self.initial[0], .remaining = self.initial[1..] };
                const named = self.initial[change.reg].symbol;
                const result = plan.scalar_result;
                if (!facts.localExit(vb, result, null, named)) return;
                end.evidence = .{ .leaf = Projection.freeze(self.scope, &vb.local_owners, &facts, named, result, null) orelse return };
            }
            batch.ends[decl.id].put(end);
        }
    };
};

test "text dispatch: candidate value edge requires both ordered arguments and the actual leaf" {
    const expect = std.testing.expect;
    const params = [_]sig.ParamSpec{
        .{ .name = "base", .ty = .i32, .cap = .by_value },
        .{ .name = "fee", .ty = .i32, .cap = .by_value },
    };
    const a = [_]u32{ 7, 8 };
    const b = [_]u32{ 9, 10 };
    const caller = sig.FunctionSig{ .id = 0, .name = "bill", .kind = .exported, .params = &params, .reg_ids = &a, .param_ids = &a, .return_ty = .i32, .return_cap = null, .entry_inst_idx = 0, .is_ffi_wrapper = false };
    var target = caller;
    target.id = 1;
    target.kind = .normal;
    target.reg_ids = &b;
    target.param_ids = &b;
    const leaf = ExitPlan.LocalDeclaration.Projection{ .declaration = 1, .formal = 0, .symbol = 9, .result_slot = 0, .result_symbol = 9, .ty = .i32, .copied_at = null };
    var call = TestValueEdge.Call{ .target = 1, .created = .{ .reg = 2, .before = 0, .after = maskOf(.active) }, .args = .{
        .{ .actual = 1, .symbol = 8, .ty = .i32, .formal = 9 },
        .{ .actual = 0, .symbol = 7, .ty = .i32, .formal = 10 },
    } };
    try expect(TestValueEdge.source(call, leaf, &caller, &target) == 1);
    std.mem.swap(TestValueEdge.Argument, &call.args[0], &call.args[1]);
    try expect(TestValueEdge.source(call, leaf, &caller, &target) == null);
    std.mem.swap(TestValueEdge.Argument, &call.args[0], &call.args[1]);
    call.args[1].ty = .u32;
    try expect(TestValueEdge.source(call, leaf, &caller, &target) == null);

    const issuers = [_]u8{ 0, 0 };
    const body = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.return_, 2, 2, null, ""),
    };
    var delta = [_]regs.RegStateChange{.{ .reg = 0, .before = maskOf(.active), .after = maskOf(.consumed) }};
    const out = [_]regs.AnnotatedInstruction{
        .{ .base = body[0], .delta = regs.emptyRegStateDelta(), .gas_step_cost = 0 },
        .{ .base = body[1], .delta = .{ .changes = &delta }, .gas_step_cost = 1 },
    };
    const actual = TestValueEdge.End{
        .issuer = &issuers[0],
        .signature = target,
        .input = &body,
        .terminal = &body[1],
        .returned = delta[0],
        .evidence = .{ .leaf = leaf },
    };
    var scope = ExitPlan.Scope{ .issuer = actual.issuer, .decl = &target, .input = &body };
    var slot: TestValueEdge.Slot = .empty;
    try expect(slot.get() == null);
    slot.put(actual);
    try expect(slot.get().?.matches(scope, &out));
    scope.issuer = &issuers[1];
    try expect(!slot.get().?.matches(scope, &out));
    scope.issuer = actual.issuer;
    delta[0].reg = 1;
    try expect(!slot.get().?.matches(scope, &out));
    slot.put(actual);
    try expect(slot.get() == null);
}

const AccessPhase = enum { before, after };

/// Only exact, normalized i64 operands. The declaration of the consumer
/// cannot supply the type of an unknown producer. Partial or unchecked
/// arithmetic (including variable operands) therefore stays unprojected.
const Calculation = struct {
    op: isa.OpKind,
    left: i64,
    right: i64,
    value: i64,

    fn exact(kind: isa.OpKind, left: i64, right: i64) ?Calculation {
        const value = switch (kind) {
            .add => std.math.add(i64, left, right) catch return null,
            .sub => std.math.sub(i64, left, right) catch return null,
            .mul => std.math.mul(i64, left, right) catch return null,
            else => return null,
        };
        return .{ .op = kind, .left = left, .right = right, .value = value };
    }

    // Operand normalization is identical before/after localization;
    // only the destination moves into the function's register space.
    fn matches(self: Calculation, item: *const isa.Instruction) bool {
        const ops = item.operands;
        return item.kind == .op and item.op_kind == self.op and ops[0] == .reg and
            ops[1] == .imm_i64 and ops[1].imm_i64 == self.left and
            ops[2] == .imm_i64 and ops[2].imm_i64 == self.right and ops[3] == .none;
    }

    fn capture(item: *const isa.Instruction) ?Calculation {
        const ops = item.operands;
        if (item.kind != .op or ops[0] != .reg or ops[1] != .imm_i64 or ops[2] != .imm_i64 or ops[3] != .none)
            return null;
        return exact(item.op_kind orelse return null, ops[1].imm_i64, ops[2].imm_i64);
    }
};

/// The legacy operation arm records only the generic untracked mask.
/// Treat that as a postcondition, never as proof of an integer. Only a
/// freshly committed calculation issues this one-instruction receipt.
pub const Calculated = struct {
    dest: IntegerBinding,
    expression: Calculation,

    fn matches(self: Calculated, state: *const ledger.Ledger, decl: *const sig.FunctionSig, at: u32) bool {
        if (decl.return_ty != .i64 or decl.return_nominal != null or decl.return_fallible or
            (decl.return_cap orelse .by_value) != .by_value) return false;
        return self.dest.ty == .i64 and self.dest.at == at and at >= decl.params.len and
            at < decl.reg_ids.len and decl.reg_ids[at] == self.dest.symbol and self.dest.current(state, decl.id);
    }
};

/// An ordinary value exit is a typed claim about one completed path,
/// not a boolean that can double as an ownership handoff. Capture the
/// operand before the typed arm and confirm its exact register effect.
pub const ScalarResult = struct {
    const Source = union(enum) {
        binding: struct { at: u32, name: []const u8, calculated: ?Calculated = null },
        decimal: i64,
    };

    pub const Observation = union(enum) {
        unverified,
        owed: ledger.Ref,
        settled: ScalarResult,
    };

    domain: *const ledger.Session,
    scope: u32,
    ty: sig.PrimType,
    source: Source,

    /// Match the normalized integer text consumed by the native path.
    /// Do not infer a type from an arbitrary unbound expression, a
    /// pointer prefix, a float, or an implicit narrowing conversion.
    fn decimal(ty: sig.PrimType, operand: isa.Operand) ?i64 {
        if (operand != .text or IntegerBinding.width(ty) == null) return null;
        const raw = operand.text;
        if (raw.len == 0) return null;
        const digits = if (raw[0] == '-') raw[1..] else raw;
        if (digits.len == 0) return null;
        for (digits) |digit| if (!std.ascii.isDigit(digit)) return null;
        const value = std.fmt.parseInt(i64, raw, 10) catch return null;
        const fits = switch (ty) {
            .i8 => std.math.cast(i8, value) != null,
            .i16 => std.math.cast(i16, value) != null,
            .i32 => std.math.cast(i32, value) != null,
            .i64 => true,
            .u8 => std.math.cast(u8, value) != null,
            .u16 => std.math.cast(u16, value) != null,
            .u32 => std.math.cast(u32, value) != null,
            .u64 => value >= 0,
            else => false,
        };
        return if (fits) value else null;
    }

    fn literal(decl: *const sig.FunctionSig, operand: isa.Operand) ?Source {
        if ((decl.return_cap orelse .by_value) != .by_value or decl.return_nominal != null or decl.return_fallible)
            return null;
        return .{ .decimal = decimal(decl.return_ty, operand) orelse return null };
    }

    // The native gate may select a domain, but must not issue a
    // receipt on syntax alone. Reuse the exact typed literal rule.
    pub fn literalDomain(decl: *const sig.FunctionSig, item: *const isa.Instruction) bool {
        if (item.kind != .return_ or literal(decl, item.operands[0]) == null) return false;
        for (item.operands[1..]) |value| if (value != .none) return false;
        return true;
    }

    pub fn observe(
        vb: *const @import("verify_body_ctx.zig").VerifyBodyCtx,
        item: *const isa.Instruction,
        operand: @import("verify_body_arms_call_return.zig").ReturnOperand,
        previous: ?Calculated,
    ) Observation {
        if (item.kind != .return_ or !vb.isOrdinaryTextBody() or !vb.check_exit_leaks or vb.local_owners.incomplete)
            return .unverified;
        const decl = &vb.current_sig.?;
        const source: Source = switch (operand) {
            .binding => |bound| blk: {
                const value = if (previous) |result| ready: {
                    if (bound.id != result.dest.at) break :ready null;
                    if (!result.matches(&vb.local_owners, decl, bound.id) or !IntegerFacts.typed(vb, bound.id, .computed))
                        return .unverified;
                    break :ready result;
                } else null;
                break :blk .{ .binding = .{ .at = bound.id, .name = bound.name, .calculated = value } };
            },
            .literal => literal(decl, item.operands[0]) orelse return .unverified,
            .unknown => return .unverified,
        };
        const account = switch (source) {
            .binding => |bound| if (bound.calculated != null)
                vb.local_owners.exit()
            else
                @import("clear_borrow_ctx.zig").localValueExit(vb, bound.at, .ordinary),
            .decimal => vb.local_owners.exit(),
        };
        return switch (account) {
            .unverified => .unverified,
            .owed => |ref| .{ .owed = ref },
            .settled => .{ .settled = .{
                .domain = vb.local_owners.session,
                .scope = decl.id,
                .ty = decl.return_ty,
                .source = source,
            } },
        };
    }

    fn matches(self: ScalarResult, operand: isa.Operand) bool {
        return switch (self.source) {
            .binding => |bound| switch (operand) {
                .reg => |at| at == bound.at,
                .text => |name| std.mem.eql(u8, name, bound.name),
                else => false,
            },
            .decimal => |n| n == decimal(self.ty, operand),
        };
    }

    fn confirm(self: ScalarResult, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        if (self.scope != evidence.scope or self.domain != state.session) return error.StaleBinding;
        if (state.exit() != .settled or !std.meta.eql(self, evidence.scalar_result orelse return error.MissingProof))
            return error.MissingProof;
        switch (self.source) {
            .decimal => if (changes.len != 0) return error.UnexpectedChange,
            .binding => |bound| {
                if (bound.calculated) |issued| {
                    // The existing typed return copies this exact result.
                    if (issued.dest.at != bound.at or !issued.dest.current(state, self.scope) or
                        issued.dest.ty != self.ty or self.ty != .i64 or changes.len != 0 or bound.at >= after.len or
                        after[bound.at] != maskOf(.untracked) or state.bindings.contains(bound.at))
                        return error.UnexpectedChange;
                    return;
                }
                if (changes.len != 1 or changes[0].reg != bound.at or changes[0].before != maskOf(.active) or
                    changes[0].after != maskOf(.consumed)) return error.UnexpectedChange;
                try LocalPlan.expectConsumed(after, bound.at);
            },
        }
    }
};

// Structural eligibility only. Each local action must still have a
// complete plan and agree with the actual typed update during the walk.
pub fn straight(items: []const isa.Instruction) []const isa.Instruction {
    for (items, 0..) |*item, i| switch (rule(item.kind)) {
        .acquire, .lend, .end_or_release, .copy_or_move, .no_resource => {},
        else => return items[i..],
    };
    return &.{};
}

pub const Linear = struct {
    head: u32,
    done: u32,
    // Indices in the body, excluding its declaration.
    header: usize,
    branch: usize,
    // Storage reservation from the existing loop recognizer only. A
    // temporary pair is not proof until both successors close the trial.
    temporary_pairs: usize = 0,

    pub fn identify(items: []const isa.Instruction) ?Linear {
        const entry = straight(items);
        if (entry.len < 2 or entry[0].kind != .jmp or entry[1].kind != .label) return null;
        const head = entry[1].operands[1].label;
        if (entry[0].operands[1].label != head) return null;
        const tail = straight(entry[2..]);
        if (tail.len < 2 or tail[0].kind != .br or tail[1].kind != .label) return null;
        const done = tail[1].operands[1].label;
        const a = tail[0].operands[1].label;
        const b = tail[0].operands[3].label;
        if (head == done or !((a == head and b == done) or (b == head and a == done))) return null;
        const exit = straight(tail[2..]);
        if (exit.len != 1 or exit[0].kind != .return_) return null;
        return .{ .head = head, .done = done, .header = items.len - entry.len + 1, .branch = items.len - tail.len };
    }
};

/// Frozen once, after collecting declarations and before walking the
/// bodies. A block is a slice through its explicit terminator, never an
/// inferred fallthrough. The structural plan is not an exit receipt.
pub const ExitPlan = struct {
    pub const Scope = struct {
        issuer: *const anyopaque,
        input: []const isa.Instruction,
        decl: *const sig.FunctionSig,
    };

    // Call endpoints already carry this evidence. For each other body,
    // publish a shallow header only at its final verified terminal. The
    // nested slices belong to the transferred signature, not the worker.
    pub const LocalDeclaration = struct {
        // A local return, never an edge or a callee summary. Keep the
        // original parameter and the actual consumed slot separately,
        // without retaining the worker's ledger or any new allocation.
        const DirectInput = struct {
            formal: u32, // actual input slot, not necessarily returned
            slot: u32, // the terminal's consumed slot
            symbol: u32, // original input symbol
            ty: sig.PrimType,

            // Both bindings are worker-local. Snapshot them only after
            // the typed assignment committed, not from a merged edit.
            const Copy = struct { from: IntegerBinding, to: IntegerBinding };

            // Called only after localExit has checked the complete partition
            // and seal has accepted this declaration's unique terminal.
            fn capture(decl: *const sig.FunctionSig, state: *const ledger.Ledger, facts: *const IntegerFacts, name: u32, result: ScalarResult, copy: ?Copy) ?DirectInput {
                if (result.scope != decl.id or result.domain != state.session or result.ty != decl.return_ty or
                    result.source != .binding or result.source.binding.calculated != null or
                    facts.locals.count() != @intFromBool(copy != null) or state.bindings.count() != 0) return null;
                const slot = result.source.binding.at;
                const output = facts.lookup(state, decl, slot) orelse return null;
                if (output.symbol != name or output.ty != result.ty) return null;
                const input = if (copy) |step| source: {
                    if (slot < decl.params.len or !std.meta.eql(output, step.to) or
                        !std.meta.eql(step.from, facts.lookup(state, decl, step.from.at) orelse return null)) return null;
                    break :source step.from;
                } else output;
                if (input.at >= decl.params.len or input.ty != result.ty or
                    !std.meta.eql(input, facts.frozenInput(input.at) orelse return null)) return null;
                return .{ .formal = input.at, .slot = slot, .symbol = input.symbol, .ty = input.ty };
            }

            fn matches(self: DirectInput, decl: *const sig.FunctionSig, name: u32, body: []const regs.AnnotatedInstruction) bool {
                if ((body.len != 2 and body.len != 3) or body[body.len - 1].base.kind != .return_) return false;
                const symbol = IntegerBinding.formalSymbol(decl, self.formal) orelse return false;
                if (self.symbol != symbol or IntegerBinding.width(self.ty) == null or
                    self.ty != decl.params[self.formal].ty or self.ty != decl.return_ty or
                    self.slot >= decl.reg_ids.len or decl.reg_ids[self.slot] != name or
                    !onlyChange(body[body.len - 1].delta.changes, self.slot, maskOf(.active), maskOf(.consumed))) return false;
                if (body.len == 2) return self.formal == self.slot;
                // The assignment delta records only the destination. Match
                // the actual localized source operand as well, even when
                // another formal has the very same type.
                const step = &body[1];
                const ops = step.base.operands;
                return self.slot >= decl.params.len and step.base.kind == .assign and
                    ops[1] == .reg and ops[1].reg == self.formal and ops[0] == .reg and ops[0].reg == self.slot and
                    onlyChange(step.delta.changes, self.slot, 0, maskOf(.active));
            }
        };

        // Test-only, read after the actual terminal and declaration have
        // been checked. No worker pointer, caller summary or call authority.
        pub const Projection = struct {
            declaration: u32,
            formal: u32,
            symbol: u32,
            ty: sig.PrimType,
            result_slot: u32,
            result_symbol: u32,
            copied_at: ?usize,

            const Copy = struct { at: usize, from: IntegerBinding, to: IntegerBinding };

            // The live bindings are available only on the worker. Keep
            // the original parameter, not merely the last numeric slot.
            fn freeze(scope: Scope, state: *const ledger.Ledger, facts: *const IntegerFacts, named: u32, result: ScalarResult, copy: ?Copy) ?Projection {
                const decl = scope.decl;
                if (result.domain != state.session or result.scope != decl.id or result.ty != decl.return_ty or
                    result.source != .binding or result.source.binding.calculated != null or state.bindings.count() != 0)
                    return null;
                const dest = facts.lookup(state, decl, result.source.binding.at) orelse return null;
                if (dest.symbol != named or dest.ty != result.ty) return null;
                const source = if (copy) |c| from: {
                    if (!std.meta.eql(c.to, dest) or dest.at < decl.params.len or c.at == 0 or
                        c.at >= scope.input.len or c.at + 1 >= scope.input.len) return null;
                    // Check the selected copy against its own source site;
                    // two identical-width formals are not interchangeable.
                    const assignment = &scope.input[c.at];
                    if (assignment.kind != .assign or assignment.operands[0] != .reg or assignment.operands[0].reg != dest.symbol or
                        assignment.operands[1] != .reg or assignment.operands[1].reg != c.from.symbol) return null;
                    break :from c.from;
                } else dest;
                if (source.at >= decl.params.len or source.ty != result.ty or
                    !std.meta.eql(source, facts.lookup(state, decl, source.at) orelse return null)) return null;
                const entry = if (source.at == 0) facts.initial orelse return null else if (source.at <= facts.remaining.len)
                    facts.remaining[source.at - 1]
                else
                    return null;
                if (!std.meta.eql(entry, source)) return null;
                return .{
                    .declaration = decl.id,
                    .formal = source.at,
                    .symbol = source.symbol,
                    .ty = source.ty,
                    .result_slot = dest.at,
                    .result_symbol = dest.symbol,
                    .copied_at = if (copy) |c| c.at else null,
                };
            }
        };

        end: ?struct {
            issuer: *const anyopaque,
            signature: sig.FunctionSig,
            input: []const isa.Instruction,
            terminal: *const isa.Instruction,
            original: ?DirectInput = null,
            projection: if (is_test) ?Projection else void = if (is_test) null else {},
        } = null,

        fn record(self: *LocalDeclaration, scope: Scope, terminal: *const isa.Instruction, original: ?DirectInput) !void {
            if (self.end != null) return error.DuplicateTextDeclaration;
            self.end = .{ .issuer = scope.issuer, .signature = scope.decl.*, .input = scope.input, .terminal = terminal, .original = original };
        }

        pub fn require(self: *const LocalDeclaration, transferred: Scope) !void {
            const receipt = if (self.end) |*end| end else return error.MissingTextDeclaration;
            if (!CallProof.matchesScope(receipt, transferred)) return error.WrongTextDeclaration;
        }

        // Use only the transferred signature. The final annotation checks
        // an existing receipt; it cannot tell us which input was selected.
        pub fn requireMerged(self: *const LocalDeclaration, transferred: Scope, plan: *const ExitPlan, body: []const regs.AnnotatedInstruction) !void {
            try self.require(transferred);
            const receipt = &self.end.?;
            if (plan.inputProjection()) |projection| {
                const value = receipt.original orelse return error.MissingTextSource;
                if (plan.scope.issuer != transferred.issuer or !std.meta.eql(plan.scope.input, transferred.input) or
                    receipt.terminal.kind != .return_ or body.len != transferred.input.len or
                    !value.matches(transferred.decl, projection.name, body)) return error.WrongTextValueDelta;
            } else if (receipt.original != null) return error.WrongTextDeclaration;
        }

        pub fn projectedInput(self: *const LocalDeclaration, transferred: Scope, offset: usize) ?Projection {
            if (!is_test) return null;
            self.require(transferred) catch return null;
            if (offset != transferred.input.len - 1) return null;
            return self.end.?.projection;
        }
    };

    /// A failed *selection* obligation, never a verifier verdict. Offsets
    /// are relative to the current declaration, including its header. A
    /// composite domain (e.g. a loop) is anchored to its entry, not to a
    /// guessed failing instruction inside it.
    pub const Requirement = struct {
        pub const Kind = enum {
            declaration,
            fallible_contract,
            explicit_terminator,
            trailing_block,
            formal_effect,
            direct_call,
            calculation_contract,
            calculation_operands,
            result_binding,
            scalar_contract,
            local_producer,
            field_pair,
            fresh_binding,
            disjoint_move,
            loop_invariant,
            branch_contract,
            split_owner,
            split_loan,
            successors,
            explicit_block,
            separate_exit,
            predecessor,
            joint_exit,
        };
        kind: Kind,
        at: usize,
        predecessor: ?usize = null,

        fn need(kind: Kind, at: usize) Requirement {
            return .{ .kind = kind, .at = at };
        }

        pub fn belongs(self: Requirement, body: []const isa.Instruction) bool {
            if (self.at >= body.len) return false;
            const via = self.predecessor orelse return self.kind != .predecessor;
            return self.kind == .predecessor and via > 0 and via < self.at and body[via].kind == .label;
        }
    };

    pub const Choice = union(enum) {
        selected: ExitPlan,
        missing: Requirement,

        fn outside(kind: Requirement.Kind, at: usize) Choice {
            return .{ .missing = Requirement.need(kind, at) };
        }

        fn incoming(head: usize, arm: Block) Choice {
            // Recognition required the whole predecessor, including
            // this actual terminator. Keep its label and terminator.
            return .{ .missing = .{ .kind = .predecessor, .at = head + arm.body.len, .predecessor = head } };
        }
    };
    const Arm = struct {
        head: *const isa.Instruction,
        label: u32,
        release: *const isa.Instruction,
        terminal: *const isa.Instruction,
        // A shared view has to end at this exact site, before the root
        // release. Only this case returns the original scalar control.
        result: union(enum) { amount: i64, end_view: *const isa.Instruction },
    };
    const Predecessor = struct {
        head: *const isa.Instruction,
        label: u32,
        jump: *const isa.Instruction,
        acquisition: ?*const isa.Instruction = null,
    };
    const Fork = struct {
        branch: *const isa.Instruction,
        successors: [2]u32,
        flow: union(enum) {
            separate: [2]Arm,
            joined: struct { incoming: [2]Predecessor, exit: Arm, per_path: bool = false },
        },

        fn terminal(self: *const Fork, index: usize) ?*const Arm {
            return switch (self.flow) {
                .separate => |*arms| if (index < arms.len) &arms[index] else null,
                .joined => |*join| if (index == 0) &join.exit else null,
            };
        }
    };
    const Block = struct {
        head: *const isa.Instruction,
        label: u32,
        body: []const isa.Instruction,

        fn read(rest: *[]const isa.Instruction) ?Block {
            if (rest.*.len == 0 or rest.*[0].kind != .label) return null;
            const head = &rest.*[0];
            const label = labelId(head) orelse return null;
            rest.* = rest.*[1..];
            return .{ .head = head, .label = label, .body = block(rest) orelse return null };
        }

        fn exit(self: Block, metadata: *const regs.CollectResult, decl: *const sig.FunctionSig) ?Arm {
            const has_view = decl.reg_ids.len == 3;
            if (self.body.len != (if (has_view) @as(usize, 3) else 2)) return null;
            const release = &self.body[self.body.len - 2];
            const terminal = &self.body[self.body.len - 1];
            if (!drops(release, decl.reg_ids[1])) return null;
            var arm = Arm{
                .head = self.head,
                .label = self.label,
                .release = release,
                .terminal = terminal,
                .result = undefined,
            };
            if (has_view) {
                if (!drops(&self.body[0], decl.reg_ids[2]) or returnedSymbol(metadata, terminal) != decl.param_ids[0] or
                    decl.return_ty != decl.params[0].ty or decl.return_nominal != null or
                    (decl.return_cap orelse .by_value) != .by_value) return null;
                arm.result = .{ .end_view = &self.body[0] };
            } else {
                if (!ScalarResult.literalDomain(decl, terminal)) return null;
                arm.result = .{ .amount = ScalarResult.decimal(decl.return_ty, terminal.operands[0]) orelse return null };
            }
            return arm;
        }

        fn incoming(self: Block, target: u32, local: ?u32) ?Predecessor {
            const jump = &self.body[self.body.len - 1];
            if (jump.kind != .jmp or (labelId(jump) orelse return null) != target) return null;
            // Either the owner predates the split, or this predecessor
            // must acquire its own. No loans, handoffs or implicit edges.
            var required = local;
            var acquisition: ?*const isa.Instruction = null;
            for (self.body[0 .. self.body.len - 1]) |*item| {
                if (rule(item.kind) == .no_resource) continue;
                if (!heap(item, required orelse return null)) return null;
                acquisition = item;
                required = null;
            }
            if (required != null) return null;
            return .{ .head = self.head, .label = self.label, .jump = jump, .acquisition = acquisition };
        }
    };

    fn heap(item: *const isa.Instruction, slot: u32) bool {
        const alloc = item.operands;
        return item.kind == .alloc and alloc[0] == .reg and alloc[0].reg == slot and
            alloc[1] == .imm_u64 and alloc[1].imm_u64 != 0 and alloc[2] == .none and alloc[3] == .none;
    }

    pub fn alternativeJoin(self: *const ExitPlan) ?u32 {
        const fork = if (self.fork) |*f| f else return null;
        if (fork.flow != .joined or !fork.flow.joined.per_path) return null;
        return fork.flow.joined.exit.label;
    }

    // Already selected by Block.incoming / Block.exit. Sharing an exit
    // does not imply a shared owner.
    pub fn joinedExit(self: *const ExitPlan) bool {
        const fork = if (self.fork) |*f| f else return false;
        return fork.flow == .joined;
    }

    pub fn separateExits(self: *const ExitPlan) bool {
        return self.fork != null and self.fork.?.flow == .separate;
    }

    fn sharedEnd(self: *const ExitPlan) ?*const isa.Instruction {
        const fork = if (self.fork) |*f| f else return null;
        if (fork.flow != .joined or fork.flow.joined.per_path) return null;
        const outcome = fork.flow.joined.exit.result;
        return if (outcome == .end_view) outcome.end_view else null;
    }

    // A flattened label declaration and an explicit jump carry the
    // same symbol/label pair. Neither a textual name nor a slot suffices.
    fn labelId(item: *const isa.Instruction) ?u32 {
        const ops = item.operands;
        if (ops[1] != .label or ops[0] != .symbol or ops[0].symbol != ops[1].label or
            ops[2] != .none or ops[3] != .none) return null;
        return ops[1].label;
    }
    scope: Scope,
    // A header-only extern declaration. It has no body, no events, no
    // receipt and no local terminal; it is never a receiver or a link
    // target, so a call to it still needs its own caller-side plan.
    bodiless: bool = false,
    local_declaration: ?*LocalDeclaration = null,
    // Only a routing expectation. A fresh typed delta, an exact producer
    // event and its immediately adjacent return must all confirm it.
    calculation: ?Calculation = null,
    // Symbol of an ordinary straight-line integer result. Its source
    // may be the input itself or an independently committed local.
    named_result: ?u32 = null,
    // Direct actions (including the distinct acquisitions on two arms). The
    // size reserves space, not evidence. Each worker fills only its own
    // declaration's segment and, where needed, its successor snapshots.
    direct: ?struct {
        count: usize,
        slots: []DirectDisposition = &.{},
        // Only directRequirement owns a straight-line value partition.
        // Other plans retain their existing edge and call projections.
        values: ?struct { count: usize, slots: []ValueDelta = &.{} } = null,
    } = null,
    shared_trace: ?*SharedTrace = null,
    fork: ?Fork = null,
    loop: ?Linear = null,
    loop_trace: ?*LoopTrace = null,
    leaf: ?struct { target: ledger.Formal, requested: bool = false } = null,
    adjacent: ?Adjacent = null,
    scalar_proof: ?*CallProof = null,

    plain: ?ValueGroup = null,
    send: ?Link = null,
    following: ?Link = null,
    receive: ?Link = null,

    // One declaration owns a consecutive run of endpoints and its two
    // inverse maps. Only the dependency on the selected leaf is shared.
    const ValueGroup = struct {
        const limit = 2;
        target: u32,
        count: usize = 1,
        // One optional local use, not another graph edge or argument
        // window. A sequence of calls still has to return its last result.
        copy: ?*const isa.Instruction = null,
        slots: []CallProof = &.{},
        positions: []u32 = &.{},
        arguments: []CallProof.PlainValue.Argument = &.{},

        fn covers(self: ValueGroup, input: []const isa.Instruction) bool {
            if (self.count == 0 or self.count > limit) return false;
            if (self.copy) |assign| return self.count == 1 and input.len == 4 and
                assign == &input[2] and fieldTransparent(assign);
            return input.len == self.count + 2;
        }

        fn at(self: ValueGroup, ordinal: usize) ?ValueEdge {
            if (ordinal >= self.count or self.count > limit or self.slots.len != self.count or
                self.positions.len == 0 or self.positions.len % self.count != 0 or
                self.positions.len != self.arguments.len) return null;
            const n = self.positions.len / self.count;
            const start = ordinal * n;
            return .{
                .target = self.target,
                .ordinal = ordinal,
                .proof = &self.slots[ordinal],
                .positions = self.positions[start..][0..n],
                .arguments = self.arguments[start..][0..n],
            };
        }
    };

    const ValueEdge = struct {
        target: u32,
        ordinal: usize,
        proof: *CallProof,
        positions: []u32,
        arguments: []CallProof.PlainValue.Argument,
    };
    // No new selection rule: only record origin on an existing named
    // projection. An unused copy plus a different return is not one.
    fn inputProjection(self: *const ExitPlan) ?struct { name: u32, copy: bool } {
        const name = self.named_result orelse return null;
        const body = self.scope.input;
        if (body.len == 2) return .{ .name = name, .copy = false };
        if (body.len != 3 or body[1].kind != .assign or body[1].operands[0] != .reg or
            body[1].operands[0].reg != name) return null;
        return .{ .name = name, .copy = true };
    }

    // The plan describes the terminal, not which formal produced it.
    // Only the leaf's own merged DirectInput can answer the latter. Use
    // the live signature here, including after the header transfer.
    fn valueTerminal(self: *const ExitPlan, decl: *const sig.FunctionSig) ?u32 {
        const projected = self.inputProjection() orelse return null;
        const body = self.scope.input;
        if (self.receiptCount() != 0 or decl.kind != .normal or
            decl.reg_ids.len != decl.params.len + @as(usize, @intFromBool(projected.copy)) or
            body[0].kind != .func_decl or body[body.len - 1].kind != .return_) return null;
        return projected.name;
    }

    /// The complement of the direct ownership receipts, not a new type
    /// rule. Both ScalarAccess.confirm and ScalarResult.confirm authorize
    /// exactly zero or one edit. Copy it before worker storage is released.
    /// No edit (e.g. a store) is a real observation, distinct from no row.
    pub const ValueDelta = struct {
        source: ?*const isa.Instruction = null,
        edit: ?regs.RegStateChange = null,
        field: ?Field = null,

        // Only the committed worker can supply this identity. A zero-edit
        // store is still rooted in a particular live, unborrowed binding.
        // Drop the Session pointer before the worker is released.
        const Field = struct {
            declaration: u32,
            holder: DirectDisposition.Owner,
            extent: u64,
            offset: u64,
            ty: sig.PrimType,

            fn capture(state: *const ledger.Ledger, declaration: u32, checked: IntegerField) !Field {
                if (declaration != checked.scope or !checked.current(state)) return error.WrongTextValueDelta;
                return .{
                    .declaration = declaration,
                    .holder = DirectDisposition.Owner.capture(checked.owner, checked.token),
                    .extent = checked.extent,
                    .offset = checked.offset,
                    .ty = checked.ty,
                };
            }

            fn require(self: Field, declaration: u32, item: *const isa.Instruction, joined: *DirectDisposition.Joined) !void {
                const shape = FieldShape.decode(item) orelse return error.WrongTextValueDelta;
                const held = self.holder.match(joined) catch return error.WrongTextValueDelta;
                if (self.declaration != declaration or held.views != 0 or shape.root != self.holder.at or
                    shape.offset != self.offset or shape.ty != self.ty or !shape.fits(self.extent))
                    return error.WrongTextValueDelta;
            }
        };

        // One cursor over the existing per-declaration receipt slice.
        // A field is paired once, and only across confirmed scalar copies.
        pub const Cursor = struct {
            declaration: u32,
            remaining: []const ValueDelta,
            written: ?*const ValueDelta = null,
            issued: ledger.Session.BindingOrder = .{},

            pub fn complete(self: Cursor) bool {
                return self.remaining.len == 0 and self.written == null;
            }
        };

        fn record(self: *ValueDelta, raw: *const isa.Instruction, changes: []const regs.RegStateChange, field: ?Field) !void {
            if (self.source != null or changes.len > 1) return error.WrongTextValueDelta;
            if ((raw.kind == .load or raw.kind == .store) != (field != null)) return error.WrongTextValueDelta;
            self.* = .{ .source = raw, .edit = if (changes.len == 1) changes[0] else null, .field = field };
        }

        // Each site must own exactly ONE worker receipt. In particular
        // an assignment's spelling or a fresh-looking mask is not enough
        // to decide whether its caller copied a value or moved a duty.
        pub fn consume(values: *Cursor, duties: *[]const DirectDisposition, raw: *const isa.Instruction, actual: *const regs.AnnotatedInstruction, joined: *DirectDisposition.Joined) !void {
            const value = values.remaining.len != 0 and values.remaining[0].source == raw;
            const duty = duties.len != 0 and duties.*[0].source == raw;
            if (!value and !duty) return error.MissingTextValueDelta;
            if (value and duty) return error.WrongTextValueDelta;
            if (duty) {
                if (values.written != null) return error.WrongTextValueDelta;
                if (!DirectDisposition.unconditional(raw.kind) and raw.kind != .assign) return error.WrongTextDisposition;
                // The slot map checks the current owner, but cannot see a
                // serial reused in a different slot. Read the confirmed
                // worker stream, and advance only after the typed join.
                const next = try duties.*[0].role.after(values.issued);
                try DirectDisposition.consume(duties, raw, actual, joined);
                values.issued = next;
                return;
            }
            if (actual.base.kind != raw.kind or DirectDisposition.unconditional(raw.kind))
                return error.WrongTextValueDelta;
            const changes = actual.delta.changes;
            if (raw.kind == .assign) {
                // Preserve the disjointness check as well as the exact
                // worker delta: a live owner or view is not a scalar.
                const from = actual.base.operands[1];
                const to = actual.base.operands[0];
                if (from != .reg or to != .reg or joined.contains(from.reg) or joined.contains(to.reg) or
                    !onlyChange(changes, to.reg, 0, maskOf(.active))) return error.WrongTextValueDelta;
            }
            const row = &values.remaining[0];
            if (row.edit) |expected| {
                if (changes.len != 1 or !std.meta.eql(expected, changes[0])) return error.WrongTextValueDelta;
            } else if (changes.len != 0) return error.WrongTextValueDelta;
            if (row.field) |field| {
                try field.require(values.declaration, &actual.base, joined);
                if (raw.kind == .store) {
                    if (values.written != null or row.edit != null) return error.WrongTextValueDelta;
                    values.written = row;
                } else {
                    const written = values.written orelse return error.MissingTextValueDelta;
                    const dest = actual.base.operands[0];
                    if (!std.meta.eql(field, written.field orelse return error.MissingTextValueDelta) or
                        dest != .reg or joined.contains(dest.reg) or !onlyChange(changes, dest.reg, 0, maskOf(.active)))
                        return error.WrongTextValueDelta;
                    values.written = null;
                }
            } else if (raw.kind == .load or raw.kind == .store or
                (values.written != null and !fieldTransparent(&actual.base))) return error.WrongTextValueDelta;
            values.remaining = values.remaining[1..];
        }
    };

    /// A value copy of one confirmed sparse change set. A view may also
    /// unlock its owner; that edit is not another disposition. Neither
    /// the worker's ledger references nor the typed delta escape here.
    pub const DirectDisposition = struct {
        source: ?*const isa.Instruction = null,
        role: Confirmed = undefined,
        len: u8 = 0,
        edits: [2]regs.RegStateChange = undefined,

        // Only compare serials in the same declaration's receipt segment.
        // No worker Session pointer survives the join. Both the acquisition
        // and the discharge use a worker-confirmed Single, never a token
        // reconstructed from the operand or from the acquired byte count.
        const Generation = @TypeOf(@as(ledger.Ref, undefined).generation);
        const Owner = struct {
            root: ledger.ResourceId,
            at: u32,
            generation: Generation,

            fn capture(ref: ledger.Ref, token: ledger.ResourceId) Owner {
                return .{ .root = token, .at = ref.place, .generation = ref.generation };
            }

            fn match(self: Owner, joined: *Joined) !*Held {
                const entry = joined.getPtr(self.at) orelse return error.MissingTextDisposition;
                if (entry.* != .owner or !std.meta.eql(entry.owner.key, self)) return error.WrongTextDisposition;
                return &entry.owner;
            }
        };
        const Loan = struct {
            parent: Owner,
            view: u32,
            view_generation: Generation,

            fn capture(owner: ledger.Ref, token: ledger.ResourceId, view: ledger.Ref) !Loan {
                if (owner.domain != view.domain or owner.place == view.place or owner.generation == view.generation)
                    return error.WrongTextDisposition;
                return .{ .parent = Owner.capture(owner, token), .view = view.place, .view_generation = view.generation };
            }
        };
        const Held = struct { key: Owner, views: u32 = 0 };
        pub const Joined = std.AutoHashMap(u32, union(enum) { owner: Held, view: Loan });
        const Confirmed = union(enum) {
            acquire: Owner,
            release: Owner,
            // A real release tied to its checked branch terminal, never
            // a second sequential removal from the ordinary holder map.
            returned: struct { key: Owner, label: u32, terminal: *const isa.Instruction, amount: i64 },
            move: struct { prior: Owner, next: Owner },
            open_view: Loan,
            end_view: Loan,

            fn subject(self: Confirmed) u32 {
                return switch (self) {
                    .acquire, .release => |key| key.at,
                    .returned => |exit| exit.key.at,
                    .move => |edge| edge.next.at,
                    .open_view, .end_view => |key| key.view,
                };
            }

            fn after(self: Confirmed, prior: ledger.Session.BindingOrder) !ledger.Session.BindingOrder {
                const next = switch (self) {
                    .acquire => |owner| prior.next(owner.generation, owner.root),
                    .move => |edge| prior.next(edge.next.generation, null),
                    .open_view => |loan| prior.next(loan.view_generation, null),
                    .release, .end_view => return prior,
                    .returned => return error.WrongTextDisposition,
                };
                return next orelse error.WrongTextDisposition;
            }

            // Join only the already checked receipts. No borrow/ownership
            // policy is inferred here. An outstanding view keeps exactly
            // its own acquisition open, not all acquisitions in this body.
            fn pair(self: Confirmed, joined: *Joined) !void {
                switch (self) {
                    .acquire => |key| {
                        const entry = try joined.getOrPut(key.at);
                        if (entry.found_existing) return error.WrongTextDisposition;
                        entry.value_ptr.* = .{ .owner = .{ .key = key } };
                    },
                    .release => |key| {
                        if ((try key.match(joined)).views != 0) return error.WrongTextDisposition;
                        _ = joined.remove(key.at);
                    },
                    .returned => return error.WrongTextDisposition,
                    .move => |edge| {
                        if (edge.prior.root != edge.next.root or edge.prior.generation == edge.next.generation or
                            (try edge.prior.match(joined)).views != 0) return error.WrongTextDisposition;
                        // Reserve the new holder before retiring the old one.
                        // The root remains owed; this is not a release.
                        const dest = try joined.getOrPut(edge.next.at);
                        if (dest.found_existing) return error.WrongTextDisposition;
                        dest.value_ptr.* = .{ .owner = .{ .key = edge.next } };
                        _ = joined.remove(edge.prior.at);
                    },
                    .open_view => |loan| {
                        // Reserve before taking a pointer into the same map.
                        try joined.ensureUnusedCapacity(1);
                        const held = try loan.parent.match(joined);
                        if (joined.contains(loan.view)) return error.WrongTextDisposition;
                        held.views += 1;
                        joined.putAssumeCapacityNoClobber(loan.view, .{ .view = loan });
                    },
                    .end_view => |loan| {
                        const opened = joined.get(loan.view) orelse return error.MissingTextDisposition;
                        if (opened != .view or !std.meta.eql(opened.view, loan)) return error.WrongTextDisposition;
                        const held = try loan.parent.match(joined);
                        if (held.views == 0) return error.WrongTextDisposition;
                        held.views -= 1;
                        _ = joined.remove(loan.view);
                    },
                }
            }
        };

        fn unconditional(kind: isa.InstKind) bool {
            return kind == .alloc or kind == .borrow or kind == .release;
        }

        fn record(self: *DirectDisposition, raw: *const isa.Instruction, role: Confirmed, changes: []const regs.RegStateChange) !void {
            if (self.source != null or changes.len == 0 or changes.len > self.edits.len)
                return error.WrongTextDisposition;
            self.* = .{ .source = raw, .role = role, .len = @intCast(changes.len) };
            @memcpy(self.edits[0..changes.len], changes);
        }

        fn changeAt(self: *const DirectDisposition, at: u32) !regs.RegStateChange {
            for (self.edits[0..self.len]) |edit| if (edit.reg == at) return edit;
            return error.MissingTextDisposition;
        }

        // Issue only after ExitCoverage.record accepted this arm's
        // restoration, discharge and checked result in the same session.
        fn bindReturn(self: *DirectDisposition, row: ExitCoverage.Receipt) !void {
            const release = row.discharge orelse return error.MissingTextDisposition;
            if (self.source != release.release or self.role != .release or release.origin.duties != .single or
                release.ended != null or row.result.source != .decimal) return error.WrongTextDisposition;
            const drop = release.origin.duties.single;
            const key = Owner.capture(drop.ref, drop.root);
            if (!std.meta.eql(key, self.role.release)) return error.WrongTextDisposition;
            self.role = .{ .returned = .{
                .key = key,
                .label = release.label,
                .terminal = row.terminal,
                .amount = row.result.source.decimal,
            } };
        }

        /// Consume in source order in the existing final annotation walk.
        /// The role comes from Post.confirm, never from the spelling of !.
        pub fn consume(rest: *[]const DirectDisposition, raw: *const isa.Instruction, actual: *const regs.AnnotatedInstruction, joined: *Joined) !void {
            if (!unconditional(raw.kind)) {
                if (raw.kind != .assign) return;
                // Numeric copies have already consumed their own typed
                // receipt. An assignment here must be an actual move.
                if (actual.base.operands[1] != .reg) return error.WrongTextDisposition;
            }
            const saved = try matchDelta(rest.*, raw, actual);
            try saved.role.pair(joined);
            rest.* = rest.*[1..];
        }

        // Matching a typed delta is independent of whether the action
        // belongs to one linear ledger or a mutually exclusive arm.
        fn matchDelta(rest: []const DirectDisposition, raw: *const isa.Instruction, actual: *const regs.AnnotatedInstruction) !*const DirectDisposition {
            if (rest.len == 0 or rest[0].source == null) return error.MissingTextDisposition;
            const saved = &rest[0];
            const changes = actual.delta.changes;
            const subject = actual.base.operands[0];
            if (saved.source != raw or actual.base.kind != raw.kind or subject != .reg or subject.reg != saved.role.subject() or
                (saved.role == .acquire) != (raw.kind == .alloc) or (saved.role == .open_view) != (raw.kind == .borrow) or
                (saved.role == .move) != (raw.kind == .assign) or changes.len != saved.len)
                return error.WrongTextDisposition;
            var found = false;
            for (changes, saved.edits[0..saved.len]) |change, expected| {
                if (!std.meta.eql(change, expected)) return error.WrongTextDisposition;
                if (change.reg == subject.reg) found = switch (saved.role) {
                    .acquire => true,
                    .move => |edge| actual.base.operands[1].reg == edge.prior.at and
                        retiredInto(edge.prior.at, edge.next.at, maskOf(.active), changes),
                    .release, .returned => change.after == maskOf(.consumed),
                    .open_view => change.after == LocalEvidence.viewMask(true),
                    .end_view => change.after == LocalEvidence.viewMask(false),
                };
            }
            if (!found) return error.WrongTextDisposition;
            // Only join receipts whose *actual* merged deltas match. A
            // sibling may keep the owner locked, leaving a one-edit delta.
            if (saved.role == .open_view) {
                const owner = actual.base.operands[1];
                if (owner != .reg or owner.reg != saved.role.open_view.parent.at) return error.WrongTextDisposition;
            }
            return saved;
        }
    };

    /// Each lexical arm must independently retire the one pre-split
    /// acquisition. Match the worker's own terminal and sparse edit;
    /// never use one successful arm as the other's pre-state.
    pub fn consumeSeparate(self: *const ExitPlan, pending: *[]const DirectDisposition, raw: *const isa.Instruction, actual: *const regs.AnnotatedInstruction) !void {
        if (raw.kind != .alloc and raw.kind != .release) {
            if (actual.delta.changes.len != 0) return error.WrongTextDisposition;
            return;
        }
        const slots = (self.direct orelse return error.MissingTextDisposition).slots;
        const arms = &self.fork.?.flow.separate;
        if (slots.len != 1 + arms.len or pending.len > slots.len) return error.MissingTextDisposition;
        const saved = try DirectDisposition.matchDelta(pending.*, raw, actual);
        const index = slots.len - pending.len;
        if (saved != &slots[index] or saved.len != 1) return error.WrongTextDisposition;
        if (index == 0) {
            if (raw != &self.scope.input[1] or saved.role != .acquire) return error.WrongTextDisposition;
        } else {
            const acquired = &slots[0];
            const arm = &arms[index - 1];
            if (acquired.source == null or acquired.role != .acquire or acquired.len != 1 or
                saved.role != .returned or raw != arm.release or arm.result != .amount)
                return error.WrongTextDisposition;
            const exit = saved.role.returned;
            if (exit.label != arm.label or exit.terminal != arm.terminal or exit.amount != arm.result.amount or
                !std.meta.eql(exit.key, acquired.role.acquire) or acquired.edits[0].after != saved.edits[0].before)
                return error.WrongTextDisposition;
        }
        pending.* = pending.*[1..];
    }

    /// Jumps have empty deltas: the merged stream alone cannot tell us
    /// what each arm carried. Save the actual live owner at both jumps
    /// and independently at the common restoration, not the first arm's
    /// sparse label reused twice. No ledger or worker pointers escape.
    pub const SharedTrace = struct {
        const View = struct {
            loan: DirectDisposition.Loan,
            mask: u16,
            control: u32,
        };
        const Point = struct {
            site: *const isa.Instruction,
            key: DirectDisposition.Owner,
            mask: u16,
            view: ?View,
        };
        // Only value copies leave the worker. Preserve the two ordered
        // identities even when the localized register and mask coincide.
        const Pair = [2]DirectDisposition.Owner;
        const Paths = struct {
            head: *const isa.Instruction,
            owners: Pair,
            mask: u16,
            release: ?struct { site: *const isa.Instruction, owners: Pair, edit: regs.RegStateChange } = null,

            fn capture(members: [2]ledger.Alternatives.Drop) !Pair {
                if (members[0].ref.domain != members[1].ref.domain or members[0].ref.place != members[1].ref.place or
                    members[0].root == members[1].root or members[0].ref.generation == members[1].ref.generation)
                    return error.WrongTextDisposition;
                var keys: Pair = undefined;
                for (&keys, members) |*key, drop| key.* = DirectDisposition.Owner.capture(drop.ref, drop.root);
                return keys;
            }
        };
        incoming: [2]?Point = .{ null, null },
        restored: ?union(enum) { single: Point, paths: Paths } = null,

        // Called only after advance accepted the exact successor event.
        // The initial split and each single-entry arm need no snapshot.
        fn observe(self: *SharedTrace, event: Event, key: DirectDisposition.Owner, mask: u16, view: ?View) !void {
            switch (event) {
                .edge => |edge| {
                    if (edge.predecessor == null) return;
                    for (&self.incoming) |*point| if (point.* == null) {
                        point.* = .{ .site = edge.from, .key = key, .mask = mask, .view = view };
                        return;
                    };
                    return error.WrongTextSuccessor;
                },
                .restored => |where| {
                    if (where.predecessors == 1) return;
                    if (where.predecessors != self.incoming.len or self.incoming[1] == null or self.restored != null)
                        return error.WrongTextSuccessor;
                    self.restored = .{ .single = .{ .site = where.head, .key = key, .mask = mask, .view = view } };
                },
                else => return error.WrongTextSuccessor,
            }
        }

        // Incoming.takeAlternatives and advance have already proved the
        // pairing. Do not infer either owner from the common projection.
        fn observePaths(self: *SharedTrace, event: Event, members: [2]ledger.Alternatives.Drop, mask: u16) !void {
            if (event != .restored or event.restored.predecessors != self.incoming.len or self.incoming[1] == null or
                self.restored != null) return error.WrongTextSuccessor;
            // Finish the fallible capture before publishing a union tag.
            const owners = try Paths.capture(members);
            self.restored = .{ .paths = .{ .head = event.restored.head, .owners = owners, .mask = mask } };
        }

        // Only after Alternatives.confirm has settled BOTH ledgers. There
        // is one typed edit at the shared site, not two executed releases.
        fn confirmPaths(self: *SharedTrace, raw: *const isa.Instruction, members: [2]ledger.Alternatives.Drop, edit: regs.RegStateChange) !void {
            if (self.restored == null or self.restored.? != .paths) return error.MissingTextDisposition;
            const paths = &self.restored.?.paths;
            if (paths.release != null) return error.WrongTextDisposition;
            const owners = try Paths.capture(members);
            paths.release = .{ .site = raw, .owners = owners, .edit = edit };
        }

        // Never insert both acquisitions in a single slot map. Match
        // each action at its original site; requirePaths pairs the arms.
        pub fn consumePaths(self: *const SharedTrace, pending: *[]const DirectDisposition, raw: *const isa.Instruction, actual: *const regs.AnnotatedInstruction) !void {
            const changes = actual.delta.changes;
            switch (raw.kind) {
                .alloc => {
                    const saved = try DirectDisposition.matchDelta(pending.*, raw, actual);
                    if (saved.role != .acquire) return error.WrongTextDisposition;
                    pending.* = pending.*[1..];
                },
                .release => {
                    if (self.restored == null or self.restored.? != .paths) return error.MissingTextDisposition;
                    const release = self.restored.?.paths.release orelse return error.MissingTextDisposition;
                    const subject = actual.base.operands[0];
                    if (pending.len != 0 or release.site != raw or actual.base.kind != .release or
                        subject != .reg or subject.reg != release.edit.reg or changes.len != 1 or
                        !std.meta.eql(changes[0], release.edit)) return error.WrongTextDisposition;
                },
                else => if (changes.len != 0) return error.WrongTextDisposition,
            }
        }

        fn requirePaths(self: *const SharedTrace, plan: *const ExitPlan, slots: []const DirectDisposition) !void {
            const join = &plan.fork.?.flow.joined;
            if (self.restored == null or self.restored.? != .paths or slots.len != self.incoming.len)
                return error.MissingTextDisposition;
            const paths = &self.restored.?.paths;
            const release = paths.release orelse return error.MissingTextDisposition;
            if (paths.head != join.exit.head or release.site != join.exit.release or release.edit.before != paths.mask or
                release.edit.after != maskOf(.consumed)) return error.WrongTextDisposition;
            for (slots, join.incoming, self.incoming, paths.owners, release.owners) |slot, arm, saved, owner, retired| {
                const point = saved orelse return error.MissingTextDisposition;
                if (slot.source == null or slot.source != arm.acquisition or slot.role != .acquire or slot.len != 1 or
                    slot.edits[0].after != point.mask or point.mask != paths.mask or point.site != arm.jump or
                    point.view != null or owner.at != release.edit.reg or !std.meta.eql(slot.role.acquire, point.key) or
                    !std.meta.eql(point.key, owner) or !std.meta.eql(owner, retired)) return error.WrongTextDisposition;
            }
        }

        // Only the already checked direct actions edit these bindings.
        // With a view, the terminal separately returns the very control
        // observed at the common entry; it never consumes the owner.
        pub fn requireDelta(self: *const SharedTrace, kind: isa.InstKind, changes: []const regs.RegStateChange) !void {
            if (DirectDisposition.unconditional(kind)) return;
            if (kind == .return_) {
                if (self.restored == null or self.restored.? != .single) return error.MissingTextDisposition;
                const restored = self.restored.?.single;
                if (restored.view) |view| {
                    if (!onlyChange(changes, view.control, maskOf(.active), maskOf(.consumed)))
                        return error.WrongTextDisposition;
                    return;
                }
            }
            if (changes.len != 0) return error.WrongTextDisposition;
        }

        // The final annotation walk has already compared the sparse
        // edits with each real action. The locked interval, not the
        // unborrowed acquisition mask, must span both incoming arms.
        fn require(self: *const SharedTrace, plan: *const ExitPlan) !void {
            const slots = (plan.direct orelse return error.MissingTextDisposition).slots;
            const join = &plan.fork.?.flow.joined;
            if (join.per_path) return self.requirePaths(plan, slots);
            if (self.restored == null or self.restored.? != .single) return error.MissingTextDisposition;
            const restored = self.restored.?.single;
            if (slots.len != plan.sharedCount()) return error.MissingTextDisposition;
            const first = &slots[0];
            const last = &slots[slots.len - 1];
            if (first.source != &plan.scope.input[1] or last.source != join.exit.release or
                first.len != 1 or last.len != 1 or first.role != .acquire or last.role != .release)
                return error.WrongTextDisposition;
            const key = first.role.acquire;
            const active = first.edits[0].after;
            if (!std.meta.eql(last.role.release, key) or last.edits[0].before != active)
                return error.WrongTextDisposition;
            var mask = active;
            if (plan.sharedEnd()) |end| {
                const view = restored.view orelse return error.MissingTextDisposition;
                const opened = &slots[1];
                const ended = &slots[2];
                if (opened.source == null or ended.source != end or opened.len != 2 or ended.len != 2 or
                    opened.role != .open_view or ended.role != .end_view or
                    !std.meta.eql(view.loan.parent, key) or !std.meta.eql(opened.role.open_view, view.loan) or
                    !std.meta.eql(ended.role.end_view, view.loan)) return error.WrongTextDisposition;
                const lock = try opened.changeAt(key.at);
                const unlock = try ended.changeAt(key.at);
                const start = try opened.changeAt(view.loan.view);
                const stop = try ended.changeAt(view.loan.view);
                if (lock.before != active or unlock.after != active or lock.after != unlock.before or
                    start.before != stop.after or start.after != view.mask or stop.before != view.mask)
                    return error.WrongTextDisposition;
                mask = lock.after;
            } else if (restored.view != null) return error.WrongTextDisposition;
            if (restored.site != join.exit.head or !std.meta.eql(restored.key, key) or restored.mask != mask)
                return error.WrongTextDisposition;
            for (self.incoming, join.incoming) |saved, arm| {
                const point = saved orelse return error.MissingTextDisposition;
                if (point.site != arm.jump or !std.meta.eql(point.key, key) or point.mask != mask or
                    !std.meta.eql(point.view, restored.view))
                    return error.WrongTextDisposition;
            }
        }
    };

    fn sharedCount(self: *const ExitPlan) usize {
        // For alternatives only the acquisitions are direct; the single
        // conditional release has its own paired receipt in SharedTrace.
        return if (self.sharedEnd() == null) 2 else 4;
    }

    pub fn requireSharedTrace(self: *const ExitPlan) !void {
        if (self.joinedExit()) {
            const trace = self.shared_trace orelse return error.MissingTextDisposition;
            try trace.require(self);
        } else if (self.shared_trace != null) return error.WrongTextDisposition;
    }

    // A trial may reacquire its short-lived locals on each iteration.
    // Only the preheader acquisition and post-loop release participate
    // in the stable owner's direct disposition chain.
    pub fn stableDispositionSite(self: *const ExitPlan, raw: *const isa.Instruction) bool {
        const input = self.scope.input;
        return self.loop == null or raw == &input[1] or raw == &input[input.len - 2];
    }

    /// Save value copies only after the exact successor has committed.
    /// Trial serials are meaningful solely inside this declaration: the
    /// worker checks the live session before recording either proof.
    pub const LoopTrace = struct {
        const Id = @TypeOf(@as(ledger.Trial, undefined).id);
        const Stamp = union(enum) { ordinary, opened: Id, closed: Id };
        const Point = struct { event: Event, key: DirectDisposition.Owner, mask: u16, stamp: Stamp };
        points: [5]?Point = @splat(null),
        temporary: []Temporary = &.{},
        paired: usize = 0,
        end: ?struct {
            trial: Id,
            key: DirectDisposition.Owner,
            label: u32,
            release: *const isa.Instruction,
            terminal: *const isa.Instruction,
            result: u32,
        } = null,

        // Provisional local evidence, never a stable Single or an exit
        // certificate. Only the worker sees the live session. At merge
        // compare the id within this declaration and this trace only.
        pub const Temporary = struct {
            trial: ?Id = null,
            steps: [2]DirectDisposition = .{ .{}, .{} },
        };

        // Called after LocalPlan.commit and before confirmTrial. Capture
        // the ACTUAL temporary definition; the end action still carries
        // its original reference even after the live slot is retired.
        fn local(self: *LoopTrace, opened: ledger.Trial, state: *const ledger.Ledger, scope: u32, raw: *const isa.Instruction, action: ledger.Action, changes: []const regs.RegStateChange) !void {
            const D = DirectDisposition;
            const first = self.points[1] orelse return error.MissingTextDisposition;
            if (self.points[2] != null or self.end != null or self.paired >= self.temporary.len or
                first.stamp != .opened or first.stamp.opened != opened.id or state.incomplete or
                !std.meta.eql(opened, state.hypothesis() orelse return error.MissingTextDisposition))
                return error.WrongTextDisposition;
            const pair = &self.temporary[self.paired];
            const carried = first.key;
            const parent = state.current(carried.at) orelse return error.MissingTextDisposition;
            if (parent.is_loan or parent.ref.generation != carried.generation or
                state.localHeap(carried.at) != carried.root) return error.WrongTextDisposition;
            if (action == .acquire or action == .lend) {
                if (pair.trial != null) return error.WrongTextDisposition;
                const at = if (action == .acquire) action.acquire.at else action.lend.to;
                const item = state.current(at) orelse return error.MissingTextDisposition;
                if (at == carried.at or item.ref.domain != opened.session or
                    item.ref.generation == carried.generation) return error.WrongTextDisposition;
                const role: D.Confirmed = if (action == .acquire) held: {
                    const root = state.localHeap(at) orelse return error.MissingTextDisposition;
                    if (root == carried.root or item.is_loan or action.acquire.origin != .heap)
                        return error.WrongTextDisposition;
                    break :held .{ .acquire = D.Owner.capture(item.ref, root) };
                } else view: {
                    if (!item.is_loan or !parent.ref.same(action.lend.from) or
                        !parent.ref.same(try state.directParent(item.ref, scope))) return error.WrongTextDisposition;
                    break :view .{ .open_view = try D.Loan.capture(parent.ref, carried.root, item.ref) };
                };
                try pair.steps[0].record(raw, role, changes);
                pair.trial = opened.id;
                return;
            }
            if (pair.trial != opened.id or pair.steps[0].source == null) return error.MissingTextDisposition;
            const prior = pair.steps[0].role;
            const role: D.Confirmed = switch (action) {
                .release => |ref| held: {
                    if (prior != .acquire or ref.domain != opened.session or
                        !std.meta.eql(prior.acquire, D.Owner.capture(ref, prior.acquire.root))) return error.WrongTextDisposition;
                    const resource = state.resources.get(prior.acquire.root) orelse return error.MissingTextDisposition;
                    if (resource.origin != .heap or resource.duty != .released) return error.WrongTextDisposition;
                    break :held .{ .release = prior.acquire };
                },
                .end => |ref| view: {
                    const loan = try D.Loan.capture(parent.ref, carried.root, ref);
                    if (prior != .open_view or !std.meta.eql(loan, prior.open_view) or
                        try state.directCount(parent.ref) != 0) return error.WrongTextDisposition;
                    break :view .{ .end_view = loan };
                },
                else => return error.WrongTextDisposition,
            };
            if (state.current(role.subject()) != null or !state.bindings.contains(role.subject()))
                return error.WrongTextDisposition;
            try pair.steps[1].record(raw, role, changes);
            self.paired += 1;
        }

        fn observe(self: *LoopTrace, at: usize, event: Event, drop: ExitCoverage.Drop, mask: u16, witness: ExitCoverage.Witness) !void {
            if (at >= self.points.len or self.points[at] != null or self.end != null)
                return error.WrongTextSuccessor;
            const stamp: Stamp = switch (witness) {
                .ordinary => .ordinary,
                .opened => |trial| if (trial.session == drop.ref.domain) .{ .opened = trial.id } else return error.WrongTextSuccessor,
                .closed => |trial| if (trial.hypothesis.session == drop.ref.domain and self.paired == self.temporary.len)
                    .{ .closed = trial.hypothesis.id }
                else
                    return error.WrongTextSuccessor,
                else => return error.WrongTextSuccessor,
            };
            self.points[at] = .{
                .event = event,
                .key = DirectDisposition.Owner.capture(drop.ref, drop.root),
                .mask = mask,
                .stamp = stamp,
            };
        }

        fn finish(self: *LoopTrace, trial: ledger.Trial, row: ExitCoverage.Receipt) !void {
            const discharge = row.discharge orelse return error.MissingTextDisposition;
            if (self.end != null or discharge.origin.duties != .single or row.result.source != .binding or
                trial.session != row.result.domain) return error.WrongTextTerminal;
            const owner = discharge.origin.duties.single;
            if (owner.ref.domain != trial.session) return error.WrongTextTerminal;
            self.end = .{
                .trial = trial.id,
                .key = DirectDisposition.Owner.capture(owner.ref, owner.root),
                .label = discharge.label,
                .release = discharge.release,
                .terminal = row.terminal,
                .result = row.result.source.binding.at,
            };
        }

        fn require(self: *const LoopTrace, plan: *const ExitPlan) !void {
            const shape = plan.loop orelse return error.WrongTextSuccessor;
            const slots = (plan.direct orelse return error.MissingTextDisposition).slots;
            const end = self.end orelse return error.MissingTextDisposition;
            const body = plan.scope.input;
            if (self.temporary.len != shape.temporary_pairs or self.paired != self.temporary.len)
                return error.MissingTextDisposition;
            if (slots.len != 2 or slots[0].source != &body[1] or slots[1].source != end.release or
                end.label != shape.done or end.release != &body[body.len - 2] or end.terminal != &body[body.len - 1] or
                slots[0].len != 1 or slots[1].len != 1 or slots[0].role != .acquire or slots[1].role != .release or
                !std.meta.eql(slots[0].role.acquire, end.key) or !std.meta.eql(slots[1].role.release, end.key))
                return error.WrongTextDisposition;
            const live = slots[0].edits[0].after;
            if (live != slots[1].edits[0].before) return error.WrongTextDisposition;
            for (self.points, 0..) |saved, i| {
                const point = saved orelse return error.MissingTextDisposition;
                const due = plan.obligation(i) orelse return error.WrongTextSuccessor;
                const stamp: Stamp = switch (due) {
                    .restored => |arm| if (arm.label == shape.head) .{ .opened = end.trial } else .ordinary,
                    .edge => |arm| if (arm.predecessor != null) .{ .closed = end.trial } else .ordinary,
                    else => return error.WrongTextSuccessor,
                };
                if (!std.meta.eql(due, point.event) or !std.meta.eql(stamp, point.stamp) or
                    !std.meta.eql(end.key, point.key) or live != point.mask) return error.WrongTextSuccessor;
            }
            // Only now is end.trial bound to the real opening and both
            // closed edges. Each temporary was already paired with its
            // typed end in consumeLoop, which removes it from the slot
            // map. Check freshness across pairs within THIS trial only.
            // Hidden loan IDs can leave gaps. Ends issue no new binding.
            var issued = ledger.Session.BindingOrder{ .through = @backingInt(end.trial) };
            for (self.temporary) |*pair| {
                if (pair.trial != end.trial or pair.steps[0].source == null or pair.steps[1].source == null)
                    return error.WrongTextDisposition;
                const opening = pair.steps[0].role;
                if (opening != .acquire and opening != .open_view) return error.WrongTextDisposition;
                issued = try opening.after(issued);
            }
        }
    };

    // The original induction proof still owns the backedge. Only compare
    // the merged annotations with the worker's single observed trial.
    pub fn consumeLoop(self: *const ExitPlan, offset: usize, actual: *const regs.AnnotatedInstruction, cursor: *usize, joined: *DirectDisposition.Joined) !void {
        const shape = self.loop orelse return error.WrongTextSuccessor;
        const trace = self.loop_trace orelse return error.MissingTextDisposition;
        if (offset > shape.header + 1 and offset < shape.branch + 1) {
            const raw = &self.scope.input[offset];
            if (!DirectDisposition.unconditional(raw.kind)) {
                if (cursor.* % 2 != 0 or actual.delta.changes.len != 0) return error.WrongTextDisposition;
                return;
            }
            const end = trace.end orelse return error.MissingTextDisposition;
            if (cursor.* / 2 >= trace.temporary.len) return error.MissingTextDisposition;
            const pair = &trace.temporary[cursor.* / 2];
            const step = cursor.* % 2;
            if (pair.trial != end.trial) return error.WrongTextDisposition;
            const saved = try DirectDisposition.matchDelta(pair.steps[step..], raw, actual);
            try saved.role.pair(joined);
            // Every pair closes in the body. A temporary can never be
            // the sole stable identity or an outstanding loan at the edge.
            if (step == 1 and (joined.count() != 1 or (try end.key.match(joined)).views != 0))
                return error.WrongTextDisposition;
            cursor.* += 1;
            return;
        }
        if (offset == shape.branch + 1 and cursor.* != 2 * trace.temporary.len) return error.MissingTextDisposition;
        try self.requireLoopDelta(offset, actual.delta.changes);
    }

    fn requireLoopDelta(self: *const ExitPlan, offset: usize, changes: []const regs.RegStateChange) !void {
        const trace = self.loop_trace orelse return error.MissingTextDisposition;
        if (offset == self.scope.input.len - 1) {
            const end = trace.end orelse return error.MissingTextDisposition;
            if (!onlyChange(changes, end.result, maskOf(.active), maskOf(.consumed))) return error.WrongTextTerminal;
        } else if (changes.len != 0) return error.WrongTextDisposition;
    }

    pub fn requireLoopTrace(self: *const ExitPlan) !void {
        if (self.loop != null) {
            const trace = self.loop_trace orelse return error.MissingTextDisposition;
            try trace.require(self);
        } else if (self.loop_trace != null) return error.WrongTextDisposition;
    }

    // Index into this declaration's immutable input, including its header.
    const Adjacent = struct { pair: ScalarPair, at: usize };

    // Split the declaration's existing disposition segment at the real
    // checked question. Only the prefix is initialized at that point;
    // the suffix is a reservation, not a receipt for the early exit.
    const ScalarLocals = struct {
        before: []const DirectDisposition,
        after: []const DirectDisposition,
    };

    fn scalarLocals(self: *const ExitPlan, recorded: usize) ?ScalarLocals {
        const call = self.adjacent orelse return null;
        const part = self.direct orelse return null;
        const input = self.scope.input;
        // Header, call, unwrap and terminal are the only non-local sites.
        if (input.len < 4 or call.at == 0 or recorded != call.at - 1 or recorded > part.count or
            part.count != input.len - 4 or part.slots.len != part.count) return null;
        return .{ .before = part.slots[0..recorded], .after = part.slots[recorded..] };
    }

    /// The existing final annotation walk has matched every preceding
    /// acquire/release, including root and generation. It must arrive at
    /// the exact worker cutoff with no open owner *before* consuming any
    /// success-only receipt. A settled function end alone isn't enough.
    pub fn mergeQuestion(self: *const ExitPlan, raw: *const isa.Instruction, pending: []const DirectDisposition, joined: *const DirectDisposition.Joined) !void {
        const call = self.adjacent orelse return error.MissingTextQuestion;
        const part = self.direct orelse return error.MissingTextDisposition;
        const slot = self.scalar_proof orelse return error.MissingTextReceiver;
        const end = if (slot.finished) |*receipt| receipt else return error.MissingTextQuestion;
        if (end.* != .scalar or slot.final != .pending or end.scalar.crossed != null or
            !std.meta.eql(end.scalar.window, self.adjacent) or !std.meta.eql(end.scalar.input, self.scope.input) or
            joined.count() != 0 or pending.len > part.count) return error.WrongTextQuestion;
        const current = self.scalarLocals(part.count - pending.len) orelse return error.WrongTextDisposition;
        if (!std.meta.eql(current, end.scalar.locals orelse return error.MissingTextDisposition) or
            !std.meta.eql(current.after, pending) or raw != &self.scope.input[call.at + 1]) return error.WrongTextDisposition;
        end.scalar.crossed = raw;
    }

    // Each declaration owns a distinct endpoint. An internal leaf has
    // no caller of its own; never nominate one sender to stand in for it.
    // All senders keep their own heap identity and terminal obligation.
    const Link = struct {
        caller: ?u32 = null,
        ordinal: u1 = 0,
        point: ?Point = null, // Only an actual caller has a local site.
        // Exactly one incoming edge for a transparent sender. Its
        // outgoing edge still targets a real, separately verified leaf.
        relay: ?struct { formal: ledger.Formal, upstream: ?*const Link = null } = null,
        target: ledger.Formal,
        ty: sig.PrimType,
        read_offset: ?u64 = null,
        leaf: ?*const Link = null, // immediate dependency, possibly the unique relay
        proof: ?*CallProof = null,

        // An occurrence in one caller, not an index in the callee's
        // signature. A fresh pair of slots and a different instruction
        // are required for every occurrence of the same effect.
        const Point = struct {
            root: u32,
            result: u32,
            begin: usize,
            call: usize,
            end: usize,

            // The final edge also owns the function's scalar return.
            fn limit(self: Point, len: usize) usize {
                return if (self.end == len - 1) len else self.end;
            }
        };

        fn agrees(self: *const Link, leaf: *const Link) bool {
            if (leaf.relay) |via| return self.relay == null and self.read_offset == null and leaf.read_offset == null and
                self.ty == leaf.ty and leaf.caller == via.formal.declaration and std.meta.eql(self.target, via.formal);
            return leaf.caller == null and self.ty == leaf.ty and self.read_offset == leaf.read_offset and
                std.meta.eql(self.target, leaf.target);
        }

        fn sourceOrigin(self: *const Link) ledger.Origin {
            return if (self.caller == null or self.relay != null) .owned_parameter else .heap;
        }

        fn reader(self: *const Link) ?Receivers.Read {
            return .{ .formal = self.target, .ty = self.ty, .offset = self.read_offset orelse return null };
        }

        fn required(self: *const Link) Receivers.Proof {
            return if (self.reader()) |wanted| .{ .read = wanted } else .{ .owned = self.target };
        }

        // Lookup is only a prerequisite. Both kinds of transfer must
        // name the same verified formal and match its declared effect.
        // No alias, returned resource or retained-view summary here.
        fn prechecked(self: *const Link, table: ?*const Receivers, decl: *const sig.FunctionSig) ?Receivers.Proof {
            const checked = table orelse return null;
            const proof = checked.find(decl) orelse return null;
            const cap: isa.CapPrefix = if (self.read_offset != null) .borrow else .move;
            if (decl.return_ty != self.ty or
                !std.meta.eql(Receivers.pointerFormal(decl, cap) orelse return null, self.target)) return null;
            return if (std.meta.eql(proof, self.required())) proof else null;
        }
    };
    pub fn readOnly(self: *const ExitPlan) bool {
        const edge = self.link() orelse return false;
        return edge.read_offset != null;
    }
    pub fn receivesParameter(self: *const ExitPlan) bool {
        return self.receive != null or (self.send != null and self.send.?.relay != null);
    }
    fn link(self: *const ExitPlan) ?*const Link {
        if (self.send) |*edge| return edge;
        return if (self.receive) |*r| r else null;
    }

    pub fn endpointCount(self: *const ExitPlan) usize {
        return if (self.following != null) 2 else @intFromBool(self.link() != null);
    }

    pub fn receiptCount(self: *const ExitPlan) usize {
        // Count the endpoints owned by this worker. Dependencies on
        // existing local terminals are interned once per graph below.
        if (self.plain) |values| return values.count;
        return if (self.leaf != null or self.adjacent != null) 1 else self.endpointCount();
    }

    fn receiverSlot(self: *const ExitPlan) ?*CallProof {
        if (self.leaf) |leaf| return if (leaf.requested) self.scalar_proof else null;
        const edge = if (self.receive) |*r| r else return null;
        return if (edge.leaf == edge) edge.proof else null;
    }

    fn linkAt(self: *const ExitPlan, ordinal: usize) ?*const Link {
        if (ordinal == 0) return self.link();
        if (ordinal != 1) return null;
        return if (self.following) |*edge| edge else null;
    }

    fn endpoint(self: *const ExitPlan, plans: []const ExitPlan, id: u32) ?*const Link {
        return self.endpointAt(plans, id, 0);
    }

    fn endpointAt(self: *const ExitPlan, plans: []const ExitPlan, id: u32, ordinal: usize) ?*const Link {
        const edge = self.linkAt(ordinal) orelse return null;
        if (edge.ordinal != ordinal) return null;
        const other = edge.target.declaration;
        if (id >= plans.len or other >= plans.len or &plans[id] != self or
            self.scope.issuer != plans[other].scope.issuer) return null;
        const leaf = plans[other].link() orelse return null;
        if (!edge.agrees(leaf) or edge.leaf != leaf) return null;
        if (leaf.relay) |via| {
            if (via.upstream != edge or self.following != null or plans[other].following != null) return null;
            const end = leaf.target.declaration;
            if (end >= plans.len or end == other or end == id or plans[end].scope.issuer != self.scope.issuer) return null;
            const last = if (plans[end].receive) |*sink| sink else return null;
            if (!leaf.agrees(last) or leaf.leaf != last or last.leaf != last) return null;
        } else if (leaf.leaf != leaf) return null;
        if (edge.caller) |caller| {
            if (id != caller or id == other or self.receive != null) return null;
            if (ordinal != 0 and (self.send orelse return null).leaf != leaf) return null;
        } else if (id != other or edge != leaf) return null;
        return edge;
    }

    // Each direct call has a fresh root and a fresh scalar result. A
    // second occurrence must use the same effect and a disjoint slot pair.
    // A receiver may not stand alone, be exported or return the resource.
    fn directPair(metadata: *const regs.CollectResult, scope: Scope) !?ExitPlan {
        const decl = scope.decl;
        const body = scope.input[1..];
        if (IntegerBinding.width(decl.return_ty) == null or decl.return_nominal != null or
            (decl.return_cap orelse .by_value) != .by_value or decl.return_fallible) return null;
        if (body.len == 2 and decl.reg_ids.len == 1 and ScalarResult.literalDomain(decl, &body[1])) {
            const target = Receivers.formal(decl) orelse return null;
            if (!drops(&body[0], target.symbol)) return null;
            return .{ .scope = scope, .receive = .{ .target = target, .ty = decl.return_ty } };
        }
        if (body.len == 2 and body[0].kind == .load and decl.reg_ids.len == 2) {
            const target = Receivers.pointerFormal(decl, .borrow) orelse return null;
            const field = FieldShape.decode(&body[0]) orelse return null;
            if (field.root != target.symbol or field.ty != decl.return_ty or body[0].operands[0] != .reg or
                body[0].operands[0].reg != decl.reg_ids[1] or returnedSymbol(metadata, &body[1]) != decl.reg_ids[1]) return null;
            return .{ .scope = scope, .receive = .{ .target = target, .ty = decl.return_ty, .read_offset = field.offset } };
        }
        if (decl.params.len > 1) return null;
        var cursor = CallerCursor{ .scope = scope, .local = decl.params.len };
        var plan = ExitPlan{ .scope = scope };
        const inbound = Receivers.formal(decl);
        while (cursor.next < scope.input.len - 1) {
            if (plan.following != null or (inbound != null and plan.send != null)) return null;
            const edge = (if (inbound) |formal| blk: {
                // The only local producer is the scalar call destination.
                // Its argument is the unchanged declared input, never a new allocation.
                var outgoing = try takeCall(metadata, &cursor, 0, cursor.next, 0, null) orelse return null;
                outgoing.relay = .{ .formal = formal };
                break :blk outgoing;
            } else try directSite(metadata, &cursor, @intFromBool(plan.send != null)) orelse return null);
            if (plan.send == null) {
                plan.send = edge;
            } else {
                if (!std.meta.eql(plan.send.?.target, edge.target) or plan.send.?.read_offset != edge.read_offset) return null;
                plan.following = edge;
            }
        }
        if (plan.send == null or cursor.local != decl.reg_ids.len or
            returnedSymbol(metadata, &body[body.len - 1]) != decl.reg_ids[cursor.local - 1]) return null;
        return plan;
    }

    // Normalize once from the declaration and the real stream. The
    // ordinal orders receipts; it cannot predict a slot or instruction.
    const CallerCursor = struct {
        scope: Scope,
        next: usize = 1,
        local: usize,

        fn take(self: *CallerCursor) ?*const isa.Instruction {
            if (self.next >= self.scope.input.len - 1) return null;
            defer self.next += 1;
            return &self.scope.input[self.next];
        }

        fn define(self: *CallerCursor, op: isa.Operand) ?u32 {
            const ids = self.scope.decl.reg_ids;
            if (op != .reg or self.local >= ids.len or ids[self.local] != op.reg or
                std.mem.indexOfScalar(u32, ids[0..self.local], op.reg) != null) return null;
            defer self.local += 1;
            return @intCast(self.local);
        }
    };

    fn directSite(metadata: *const regs.CollectResult, cursor: *CallerCursor, ordinal: u1) !?Link {
        const decl = cursor.scope.decl;
        const view = decl.params.len == 1;
        const begin = cursor.next;
        const alloc = cursor.take() orelse return null;
        const root = cursor.define(alloc.operands[0]) orelse return null;
        const owner = decl.reg_ids[root];
        if (!heap(alloc, owner)) return null;
        var read_offset: ?u64 = null;
        if (view) {
            const store = cursor.take() orelse return null;
            const value = store.operands[2];
            const field = FieldShape.decode(store) orelse return null;
            if (store.kind != .store or field.root != owner or
                field.ty != decl.return_ty or !field.fits(alloc.operands[1].imm_u64) or
                parameter(decl.params[0]) != .scalar or decl.params[0].ty != field.ty or
                decl.param_ids.len != 1 or decl.param_ids[0] != decl.reg_ids[0] or value != .text or
                !regs.isIdentLike(value.text) or metadata.symbols.findId(value.text) != decl.param_ids[0]) return null;
            read_offset = field.offset;
        }
        return takeCall(metadata, cursor, ordinal, begin, root, read_offset);
    }

    fn takeCall(metadata: *const regs.CollectResult, cursor: *CallerCursor, ordinal: u1, begin: usize, root: u32, read_offset: ?u64) !?Link {
        const decl = cursor.scope.decl;
        const owner = decl.reg_ids[root];
        const view = read_offset != null;
        const call_index = cursor.next;
        const call = (cursor.take() orelse return null).*;
        if (call.kind != .call or (view and !drops(cursor.take() orelse return null, owner))) return null;
        const ops = call.operands;
        const dest = cursor.define(ops[0]) orelse return null;
        const result = decl.reg_ids[dest];
        if (ops[1] != .text or ops[2] != .none or ops[3] != .none) return null;
        const allocator = metadata.sigs.allocator;
        var parsed = @import("sax_trap_report.zig").parseInstructionCallForVerifier(allocator, &metadata.symbols, call) catch |err| {
            if (err == error.OutOfMemory) return err;
            return null;
        };
        defer parsed.deinit(allocator);
        if (view) {
            if (!ReadVisit.direct(&parsed)) return null;
        } else if (!ArgumentSite.direct(&parsed)) return null;
        const actual = parsed.args[0].text;
        if (!regs.isIdentLike(actual) or metadata.sig_index_by_name.contains(actual) or
            metadata.symbols.findId(actual) != owner or
            metadata.symbols.findId(parsed.dest orelse return null) != result) return null;
        const i = metadata.sig_index_by_name.get(parsed.callee) orelse return null;
        if (i == decl.id or i >= metadata.sigs.items.len) return null;
        const to = &metadata.sigs.items[i];
        if (to.return_ty != decl.return_ty) return null;
        const target = Receivers.pointerFormal(to, if (view) .borrow else .move) orelse return null;
        return .{
            .caller = decl.id,
            .ordinal = ordinal,
            .target = target,
            .ty = decl.return_ty,
            .read_offset = read_offset,
            .point = .{ .root = root, .result = dest, .begin = begin, .call = call_index, .end = cursor.next },
        };
    }

    // A bounded sequence of independent projections. Each site reads
    // exactly the original formals, never the result of an earlier site.
    // Only the final fresh destination may supply the one return,
    // directly or through one same-type local copy of a single call.
    fn valueEdge(metadata: *const regs.CollectResult, scope: Scope) !?ExitPlan {
        const from = scope.decl;
        const n = from.params.len;
        if (n == 0 or scope.input.len < 3 or scope.input.len > ValueGroup.limit + 2 or
            !CallProof.PlainValue.ordinary(from)) return null;
        const width = scope.input.len - 2;
        if (from.reg_ids.len != n + width) return null;
        const copy = if (width == 2 and fieldTransparent(&scope.input[2])) &scope.input[2] else null;
        const count = width - @as(usize, @intFromBool(copy != null));
        var leaf: ?u32 = null;
        for (scope.input[1..][0..count], 0..) |*item, i| {
            const dest = from.reg_ids[n + i];
            if ((from.slotOf(dest) orelse return null) != n + i) return null;
            const target = try valueTarget(metadata, from, item, dest) orelse return null;
            if (leaf != null and leaf.? != target) return null;
            leaf = target;
        }
        const name = from.reg_ids[from.reg_ids.len - 1];
        if (copy) |assign| {
            if (assign.operands[1].reg != from.reg_ids[n] or assign.operands[0].reg != name or
                (from.slotOf(name) orelse return null) != n + 1) return null;
        }
        if (returnedSymbol(metadata, &scope.input[width + 1]) != name) return null;
        return .{ .scope = scope, .plain = .{ .target = leaf.?, .count = count, .copy = copy }, .named_result = name };
    }

    fn valueTarget(metadata: *const regs.CollectResult, from: *const sig.FunctionSig, item: *const isa.Instruction, dest: u32) !?u32 {
        const n = from.params.len;
        const ops = item.operands;
        if (item.kind != .call or ops[0] != .reg or ops[0].reg != dest or
            ops[1] != .text or ops[2] != .none or ops[3] != .none) return null;
        const a = metadata.sigs.allocator;
        const calls = @import("sax_trap_report.zig");
        var parsed = calls.parseInstructionCallForVerifier(a, &metadata.symbols, item.*) catch |err| {
            if (err == error.OutOfMemory) return err;
            return null;
        };
        defer parsed.deinit(a);
        if (parsed.is_indirect or parsed.args.len != n or calls.builtinArgSpec(parsed.callee) != null or
            std.mem.startsWith(u8, parsed.callee, "sys_") or
            metadata.symbols.findId(parsed.dest orelse return null) != ops[0].reg) return null;
        const target = metadata.sig_index_by_name.get(parsed.callee) orelse return null;
        if (target == from.id or target >= metadata.sigs.items.len) return null;
        const to = &metadata.sigs.items[target];
        if (to.kind != .normal or !CallProof.PlainValue.ordinary(to) or to.return_ty != from.return_ty or
            to.params.len != n or to.reg_ids.len < n or to.reg_ids.len > n + 1) return null;
        var sources: std.AutoHashMapUnmanaged(u32, sig.PrimType) = .empty;
        defer sources.deinit(a);
        for (from.params, 0..) |p, i| {
            const symbol = IntegerBinding.formalSymbol(from, @intCast(i)) orelse return null;
            if (symbol == ops[0].reg or IntegerBinding.width(p.ty) == null) return null;
            const src = try sources.getOrPut(a, symbol);
            if (src.found_existing) return null;
            src.value_ptr.* = p.ty;
        }
        for (parsed.args, 0..) |arg, i| {
            if (arg.prefix != .by_value or !regs.isIdentLike(arg.text) or metadata.sig_index_by_name.contains(arg.text)) return null;
            const symbol = metadata.symbols.findId(arg.text) orelse return null;
            _ = IntegerBinding.formalSymbol(to, @intCast(i)) orelse return null;
            const src = sources.fetchRemove(symbol) orelse return null;
            if (src.value != to.params[i].ty) return null;
        }
        return @intCast(target);
    }

    // Link all kinds of call before any worker runs. A scalar question
    // must target a requested scalar leaf, an owned handoff may have one
    // linear hop. Sharing a callee never shares a caller's receipt.
    fn linkCalls(plans: []ExitPlan) bool {
        return linkCallsOrGap(plans) == null;
    }

    /// Return the declaration whose obligation could not be linked,
    /// from the actual pass (not a second name or call-site scan).
    pub fn linkCallsOrGap(plans: []ExitPlan) ?usize {
        for (plans, 0..) |*plan, i| {
            if (plan.plain) |edge| {
                if (edge.target == i or edge.target >= plans.len or plan.link() != null or
                    plan.leaf != null or plan.adjacent != null or plan.following != null) return i;
                const to = &plans[edge.target];
                if (plan.scope.issuer != to.scope.issuer or to.scope.decl.id != edge.target or
                    to.valueTerminal(to.scope.decl) == null) return i;
                for ([_][]const isa.Instruction{ plan.scope.input, to.scope.input }) |body| {
                    for (body) |op| if (op.package_identity != null or op.package_source_sha256 != null) return i;
                }
                continue;
            }
            if (plan.leaf != null or plan.adjacent != null) {
                if (plan.link() != null or plan.following != null) return i;
                if (plan.leaf) |*leaf| {
                    if (plan.adjacent != null or leaf.target.declaration != i) return i;
                    leaf.requested = false;
                }
                continue;
            }
            if (plan.following != null and plan.send == null) return i;
            if (plan.send) |*sender| if (sender.relay) |*forward| {
                if (plan.following != null or sender.read_offset != null or
                    !std.meta.eql(forward.formal, Receivers.formal(plan.scope.decl) orelse return i)) return i;
                forward.upstream = null;
            };
            const leaf = if (plan.receive) |*r| r else continue;
            if (plan.send != null or plan.following != null or leaf.caller != null or leaf.point != null or leaf.target.declaration != i) return i;
            leaf.leaf = null;
        }
        for (plans, 0..) |*plan, i| if (plan.adjacent) |call| {
            const target = call.pair.target;
            if (call.pair.scope != i or target.declaration >= plans.len) return i;
            const receiver = &plans[target.declaration];
            const leaf = if (receiver.leaf) |*v| v else return i;
            if (plan.scope.issuer != receiver.scope.issuer or !std.meta.eql(leaf.target, target)) return i;
            leaf.requested = true;
        } else if (plan.send) |*edge| {
            const target = edge.target.declaration;
            const first = edge.point orelse return i;
            if (first.begin != 1 or edge.ordinal != 0) return i;
            const final = if (plan.following) |second| second.point orelse return i else first;
            if (plan.scope.input.len == 0 or final.end != plan.scope.input.len - 1) return i;
            if ((edge.caller orelse return i) != i or target >= plans.len or target == i) return i;
            if (plans[target].send) |*middle| {
                const via = if (middle.relay) |*v| v else return i;
                if (plan.following != null or via.upstream != null or !edge.agrees(middle) or
                    plan.scope.issuer != plans[target].scope.issuer) return i;
                via.upstream = edge;
                edge.leaf = middle;
                continue;
            }
            const receiver = if (plans[target].receive) |*v| v else return i;
            if (!edge.agrees(receiver) or plan.scope.issuer != plans[target].scope.issuer) return i;
            edge.leaf = receiver;
            if (plan.following) |*second| {
                const last = second.point orelse return i;
                if (first.end != last.begin or second.ordinal != 1 or second.caller != edge.caller or !second.agrees(receiver)) return i;
                second.leaf = receiver;
            }
            receiver.leaf = receiver;
        };
        for (plans, 0..) |*plan, i| if (plan.leaf) |leaf| {
            if (!leaf.requested) return i;
        } else if (plan.receive) |*r| {
            if (r.leaf != r) return i;
        } else if (plan.send) |sender| {
            if (sender.relay) |via| if (via.upstream == null) return i;
        };
        return null;
    }

    fn attach(self: *ExitPlan, slots: []CallProof) void {
        if (self.plain) |*sender| {
            sender.slots = slots;
            return;
        }
        if (self.leaf != null or self.adjacent != null) {
            self.scalar_proof = &slots[0];
            return;
        }
        if (self.send) |*edge| edge.proof = &slots[0] else self.receive.?.proof = &slots[0];
        if (self.following) |*edge| edge.proof = &slots[1];
    }

    /// Exactly one writer per endpoint. The resolution pass runs only
    /// after all workers have joined, and signs each internal leaf once.
    pub const CallProof = struct {
        // Immutable after routing. The same endpoint owns its worker's
        // receipt and its position in the batch-wide signing order.
        node: Node = .{},
        prior: ?struct { name: []const u8, proof: Receivers.Proof } = null,
        finished: ?union(enum) { resource: End, scalar: ScalarEnd, value: PlainValue } = null,
        trace: Trace = .{},
        projection: union(enum) { other, transfer: Projection, visit: Observation, ordered: Ordered } = .other,
        final: union(enum) {
            pending,
            signed: Authority,
            claimed: Claim,
            scalar_leaf: *const ScalarEnd,
            question: *const CallProof,
            local_leaf: *const LocalDeclaration,
            value: LocalDeclaration.DirectInput,
        } = .pending,

        const Node = struct {
            index: ?usize = null,
            definition: ?u32 = null, // one declared sink or local leaf
            local: ?*const LocalDeclaration = null,
            window: ?struct { caller: u32, start: usize, ordinal: usize } = null,
            edge: ?*const Link = null,
            recipient: ?*CallProof = null,
            earlier: ?*CallProof = null,
            // Use the active parent link as the traversal stack. Once
            // ordered, reuse that space for the next step in postorder.
            state: union(enum) { fresh, active: ?*CallProof, next: ?*CallProof } = .fresh,

            fn belongs(self: *const Node, slots: []const CallProof) bool {
                const i = self.index orelse return false;
                return i < slots.len and &slots[i].node == self;
            }
        };

        /// Eligibility is still decided by ExitPlan. This only orders
        /// its actual proof obligations; it never admits a new contract.
        pub const Plan = struct {
            slots: []CallProof,
            first: ?*CallProof,
            positions: []u32 = &.{},
            arguments: []PlainValue.Argument = &.{},

            pub fn deinit(self: Plan, a: std.mem.Allocator) void {
                a.free(self.arguments);
                a.free(self.positions);
                a.free(self.slots);
            }

            pub fn prepare(allocator: std.mem.Allocator, plans: []ExitPlan, count: usize) !Plan {
                // A leaf's declaration, not its name or signature shape,
                // identifies its dependency. Only the index is shared.
                var leaves: std.AutoHashMapUnmanaged(u32, usize) = .empty;
                defer leaves.deinit(allocator);
                var width: usize = 0;
                if (count != 0) for (plans, 0..) |*p, id| {
                    const edge = p.plain orelse continue;
                    const n = p.scope.decl.params.len;
                    if (edge.target >= plans.len or edge.target == id or p.scope.decl.id != id or n == 0 or
                        !edge.covers(p.scope.input))
                        return error.WrongTextReceiver;
                    const index = leaves.count();
                    const found = try leaves.getOrPut(allocator, edge.target);
                    if (!found.found_existing) found.value_ptr.* = index;
                    const span = std.math.mul(usize, n, edge.count) catch return error.WrongTextReceiver;
                    width = std.math.add(usize, width, span) catch return error.WrongTextReceiver;
                };
                const total = std.math.add(usize, count, leaves.count()) catch return error.WrongTextReceiver;
                const slots = try allocator.alloc(CallProof, total);
                errdefer allocator.free(slots);
                @memset(slots, .{});
                var it = leaves.iterator();
                while (it.next()) |entry| {
                    const target = entry.key_ptr.*;
                    slots[entry.value_ptr.*].node = .{
                        .definition = target,
                        .local = plans[target].local_declaration orelse return error.MissingTextDeclaration,
                    };
                }
                var at: usize = leaves.count();
                for (plans) |*p| {
                    const n = p.receiptCount();
                    if (n > slots.len - at) return error.MissingTextReceiver;
                    if (n != 0) p.attach(slots[at..][0..n]);
                    at += n;
                }
                if (at != slots.len) return error.MissingTextReceiver;
                // Attach every endpoint first: either declaration may be
                // later in the input. Ordering cannot create a receiver.
                const positions = try allocator.alloc(u32, width);
                errdefer allocator.free(positions);
                const arguments = try allocator.alloc(PlainValue.Argument, width);
                errdefer allocator.free(arguments);
                @memset(positions, std.math.maxInt(u32));
                for (arguments) |*arg| arg.position = std.math.maxInt(u32);
                var start: usize = 0;
                at = leaves.count();
                for (plans, 0..) |*p, id| {
                    if (p.plain) |*group| {
                        const n = p.scope.decl.params.len;
                        const span = n * group.count; // checked in the sizing pass
                        if (span > width - start or group.count > slots.len - at or
                            !std.meta.eql(group.slots, slots[at..][0..group.count])) return error.WrongTextReceiver;
                        const leaf = &slots[leaves.get(group.target) orelse return error.MissingTextReceiver];
                        group.positions = positions[start..][0..span];
                        group.arguments = arguments[start..][0..span];
                        var previous: ?*CallProof = null;
                        for (group.slots, 0..) |*slot, i| {
                            slot.node.recipient = leaf;
                            slot.node.earlier = previous;
                            slot.node.window = .{ .caller = @intCast(id), .start = start, .ordinal = i };
                            previous = slot;
                            start += n;
                            at += 1;
                        }
                        continue;
                    }
                    if (p.scalar_proof) |sender| {
                        if (sender != &slots[at]) return error.WrongTextReceiver;
                        if (p.adjacent) |call_site| {
                            const target = call_site.pair.target.declaration;
                            if (target >= plans.len) return error.WrongTextReceiver;
                            sender.node.recipient = plans[target].scalar_proof orelse return error.MissingTextReceiver;
                        } else sender.node.definition = @intCast(id);
                        at += 1;
                        continue;
                    }
                    var prior: ?*CallProof = null;
                    for (0..p.endpointCount()) |i| {
                        const edge = p.endpointAt(plans, @intCast(id), i) orelse return error.WrongTextReceiver;
                        const slot = &slots[at];
                        if (edge.proof != slot) return error.WrongTextReceiver;
                        slot.node.edge = edge;
                        // Each actual body owns its projection. In particular
                        // the relay is an owned sender, not a disposing leaf;
                        // no incoming caller initializes its evidence.
                        slot.projection = if (p.following != null)
                            .{ .ordered = .{} }
                        else if (edge.read_offset == null)
                            .{ .transfer = .{} }
                        else
                            .{ .visit = .{} };
                        if (edge.caller != null) {
                            const target = edge.leaf orelse return error.MissingTextReceiver;
                            slot.node.recipient = target.proof orelse return error.MissingTextReceiver;
                            slot.node.earlier = prior;
                        } else slot.node.definition = @intCast(id);
                        prior = slot;
                        at += 1;
                    }
                }
                if (start != width or at != slots.len) return error.MissingTextReceiver;
                return .{ .slots = slots, .first = try order(slots), .positions = positions, .arguments = arguments };
            }

            // One bounded walk of the in-batch dependencies. No recursion,
            // level scans, or new per-edge allocations. A second occurrence
            // needs both the recipient and the preceding *instance*.
            fn order(slots: []CallProof) !?*CallProof {
                for (slots, 0..) |*slot, i| {
                    if (slot.node.index != null or slot.node.state != .fresh) return error.RepeatedTextReceipt;
                    slot.node.index = i;
                }
                var first: ?*CallProof = null;
                var tail: ?*CallProof = null;
                for (slots) |*root| {
                    if (root.node.state == .next) continue;
                    root.node.state = .{ .active = null };
                    var current: ?*CallProof = root;
                    walk: while (current) |slot| {
                        const node = &slot.node;
                        if (node.earlier != null and (node.recipient == null or node.recipient == node.earlier))
                            return error.WrongTextReceiver;
                        for ([_]?*CallProof{ node.recipient, node.earlier }) |need| {
                            const dependency = need orelse continue;
                            if (!dependency.node.belongs(slots)) return error.WrongTextReceiver;
                            switch (dependency.node.state) {
                                .next => continue,
                                .active => return error.CyclicTextReceipt,
                                .fresh => {
                                    dependency.node.state = .{ .active = slot };
                                    current = dependency;
                                    continue :walk;
                                },
                            }
                        }
                        current = node.state.active;
                        node.state = .{ .next = null };
                        if (tail) |last| last.node.state.next = slot else first = slot;
                        tail = slot;
                    }
                }
                return first;
            }

            // Visit only real sinks in this order. A shared leaf has one
            // slot even if several callers require its effect. A relay
            // cannot masquerade as a sink. Publish nothing to workers
            // until the last declaration has passed its typed body check.
            pub fn preflight(self: Plan, plans: []const ExitPlan, pass: anytype, receivers: *Receivers) !void {
                const issuer = pass.metadata;
                const starts = issuer.function_starts.items;
                if (receivers.strict != null or receivers.undecided != null or receivers.entries.count() != 0 or
                    issuer.checked_receivers != null or issuer.exit_plans.len != 0 or
                    plans.len != starts.len or plans.len != issuer.sigs.items.len) return error.WrongTextReceiver;
                var current = self.first;
                for (0..self.slots.len) |_| {
                    const slot = current orelse return error.MissingTextReceiver;
                    const node = &slot.node;
                    if (!node.belongs(self.slots) or node.state != .next or slot.prior != null or
                        slot.finished != null or slot.final != .pending) return error.WrongTextReceiver;
                    current = node.state.next;
                    const id = node.definition orelse {
                        if (node.recipient == null) return error.MissingTextReceiver;
                        continue;
                    };
                    if (node.recipient != null or node.earlier != null or id >= plans.len) return error.WrongTextReceiver;
                    const plan = &plans[id];
                    const decl = &issuer.sigs.items[id];
                    const start = starts[id];
                    const end = if (id + 1 < starts.len) starts[id + 1] else pass.instructions.len;
                    if (decl.id != id or plan.scope.decl != decl or plan.scope.issuer != @as(*const anyopaque, issuer) or
                        start >= end or end > pass.instructions.len or
                        !std.meta.eql(plan.scope.input, pass.instructions[start..end])) return error.WrongTextReceiver;
                    if (node.local) |leaf| {
                        // This is a dependency on the leaf's regular local
                        // proof. No pre-pass, receiver privilege or recheck
                        // of its body may substitute for that terminal.
                        if (plan.local_declaration != leaf or leaf.end != null or node.edge != null or
                            plan.valueTerminal(decl) == null)
                            return error.WrongTextReceiver;
                        continue;
                    }
                    if (plan.receiverSlot() != slot) return error.WrongTextReceiver;
                    const required: Receivers.Proof = if (plan.leaf) |leaf|
                        .{ .scalar = leaf.target }
                    else
                        (plan.receive orelse return error.WrongTextReceiver).required();
                    const actual = (try pass.check(id, start, end)) orelse return error.MissingTextReceiver;
                    if (!std.meta.eql(actual, required)) return error.WrongTextReceiver;
                    slot.prior = .{ .name = decl.name, .proof = actual };
                }
                if (current != null) return error.WrongTextReceiver;
                receivers.strict = plans;
            }

            // Every kind of call consumes one pending slot in this graph.
            // The recipient must already hold the right kind of receipt,
            // not merely be reachable. Its effect and the actual result
            // source are checked separately by the corresponding contract.
            fn ready(self: Plan, slot: *const CallProof) bool {
                const node = &slot.node;
                if (!node.belongs(self.slots) or node.state != .next or slot.final != .pending) return false;
                if (node.definition != null) return node.recipient == null and node.earlier == null;
                const target = node.recipient orelse return false;
                if (node.local != null or !target.node.belongs(self.slots) or target.node.state != .next) return false;
                const receipt = if (slot.finished) |*end| end else return false;
                if (node.earlier) |prior| {
                    if (prior == target or !prior.node.belongs(self.slots) or prior.node.state != .next or
                        prior.node.recipient != target) return false;
                    switch (receipt.*) {
                        .resource => if (prior.final != .claimed) return false,
                        .value => if (prior.final != .value) return false,
                        .scalar => return false,
                    }
                }
                return switch (receipt.*) {
                    .value => target.final == .local_leaf and target.final.local_leaf == receipt.value.leaf,
                    .scalar => target.final == .scalar_leaf,
                    .resource => target.final == .signed or target.final == .claimed,
                };
            }

            // Match both worker slices and the receipt to this exact
            // pre-routed window. Equal arity or equal values never suffice.
            fn ownsWindow(self: Plan, slot: *const CallProof, sender: ValueEdge, value: *const PlainValue) bool {
                const w = slot.node.window orelse return false;
                const n = value.signature.params.len;
                if (sender.proof != slot or w.caller != value.signature.id or w.ordinal != sender.ordinal or n == 0 or
                    self.positions.len != self.arguments.len or w.start > self.positions.len or
                    n > self.positions.len - w.start) return false;
                return std.meta.eql(sender.positions, self.positions[w.start..][0..n]) and
                    std.meta.eql(sender.arguments, self.arguments[w.start..][0..n]) and
                    std.meta.eql(value.arguments, @as([]const PlainValue.Argument, sender.arguments));
            }

            /// Workers have joined and the complete annotations match
            /// the source. Check the actual declaration, body and exit
            /// exactly once for each planned instance, in dependency order.
            pub fn resolve(self: Plan, issuer: *const regs.CollectResult, input: []const isa.Instruction, result: *const regs.VerifyOk) bool {
                var current = self.first;
                for (0..self.slots.len) |_| {
                    const slot = current orelse return false;
                    const node = &slot.node;
                    if (!self.ready(slot)) return false;
                    current = node.state.next;
                    if (node.local) |leaf| {
                        const end = if (leaf.end) |*e| e else return false;
                        const bound = bind(end, issuer, input, result) orelse return false;
                        if (node.definition != end.signature.id or bound.plan.local_declaration != leaf or
                            node.edge != null or slot.prior != null or slot.finished != null or end.original == null) return false;
                        const decl = &result.function_sigs[end.signature.id];
                        const terminal = bound.plan.valueTerminal(decl) orelse return false;
                        if (returnedSymbol(issuer, end.terminal) != terminal) return false;
                        leaf.requireMerged(.{ .issuer = issuer, .decl = decl, .input = end.input }, bound.plan, bound.body) catch return false;
                        slot.final = .{ .local_leaf = leaf };
                        continue;
                    }
                    const receipt = if (slot.finished) |*e| e else return false;
                    const bound = switch (receipt.*) {
                        inline else => |*end| bind(end, issuer, input, result) orelse return false,
                    };
                    if (receipt.* == .value) {
                        const group = bound.plan.plain orelse return false;
                        const ordinal = (node.window orelse return false).ordinal;
                        const sender = group.at(ordinal) orelse return false;
                        const target = node.recipient orelse return false;
                        if (target.node.definition != sender.target or !self.ownsWindow(slot, sender, &receipt.value) or
                            node.definition != null or node.edge != null or slot.prior != null or
                            !group.covers(bound.plan.scope.input) or
                            !receipt.value.follows(group, ordinal, node.earlier)) return false;
                        const source = receipt.value.origin(.{
                            .issuer = issuer,
                            .call = &bound.plan.scope.input[1 + ordinal],
                            .ordinal = ordinal,
                            .target = sender.target,
                            .slots = sender.positions,
                        }, input, result) orelse return false;
                        slot.final = .{ .value = source };
                        continue;
                    }
                    if (receipt.* == .scalar) {
                        if (!receipt.scalar.resolve(slot, issuer, bound)) return false;
                        continue;
                    }
                    const end = &receipt.resource;
                    const edge = bound.plan.endpointAt(issuer.exit_plans, end.signature.id, end.edge.ordinal) orelse return false;
                    if (node.edge != edge or edge != end.edge or edge.proof != slot or edge.ty != end.signature.return_ty) return false;
                    const body = bound.body;
                    switch (slot.projection) {
                        .other => return false,
                        inline else => |*projection| if (!projection.matches(end, body)) return false,
                    }
                    if (!slot.trace.matches(end.edge, body)) return false;
                    if (node.recipient) |target| {
                        const claim = target.accept(end) orelse return false;
                        if (!claim.joins(slot, target, bound.plan.following != null)) return false;
                        if (node.earlier) |prior| {
                            if (!claim.follows(prior.final.claimed) or
                                prior.projection != .ordered or slot.projection != .ordered or
                                !slot.projection.ordered.follows(&prior.projection.ordered)) return false;
                        } else if (end.edge.ordinal != 0) return false;
                        slot.final = .{ .claimed = claim };
                    } else {
                        slot.final = .{ .signed = slot.certify(issuer, body) orelse return false };
                    }
                }
                return current == null;
            }
        };

        // Store the actual committed changes, not a recipe for what
        // reparsing a caller might predict. The largest admitted window
        // has five actions (including a zero-delta store) and four edits.
        const Trace = struct {
            edge: ?*const Link = null,
            sizes: [5]u8 = undefined,
            edits: [4]regs.RegStateChange = undefined,
            steps: usize = 0,
            used: usize = 0,

            const Window = struct { begin: usize, limit: usize };

            fn window(edge: *const Link, len: usize) ?Window {
                if (edge.caller == null) {
                    if (edge.point != null or len != 3) return null;
                    return .{ .begin = 1, .limit = len };
                }
                const point = edge.point orelse return null;
                if (point.end >= len) return null;
                return .{ .begin = point.begin, .limit = point.limit(len) };
            }

            fn append(self: *Trace, edge: *const Link, input: []const isa.Instruction, raw: *const isa.Instruction, changes: []const regs.RegStateChange) bool {
                const span = window(edge, input.len) orelse return false;
                if (self.steps >= self.sizes.len or
                    changes.len > self.edits.len - self.used or (self.edge != null and self.edge != edge)) return false;
                const index = span.begin + self.steps;
                if (index >= span.limit or raw != &input[index]) return false;
                self.edge = edge;
                self.sizes[self.steps] = @intCast(changes.len);
                @memcpy(self.edits[self.used..][0..changes.len], changes);
                self.used += changes.len;
                self.steps += 1;
                return true;
            }

            fn matches(self: *const Trace, edge: *const Link, body: []const regs.AnnotatedInstruction) bool {
                const span = window(edge, body.len) orelse return false;
                if (self.edge != edge or span.begin + self.steps != span.limit) return false;
                var n: usize = 0;
                for (self.sizes[0..self.steps], body[span.begin..][0..self.steps]) |size, item| {
                    const changes = item.delta.changes;
                    if (size != changes.len or size > self.used - n) return false;
                    for (self.edits[n..][0..size], changes) |saved, actual| if (!std.meta.eql(saved, actual)) return false;
                    n += size;
                }
                return n == self.used;
            }
        };

        const Disposition = enum { delivered, disposed, lent, read };

        // One receipt per occurrence, even when both invoke the same leaf.
        // completedPrefix observes the first integer at all three points:
        // after its call, after the next one, and still active at return.
        // Only the second result has an active -> consumed terminal edit.
        const Ordered = struct {
            const Binding = struct { owner: Actual, role: Disposition, at: u32, symbol: u32 };
            const Progress = enum { empty, first, both, retained, returned };
            // Capture the typed event while this particular heap owner is
            // still live. A later prefix can attest its disposition, but
            // cannot issue the opening on behalf of either occurrence.
            const Opening = struct {
                owner: Actual,
                role: Disposition,

                fn matches(self: Opening, entry: Binding) bool {
                    return self.role == entry.role and std.meta.eql(self.owner, entry.owner);
                }
            };
            opened: ?Opening = null,
            value: ?Binding = null,
            phase: Progress = .empty,

            fn open(self: *Ordered, state: *const ledger.Ledger, proof: anytype) !void {
                const edge = proof.edge;
                const point = edge.point orelse return error.WrongTextSender;
                if (self.opened != null or self.phase != .empty or self.value != null or
                    edge.caller == null or edge.relay != null) return error.WrongTextSender;
                const held = ledger.Ledger.Single.captureAt(state, .heap, point.root) orelse return error.MissingTextSender;
                const role: Disposition = switch (@TypeOf(proof)) {
                    Handoff => blk: {
                        if (edge.read_offset != null or !std.meta.eql(held, proof.token)) return error.WrongTextSender;
                        break :blk .delivered;
                    },
                    ReadVisit => blk: {
                        const field = proof.field orelse return error.MissingTextSender;
                        if (!proof.live(state, edge.caller) or !field.owner.same(held.ref) or
                            field.token != held.root) return error.WrongTextSender;
                        break :blk .lent;
                    },
                    else => @compileError("expected a committed direct call witness"),
                };
                self.opened = .{
                    .owner = Actual.capture(edge, state, held.ref, held.root) orelse return error.WrongTextSender,
                    .role = role,
                };
            }

            fn observe(self: *Ordered, entry: Binding, mask: u16, count: usize, returned: bool) bool {
                if (!(self.opened orelse return false).matches(entry)) return false;
                const edge = entry.owner.edge;
                const point = edge.point orelse return false;
                const earlier = edge.ordinal == 0;
                if (entry.at != point.result or entry.at == point.root or
                    entry.role != (if (edge.read_offset == null) Disposition.delivered else .lent) or
                    mask != maskOf(if (returned and !earlier) .consumed else .active)) return false;
                if (self.value) |prior| if (!std.meta.eql(prior, entry)) return false;
                if (returned) {
                    if (count != 2 or self.phase != .both or self.value == null) return false;
                    self.phase = if (earlier) .retained else .returned;
                } else if (count == 1) {
                    if (!earlier or self.phase != .empty or self.value != null) return false;
                    self.phase = .first;
                } else {
                    if (count != 2 or (self.value != null) != earlier or
                        self.phase != (if (earlier) Progress.first else .empty)) return false;
                    self.phase = .both;
                }
                self.value = entry;
                return true;
            }

            fn matches(self: *const Ordered, end: *const End, body: []const regs.AnnotatedInstruction) bool {
                const seen = self.value orelse return false;
                if (!(self.opened orelse return false).matches(seen)) return false;
                const point = end.edge.point orelse return false;
                const at = seen.at;
                if (seen.owner.edge != end.edge or seen.role != end.role or
                    !std.meta.eql(seen.owner, end.actual orelse return false) or
                    point.result != at or at >= end.signature.reg_ids.len or end.signature.reg_ids[at] != seen.symbol or
                    point.begin >= point.call or point.call >= point.end or point.end >= body.len or
                    body.len != end.input.len or body[body.len - 1].base.kind != .return_) return false;
                const call = body[point.call];
                switch (seen.role) {
                    .delivered => {
                        const edits = call.delta.changes;
                        if (end.edge.read_offset != null or edits.len != 2 or !Handoff.changed(point, edits[0].before, edits) or
                            !ReadVisit.change(body[point.begin], point.root, 0, edits[0].before)) return false;
                    },
                    .lent => if (end.edge.read_offset == null or !ReadVisit.change(call, at, 0, maskOf(.active)) or
                        !ReadVisit.change(body[point.end - 1], point.root, maskOf(.active), maskOf(.consumed))) return false,
                    .disposed, .read => return false,
                }
                // Trace.matches binds each edit to its own real window.
                // Across both windows the earlier result has no later edit.
                if (end.edge.ordinal == 0) {
                    if (self.phase != .retained or point.end == body.len - 1) return false;
                    for (body[point.call + 1 ..]) |item| {
                        for (item.delta.changes) |edit| if (edit.reg == at) return false;
                    }
                    return true;
                }
                return self.phase == .returned and point.end == body.len - 1 and
                    ReadVisit.change(body[point.end], at, maskOf(.active), maskOf(.consumed));
            }

            fn follows(self: *const Ordered, prior: *const Ordered) bool {
                const first = prior.value orelse return false;
                const last = self.value orelse return false;
                return prior.phase == .retained and self.phase == .returned and first.role == last.role and
                    first.at != last.at and first.symbol != last.symbol and
                    (first.owner.edge.point orelse return false).end == (last.owner.edge.point orelse return false).begin;
            }
        };

        // Caller, relay and leaf have DIFFERENT local namespaces.
        // Save each worker's actual opening and closing evidence separately;
        // only the pre-bound edge and its signed formal connect the two.
        // Never carry a Session pointer through the worker join.
        const Projection = struct {
            const Owner = DirectDisposition.Owner;
            edge: ?*const Link = null,
            opened: Owner = undefined,
            before: u16 = 0,
            result: ?union(enum) {
                // The existing End.actual is the caller's final holder.
                delivered: u32,
                disposed: struct { holder: Owner, amount: i64 },
            } = null,

            fn open(self: *Projection, proof: Handoff) !void {
                if (self.edge != null or proof.token.origin != proof.edge.sourceOrigin()) return error.WrongTextReceiver;
                self.edge = proof.edge;
                self.opened = Owner.capture(proof.token.ref, proof.token.root);
                self.before = proof.before;
            }

            // Called only after the typed terminal, completedPrefix and
            // ExitCoverage.seal. Require the particular disposition, not
            // just exit() == .settled, while the ledger is still live.
            fn finish(self: *Projection, proof: Handoff, state: *const ledger.Ledger, row: ExitCoverage.Receipt) !void {
                const token = proof.token;
                if (self.result != null or self.edge != proof.edge or self.before != proof.before or
                    row.result.domain != state.session or token.ref.domain != state.session or
                    row.result.ty != proof.edge.ty or token.origin != proof.edge.sourceOrigin()) return error.WrongTextReceiver;
                // A relay owns a formal too. Only the endpoint without
                // an outgoing call is allowed to attest local disposal.
                if (proof.edge.caller != null) {
                    if (row.result.source != .binding or row.result.source.binding.calculated != null or
                        !token.handedTo(state, proof.edge.target)) return error.WrongTextSender;
                    self.result = .{ .delivered = row.result.source.binding.at };
                } else {
                    if (row.result.source != .decimal or !token.ended(state, proof.edge.target))
                        return error.MissingLocalDischarge;
                    self.result = .{ .disposed = .{
                        .holder = Owner.capture(token.ref, token.root),
                        .amount = row.result.source.decimal,
                    } };
                }
            }

            // bind() has already matched the actual input, signature and
            // terminal. Trace checks the exact merged edits, in order.
            fn matches(self: *const Projection, end: *const End, body: []const regs.AnnotatedInstruction) bool {
                if (self.edge != end.edge or body.len != end.input.len or body.len == 0) return false;
                const last = &body[body.len - 1];
                if (last.base.kind != .return_) return false;
                switch (self.result orelse return false) {
                    .delivered => |result| {
                        const actual = end.actual orelse return false;
                        const point = end.edge.point orelse return false;
                        if (end.role != .delivered or actual.edge != end.edge or point.root != self.opened.at or
                            self.opened.root != actual.root or self.opened.generation != actual.generation or
                            point.call >= body.len - 1 or point.result != result or
                            !Handoff.changed(point, self.before, body[point.call].delta.changes) or
                            !onlyChange(last.delta.changes, result, maskOf(.active), maskOf(.consumed))) return false;
                        if (end.edge.relay) |relay| {
                            // For the middle worker the opening is the
                            // declaration, not an allocation at the call.
                            return point.root == 0 and self.before == maskOf(.active) and
                                point.begin == 1 and point.call == point.begin and
                                std.meta.eql(relay.formal, Receivers.formal(&end.signature) orelse return false);
                        }
                        return point.begin < point.call and onlyChange(body[point.begin].delta.changes, point.root, 0, self.before);
                    },
                    .disposed => |drop| {
                        return end.role == .disposed and end.actual == null and body.len == 3 and
                            std.meta.eql(Receivers.formal(&end.signature) orelse return false, end.edge.target) and
                            std.meta.eql(drop.holder, self.opened) and self.opened.at == 0 and
                            self.before == maskOf(.active) and onlyChange(body[1].delta.changes, 0, self.before, maskOf(.consumed)) and
                            last.delta.changes.len == 0 and ScalarResult.decimal(end.signature.return_ty, last.base.operands[0]) == drop.amount;
                    },
                }
            }
        };

        // Unlike a transfer, the synchronous read never introduces an
        // owner in the leaf. Observe the caller's outstanding duty AFTER
        // the checked call (ReadVisit.confirm matched both sides), then
        // require its own local release at the sealed scalar terminal.
        const Observation = struct {
            const Owner = DirectDisposition.Owner;
            const Field = struct { holder: Owner, extent: u64 };
            entry: ?struct {
                edge: *const Link,
                contract: Receivers.Read,
                result: u32,
                symbol: u32,
                field: ?Field,
            } = null,
            terminal: ?union(enum) { observer, released: Owner } = null,

            fn observe(self: *Observation, seen: ReadVisit, state: *const ledger.Ledger) !void {
                if (self.entry != null or !seen.live(state, seen.result.scope)) return error.WrongTextReceiver;
                const contract = seen.edge.reader() orelse return error.WrongTextReceiver;
                const field: ?Field = if (seen.field) |read| blk: {
                    const pending = state.exit();
                    if (pending != .owed or !pending.owed.same(read.owner)) return error.WrongTextSender;
                    break :blk .{ .holder = Owner.capture(read.owner, read.token), .extent = read.extent };
                } else null;
                self.entry = .{ .edge = seen.edge, .contract = contract, .result = seen.result.at, .symbol = seen.result.symbol, .field = field };
            }

            fn finish(self: *Observation, seen: ReadVisit, state: *const ledger.Ledger, row: ExitCoverage.Receipt) !void {
                const entry = self.entry orelse return error.MissingTextReceiver;
                if (self.terminal != null or seen.edge != entry.edge or row.result.domain != state.session or
                    !seen.result.current(state, row.result.scope) or seen.result.symbol != entry.symbol or
                    seen.result.at != entry.result or row.result.ty != entry.contract.ty or seen.result.ty != row.result.ty or
                    row.result.source != .binding or row.result.source.binding.at != entry.result or
                    row.result.source.binding.calculated != null) return error.WrongTextReceiver;
                if (seen.field) |read| {
                    if (entry.field == null or read.scope != row.result.scope or read.extent != entry.field.?.extent or
                        read.offset != entry.contract.offset or read.ty != entry.contract.ty or
                        !ExitCoverage.releasedDrop(state, .{ .ref = read.owner, .root = read.token }, entry.field.?.holder.at))
                        return error.MissingLocalDischarge;
                    self.terminal = .{ .released = Owner.capture(read.owner, read.token) };
                } else {
                    // The existing completedPrefix also rechecked the
                    // original read-only parameter at this very exit.
                    if (entry.field != null or !seen.live(state, row.result.scope)) return error.WrongTextReceiver;
                    self.terminal = .observer;
                }
            }

            // The merged call may only create the returned integer. Its
            // caller's separate drop is the sole retirement of this root.
            fn matches(self: *const Observation, end: *const End, body: []const regs.AnnotatedInstruction) bool {
                const entry = self.entry orelse return false;
                const at = entry.result;
                const decl = &end.signature;
                if (entry.edge != end.edge or !std.meta.eql(entry.contract, end.edge.reader() orelse return false) or
                    decl.return_ty != entry.contract.ty or at >= decl.reg_ids.len or decl.reg_ids[at] != entry.symbol or
                    body.len != end.input.len or body.len < 3 or body[body.len - 1].base.kind != .return_ or
                    !ReadVisit.change(body[body.len - 1], at, maskOf(.active), maskOf(.consumed))) return false;
                switch (self.terminal orelse return false) {
                    // certify() additionally checks the merged load and
                    // its result against this formal's own preflight.
                    .observer => return end.role == .read and entry.field == null and end.actual == null and
                        body.len == 3 and at == 1 and std.meta.eql(entry.contract.formal, Receivers.pointerFormal(decl, .borrow) orelse return false),
                    .released => |released| {
                        const field = entry.field orelse return false;
                        const actual = end.actual orelse return false;
                        const point = end.edge.point orelse return false;
                        if (end.role != .lent or actual.edge != end.edge or !std.meta.eql(field.holder, released) or
                            released.root != actual.root or released.generation != actual.generation or
                            point.root != released.at or point.result != at or point.begin >= point.call or
                            point.call >= point.end or point.end >= body.len) return false;
                        const size = body[point.begin].base.operands[1];
                        const store = &body[point.call - 1];
                        const shape = FieldShape.decode(&store.base) orelse return false;
                        return size == .imm_u64 and size.imm_u64 == field.extent and
                            shape.root == released.at and shape.offset == entry.contract.offset and shape.ty == entry.contract.ty and
                            store.base.kind == .store and store.delta.changes.len == 0 and
                            ReadVisit.change(body[point.begin], released.at, 0, maskOf(.active)) and
                            ReadVisit.change(body[point.call], at, 0, maskOf(.active)) and
                            ReadVisit.change(body[point.end - 1], released.at, maskOf(.active), maskOf(.consumed));
                    },
                }
            }
        };

        // Namespaced by this batch's exact sender. Numerical root IDs
        // and generations may coincide in two independent worker ledgers.
        // Do not retain a pointer to a worker's stack-local Session.
        const Actual = struct {
            edge: *const Link,
            root: ledger.ResourceId,
            generation: @TypeOf(@as(ledger.Ref, undefined).generation),

            fn capture(edge: *const Link, state: *const ledger.Ledger, owner: ledger.Ref, root: ledger.ResourceId) ?Actual {
                if (edge.caller == null or owner.domain != state.session or
                    owner.place != (edge.point orelse return null).root or !state.resources.contains(root)) return null;
                return .{ .edge = edge, .root = root, .generation = owner.generation };
            }
        };
        const Claim = struct {
            source: *const Authority,
            actual: Actual,
            // Only an outer claim can refer to a directly settled inner
            // claim. The sole authority is still the disposing leaf.
            via: ?*const Claim = null,

            // Called in dependency order, after each local projection and
            // its committed edits have matched. Use the actual prior slot,
            // never equality of token serials between worker ledgers.
            fn joins(self: Claim, sender: *const CallProof, target: *const CallProof, paired: bool) bool {
                if (self.actual.edge != sender.node.edge or sender.node.recipient != target or
                    paired != (sender.projection == .ordered)) return false;
                if (self.via) |inner| {
                    if (paired or target.final != .claimed or inner != &target.final.claimed or
                        inner.source != self.source or inner.actual.edge != target.node.edge or
                        self.source.effect != .consumes) return false;
                } else if (target.final != .signed or self.source != &target.final.signed) return false;
                return switch (self.source.effect) {
                    .consumes => target.projection == .transfer and (paired or sender.projection == .transfer),
                    .observes => target.projection == .visit and (paired or sender.projection == .visit),
                };
            }

            // Check only consecutive claims of the SAME caller. Other
            // worker ledgers may legitimately have equal local serials.
            fn follows(self: Claim, previous: Claim) bool {
                const first = previous.actual;
                const second = self.actual;
                if (self.via != null or previous.via != null or self.source != previous.source or
                    first.edge.ordinal != 0 or second.edge.ordinal != 1 or first.edge.caller == null or
                    first.edge.caller != second.edge.caller or first.edge.relay != null or second.edge.relay != null) return false;

                // Both windows open a fresh heap in this sender's ledger.
                // Compare the original bindings, not slot or callee IDs.
                const start: ledger.Session.BindingOrder = .{};
                const prior = start.next(first.generation, first.root) orelse return false;
                return prior.next(second.generation, second.root) != null;
            }
        };
        const Bound = struct { plan: *const ExitPlan, body: []const regs.AnnotatedInstruction };

        fn matchesScope(end: anytype, scope: Scope) bool {
            return end.issuer == scope.issuer and std.meta.eql(end.signature, scope.decl.*) and
                std.meta.eql(end.input, scope.input) and scope.input.len != 0 and
                end.terminal == &scope.input[scope.input.len - 1];
        }

        // Same transferred body/signature check for every receipt. Only
        // after joining ALL workers and recovering every original instruction.
        fn bind(receipt: anytype, issuer: *const regs.CollectResult, input: []const isa.Instruction, result: *const regs.VerifyOk) ?Bound {
            const id = receipt.signature.id;
            const starts = issuer.function_starts.items;
            if (id >= issuer.exit_plans.len or id >= starts.len or id >= result.function_sigs.len) return null;
            const plan = &issuer.exit_plans[id];
            if (plan.scope.issuer != @as(*const anyopaque, issuer)) return null;
            const start = starts[id];
            const end = if (id + 1 < starts.len) starts[id + 1] else input.len;
            if (start >= end or end > input.len or end > result.annotated.len) return null;
            const body = input[start..end];
            // Never dereference plan.scope.decl after signature transfer.
            if (!std.meta.eql(body, plan.scope.input) or !matchesScope(receipt, .{
                .issuer = issuer,
                .decl = &result.function_sigs[id],
                .input = body,
            }) or result.annotated[start].delta.changes.len != 0) return null;
            return .{ .plan = plan, .body = result.annotated[start..end] };
        }

        const End = struct {
            issuer: *const anyopaque,
            edge: *const Link,
            role: Disposition,
            actual: ?Actual,
            // Shallow signature snapshot: the nested slices move with the
            // final signatures. No worker-local ledger or annotation escapes.
            signature: sig.FunctionSig,
            input: []const isa.Instruction,
            terminal: *const isa.Instruction,

            fn matches(self: *const End, scope: Scope, edge: *const Link) bool {
                return self.edge == edge and matchesScope(self, scope);
            }
        };

        // The terminal anchors the declaration. Only the last result is
        // consumed there. A retained result needs its own positive witness
        // at the next site, not an absent return or an ownership claim.
        const PlainValue = struct {
            const Input = LocalDeclaration.DirectInput;
            const Argument = struct { position: u32, formal_symbol: u32, source: Input };
            // A copy must prove BOTH the read of this invocation's output
            // and consumption of its fresh destination. Store no pointers
            // to worker-local bindings after the declaration is sealed.
            const Copy = struct {
                site: *const isa.Instruction,
                source: u32,
                symbol: u32,
                ty: sig.PrimType,
                created: regs.RegStateChange,
                returned: regs.RegStateChange,
            };
            const Use = union(enum) { retained: *const isa.Instruction, returned: regs.RegStateChange, copied: Copy };
            const Resolved = struct {
                issuer: *const regs.CollectResult,
                call: *const isa.Instruction,
                ordinal: usize = 0,
                target: u32,
                slots: []const u32, // actuals, in formal order, at resolution
            };

            issuer: *const anyopaque,
            signature: sig.FunctionSig,
            input: []const isa.Instruction,
            terminal: *const isa.Instruction,
            leaf: *const LocalDeclaration,
            site: *const isa.Instruction,
            arguments: []const Argument, // typed facts indexed by caller input
            result_symbol: u32,
            result_type: sig.PrimType,
            created: regs.RegStateChange,
            use: Use,

            // A signed source from another caller of this leaf (or even
            // another window with identical arguments) is not our prefix.
            fn follows(self: *const PlainValue, group: ValueGroup, ordinal: usize, earlier: ?*const CallProof) bool {
                if (ordinal == 0) return earlier == null;
                const prior = earlier orelse return false;
                const previous = group.at(ordinal - 1) orelse return false;
                const stamp = if (prior.finished) |*end| end else return false;
                if (prior != previous.proof or prior.final != .value or stamp.* != .value) return false;
                const first = &stamp.value;
                const end = first.leaf.end orelse return false;
                const chosen = end.original orelse return false;
                if (chosen.formal >= previous.positions.len) return false;
                const actual = previous.positions[chosen.formal];
                if (actual >= first.arguments.len or !std.meta.eql(prior.final.value, first.arguments[actual].source)) return false;
                return first.use == .retained and first.use.retained == self.site and first.leaf == self.leaf and
                    first.issuer == self.issuer and first.signature.id == self.signature.id and
                    std.meta.eql(first.input, self.input) and first.terminal == self.terminal and
                    first.created.reg != self.created.reg and first.result_symbol != self.result_symbol;
            }

            fn ordinary(decl: *const sig.FunctionSig) bool {
                return !decl.is_ffi_wrapper and !decl.is_variadic and !decl.ignored and !decl.should_panic and
                    !decl.return_fallible and decl.return_nominal == null and (decl.return_cap orelse .by_value) == .by_value and
                    IntegerBinding.width(decl.return_ty) != null and decl.param_ids.len == decl.params.len;
            }

            // Assume the enclosing merge has already checked the actual
            // source and annotations. Neither can supply argument facts.
            // Return only the original caller input, not an authority.
            fn origin(self: *const PlainValue, resolved: Resolved, input: []const isa.Instruction, result: *const regs.VerifyOk) ?Input {
                const owner = resolved.issuer;
                const end = if (self.leaf.end) |*e| e else return null;
                const sender = bind(self, owner, input, result) orelse return null;
                const receiver = bind(end, owner, input, result) orelse return null;
                const binding_edge = sender.plan.plain orelse return null;
                if (sender.plan.local_declaration != null or receiver.plan.local_declaration != self.leaf or
                    binding_edge.target != resolved.target or sender.plan.link() != null or sender.plan.following != null or
                    sender.plan.leaf != null or sender.plan.adjacent != null or receiver.plan.receiptCount() != 0 or
                    sender.plan.scalar_proof != null or receiver.plan.scalar_proof != null) return null;
                const from = &result.function_sigs[self.signature.id];
                const to = &result.function_sigs[end.signature.id];
                const n = self.arguments.len;
                const count = binding_edge.count;
                if (!binding_edge.covers(self.input) or resolved.ordinal >= count or
                    n == 0 or n != resolved.slots.len or n != from.params.len or n != to.params.len or
                    from.id == to.id or to.id != resolved.target or to.kind != .normal or
                    (from.kind != .normal and from.kind != .exported) or !ordinary(from) or !ordinary(to) or
                    self.result_type != from.return_ty or self.result_type != to.return_ty or
                    from.reg_ids.len != n + (self.input.len - 2)) return null;
                const pos_in_body = resolved.ordinal + 1;
                if (resolved.call != &self.input[pos_in_body] or
                    self.site != resolved.call or resolved.call.kind != .call or
                    self.input[0].kind != (if (from.kind == .normal) isa.InstKind.func_decl else isa.InstKind.export_decl)) return null;
                const terminal = receiver.plan.valueTerminal(to) orelse return null;
                self.leaf.requireMerged(.{ .issuer = owner, .decl = to, .input = end.input }, receiver.plan, receiver.body) catch return null;
                const chosen = end.original orelse return null;
                // The returned symbol may name a fresh local. Never index
                // the caller's arguments by that local's register number.
                if (returnedSymbol(owner, end.terminal) != terminal or chosen.formal >= n) return null;
                // Inverse maps of equal size: each actual has one typed
                // destination. A missing or repeated slot cannot satisfy
                // every position, even when every type is the same.
                for (resolved.slots, 0..) |slot, pos| {
                    if (slot >= n) return null;
                    const arg = self.arguments[slot];
                    const src = arg.source;
                    if (arg.position != pos or src.formal != slot or src.slot != slot or
                        src.symbol != (IntegerBinding.formalSymbol(from, slot) orelse return null) or
                        arg.formal_symbol != (IntegerBinding.formalSymbol(to, @intCast(pos)) orelse return null) or
                        IntegerBinding.width(src.ty) == null or src.ty != from.params[slot].ty or src.ty != to.params[pos].ty) return null;
                }
                const dest = self.created.reg;
                if (dest != n + resolved.ordinal or from.reg_ids[dest] != self.result_symbol or from.slotOf(self.result_symbol) != dest or
                    resolved.call.operands[0] != .reg or resolved.call.operands[0].reg != self.result_symbol or
                    self.created.before != 0 or self.created.after != maskOf(.active) or
                    !onlyChange(sender.body[pos_in_body].delta.changes, dest, self.created.before, self.created.after)) return null;
                if (self.use == .retained) {
                    const next = self.use.retained;
                    if (pos_in_body >= count or next != &self.input[pos_in_body + 1] or next.kind != .call) return null;
                } else {
                    if (pos_in_body != count) return null;
                    var returned = dest;
                    const edit = if (binding_edge.copy) |assign| step: {
                        if (self.use != .copied) return null;
                        const copy = self.use.copied;
                        const ann = &sender.body[pos_in_body + 1];
                        returned = copy.created.reg;
                        if (copy.site != assign or copy.source != dest or copy.ty != self.result_type or
                            returned != n + 1 or from.reg_ids[returned] != copy.symbol or from.slotOf(copy.symbol) != returned or
                            assign.operands[1].reg != self.result_symbol or assign.operands[0].reg != copy.symbol or
                            !fieldTransparent(&ann.base) or ann.base.operands[1].reg != copy.source or ann.base.operands[0].reg != returned or
                            copy.created.before != 0 or copy.created.after != maskOf(.active) or
                            !onlyChange(ann.delta.changes, returned, copy.created.before, copy.created.after)) return null;
                        break :step copy.returned;
                    } else if (self.use == .returned) self.use.returned else return null;
                    const symbol = from.reg_ids[returned];
                    const exit = &sender.body[sender.body.len - 1];
                    if (returnedSymbol(owner, self.terminal) != symbol or sender.plan.named_result != symbol or
                        exit.base.kind != .return_ or edit.reg != returned or edit.before != maskOf(.active) or
                        edit.after != maskOf(.consumed) or !onlyChange(exit.delta.changes, returned, edit.before, edit.after)) return null;
                }
                return self.arguments[resolved.slots[chosen.formal]].source;
            }
        };

        // A scalar call introduces no resource or ownership claim. Export
        // the checked window only after the local early AND normal exits
        // have both settled, without retaining the worker's ledger domain.
        const ScalarEnd = struct {
            issuer: *const anyopaque,
            signature: sig.FunctionSig,
            input: []const isa.Instruction,
            terminal: *const isa.Instruction,
            window: ?Adjacent,
            locals: ?ScalarLocals,
            crossed: ?*const isa.Instruction = null,

            // Only the leaf's own final receipt can satisfy this edge.
            // Reuse the contract on the two declarations actually bound
            // after the workers joined. Never follow an old scope pointer.
            fn accepts(self: *const ScalarEnd, target: *const CallProof) bool {
                const pair = (self.window orelse return false).pair;
                if (target.final != .scalar_leaf or target.node.definition != pair.target.declaration) return false;
                const signed = target.final.scalar_leaf;
                const end = if (target.finished) |*receipt| receipt else return false;
                if (end.* != .scalar or signed != &end.scalar or signed.window != null or
                    signed.issuer != self.issuer) return false;
                const current = ScalarPair.contract(&self.signature, pair.input, &signed.signature, pair.source, pair.payload) orelse return false;
                return std.meta.eql(current, pair);
            }

            fn resolve(self: *const ScalarEnd, slot: *CallProof, issuer: *const regs.CollectResult, bound: Bound) bool {
                const plan = bound.plan;
                if (self.issuer != @as(*const anyopaque, issuer) or slot.node.edge != null or slot.node.earlier != null or plan.scalar_proof != slot or
                    !std.meta.eql(self.window, plan.adjacent)) return false;
                if (self.window) |call_site| {
                    const target = slot.node.recipient orelse return false;
                    const pair = call_site.pair;
                    const id = pair.target.declaration;
                    if (slot.node.definition != null or id >= issuer.exit_plans.len or
                        issuer.exit_plans[id].scalar_proof != target or !self.accepts(target)) return false;
                    const body = bound.body;
                    if (call_site.at >= body.len or body.len - call_site.at < 3 or self.input.len != body.len or
                        self.locals == null or self.crossed != &self.input[call_site.at + 1] or
                        !ReadVisit.change(body[call_site.at], pair.source, 0, maskOf(.fallible)) or
                        !ReadVisit.change(body[call_site.at + 1], pair.payload, 0, maskOf(.active)) or
                        !ReadVisit.change(body[body.len - 1], pair.payload, maskOf(.active), maskOf(.consumed))) return false;
                    slot.final = .{ .question = target };
                } else {
                    const leaf = plan.leaf orelse return false;
                    const table = issuer.checked_receivers orelse return false;
                    const proof = table.find(&self.signature) orelse return false;
                    if (self.locals != null or self.crossed != null or slot.node.recipient != null or
                        slot.node.definition != self.signature.id or !leaf.requested or proof != .scalar or
                        !std.meta.eql(leaf.target, proof.scalar) or
                        !std.meta.eql(proof.scalar, Receivers.scalar(&self.signature) orelse return false) or
                        !Receivers.scalarResult(bound.body)) return false;
                    slot.final = .{ .scalar_leaf = self };
                }
                return true;
            }
        };

        fn recordScalar(self: *CallProof, gate: *const ExitCoverage) bool {
            const scope = gate.seal() orelse return false;
            const row = gate.receipts[0] orelse return false;
            if (self.finished != null or gate.plan.scalar_proof != self or self.final != .pending or
                row.result.source != .binding or row.result.source.binding.calculated != null) return false;
            var window: ?Adjacent = null;
            var locals: ?ScalarLocals = null;
            if (gate.plan.adjacent != null) {
                window = gate.checkedQuestion(row) orelse return false;
                locals = gate.early.?.locals;
            } else if (gate.plan.leaf == null or row.result.source.binding.at != 0) return false;
            self.finished = .{ .scalar = .{
                .issuer = scope.issuer,
                .signature = scope.decl.*,
                .input = scope.input,
                .terminal = row.terminal,
                .window = window,
                .locals = locals,
            } };
            return true;
        }

        fn record(self: *CallProof, scope: Scope, edge: *const Link, role: Disposition, terminal: *const isa.Instruction, actual: ?Actual) bool {
            const inbound = role == .disposed or role == .read;
            if (self.finished != null or edge.proof != self or (edge.caller == null) != inbound or (actual == null) != inbound or
                (edge.read_offset != null) != (role == .read or role == .lent) or
                scope.decl.id != (if (inbound) edge.target.declaration else edge.caller) or
                scope.input.len == 0 or terminal != &scope.input[scope.input.len - 1]) return false;
            if (actual) |value| if (value.edge != edge) return false;
            self.finished = .{ .resource = .{ .issuer = scope.issuer, .edge = edge, .role = role, .actual = actual, .signature = scope.decl.*, .input = scope.input, .terminal = terminal } };
            return true;
        }

        fn resource(self: *const CallProof) ?*const End {
            const receipt = if (self.finished) |*end| end else return null;
            return if (receipt.* == .resource) &receipt.resource else null;
        }

        // A by-value scalar is the only result in either contract. The
        // exact typed leaf, original exit and declaration are the authority,
        // not a serializable assertion by name or a schedule counter.
        const Authority = struct {
            verified: *const End,
            effect: union(enum) { consumes, observes: Receivers.Read },

            fn claim(self: *const Authority, sender: *const End) ?Claim {
                const leaf = self.verified;
                const actual = sender.actual orelse return null;
                if (leaf.issuer != sender.issuer or sender.edge.leaf != leaf.edge or !sender.edge.agrees(leaf.edge) or
                    actual.edge != sender.edge or leaf.signature.id != leaf.edge.target.declaration or
                    sender.signature.id != sender.edge.caller or sender.signature.id == leaf.signature.id) return null;
                const matches = switch (self.effect) {
                    .consumes => leaf.role == .disposed and sender.role == .delivered and leaf.edge.read_offset == null,
                    .observes => |read| leaf.role == .read and sender.role == .lent and
                        std.meta.eql(read, leaf.edge.reader() orelse return null),
                };
                return if (matches) .{ .source = self, .actual = actual } else null;
            }
        };

        fn certify(self: *const CallProof, issuer: *const regs.CollectResult, body: []const regs.AnnotatedInstruction) ?Authority {
            const leaf = self.resource() orelse return null;
            if (leaf.edge.caller != null or leaf.actual != null) return null;
            const target = &leaf.signature;
            const prior = leaf.edge.prechecked(issuer.checked_receivers, target) orelse return null;
            switch (prior) {
                .read => |read| {
                    if (!std.meta.eql(prior, Receivers.readProof(target, body) orelse return null)) return null;
                    return .{ .verified = leaf, .effect = .{ .observes = read } };
                },
                .owned => |formal| {
                    if (body.len != 3 or body[1].base.kind != .release or body[1].delta.changes.len != 1 or
                        body[2].delta.changes.len != 0 or
                        !std.meta.eql(prior, Receivers.ownedProof(target, formal, body) orelse return null)) return null;
                    return .{ .verified = leaf, .effect = .consumes };
                },
                .returns_input, .scalar => return null,
            }
        }

        fn accept(self: *const CallProof, sender: *const End) ?Claim {
            const next = sender.edge.leaf orelse return null;
            if (next.proof != self) return null;
            if (self.final == .signed) return self.final.signed.claim(sender);
            if (self.final != .claimed) return null;
            const prior = &self.final.claimed;
            const middle = self.resource() orelse return null;
            const relay = next.relay orelse return null;
            const actual = sender.actual orelse return null;
            const leaf = (next.leaf orelse return null).proof orelse return null;
            if (leaf.final != .signed or prior.source != &leaf.final.signed or
                middle.edge != next or middle.issuer != sender.issuer or relay.upstream != sender.edge or
                !sender.edge.agrees(next) or !std.meta.eql(relay.formal, Receivers.formal(&middle.signature) orelse return null) or
                sender.role != .delivered or actual.edge != sender.edge or sender.signature.id != sender.edge.caller or
                sender.signature.id == middle.signature.id or sender.signature.id == prior.source.verified.signature.id or
                prior.via != null or prior.source.effect != .consumes or
                !std.meta.eql(prior.*, prior.source.claim(middle) orelse return null)) return null;
            return .{ .source = prior.source, .actual = actual, .via = prior };
        }
    };

    fn returnedSymbol(metadata: *const regs.CollectResult, last: *const isa.Instruction) ?u32 {
        if (last.kind != .return_) return null;
        for (last.operands[1..]) |op| if (op != .none) return null;
        return switch (last.operands[0]) {
            .reg => |id| id,
            .text => |name| metadata.symbols.findId(name),
            else => null,
        };
    }

    // One direct call and an adjacent question. Fresh heap temporaries
    // must be explicitly acquired and released entirely on their side of
    // the question. This selects a domain; no proof comes from parsing.
    fn fallibleDomain(metadata: *const regs.CollectResult, scope: Scope) !?ExitPlan {
        const decl = scope.decl;
        if (decl.params.len != 1 or decl.param_ids.len != 1 or decl.reg_ids.len == 0 or
            IntegerBinding.width(decl.return_ty) == null) return null;
        const body = scope.input[1..];
        const result = returnedSymbol(metadata, &body[body.len - 1]) orelse return null;
        var goal = ExitPlan{ .scope = scope };
        if (body.len == 1) {
            const target = Receivers.scalar(decl) orelse return null;
            if (decl.reg_ids.len != 1 or result != target.symbol) return null;
            goal.leaf = .{ .target = target };
            return goal;
        }
        const allocator = metadata.sigs.allocator;
        const parser = @import("sax_trap_report.zig");
        var slot: usize = 1;
        var at: usize = 0;
        var dispositions: usize = 0;
        while (at < body.len - 1) {
            if (at + 1 >= body.len - 1 or slot >= decl.reg_ids.len) return null;
            const first = &body[at];
            const next = &body[at + 1];
            const sym = decl.reg_ids[slot];
            if (heap(first, sym) and drops(next, sym)) {
                dispositions += 2;
                at += 2;
                slot += 1;
                continue;
            }
            if (goal.adjacent != null or first.kind != .call or rule(next.kind) != .success_or_early_exit or
                slot + 1 >= decl.reg_ids.len or first.operands[0] != .reg or first.operands[0].reg != sym or
                first.operands[1] != .text or first.operands[2] != .none or first.operands[3] != .none or
                next.operands[0] != .reg or next.operands[0].reg != decl.reg_ids[slot + 1] or
                next.operands[1] != .reg or next.operands[1].reg != sym or
                next.operands[2] != .none or next.operands[3] != .none or result != next.operands[0].reg) return null;
            var parsed = parser.parseInstructionCallForVerifier(allocator, &metadata.symbols, first.*) catch |err| {
                if (err == error.OutOfMemory) return err;
                return null;
            };
            defer parsed.deinit(allocator);
            if (!ScalarPair.direct(&parsed) or !regs.isIdentLike(parsed.args[0].text) or
                metadata.symbols.findId(parsed.args[0].text) != decl.param_ids[0] or
                metadata.symbols.findId(parsed.dest orelse return null) != sym) return null;
            const index = metadata.sig_index_by_name.get(parsed.callee) orelse return null;
            if (index >= metadata.sigs.items.len) return null;
            const pair = ScalarPair.contract(decl, 0, &metadata.sigs.items[index], @intCast(slot), @intCast(slot + 1)) orelse return null;
            goal.adjacent = .{ .pair = pair, .at = at + 1 };
            at += 2;
            slot += 2;
        }
        if (slot != decl.reg_ids.len or goal.adjacent == null) return null;
        goal.direct = .{ .count = dispositions };
        return goal;
    }

    /// Same structural recognizer as the induction walk. Restrict its
    /// strict domain to a single carried local, two typed control inputs
    /// and an untouched scalar result. Iteration temporaries have separate
    /// definitions, never the identity of a value at the next header.
    fn loopDomain(metadata: *const regs.CollectResult, decl: *const sig.FunctionSig, body: []const isa.Instruction) ?Linear {
        var shape = Linear.identify(body) orelse return null;
        if (shape.header != 2 or shape.branch + 4 != body.len or decl.params.len != 3 or
            decl.param_ids.len != 3 or decl.reg_ids.len < 4 or decl.return_fallible or decl.return_nominal != null or
            (decl.return_cap orelse .by_value) != .by_value or decl.return_ty != decl.params[2].ty or
            decl.params[0].ty != decl.params[1].ty) return null;
        for (decl.params, 0..) |p, at| {
            if (parameter(p) != .scalar or IntegerBinding.width(p.ty) == null or decl.param_ids[at] != decl.reg_ids[at]) return null;
        }
        const owner = decl.reg_ids[decl.params.len];
        if (!heap(&body[0], owner) or labelId(&body[1]) != shape.head or
            labelId(&body[shape.header]) != shape.head or labelId(&body[shape.branch + 1]) != shape.done) return null;
        const br = body[shape.branch].operands;
        if (br[0] != .reg or br[0].reg != decl.param_ids[0] or br[2] != .label or br[2].label != br[1].label) return null;
        const release = &body[body.len - 2];
        const terminal = &body[body.len - 1];
        if (!drops(release, owner)) return null;
        if (returnedSymbol(metadata, terminal) != decl.param_ids[2]) return null;
        // This is only an admission filter. controlType, the zero-delta
        // contract and the existing local transitions still run in full.
        var next: usize = decl.params.len + 1;
        var i = shape.header + 1;
        while (i < shape.branch) : (i += 1) {
            const item = &body[i];
            const ops = item.operands;
            switch (rule(item.kind)) {
                .no_resource => {},
                .copy_or_move => {
                    if (ops[0] != .reg or !isControl(decl, ops[0].reg) or ops[2] != .none or ops[3] != .none) return null;
                    switch (ops[1]) {
                        .reg => |id| if (!isControl(decl, id)) return null,
                        .imm_i64, .imm_int => |n| if (n != 0 and n != 1) return null,
                        .imm_u64 => |n| if (n > 1) return null,
                        else => return null,
                    }
                },
                .acquire, .lend => {
                    if (next >= decl.reg_ids.len or i + 1 >= shape.branch) return null;
                    const temp = decl.reg_ids[next];
                    if (!heap(item, temp) and !(item.kind == .borrow and ops[0] == .reg and ops[0].reg == temp and
                        ops[1] == .reg and ops[1].reg == owner and borrowAccess(ops) != null)) return null;
                    i += 1;
                    if (!drops(&body[i], temp)) return null;
                    shape.temporary_pairs += 1;
                    next += 1;
                },
                else => return null,
            }
        }
        if (next != decl.reg_ids.len) return null;
        return shape;
    }

    fn isControl(decl: *const sig.FunctionSig, id: u32) bool {
        return id == decl.param_ids[0] or id == decl.param_ids[1];
    }

    fn drops(item: *const isa.Instruction, symbol: u32) bool {
        const ops = item.operands;
        return item.kind == .release and ops[0] == .reg and ops[0].reg == symbol and
            ops[1] == .none and ops[2] == .none and ops[3] == .none;
    }

    fn block(rest: *[]const isa.Instruction) ?[]const isa.Instruction {
        for (rest.*, 0..) |item, i| switch (rule(item.kind)) {
            .branch, .jump, .normal_exit => {
                const result = rest.*[0 .. i + 1];
                rest.* = rest.*[i + 1 ..];
                return result;
            },
            .join, .abnormal_exit, .success_or_early_exit => {
                rest.* = rest.*[i..];
                return null;
            },
            else => {},
        };
        rest.* = rest.*[rest.*.len..];
        return null;
    }

    pub fn choose(metadata: *const regs.CollectResult, decl: *const sig.FunctionSig, input: []const isa.Instruction, default_immutable: bool) !Choice {
        const outside = Choice.outside;
        if (decl.kind == .external) {
            // Only the signature exists. Select a claim-free plan; it
            // proves nothing about any caller of this declaration.
            // A fallible result (`-> T!`) changes nothing here: the plan
            // claims nothing about the callee, and every call to it,
            // fallible or not, still needs its own caller-side plan.
            if (input.len != 1 or input[0].kind != .extern_decl or decl.is_variadic or decl.is_ffi_wrapper or
                decl.ignored or decl.should_panic) return outside(.declaration, 0);
            return .{ .selected = .{ .scope = .{ .issuer = metadata, .input = input, .decl = decl }, .bodiless = true } };
        }
        if (input.len < 2 or (decl.kind != .normal and decl.kind != .exported) or decl.is_variadic or
            decl.is_ffi_wrapper or decl.ignored or decl.should_panic) return outside(.declaration, 0);
        const scope = Scope{ .issuer = metadata, .input = input, .decl = decl };
        if (decl.return_fallible) return .{ .selected = try fallibleDomain(metadata, scope) orelse return outside(.fallible_contract, 0) };
        var rest = input[1..];
        const entry = block(&rest) orelse return outside(.explicit_terminator, @min(input.len - rest.len, input.len - 1));
        const last = &entry[entry.len - 1];
        if (last.kind == .return_) {
            if (rest.len != 0) return outside(.trailing_block, input.len - rest.len);
            if (Receivers.formal(decl) != null or Receivers.pointerFormal(decl, .borrow) != null)
                return .{ .selected = try directPair(metadata, scope) orelse return outside(.formal_effect, 0) };
            for (entry, 1..) |item, at| if (item.kind == .call)
                return .{ .selected = try directPair(metadata, scope) orelse try valueEdge(metadata, scope) orelse return outside(.direct_call, at) };
            const calculation = if (entry.len >= 2 and entry[entry.len - 2].kind == .op) blk: {
                if (decl.params.len != 0 or decl.return_ty != .i64 or decl.return_nominal != null or
                    (decl.return_cap orelse .by_value) != .by_value) return outside(.calculation_contract, 0);
                const producer = &entry[entry.len - 2];
                const exact = Calculation.capture(producer) orelse return outside(.calculation_operands, entry.len - 1);
                if (returnedSymbol(metadata, last) != producer.operands[0].reg) return outside(.result_binding, entry.len);
                break :blk exact;
            } else null;
            var plan = ExitPlan{ .scope = scope, .calculation = calculation };
            if (try directRequirement(metadata, &plan, entry, default_immutable)) |missing|
                return .{ .missing = missing };
            return .{ .selected = plan };
        }

        if (last.kind == .jmp) {
            const loop = loopDomain(metadata, decl, input[1..]) orelse return outside(.loop_invariant, entry.len);
            return .{ .selected = .{ .scope = scope, .loop = loop, .direct = .{ .count = 2 } } };
        }

        // Normalize successor order independently of lexical block order.
        // One heap token reaches exactly one explicit release on each
        // path. An exit can be shared only by two explicit predecessors.
        if (last.kind != .br or entry.len > 3) return outside(.branch_contract, entry.len);
        const has_view = entry.len == 3;
        if (decl.params.len != 1 or decl.param_ids.len != 1 or decl.reg_ids.len != (if (has_view) @as(usize, 3) else 2) or
            decl.param_ids[0] != decl.reg_ids[0] or decl.reg_ids[0] == decl.reg_ids[1] or
            parameter(decl.params[0]) != .scalar or IntegerBinding.width(decl.params[0].ty) == null) return outside(.branch_contract, 0);
        const local: ?u32 = if (entry.len == 1) decl.reg_ids[1] else null;
        if (local == null and !heap(&entry[0], decl.reg_ids[1])) return outside(.split_owner, 1);
        if (has_view) {
            const loan = entry[1].operands;
            if (entry[1].kind != .borrow or borrowAccess(loan) != .shared or
                loan[0] != .reg or loan[0].reg != decl.reg_ids[2] or loan[1] != .reg or loan[1].reg != decl.reg_ids[1] or
                decl.reg_ids[2] == decl.reg_ids[0] or decl.reg_ids[2] == decl.reg_ids[1]) return outside(.split_loan, 2);
        }
        const edge = last.operands;
        if (edge[0] != .reg or edge[0].reg != decl.param_ids[0] or edge[1] != .label or
            edge[2] != .label or edge[3] != .label or edge[1].label != edge[2].label or
            edge[1].label == edge[3].label) return outside(.successors, entry.len);
        const left = input.len - rest.len;
        const first = Block.read(&rest) orelse return outside(.explicit_block, @min(input.len - rest.len, input.len - 1));
        const right = input.len - rest.len;
        const second = Block.read(&rest) orelse return outside(.explicit_block, @min(input.len - rest.len, input.len - 1));
        if (first.label != edge[1].label and first.label != edge[3].label) return outside(.successors, left);
        if (second.label != (if (first.label == edge[1].label) edge[3].label else edge[1].label)) return outside(.successors, right);
        var fork = Fork{ .branch = last, .successors = .{ edge[1].label, edge[3].label }, .flow = undefined };
        if (rest.len == 0) {
            if (local != null or has_view) return outside(.separate_exit, entry.len);
            fork.flow = .{ .separate = .{
                first.exit(metadata, decl) orelse return outside(.separate_exit, left),
                second.exit(metadata, decl) orelse return outside(.separate_exit, right),
            } };
        } else {
            const join = input.len - rest.len;
            const common = Block.read(&rest) orelse return outside(.explicit_block, @min(input.len - rest.len, input.len - 1));
            if (rest.len != 0) return outside(.trailing_block, input.len - rest.len);
            if (common.label == first.label or common.label == second.label) return outside(.joint_exit, join);
            fork.flow = .{ .joined = .{
                .incoming = .{
                    first.incoming(common.label, local) orelse return Choice.incoming(left, first),
                    second.incoming(common.label, local) orelse return Choice.incoming(right, second),
                },
                .exit = common.exit(metadata, decl) orelse return outside(.joint_exit, join),
                .per_path = local != null,
            } };
        }
        var plan = ExitPlan{ .scope = scope, .fork = fork };
        plan.direct = .{ .count = switch (fork.flow) {
            .separate => |arms| 1 + arms.len,
            .joined => plan.sharedCount(),
        } };
        return .{ .selected = plan };
    }

    const Phase = enum { call, early, success };
    const Role = enum { local, delivered, formal, disposed };
    const Event = union(enum) {
        owner: struct { phase: Role, source: *const isa.Instruction },
        reading: struct { release: bool, source: *const isa.Instruction },
        computed: *const isa.Instruction,
        question: struct { phase: Phase, source: *const isa.Instruction },
        edge: struct { from: *const isa.Instruction, operand: usize, target: u32, predecessor: ?u32 = null },
        restored: struct { head: *const isa.Instruction, label: u32, predecessors: usize = 1 },
        terminal: *const isa.Instruction,
    };

    /// Observe the branch destinations in operand order, then the lexical
    /// blocks. A shared exit is reachable only after BOTH exact jumps,
    /// followed by a real restoration of their common incoming ledger.
    fn obligation(self: *const ExitPlan, cursor: usize) ?Event {
        if (self.bodiless) return null;
        if (self.calculation != null) {
            const body = self.scope.input;
            return switch (cursor) {
                0 => .{ .computed = &body[body.len - 2] },
                1 => .{ .terminal = &body[body.len - 1] },
                else => null,
            };
        }
        if (self.send != null or self.receive != null) {
            const body = self.scope.input;
            const receiver = self.receive != null;
            if (!receiver) {
                if (cursor == 2 * self.endpointCount()) return .{ .terminal = &body[body.len - 1] };
                const edge = self.linkAt(cursor / 2) orelse return null;
                const point = edge.point orelse return null;
                if (edge.read_offset != null) return .{ .reading = .{
                    .release = cursor % 2 == 1,
                    .source = &body[if (cursor % 2 == 0) point.call else point.end - 1],
                } };
                return .{ .owner = .{
                    .phase = if (cursor % 2 != 0) .delivered else if (edge.relay != null) .formal else .local,
                    .source = &body[if (cursor % 2 != 0) point.call else if (edge.relay != null) 0 else point.begin],
                } };
            }
            if (self.readOnly()) {
                if (cursor == 0) return .{ .reading = .{ .release = false, .source = &body[1] } };
                if (cursor == 1) return .{ .terminal = &body[body.len - 1] };
                return null;
            }
            return switch (cursor) {
                0 => .{ .owner = .{ .phase = .formal, .source = &body[0] } },
                1 => .{ .owner = .{ .phase = .disposed, .source = &body[1] } },
                2 => .{ .terminal = &body[body.len - 1] },
                else => null,
            };
        }
        if (self.adjacent) |call_site| {
            const at = call_site.at;
            const body = self.scope.input;
            if (at >= body.len or body.len - at < 3) return null;
            return switch (cursor) {
                0 => .{ .question = .{ .phase = .call, .source = &body[at] } },
                1 => .{ .question = .{ .phase = .early, .source = &body[at + 1] } },
                2 => .{ .question = .{ .phase = .success, .source = &body[at + 1] } },
                3 => .{ .terminal = &self.scope.input[self.scope.input.len - 1] },
                else => null,
            };
        }
        if (self.loop) |shape| {
            const body = self.scope.input[1..];
            const br = &body[shape.branch];
            return switch (cursor) {
                0 => .{ .edge = .{ .from = &body[shape.header - 1], .operand = 0, .target = shape.head } },
                1 => .{ .restored = .{ .head = &body[shape.header], .label = shape.head } },
                2, 3 => .{ .edge = .{
                    .from = br,
                    .operand = cursor - 2,
                    .predecessor = shape.head,
                    .target = br.operands[if (cursor == 2) @as(usize, 1) else 3].label,
                } },
                4 => .{ .restored = .{ .head = &body[shape.branch + 1], .label = shape.done } },
                5 => .{ .terminal = &body[body.len - 1] },
                else => null,
            };
        }
        if (self.fork) |*fork| {
            if (cursor < fork.successors.len)
                return .{ .edge = .{ .from = fork.branch, .operand = cursor, .target = fork.successors[cursor] } };
            const pos = cursor - fork.successors.len;
            const index = pos / 2;
            if (fork.flow == .joined and index < fork.flow.joined.incoming.len) {
                const join = &fork.flow.joined;
                const leg = &join.incoming[index];
                if (pos % 2 == 0) return .{ .restored = .{ .head = leg.head, .label = leg.label } };
                return .{ .edge = .{ .from = leg.jump, .operand = 0, .target = join.exit.label, .predecessor = leg.label } };
            }
            const incoming = if (fork.flow == .joined) fork.flow.joined.incoming.len else 0;
            const arm = fork.terminal(index - incoming) orelse return null;
            if (pos % 2 == 0) return .{ .restored = .{
                .head = arm.head,
                .label = arm.label,
                .predecessors = @max(1, incoming),
            } };
            return .{ .terminal = arm.terminal };
        }
        if (cursor != 0) return null;
        const input = self.scope.input;
        return .{ .terminal = &input[input.len - 1] };
    }
};

fn onlyChange(changes: []const regs.RegStateChange, at: u32, before: u16, after: u16) bool {
    return changes.len == 1 and changes[0].reg == at and changes[0].before == before and changes[0].after == after;
}

// The typed delta for retiring an owner and populating a fresh slot is
// common to handoff and assignment. It says nothing about who holds the
// resource afterwards. Only the ledger can establish that distinction.
fn retiredInto(from: u32, to: u32, before: u16, changes: []const regs.RegStateChange) bool {
    return changes.len == 2 and changes[0].reg == from and changes[0].before == before and
        changes[0].after == maskOf(.consumed) and changes[1].reg == to and changes[1].before == 0 and
        changes[1].after == maskOf(.active);
}

/// A direct sink call has no owned result. The existing typed argument
/// arm performs exactly one handoff. This witness validates its outcome,
/// never performs a second transfer or binds a result as a resource.
const Handoff = struct {
    edge: *const ExitPlan.Link,
    token: ledger.Ledger.Single,
    before: u16,

    fn changed(point: ExitPlan.Link.Point, before: u16, changes: []const regs.RegStateChange) bool {
        return (before == maskOf(.active) or before == regs.allocDefaultMask(true)) and
            retiredInto(point.root, point.result, before, changes);
    }

    fn confirm(self: Handoff, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        if (self.token.origin != self.edge.sourceOrigin() or self.edge.caller != evidence.scope or
            !std.meta.eql(self, evidence.one_way orelse return error.MissingProof) or
            !self.token.handedTo(state, self.edge.target)) return error.MissingProof;
        const point = self.edge.point orelse return error.MissingProof;
        if (self.token.ref.place != point.root or point.result >= after.len or after[point.root] != maskOf(.consumed) or
            after[point.result] != maskOf(.active) or !changed(point, self.before, changes)) return error.UnexpectedChange;
    }
};

/// Lives only for the ordinary typed call arm. The only facts copied
/// out of this frame are fixed-width value identities and state edits.
pub const PlainCall = struct {
    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;

    binding_edge: ExitPlan.ValueEdge,
    facts: *const IntegerFacts,
    target: *const sig.FunctionSig,
    result: IntegerBinding,
    seen: usize = 0,

    pub fn begin(gate: *const ExitCoverage, vb: *const Context, raw: *const isa.Instruction, facts: *const IntegerFacts) !?PlainCall {
        const group = gate.plan.plain orelse return null;
        const ordinal = gate.value_count;
        const binding_edge = group.at(ordinal) orelse return error.WrongTextSender;
        const scope = gate.current(vb) orelse return error.WrongTextDeclaration;
        const n = scope.decl.params.len;
        if (!std.meta.eql(scope, gate.plan.scope) or !group.covers(scope.input) or &scope.input[1 + ordinal] != raw or
            binding_edge.target >= vb.metadata.sigs.items.len or n == 0 or binding_edge.positions.len != n or binding_edge.arguments.len != n or
            facts.locals.count() != ordinal or vb.local_owners.bindings.count() != 0) return error.WrongTextSender;
        if (ordinal != 0) {
            const prior = gate.value_edits[ordinal - 1];
            if (prior.use != null or !std.meta.eql(prior.output, facts.source(vb, prior.output.at) orelse return error.MissingTextSource))
                return error.WrongTextSource;
        }
        const target = &vb.metadata.sigs.items[binding_edge.target];
        const output = facts.result(vb, @intCast(n + ordinal), target.return_ty, .fresh) orelse return error.MissingTextSource;
        if (raw.operands[0] != .reg or output.symbol != raw.operands[0].reg or target.params.len != n or
            target.id != binding_edge.target or (ordinal + 1 == group.count and
            output.symbol != (if (group.copy) |copy| copy.operands[1].reg else gate.plan.named_result)))
            return error.WrongTextSender;
        return .{ .binding_edge = binding_edge, .facts = facts, .target = target, .result = output };
    }

    // Called by armCall only after the normal by-value read check.
    // A missing, repeated, reordered or converted argument cannot fill
    // this edge. Every input must still match its own entry snapshot.
    pub fn argument(self: *PlainCall, vb: *const Context, position: usize, at: u32) !void {
        if (position != self.seen or position >= self.binding_edge.positions.len or at >= self.binding_edge.arguments.len or
            self.binding_edge.arguments[at].position != std.math.maxInt(u32)) return error.WrongTextSender;
        const frozen = self.facts.frozenInput(at) orelse return error.MissingTextSource;
        const live = self.facts.source(vb, at) orelse return error.MissingTextSource;
        const name = IntegerBinding.formalSymbol(self.target, @intCast(position)) orelse return error.WrongTextReceiver;
        if (!std.meta.eql(live, frozen) or live.ty != self.target.params[position].ty) return error.WrongTextSource;
        self.binding_edge.positions[position] = at;
        self.binding_edge.arguments[at] = .{
            .position = @intCast(position),
            .formal_symbol = name,
            .source = .{ .formal = at, .slot = at, .symbol = live.symbol, .ty = live.ty },
        };
        self.seen += 1;
    }

    fn confirm(self: *const PlainCall, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        const at = self.result.at;
        if (evidence.plain != self or self.seen != self.binding_edge.positions.len or self.seen + self.binding_edge.ordinal != at or
            !self.result.current(state, evidence.scope) or state.bindings.count() != 0 or
            at >= after.len or after[at] != maskOf(.active) or !onlyChange(changes, at, 0, maskOf(.active)))
            return error.MissingProof;
    }
};

/// A scoped read proof, not an ownership transfer or a general call
/// summary. The two workers share only their fixed, typed edge. The
/// actual field and its generation never leave the caller's ledger.
pub const ReadVisit = struct {
    edge: *const ExitPlan.Link,
    result: IntegerBinding,
    field: ?IntegerField,

    fn change(step: regs.AnnotatedInstruction, at: u32, before: u16, after: u16) bool {
        return onlyChange(step.delta.changes, at, before, after);
    }

    fn direct(parsed: *const @import("../referee/call.zig").ParsedCall) bool {
        return !parsed.is_indirect and parsed.args.len == 1 and parsed.args[0].prefix == .borrow and
            !std.mem.startsWith(u8, parsed.callee, "sys_") and @import("sax_trap_report.zig").builtinArgSpec(parsed.callee) == null;
    }

    /// Called at the existing typed argument check. The destination is
    /// independent and cannot overwrite the borrowed root.
    pub fn matchesCall(self: ReadVisit, parsed: *const @import("../referee/call.zig").ParsedCall, decl: ?*const sig.FunctionSig, argument: ?u32, dest: ?u32) bool {
        const target = decl orelse return false;
        const field = self.field orelse return false;
        return direct(parsed) and argument == field.owner.place and dest == self.result.at and
            dest != argument and target.return_ty == self.edge.ty and
            std.meta.eql(self.edge.target, Receivers.pointerFormal(target, .borrow) orelse return false);
    }

    fn live(self: ReadVisit, state: *const ledger.Ledger, scope: ?u32) bool {
        const contract = self.edge.reader() orelse return false;
        if (!self.result.current(state, scope) or self.result.ty != contract.ty) return false;
        if (self.field) |field| {
            const point = self.edge.point orelse return false;
            const width = @as(u32, self.edge.ordinal) + 1;
            return self.edge.caller == scope and field.scope == scope and field.owner.place == point.root and self.result.at == point.result and
                contract.offset == field.offset and contract.ty == field.ty and field.current(state) and
                state.resources.count() == width and state.bindings.count() == width;
        }
        return contract.formal.declaration == scope and self.result.at == 1 and
            state.resources.count() == 0 and state.bindings.count() == 0;
    }

    fn confirm(self: ReadVisit, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        if (!std.meta.eql(self, evidence.visit orelse return error.MissingProof) or
            !self.live(state, evidence.scope)) return error.MissingProof;
        if (self.field) |field| if (!field.same(evidence.previous_field orelse return error.MissingProof)) return error.StaleBinding;
        const dest = self.result.at;
        if (dest >= after.len or after[dest] != maskOf(.active) or changes.len != 1 or
            changes[0].reg != dest or changes[0].before != 0 or changes[0].after != maskOf(.active))
            return error.UnexpectedChange;
    }
};

/// Per-body consumer of an immutable plan shared with the selector. No
/// worker or successor may advance another declaration's obligations.
pub const ExitCoverage = struct {
    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
    const Drop = ledger.Alternatives.Drop;
    const Origin = struct {
        signature: *const sig.FunctionSig,
        control: IntegerBinding,
        view: ?ledger.Ref = null,
        // There is no common owner for two exclusive paths. In particular,
        // an empty projection at the join cannot prove the release.
        duties: union(enum) { vacant, single: Drop, paths: [2]Drop },
    };
    const Discharge = struct {
        origin: Origin,
        label: u32,
        release: *const isa.Instruction,
        ended: ?*const isa.Instruction = null,
    };
    const Receipt = struct {
        discharge: ?Discharge,
        terminal: *const isa.Instruction,
        result: ScalarResult,
    };

    plan: *const ExitPlan,
    confirmed_copy: ?ExitPlan.LocalDeclaration.DirectInput.Copy = null,
    // Short-lived worker bindings. Only the original sites, typed edits
    // and observed uses survive the caller's unique sealed local exit.
    value_count: usize = 0,
    // Local, not a finished call. The returned edit does not yet exist.
    value_copy: ?struct { site: *const isa.Instruction, source: u32, output: IntegerBinding, created: regs.RegStateChange } = null,
    value_edits: [ExitPlan.ValueGroup.limit]struct {
        site: *const isa.Instruction,
        output: IntegerBinding,
        created: regs.RegStateChange,
        use: ?ExitPlan.CallProof.PlainValue.Use = null,
    } = undefined,
    selected_copy: if (is_test) ?ExitPlan.LocalDeclaration.Projection.Copy else void = if (is_test) null else {},
    cursor: usize = 0,
    recorded: usize = 0,
    values_recorded: usize = 0,
    basis: ?Origin = null,
    hypothesis: ?ledger.Trial = null,
    incoming: [2]?Drop = .{ null, null },
    ended: ?*const isa.Instruction = null,
    pending: ?Discharge = null,
    receipts: [2]?Receipt = .{ null, null },
    invalid: bool = false,

    one_way: ?Handoff = null,
    completed: [2]?Handoff = .{ null, null },
    read: [2]?ReadVisit = .{ null, null },
    number: ?Calculated = null,
    issued: ?PairProof = null,
    early: ?PairProof = null,
    success: ?PairProof = null,

    const PairProof = struct { domain: *const ledger.Session, pair: ScalarPair, locals: ExitPlan.ScalarLocals };
    const Witness = union(enum) {
        ordinary,
        opened: ledger.Trial,
        closed: ledger.ClosedTrial,
        endpoint: Handoff,
        observed: ReadVisit,
        number: Calculated,
        checked: struct { phase: ExitPlan.Phase, proof: PairProof },
    };

    fn observe(self: *ExitCoverage, scope: ExitPlan.Scope, actual: ExitPlan.Event, live: ?Origin) bool {
        return self.advance(scope, actual, live, .ordinary);
    }

    fn advance(self: *ExitCoverage, scope: ExitPlan.Scope, actual: ExitPlan.Event, live: ?Origin, witness: Witness) bool {
        if (self.invalid) return false;
        self.invalid = true;
        const expected = self.plan.obligation(self.cursor) orelse return false;
        if (!std.meta.eql(scope, self.plan.scope) or !std.meta.eql(actual, expected)) return false;
        if (actual == .computed) {
            if (live != null or witness != .number) return false;
            const value = witness.number;
            const dest = value.dest;
            const decl = scope.decl;
            if (dest.scope != decl.id or dest.ty != .i64 or decl.return_ty != dest.ty or dest.at >= decl.reg_ids.len or
                decl.reg_ids[dest.at] != dest.symbol or actual.computed.operands[0] != .reg or
                actual.computed.operands[0].reg != dest.symbol or !value.expression.matches(actual.computed) or
                !std.meta.eql(value.expression, self.plan.calculation orelse return false)) return false;
            self.number = value;
            self.cursor += 1;
            self.invalid = false;
            return true;
        }
        if (actual == .reading) {
            if (live != null or witness != .observed or !self.plan.readOnly()) return false;
            const seen = witness.observed;
            const index = self.cursor / 2;
            if (self.plan.linkAt(index) != seen.edge or seen.result.scope != scope.decl.id or
                seen.result.ty != scope.decl.return_ty or (seen.field != null) != (self.plan.send != null)) return false;
            if (actual.reading.release) {
                if (!std.meta.eql(seen, self.read[index] orelse return false)) return false;
            } else self.read[index] = seen;
            self.cursor += 1;
            self.invalid = false;
            return true;
        }
        if (actual == .owner) {
            if (live != null or witness != .endpoint) return false;
            const delivery = witness.endpoint;
            const index = self.cursor / 2;
            if (self.plan.linkAt(index) != delivery.edge or delivery.edge.ty != scope.decl.return_ty) return false;
            const inbound = self.plan.receive != null;
            if (delivery.token.origin != delivery.edge.sourceOrigin() or
                scope.decl.id != (if (inbound) delivery.edge.target.declaration else delivery.edge.caller)) return false;
            switch (actual.owner.phase) {
                .local, .formal => self.one_way = delivery,
                .delivered, .disposed => {
                    if (!std.meta.eql(delivery, self.one_way orelse return false)) return false;
                    self.completed[index] = delivery;
                },
            }
            self.cursor += 1;
            self.invalid = false;
            return true;
        }
        // A success delta can never stand in for the earlier exit. Each
        // event is tied to the exact instruction, pair, issuer and domain.
        if (actual == .question) {
            const call_site = self.plan.adjacent orelse return false;
            if (live != null or witness != .checked or actual.question.phase != witness.checked.phase) return false;
            const proof = witness.checked.proof;
            if (!std.meta.eql(call_site.pair, proof.pair) or
                !std.meta.eql(proof.locals, self.plan.scalarLocals(self.recorded) orelse return false)) return false;
            switch (actual.question.phase) {
                .call => self.issued = proof,
                .early => {
                    if (!std.meta.eql(self.issued orelse return false, proof)) return false;
                    self.early = proof;
                },
                .success => {
                    if (!std.meta.eql(self.early orelse return false, proof)) return false;
                    self.success = proof;
                },
            }
            self.cursor += 1;
            self.invalid = false;
            return true;
        }
        // A trial is usable only at its own header. Both branch arms,
        // including an exit-first branch, must consume the SAME completed
        // invariant, not an observation that a label or a jump exists.
        if (self.plan.loop) |shape| {
            if (actual == .restored and actual.restored.label == shape.head) {
                if (witness != .opened or self.hypothesis != null or
                    witness.opened.session != (live orelse return false).control.domain) return false;
                self.hypothesis = witness.opened;
            } else if (actual == .edge and actual.edge.predecessor == shape.head) {
                if (witness != .closed or !std.meta.eql(self.hypothesis orelse return false, witness.closed.hypothesis)) return false;
            } else if (witness != .ordinary) return false;
        } else if (witness != .ordinary) return false;
        if (actual != .terminal) {
            const value = live orelse return false;
            if (value.signature != scope.decl or (value.view != null) != (self.plan.sharedEnd() != null)) return false;
            if (self.basis) |prior| {
                if (!std.meta.eql(prior.control, value.control)) return false;
            } else if (self.cursor != 0 or actual != .edge) return false;
            if (self.plan.alternativeJoin()) |join| {
                // Only record evidence after matching the exact obligation.
                // The incoming ledger, not this recorder, determines whether
                // the two drops form a valid mutually exclusive pair.
                switch (actual) {
                    .edge => |e| if (e.target == join) {
                        if (value.duties != .single or self.incoming[1] != null) return false;
                        self.incoming[@intFromBool(self.incoming[0] != null)] = value.duties.single;
                    } else if (value.duties != .vacant) return false,
                    .restored => |e| if (e.label == join) {
                        if (value.duties != .paths) return false;
                        for (self.incoming, value.duties.paths) |saved, drop|
                            if (!std.meta.eql(saved orelse return false, drop)) return false;
                        self.basis = value;
                    } else if (value.duties != .vacant) return false,
                    .computed, .reading, .owner, .question, .terminal => return false,
                }
            } else {
                if (value.duties != .single) return false;
                if (self.basis) |prior| if (!std.meta.eql(prior, value)) return false;
            }
            if (self.basis == null) self.basis = value;
        } else if (live != null) return false;
        self.cursor += 1;
        self.invalid = false;
        return true;
    }

    /// Check the actual worker slice, not the source line number, and
    /// the current signature while its original allocation is still live.
    fn current(self: *const ExitCoverage, vb: *const Context) ?ExitPlan.Scope {
        const decl = if (vb.current_sig) |*d| d else return null;
        if (decl.id >= vb.metadata.sigs.items.len or decl.id >= vb.metadata.exit_plans.len or
            &vb.metadata.exit_plans[decl.id] != self.plan or vb.current_function_start >= vb.instructions.len)
            return null;
        const actual = &vb.metadata.sigs.items[decl.id];
        const rest = vb.instructions[vb.current_function_start..];
        if (!std.meta.eql(actual.*, decl.*) or rest.len < self.plan.scope.input.len) return null;
        return .{ .issuer = vb.metadata, .decl = actual, .input = rest[0..self.plan.scope.input.len] };
    }

    // LocalPlan.commit has already checked the exact typed delta. For a
    // direct body its ownership receipt is already appended, or the value
    // edit is recorded here. Do not re-evaluate expressions at the join.
    pub fn committedEndpoint(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, action: LocalPlan, before: []const u16, changes: []const regs.RegStateChange) !void {
        if (self.plan.plain) |group| {
            const scope = self.current(vb) orelse return error.WrongTextDeclaration;
            const i = self.value_count;
            const at = i + 1 + @as(usize, @intFromBool(self.value_copy != null));
            if (!std.meta.eql(scope, self.plan.scope) or !group.covers(scope.input) or
                i > group.count or at >= scope.input.len or raw != &scope.input[at] or changes.len != 1)
                return error.WrongTextValueDelta;
            if (i == group.count) {
                const last = &self.value_edits[i - 1];
                if (last.use != null) return error.WrongTextTerminal;
                if (group.copy == raw) {
                    if (self.value_copy != null or action != .scalar_access or action.scalar_access.op != .copy)
                        return error.WrongTextValueDelta;
                    const op = action.scalar_access;
                    if (!std.meta.eql(op.op.copy, last.output) or op.scalar.at != scope.decl.params.len + 1 or
                        op.scalar.symbol != self.plan.named_result or changes[0].reg != op.scalar.at or
                        !IntegerFacts.typed(vb, last.output.at, .active) or !IntegerFacts.typed(vb, op.scalar.at, .active))
                        return error.WrongTextSource;
                    self.value_copy = .{ .site = raw, .source = op.op.copy.at, .output = op.scalar, .created = changes[0] };
                    return;
                }
                const output = if (self.value_copy) |copy| copy.output else last.output;
                if (action != .scalar_result or (self.value_copy != null) != (group.copy != null) or
                    changes[0].reg != output.at or !IntegerFacts.typed(vb, output.at, .returned)) return error.WrongTextTerminal;
                last.use = if (self.value_copy) |copy| .{ .copied = .{
                    .site = copy.site,
                    .source = copy.source,
                    .symbol = output.symbol,
                    .ty = output.ty,
                    .created = copy.created,
                    .returned = changes[0],
                } } else .{ .returned = changes[0] };
            } else {
                if (action != .plain_call) return error.WrongTextSender;
                const live = action.plain_call;
                if (!std.meta.eql(live.binding_edge, group.at(i) orelse return error.WrongTextSender) or
                    changes[0].reg != live.result.at or !IntegerFacts.typed(vb, live.result.at, .active))
                    return error.WrongTextSender;
                if (i != 0) {
                    // The previous binding was active on entry. This
                    // site's only typed edit created its own fresh result.
                    const prior = &self.value_edits[i - 1];
                    const held = live.facts.source(vb, prior.output.at) orelse return error.MissingTextSource;
                    if (prior.use != null or !std.meta.eql(prior.output, held)) return error.WrongTextSource;
                    prior.use = .{ .retained = raw };
                }
                self.value_edits[i] = .{ .site = raw, .output = live.result, .created = changes[0] };
                self.value_count += 1;
            }
            return;
        }
        if (self.plan.direct) |direct| if (direct.values) |values| {
            const scope = self.current(vb) orelse return error.WrongTextDeclaration;
            if (!std.meta.eql(scope, self.plan.scope)) return error.WrongTextDeclaration;
            switch (action) {
                .scalar_access, .scalar_result => {
                    if (self.values_recorded >= values.slots.len) return error.WrongTextValueDelta;
                    const field = if (action == .scalar_access) switch (action.scalar_access.op) {
                        .write, .read => |checked| try ExitPlan.ValueDelta.Field.capture(&vb.local_owners, scope.decl.id, checked),
                        .copy, .calculation => null,
                    } else null;
                    try values.slots[self.values_recorded].record(raw, changes, field);
                    self.values_recorded += 1;
                },
                .action => {
                    if (self.recorded == 0 or self.recorded > direct.slots.len or
                        direct.slots[self.recorded - 1].source != raw) return error.MissingTextDisposition;
                },
                else => return error.MissingTextValueDelta,
            }
            // Both cursors refer to this one declaration. The first body
            // instruction follows its declaration at scope.input[0].
            const at = self.recorded + self.values_recorded;
            if (at >= scope.input.len or raw != &scope.input[at]) return error.WrongTextValueDelta;
            if (at == 1 and raw.kind == .assign) if (self.plan.inputProjection()) |projection| {
                if (!projection.copy or self.confirmed_copy != null or action != .scalar_access or
                    action.scalar_access.op != .copy) return error.MissingTextSource;
                self.confirmed_copy = .{ .from = action.scalar_access.op.copy, .to = action.scalar_access.scalar };
            };
            if (is_test and action == .scalar_access and action.scalar_access.op == .copy and
                self.plan.named_result == action.scalar_access.scalar.symbol)
                self.selected_copy = .{ .at = at, .from = action.scalar_access.op.copy, .to = action.scalar_access.scalar };
            return;
        };
        if (self.plan.loop_trace) |trace| {
            if (vb.local_owners.hypothesis() != null and action == .action) {
                const scope = self.current(vb) orelse return error.WrongTextDeclaration;
                try trace.local(self.hypothesis orelse return error.MissingTextDisposition, &vb.local_owners, scope.decl.id, raw, action.action, changes);
            }
            return;
        }
        if (self.plan.receive) |*leaf| {
            const slot = leaf.proof orelse return error.MissingTextReceiver;
            if (slot.projection == .other) return error.MissingTextReceiver;
            const scope = self.current(vb) orelse return error.WrongTextDeclaration;
            if (!std.meta.eql(scope, self.plan.scope) or slot.finished != null or slot.final != .pending or
                !slot.trace.append(leaf, scope.input, raw, changes)) return error.WrongTextReceiver;
            return;
        }
        if (self.plan.send == null) return;
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        if (!std.meta.eql(scope, self.plan.scope)) return error.WrongTextDeclaration;
        const index = if (action == .scalar_result) self.plan.endpointCount() - 1 else self.cursor / 2;
        const connection = self.plan.endpointAt(vb.metadata.exit_plans, scope.decl.id, index) orelse return error.WrongTextSender;
        const point = connection.point orelse return error.WrongTextSender;
        const slot = connection.proof orelse return error.MissingTextSender;
        if (slot.finished != null or slot.final != .pending) return error.WrongTextSender;
        const ok = switch (action) {
            .action => |op| switch (op) {
                .acquire => |owner| owner.at == point.root and point.root < vb.state.len and
                    (connection.read_offset == null or vb.state[point.root] == maskOf(.active)),
                .release => |ref| ref.place == point.root and point.root < before.len and before[point.root] == maskOf(.active),
                else => false,
            },
            .inspect => |read| read.edge == connection,
            .delivered => |sent| sent.edge == connection,
            .scalar_access => |access| access.op == .write and access.op.write.owner.place == point.root,
            .scalar_result => |value| value.source == .binding and value.source.binding.at == point.result,
            else => false,
        };
        if (!ok or !slot.trace.append(connection, scope.input, raw, changes)) return error.WrongTextSender;
    }

    /// Called only after ScalarAccess.confirm has observed the actual
    /// fresh-to-computed delta. No expression or value is re-evaluated.
    pub fn computed(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, issued: Calculated) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        if (!issued.matches(&vb.local_owners, scope.decl, issued.dest.at) or
            !self.advance(scope, .{ .computed = raw }, null, .{ .number = issued }))
            return error.WrongTextCalculation;
    }

    /// The only admitted borrow is the duration of one synchronous
    /// call. Check the issuer, read-only formal or actual, exact adjacent
    /// initialized field, and result slot on BOTH sides of the typed arm.
    pub fn visit(self: *const ExitCoverage, vb: *const Context, item: *const isa.Instruction, facts: *const IntegerFacts, previous: ?IntegerField, phase: AccessPhase) !?ReadVisit {
        if ((item.kind != .load and item.kind != .call) or !self.plan.readOnly()) return null;
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const connection = self.plan.endpointAt(vb.metadata.exit_plans, scope.decl.id, self.cursor / 2) orelse return error.WrongTextReceiver;
        if (connection.target.declaration >= vb.metadata.sigs.items.len or
            connection.prechecked(vb.metadata.checked_receivers, &vb.metadata.sigs.items[connection.target.declaration]) == null)
            return error.MissingTextReceiver;
        const receiver = self.plan.receive != null;
        const dest: u32 = if (receiver) 1 else (connection.point orelse return error.WrongTextSender).result;
        if (vb.state.len != scope.decl.reg_ids.len or dest >= vb.state.len or
            item.operands[0] != .reg or item.operands[0].reg != dest)
            return error.MissingTextReceiver;
        const state = &vb.local_owners;
        if (receiver) {
            const shape = FieldShape.decode(item) orelse return error.MissingTextReceiver;
            if (item.kind != .load or shape.root != 0 or shape.ty != connection.ty or shape.offset != connection.read_offset or
                previous != null or !@import("clear_borrow_ctx.zig").originalReadView(vb, 0)) return error.WrongTextReceiver;
        } else {
            const field = previous orelse return error.MissingTextSender;
            const point = connection.point orelse return error.MissingTextSender;
            const owner = localOwner(state, scope.decl, @import("clear_borrow_ctx.zig").liveBinding(vb, point.root)) orelse return error.MissingTextSender;
            if (item.kind != .call or !field.owner.same(owner) or !IntegerFacts.typed(vb, 0, .active) or
                vb.state[point.root] != maskOf(.active) or !vb.alloc_size_known[point.root] or field.extent != vb.alloc_size[point.root])
                return error.MissingTextSender;
        }
        const result = facts.result(vb, dest, connection.ty, if (phase == .before) .fresh else .active) orelse return error.MissingTextReceiver;
        const proof = ReadVisit{ .edge = connection, .result = result, .field = previous };
        if (!proof.live(state, scope.decl.id)) return error.MissingTextReceiver;
        return proof;
    }

    pub fn readStep(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, action: LocalPlan) !void {
        if (raw.kind == .alloc) return; // the committed store binds this actual generation
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const release_root = raw.kind == .release;
        const proof = if (release_root) blk: {
            const index = self.cursor / 2;
            if (index >= self.plan.endpointCount()) return error.MissingTextSender;
            const seen = self.read[index] orelse return error.MissingTextSender;
            const field = seen.field orelse return error.MissingTextSender;
            if (action != .action or action.action != .release or !action.action.release.same(field.owner))
                return error.MissingLocalDischarge;
            break :blk seen;
        } else if (action == .inspect) action.inspect else return error.MissingTextReceiver;
        const event = ExitPlan.Event{ .reading = .{ .release = release_root, .source = raw } };
        if (!self.advance(scope, event, null, .{ .observed = proof })) return error.WrongTextReceiver;
        if (release_root) {
            try self.completedPrefix(vb, false);
        } else {
            const slot = proof.edge.proof orelse return error.MissingTextReceiver;
            if (slot.projection == .visit) try slot.projection.visit.observe(proof, &vb.local_owners);
            if (slot.projection == .ordered) try slot.projection.ordered.open(&vb.local_owners, proof);
        }
    }

    /// Both workers use the same sealed-in-advance edge. The sender
    /// captures the actual fresh heap token AFTER allocation. The leaf
    /// and relay each project an owned input, never a new heap allocation.
    pub fn openOwner(self: *ExitCoverage, vb: *Context, raw: *const isa.Instruction) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const connection = self.plan.endpointAt(vb.metadata.exit_plans, scope.decl.id, self.cursor / 2) orelse return error.WrongTextReceiver;
        const receiver = self.plan.receivesParameter();
        const state = &vb.local_owners;
        const at: u32 = if (receiver) 0 else (connection.point orelse return error.WrongTextSender).root;
        if (vb.state.len != scope.decl.reg_ids.len or at >= vb.state.len) return error.WrongTextReceiver;
        const binding = @import("clear_borrow_ctx.zig").liveBinding(vb, at);
        if (receiver) {
            const sink = connection.target.declaration;
            if (sink >= vb.metadata.sigs.items.len or
                connection.prechecked(vb.metadata.checked_receivers, &vb.metadata.sigs.items[sink]) == null) return error.MissingTextReceiver;
            if (connection.relay) |via| {
                if (via.upstream == null or !std.meta.eql(via.formal, Receivers.formal(scope.decl) orelse return error.MissingTextReceiver) or
                    !IntegerFacts.typed(vb, (connection.point orelse return error.MissingTextSender).result, .fresh)) return error.MissingTextSender;
            }
            if (!ArgumentSite.plainFormal(binding) or
                state.bindings.count() != 0 or state.resources.count() != 0) return error.WrongTextReceiver;
            _ = try state.apply(.{ .acquire = .{ .at = 0, .origin = .owned_parameter } });
        } else if (localOwner(state, scope.decl, binding) == null or !IntegerFacts.typed(vb, connection.point.?.result, .fresh))
            return error.MissingTextSender;
        const token = ledger.Ledger.Single.captureAt(state, if (receiver) .owned_parameter else .heap, at) orelse return error.MissingLocalDischarge;
        const step = ExitPlan.Event{ .owner = .{ .phase = if (receiver) .formal else .local, .source = raw } };
        const proof = Handoff{ .edge = connection, .token = token, .before = vb.state[at] };
        if (!self.advance(scope, step, null, .{ .endpoint = proof })) return error.WrongTextReceiver;
        const slot = connection.proof orelse return error.MissingTextReceiver;
        if (slot.projection == .transfer) try slot.projection.transfer.open(proof);
        if (slot.projection == .ordered) try slot.projection.ordered.open(state, proof);
    }

    pub fn closeOwner(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, action: LocalPlan) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const endpoint = self.one_way orelse return error.MissingTextReceiver;
        const receiver = self.plan.receive != null;
        if (receiver) {
            if (action != .action or action.action != .release or !action.action.release.same(endpoint.token.ref))
                return error.MissingLocalDischarge;
        } else if (action != .delivered or !std.meta.eql(action.delivered, endpoint))
            return error.MissingTextSender;
        const step = ExitPlan.Event{ .owner = .{ .phase = if (receiver) .disposed else .delivered, .source = raw } };
        if (!self.advance(scope, step, null, .{ .endpoint = endpoint }))
            return error.WrongTextReceiver;
        try self.completedPrefix(vb, false);
    }

    fn origin(self: *const ExitCoverage, vb: *const Context, alternatives: ?*const ledger.Alternatives) ?Origin {
        const state = &vb.local_owners;
        const decl = self.plan.scope.decl;
        if (alternatives) |paths| {
            // Restore the typed condition against each actual predecessor,
            // not the deliberately incomplete ordinary projection.
            if (self.plan.alternativeJoin() == null or paths.at != 1 or !state.incomplete or
                state.trial != null or state.resources.count() != 0 or state.bindings.count() != 0) return null;
            const control = self.condition(vb, &paths.sides[0], false) orelse return null;
            if (control.domain != state.session or !std.meta.eql(control, self.condition(vb, &paths.sides[1], false) orelse return null)) return null;
            return .{ .signature = decl, .control = control, .duties = .{ .paths = paths.plan() catch return null } };
        }
        const control = self.condition(vb, state, false) orelse return null;
        if (self.plan.alternativeJoin() != null and state.resources.count() == 0) {
            if (state.bindings.count() != 0 or !IntegerFacts.typed(vb, 1, .fresh)) return null;
            return .{ .signature = decl, .control = control, .duties = .vacant };
        }
        const slot: u32 = @intCast(decl.params.len);
        if (state.receivedAt(slot)) return null;
        if (self.plan.sharedEnd() != null) {
            // Incoming and the sparse typed edge already agreed on every
            // live binding. Record that same direct parent and view; do
            // not infer the loan from a slot number or a lock count.
            if (state.resources.count() != 1 or state.bindings.count() != 2) return null;
            const view = (state.current(2) orelse return null).ref;
            const checked = LocalEvidence{ .scope = decl.id, .origins = vb.origins, .locks = vb.locks };
            const owner = checked.viewParent(state, vb.state, view) catch return null;
            if (owner.place != slot) return null;
            checked.checkRoot(vb.state, slot, 1, .shared) catch return null;
            return .{ .signature = decl, .control = control, .view = view, .duties = .{ .single = .{
                .ref = owner,
                .root = state.localHeap(slot) orelse return null,
            } } };
        }
        if (self.plan.loop != null) {
            // At the branch the verified iteration may have spent locals.
            // The existing invariant already checks all live obligations.
            if (state.liveCount() != 1 or state.outstanding() != 1) return null;
        } else if (state.resources.count() != 1 or state.bindings.count() != 1) return null;
        const owner = localOwner(state, decl, @import("clear_borrow_ctx.zig").liveBinding(vb, slot)) orelse return null;
        return .{ .signature = decl, .control = control, .duties = .{ .single = .{
            .ref = owner,
            .root = state.localHeap(owner.place) orelse return null,
        } } };
    }

    fn condition(self: *const ExitCoverage, vb: *const Context, state: *const ledger.Ledger, returned: bool) ?IntegerBinding {
        const decl = self.plan.scope.decl;
        const value = IntegerBinding.formal(state, decl, 0) orelse return null;
        if (self.plan.loop != null) {
            if (state.incomplete or vb.state.len != decl.reg_ids.len) return null;
            for (0..decl.params.len) |i| {
                const at: u32 = @intCast(i);
                const expected: IntegerFacts.Expected = if (i == 0 and self.hypothesis != null)
                    .condition
                else if (i == 2 and returned)
                    .returned
                else
                    .active;
                if (state.bindings.contains(at) or !IntegerFacts.typed(vb, at, expected)) return null;
            }
            return value;
        }
        const shared = self.plan.sharedEnd() != null;
        if (vb.state.len != (if (shared) @as(usize, 3) else 2) or
            !IntegerFacts.typed(vb, 0, if (shared and returned) .returned_condition else .condition)) return null;
        return if (value.current(state, decl.id)) value else null;
    }

    // Verify the entire local partition at the actual accounting point.
    // Only the prefix may be spent before the payload exists; a later
    // cleanup cannot retroactively settle an early-return obligation.
    fn pairState(vb: *const Context, pair: ScalarPair, payload: IntegerFacts.Expected) bool {
        const state = &vb.local_owners;
        const decl = &vb.current_sig.?;
        if (decl.id != pair.scope or decl.reg_ids.len != vb.state.len or pair.input != 0 or pair.source >= vb.state.len or
            pair.source == 0 or pair.payload >= vb.state.len or pair.payload != pair.source + 1) return false;
        const limit = if (payload == .returned) vb.state.len else pair.source;
        if (!state.resourcesReleased(1, limit) or !IntegerFacts.typed(vb, pair.input, .active)) return false;
        for (1..vb.state.len) |index| {
            const at: u32 = @intCast(index);
            if (at == pair.source or at == pair.payload) {
                if (state.bindings.contains(at) or !IntegerFacts.typed(vb, at, if (at == pair.source) .fallible else payload)) return false;
            } else if (index < limit) {
                if (!state.bindings.contains(at) or vb.state[at] != maskOf(.consumed)) return false;
            } else if (!IntegerFacts.typed(vb, at, .fresh)) return false;
        }
        return true;
    }

    /// Call and success arrive only after their exact typed deltas.
    /// The early edge is recorded inside the typed question, after both
    /// exit scans but before introducing its success-only destination.
    pub fn question(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, pair: ScalarPair, phase: ExitPlan.Phase) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const proof = PairProof{
            .domain = vb.local_owners.session,
            .pair = pair,
            .locals = self.plan.scalarLocals(self.recorded) orelse return error.MissingTextDisposition,
        };
        const event = ExitPlan.Event{ .question = .{ .phase = phase, .source = raw } };
        if (!pairState(vb, pair, if (phase == .success) .active else .fresh) or
            !self.advance(scope, event, null, .{ .checked = .{ .phase = phase, .proof = proof } })) return error.WrongTextQuestion;
    }

    /// Only after the typed successor and its ledger have committed.
    pub fn edge(self: *ExitCoverage, vb: *const Context, event: ExitPlan.Event, alternatives: ?*const ledger.Alternatives, proof: ?ledger.ClosedTrial) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const witness: Witness = if (vb.local_owners.hypothesis()) |trial| blk: {
            if (proof != null) return error.WrongTextSuccessor;
            break :blk .{ .opened = trial };
        } else if (proof) |closed| .{ .closed = closed } else .ordinary;
        const live = self.origin(vb, alternatives);
        if (!self.advance(scope, event, live, witness)) return error.WrongTextSuccessor;
        if (self.plan.loop_trace) |trace| {
            const checked = live orelse return error.WrongTextSuccessor;
            if (checked.duties != .single) return error.WrongTextSuccessor;
            const drop = checked.duties.single;
            try trace.observe(self.cursor - 1, event, drop, vb.state[drop.ref.place], witness);
        }
        if (self.plan.shared_trace) |trace| {
            const checked = live orelse return error.WrongTextSuccessor;
            if (self.plan.alternativeJoin() != null) switch (checked.duties) {
                // Before each arm acquires its owner there is no root.
                .vacant => return,
                .paths => |drops| return trace.observePaths(event, drops, vb.state[drops[0].ref.place]),
                .single => {},
            };
            if (checked.duties != .single) return error.WrongTextSuccessor;
            const drop = checked.duties.single;
            const loan: ?ExitPlan.SharedTrace.View = if (checked.view) |view| .{
                .loan = try ExitPlan.DirectDisposition.Loan.capture(drop.ref, drop.root, view),
                .mask = vb.state[view.place],
                .control = checked.control.at,
            } else null;
            try trace.observe(event, ExitPlan.DirectDisposition.Owner.capture(drop.ref, drop.root), vb.state[drop.ref.place], loan);
        }
    }

    fn exactRelease(state: *const ledger.Ledger, drop: Drop) bool {
        const owner = ledger.Ledger.Single{ .ref = drop.ref, .root = drop.root, .origin = .heap };
        return owner.releasedHere(state);
    }

    fn releasedDrop(state: *const ledger.Ledger, drop: Drop, slot: usize) bool {
        return releasedRange(state, drop, slot, slot + 1);
    }

    fn releasedRange(state: *const ledger.Ledger, drop: Drop, slot: usize, limit: usize) bool {
        // The complete range rules out other duties; only the selected
        // path's final holder can account for this particular release.
        return drop.ref.place == slot and state.resources.count() == 1 and
            exactRelease(state, drop) and state.resourcesReleased(slot, limit);
    }

    fn released(self: *const ExitCoverage, vb: *const Context, proof: Origin, returned: bool) bool {
        const state = &vb.local_owners;
        const control = self.condition(vb, state, returned) orelse return false;
        const slot = proof.signature.params.len;
        if (!std.meta.eql(proof.control, control) or vb.state[slot] != maskOf(.consumed)) return false;
        return switch (proof.duties) {
            .vacant => false,
            .single => |drop| if (proof.view) |view|
                view.place == slot + 1 and state.bindings.contains(view.place) and vb.state[view.place] == 0 and
                    releasedRange(state, drop, slot, slot + 2)
            else
                releasedDrop(state, drop, slot),
            .paths => state.resources.count() == 0 and state.bindings.count() == 0 and state.exit() == .settled,
        };
    }

    // A conditional release is a single typed action but has two actual
    // postconditions. Inspect the already committed ledgers, not the
    // shared consumed bit or the empty projection by itself.
    fn committed(proof: Origin, action: LocalPlan, alternatives: ?*const ledger.Alternatives) bool {
        switch (proof.duties) {
            .vacant => return false,
            .single => |drop| return alternatives == null and action == .action and
                action.action == .release and drop.ref.same(action.action.release),
            .paths => |drops| {
                const paths = alternatives orelse return false;
                if (action != .conditional_release or action.conditional_release.scope != proof.signature.id or
                    !std.meta.eql(drops, action.conditional_release.drops)) return false;
                for (&paths.sides, drops) |*side, drop| if (!releasedDrop(side, drop, 1)) return false;
                return true;
            },
        }
    }

    pub fn release(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, action: LocalPlan, alternatives: ?*const ledger.Alternatives) void {
        if (self.invalid) return;
        if (self.plan.loop != null) {
            // Iteration-local drops are checked by their own committed
            // actions and the induction check, not the terminal release.
            const input = self.plan.scope.input;
            if (raw != &input[input.len - 2]) return;
        } else if (self.plan.fork == null) return;
        self.invalid = true;
        const proof = self.basis orelse return;
        if (self.pending != null) return;
        const label = vb.last_seen_label orelse return;
        if (self.plan.sharedEnd()) |end| {
            if (proof.duties != .single or alternatives != null or label != self.plan.fork.?.flow.joined.exit.label) return;
            if (self.ended == null) {
                // LocalPlan.commit has ended the actual view. Bind this
                // event to the same origin, then require the unlocked
                // original owner before accepting its separate release.
                const view = proof.view orelse return;
                if (raw != end or action != .action or action.action != .end or !view.same(action.action.end)) return;
                const drop = proof.duties.single;
                const state = &vb.local_owners;
                const owner = localOwner(state, proof.signature, @import("clear_borrow_ctx.zig").liveBinding(vb, drop.ref.place)) orelse return;
                if (!owner.same(drop.ref) or state.localHeap(owner.place) != drop.root or state.current(view.place) != null) return;
                self.ended = end;
                self.invalid = false;
                return;
            }
        }
        if (!committed(proof, action, alternatives) or !self.released(vb, proof, false)) return;
        self.pending = .{ .origin = proof, .label = label, .release = raw, .ended = self.ended };
        self.ended = null;
        self.invalid = false;
    }

    // A completed prefix is checked against the SAME live ledger again
    // after the next call and at the unique exit. Never clear an earlier
    // duty to make a later acquisition look like the first one.
    fn completedPrefix(self: *const ExitCoverage, vb: *const Context, returned: bool) !void {
        const state = &vb.local_owners;
        if (self.plan.receive != null) {
            if (self.plan.readOnly()) {
                const seen = self.read[0] orelse return error.MissingTextReceiver;
                if (!returned or !IntegerFacts.typed(vb, seen.result.at, .returned) or
                    !@import("clear_borrow_ctx.zig").originalReadView(vb, 0) or !seen.live(state, vb.current_sig.?.id))
                    return error.WrongTextReceiver;
            } else {
                const proof = self.completed[0] orelse return error.MissingTextReceiver;
                if (!proof.token.ended(state, proof.edge.target) or vb.state[0] != maskOf(.consumed))
                    return error.MissingLocalDischarge;
            }
            return;
        }
        const count = self.cursor / 2;
        if (self.cursor % 2 != 0 or count == 0 or count > self.plan.endpointCount() or
            (returned and count != self.plan.endpointCount()) or state.exit() != .settled or
            state.resources.count() != count or state.bindings.count() != count) return error.MissingLocalDischarge;
        if (self.plan.readOnly() and (!IntegerFacts.typed(vb, 0, .active) or !state.resourcesReleased(vb.current_sig.?.params.len, vb.state.len)))
            return error.MissingLocalDischarge;
        var previous: ?Drop = null;
        for (0..count) |index| {
            const connection = self.plan.linkAt(index) orelse return error.WrongTextSender;
            const point = connection.point orelse return error.WrongTextSender;
            if (point.result >= vb.state.len or vb.state[point.root] != maskOf(.consumed) or
                !IntegerFacts.typed(vb, point.result, if (returned and index + 1 == count) .returned else .active))
                return error.MissingLocalDischarge;
            const held: Drop = if (connection.read_offset != null) blk: {
                const seen = self.read[index] orelse return error.MissingTextSender;
                const field = seen.field orelse return error.MissingTextSender;
                // The aggregate release check above bounds the partition,
                // not which holder actually settled this specific root.
                const released_owner = Drop{ .ref = field.owner, .root = field.token };
                if (seen.edge != connection or !seen.result.current(state, connection.caller) or seen.result.at != point.result or
                    !exactRelease(state, released_owner)) return error.WrongTextSender;
                break :blk released_owner;
            } else blk: {
                const proof = self.completed[index] orelse return error.MissingTextSender;
                if (proof.edge != connection or proof.token.origin != connection.sourceOrigin() or
                    !proof.token.handedTo(state, connection.target)) return error.MissingLocalDischarge;
                break :blk .{ .ref = proof.token.ref, .root = proof.token.root };
            };
            if (held.ref.place != point.root or held.ref.domain != state.session) return error.WrongTextSender;
            if (previous) |old| if (old.root == held.root or old.ref.generation == held.ref.generation)
                return error.WrongTextSender;
            if (self.plan.following != null) {
                const slot = connection.proof orelse return error.MissingTextSender;
                const value = IntegerBinding.named(state, &vb.current_sig.?, point.result, connection.ty) orelse return error.MissingTextSender;
                const owner = ExitPlan.CallProof.Actual.capture(connection, state, held.ref, held.root) orelse return error.MissingTextSender;
                if (slot.projection != .ordered or slot.trace.edge != connection or !value.current(state, connection.caller) or
                    !slot.projection.ordered.observe(.{
                        .owner = owner,
                        .role = if (self.read[index] != null) .lent else .delivered,
                        .at = value.at,
                        .symbol = value.symbol,
                    }, vb.state[value.at], count, returned)) return error.WrongTextSender;
            }
            previous = held;
        }
    }

    pub fn finish(self: *ExitCoverage, vb: *const Context, raw: *const isa.Instruction, result: ScalarResult, integers: *const IntegerFacts) !void {
        const scope = self.current(vb) orelse return error.WrongTextDeclaration;
        const drop = self.pending;
        self.pending = null;
        if (self.plan.fork != null or self.plan.loop != null) {
            const done = drop orelse return error.MissingLocalDischarge;
            if (vb.last_seen_label != done.label or !self.released(vb, done.origin, true)) return error.MissingLocalDischarge;
        } else if (self.plan.adjacent) |call_site| {
            if (!pairState(vb, call_site.pair, .returned)) return error.MissingLocalDischarge;
        } else if (self.plan.link() != null) {
            try self.completedPrefix(vb, true);
        } else if (!integers.localExit(vb, result, self.number, self.plan.named_result)) return error.MissingLocalDischarge;
        const row = Receipt{ .discharge = drop, .terminal = raw, .result = result };
        if (!self.record(scope, row)) return error.WrongTextTerminal;
        if (self.plan.plain) |group| {
            if (self.seal() == null or self.value_count != group.count or group.count == 0 or
                group.count > self.value_edits.len or result.source != .binding) return error.WrongTextTerminal;
            // Stage the whole declaration before publishing any end.
            // The leaf worker can still be running; retain only its
            // pre-bound dependency, never borrow its current body state.
            var ends: [ExitPlan.ValueGroup.limit]ExitPlan.CallProof.PlainValue = undefined;
            for (self.value_edits[0..group.count], 0..) |edit, i| {
                const occurrence = group.at(i) orelse return error.MissingTextSender;
                const sender = occurrence.proof;
                const target = sender.node.recipient orelse return error.MissingTextReceiver;
                const use = edit.use orelse return error.MissingTextValueDelta;
                const last = i + 1 == group.count;
                const output = integers.lookup(&vb.local_owners, scope.decl, edit.output.at) orelse return error.MissingTextSource;
                if (sender.finished != null or sender.final != .pending or target.node.definition != group.target or
                    !std.meta.eql(output, edit.output) or output.ty != result.ty) return error.WrongTextTerminal;
                if (group.copy != null) {
                    const step = self.value_copy orelse return error.MissingTextSource;
                    const copied = integers.lookup(&vb.local_owners, scope.decl, step.output.at) orelse return error.MissingTextSource;
                    if (group.count != 1 or use != .copied or output.at != step.source or
                        !std.meta.eql(copied, step.output) or copied.ty != output.ty or result.source.binding.at != copied.at or
                        !IntegerFacts.typed(vb, output.at, .active)) return error.WrongTextTerminal;
                } else if (use == .copied or self.value_copy != null or (use == .returned) != last or
                    (result.source.binding.at == output.at) != last) return error.WrongTextTerminal;
                ends[i] = .{
                    .issuer = scope.issuer,
                    .signature = scope.decl.*,
                    .input = scope.input,
                    .terminal = raw,
                    .leaf = target.node.local orelse return error.MissingTextDeclaration,
                    .site = edit.site,
                    .arguments = occurrence.arguments,
                    .result_symbol = output.symbol,
                    .result_type = output.ty,
                    .created = edit.created,
                    .use = use,
                };
            }
            for (group.slots, ends[0..group.count]) |*slot, end| slot.finished = .{ .value = end };
        }
        if (self.plan.loop_trace) |trace| try trace.finish(self.hypothesis orelse return error.MissingTextDisposition, row);
        if (self.plan.separateExits()) {
            const slots = (self.plan.direct orelse return error.MissingTextDisposition).slots;
            if (self.recorded < 2 or self.recorded > slots.len) return error.MissingTextDisposition;
            try slots[self.recorded - 1].bindReturn(row);
        }
        if (self.plan.adjacent != null or self.plan.leaf != null) {
            const proof = self.plan.scalar_proof orelse return error.MissingTextReceiver;
            if (!proof.recordScalar(self)) return error.WrongTextQuestion;
        }
        for (0..self.plan.endpointCount()) |i| {
            const connection = self.plan.linkAt(i) orelse return error.WrongTextSender;
            // Export only the disposition just proved by the actual
            // terminal and local ledger, never a pointer into either.
            const slot = connection.proof orelse return error.MissingTextReceiver;
            const role: ExitPlan.CallProof.Disposition = if (self.read[i]) |read|
                (if (read.field == null) .read else .lent)
            else if (self.completed[i]) |handoff|
                switch (handoff.token.origin) {
                    .owned_parameter => if (connection.relay != null) .delivered else .disposed,
                    .heap => .delivered,
                }
            else
                return error.MissingTextReceiver;
            // Both the token and its final disposition have already been
            // checked in this very ledger. A leaf has no actual argument.
            const actual = switch (role) {
                .disposed, .read => null,
                .delivered => ExitPlan.CallProof.Actual.capture(connection, &vb.local_owners, self.completed[i].?.token.ref, self.completed[i].?.token.root) orelse
                    return error.WrongTextSender,
                .lent => ExitPlan.CallProof.Actual.capture(connection, &vb.local_owners, self.read[i].?.field.?.owner, self.read[i].?.field.?.token) orelse
                    return error.WrongTextSender,
            };
            if (self.seal() == null or !slot.record(scope, connection, role, raw, actual)) return error.WrongTextReceiver;
            switch (slot.projection) {
                .other, .ordered => {},
                .transfer => |*projection| try projection.finish(self.completed[i] orelse return error.MissingTextReceiver, &vb.local_owners, row),
                .visit => |*projection| try projection.finish(self.read[i] orelse return error.MissingTextReceiver, &vb.local_owners, row),
            }
        }
        // The first terminal of a split is not the end of its body.
        // The joined walk must still independently accept every edge.
        if (self.plan.local_declaration) |slot| {
            if (self.seal()) |sealed| {
                const original = if (self.plan.inputProjection()) |projection| source: {
                    if (projection.copy != (self.confirmed_copy != null)) return error.MissingTextSource;
                    break :source ExitPlan.LocalDeclaration.DirectInput.capture(
                        sealed.decl,
                        &vb.local_owners,
                        integers,
                        projection.name,
                        result,
                        self.confirmed_copy,
                    ) orelse return error.MissingTextSource;
                } else null;
                try slot.record(sealed, raw, original);
                if (is_test) if (self.plan.named_result) |named| {
                    slot.end.?.projection = ExitPlan.LocalDeclaration.Projection.freeze(
                        sealed,
                        &vb.local_owners,
                        integers,
                        named,
                        result,
                        self.selected_copy,
                    );
                };
            }
        }
    }

    fn checkedQuestion(self: *const ExitCoverage, row: Receipt) ?ExitPlan.Adjacent {
        const call_site = self.plan.adjacent orelse return null;
        const called = self.issued orelse return null;
        const failed = self.early orelse return null;
        const payload = self.success orelse return null;
        if (called.domain != row.result.domain or !std.meta.eql(called.pair, call_site.pair) or
            !std.meta.eql(called, failed) or !std.meta.eql(called, payload) or row.result.source != .binding or
            row.result.source.binding.at != call_site.pair.payload or row.result.source.binding.calculated != null) return null;
        return .{ .pair = called.pair, .at = call_site.at };
    }

    fn record(self: *ExitCoverage, scope: ExitPlan.Scope, row: Receipt) bool {
        if (!self.observe(scope, .{ .terminal = row.terminal }, null)) return false;
        self.invalid = true;
        const i: usize = if (self.receipts[0] == null) 0 else 1;
        if (self.receipts[i] != null or row.result.scope != scope.decl.id or row.result.ty != scope.decl.return_ty)
            return false;
        if (self.plan.calculation != null) {
            const value = self.number orelse return false;
            if (row.result.domain != value.dest.domain or row.result.source != .binding or
                row.result.source.binding.at != value.dest.at or
                !std.meta.eql(value, row.result.source.binding.calculated orelse return false)) return false;
        } else if (self.number != null or (row.result.source == .binding and row.result.source.binding.calculated != null)) return false;
        if (self.plan.fork) |*fork| {
            const drop = row.discharge orelse return false;
            const basis = self.basis orelse return false;
            const arm = fork.terminal(i) orelse return false;
            if (basis.signature != scope.decl or !std.meta.eql(basis, drop.origin) or
                basis.duties == .vacant or (basis.duties == .paths) != (self.plan.alternativeJoin() != null) or
                arm.label != drop.label or arm.release != drop.release or row.result.domain != basis.control.domain) return false;
            switch (arm.result) {
                .amount => |amount| if (drop.ended != null or basis.view != null or
                    row.result.source != .decimal or row.result.source.decimal != amount) return false,
                .end_view => |end| if (drop.ended != end or basis.view == null or basis.duties != .single or
                    row.result.source != .binding or row.result.source.binding.at != basis.control.at or
                    row.result.ty != basis.control.ty) return false,
            }
        } else if (self.plan.loop) |shape| {
            const drop = row.discharge orelse return false;
            const basis = self.basis orelse return false;
            if (basis.signature != scope.decl or !std.meta.eql(basis, drop.origin) or basis.duties != .single or
                drop.label != shape.done or drop.release != &scope.input[scope.input.len - 2] or
                row.result.domain != basis.control.domain or row.result.source != .binding or
                row.result.source.binding.calculated != null or row.result.source.binding.at != 2) return false;
        } else if (row.discharge != null or self.basis != null) return false;
        if (self.plan.adjacent != null and self.checkedQuestion(row) == null) return false;
        if (self.plan.readOnly()) {
            const seen = self.read[self.plan.endpointCount() - 1] orelse return false;
            if (row.result.domain != seen.result.domain or row.result.source != .binding or
                row.result.source.binding.at != seen.result.at or row.result.source.binding.calculated != null) return false;
        } else if (self.plan.link() != null) {
            const last = self.plan.endpointCount() - 1;
            const connection = self.plan.linkAt(last) orelse return false;
            const proof = self.completed[last] orelse return false;
            if (!std.meta.eql(proof, self.one_way orelse return false) or proof.edge != connection or
                proof.token.ref.domain != row.result.domain or connection.ty != row.result.ty) return false;
            if (self.plan.receive != null) {
                if (row.result.source != .decimal or !row.result.matches(row.terminal.operands[0])) return false;
            } else if (row.result.source != .binding or row.result.source.binding.at != (connection.point orelse return false).result or
                row.result.source.binding.calculated != null) return false;
        }
        self.receipts[i] = row;
        self.invalid = false;
        return true;
    }

    pub fn seal(self: *const ExitCoverage) ?ExitPlan.Scope {
        if (self.plan.direct) |direct| {
            if (self.recorded != direct.count or direct.slots.len != direct.count) return null;
            if (direct.values) |values| {
                if (values.slots.len != values.count or self.values_recorded != values.count or
                    self.recorded + self.values_recorded + 1 != self.plan.scope.input.len) return null;
            }
        }
        if (self.invalid or self.ended != null or self.pending != null or self.plan.obligation(self.cursor) != null or
            self.receipts[0] == null) return null;
        const second = if (self.plan.fork) |*fork| fork.terminal(1) != null else false;
        if ((self.receipts[1] != null) != second) return null;
        return self.plan.scope;
    }
};

/// Pre-body routing only. Use the flattened symbols, not the localized
/// slots. Keep just static producer classes, never a second liveness or
/// ownership ledger. Only commit and the final local discharge can prove
/// the order, loan counts, actual consumption and return value.
fn directRequirement(metadata: *const regs.CollectResult, plan: *ExitPlan, body: []const isa.Instruction, default_immutable: bool) !?ExitPlan.Requirement {
    const need = ExitPlan.Requirement.need;
    const decl = plan.scope.decl;
    const calculated = plan.calculation != null;
    const last = &body[body.len - 1];
    const allocator = metadata.sigs.allocator;
    // Keep each formal's exact type through selection. An unrelated
    // numeric parameter is neither a result nor a conversion witness.
    const Producer = union(enum) {
        heap: u64,
        relocated,
        direct_view,
        integer: struct { ty: sig.PrimType, formal: bool = false },
    };
    var defs: std.AutoHashMapUnmanaged(u32, Producer) = .empty;
    defer defs.deinit(allocator);
    const values_only = decl.params.len > 1;
    if (decl.params.len == 0) {
        if (!calculated and !ScalarResult.literalDomain(decl, last)) return need(.result_binding, body.len);
    } else {
        if (IntegerBinding.width(decl.return_ty) == null or decl.return_fallible or decl.return_nominal != null or
            (decl.return_cap orelse .by_value) != .by_value or decl.param_ids.len != decl.params.len)
            return need(.scalar_contract, 0);
        // These are existing definitions, not interchangeable witnesses
        // merely because they have the same declared type.
        for (decl.params, 0..) |param, slot| {
            const symbol = IntegerBinding.formalSymbol(decl, @intCast(slot)) orelse return need(.scalar_contract, 0);
            if (IntegerBinding.width(param.ty) == null or (!values_only and param.ty != decl.return_ty))
                return need(.scalar_contract, 0);
            const entry = try defs.getOrPut(allocator, symbol);
            if (entry.found_existing) return need(.scalar_contract, 0);
            entry.value_ptr.* = .{ .integer = .{ .ty = param.ty, .formal = true } };
        }
    }
    // The assignment arm copies immutable bindings. Do not select a
    // move based on the spelling alone, or carry any alias/field facts
    // into this domain. This is independent of instruction order.
    var move_at: ?usize = null;
    var dispositions: usize = 0;
    var access_at: ?usize = null;
    var store_at: usize = 0;
    var pending: ?FieldShape = null;
    for (body[0 .. body.len - 1], 0..) |*item, i| {
        // Several formals are selectable only for a projection of an
        // input or its fresh direct copy, never a resource or a calculation.
        if (values_only and item.kind != .assign) return need(.scalar_contract, 0);
        if (ExitPlan.DirectDisposition.unconditional(item.kind)) dispositions += 1;
        const at = i + 1;
        const missing = need(.local_producer, at);
        const ops = item.operands;
        if (ops[0] != .reg) return missing;
        if (pending != null and item.kind != .load and !fieldTransparent(item)) return need(.field_pair, at);
        const producer: Producer = switch (rule(item.kind)) {
            .operation => if (calculated and i + 2 == body.len) .{ .integer = .{ .ty = .i64 } } else return missing,
            .acquire => if (ops[1] == .imm_u64 and ops[1].imm_u64 > 0 and ops[2] == .none and ops[3] == .none)
                .{ .heap = ops[1].imm_u64 }
            else
                return missing,
            .lend => blk: {
                if (ops[1] != .reg or (defs.get(ops[1].reg) orelse return missing) != .heap or borrowAccess(ops) == null)
                    return missing;
                access_at = access_at orelse at;
                break :blk .direct_view;
            },
            .copy_or_move => blk: {
                if (!fieldTransparent(item)) return missing;
                switch (defs.get(ops[1].reg) orelse return missing) {
                    .integer => |source| {
                        if (values_only and (!source.formal or source.ty != decl.return_ty)) return need(.scalar_contract, 0);
                        break :blk .{ .integer = .{ .ty = source.ty } };
                    },
                    .direct_view => return missing,
                    .heap, .relocated => {
                        if (default_immutable) return missing;
                        dispositions += 1;
                        move_at = move_at orelse at;
                        break :blk .relocated;
                    },
                }
            },
            .write, .read => blk: {
                access_at = access_at orelse at;
                const field = FieldShape.decode(item) orelse return missing;
                const base = defs.get(field.root) orelse return missing;
                if (base != .heap or field.ty != decl.return_ty or !field.fits(base.heap)) return missing;
                // Pair the same explicit field through any intervening
                // fresh numeric definitions. The live plan checks identity.
                if (item.kind == .store) {
                    if (ops[2] != .text or !regs.isIdentLike(ops[2].text)) return missing;
                    const value = metadata.symbols.findId(ops[2].text) orelse return missing;
                    if ((defs.get(value) orelse return missing) != .integer) return missing;
                    pending = field;
                    store_at = at;
                    continue;
                }
                if (!std.meta.eql(pending orelse return need(.field_pair, at), field)) return need(.field_pair, at);
                pending = null;
                break :blk .{ .integer = .{ .ty = field.ty } };
            },
            .end_or_release => {
                for (ops[1..]) |op| if (op != .none) return missing;
                if ((defs.get(ops[0].reg) orelse return missing) == .integer) return missing;
                continue;
            },
            else => return missing,
        };
        const def = try defs.getOrPut(allocator, ops[0].reg);
        if (def.found_existing) return need(.fresh_binding, at);
        def.value_ptr.* = producer;
    }
    if (pending != null) return need(.field_pair, store_at);
    if (move_at != null and access_at != null) return need(.disjoint_move, @max(move_at.?, access_at.?));
    if (decl.params.len != 0 or calculated) {
        const result = ExitPlan.returnedSymbol(metadata, last) orelse return need(.result_binding, body.len);
        const output = defs.get(result) orelse return need(.result_binding, body.len);
        if (output != .integer) return need(.result_binding, body.len);
        if (output.integer.ty != decl.return_ty) return need(.scalar_contract, 0);
        if (!calculated) plan.named_result = result;
    }
    plan.direct = .{ .count = dispositions, .values = .{ .count = body.len - dispositions } };
    return null;
}

/// One sparse table per declaration, outside the resource/loan namespace.
/// Only committed typed copies, initialized loads and exact terminal
/// calculations introduce locals. Computed values are single-use.
/// These facts are not inherited across labels, calls or reassignments.
pub const IntegerFacts = struct {
    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
    // Keep the common single input inline. The rest are frozen in
    // formal order, never reconstructed from the chosen return slot.
    initial: ?IntegerBinding = null,
    remaining: []const IntegerBinding = &.{},
    locals: std.AutoHashMapUnmanaged(u32, IntegerBinding) = .empty,

    pub fn deinit(self: *IntegerFacts, allocator: std.mem.Allocator) void {
        allocator.free(self.remaining);
        self.locals.deinit(allocator);
        self.* = .{};
    }

    pub fn remember(self: *IntegerFacts, allocator: std.mem.Allocator, value: IntegerBinding) !void {
        const entry = try self.locals.getOrPut(allocator, value.at);
        if (entry.found_existing) return error.Occupied;
        entry.value_ptr.* = value;
    }

    /// Called just after the typed parameter initialization, before
    /// the first body action. Never infer an input at the return site.
    pub fn beginNamed(self: *IntegerFacts, vb: *const Context) !void {
        const decl = if (vb.current_sig) |*d| d else return error.WrongTextDeclaration;
        if (decl.params.len == 0 or self.initial != null or self.remaining.len != 0 or self.locals.count() != 0)
            return error.WrongTextDeclaration;
        const first = self.source(vb, 0) orelse return error.MissingTextSource;
        const rest = try vb.allocator.alloc(IntegerBinding, decl.params.len - 1);
        errdefer vb.allocator.free(rest);
        for (rest, 1..) |*frozen, slot| {
            frozen.* = self.source(vb, @intCast(slot)) orelse return error.MissingTextSource;
        }
        self.initial = first;
        self.remaining = rest;
    }

    fn frozenInput(self: *const IntegerFacts, at: u32) ?IntegerBinding {
        if (at == 0) return self.initial;
        return if (at <= self.remaining.len) self.remaining[at - 1] else null;
    }

    fn lookup(self: *const IntegerFacts, state: *const ledger.Ledger, decl: *const sig.FunctionSig, at: u32) ?IntegerBinding {
        const value = if (at < decl.params.len)
            IntegerBinding.formal(state, decl, at) orelse return null
        else
            self.locals.get(at) orelse return null;
        if (!value.current(state, decl.id) or value.at != at or at >= decl.reg_ids.len or decl.reg_ids[at] != value.symbol) return null;
        return value;
    }

    const Terminal = struct {
        returned: ?u32,
        named: ?u32 = null,
        number: ?Calculated = null,

        fn expected(self: Terminal, producer: IntegerBinding) ?Expected {
            if (self.returned != producer.at) return .active;
            if (self.named) |symbol| if (symbol != producer.symbol) return null;
            if (self.number) |issued| {
                if (!std.meta.eql(issued.dest, producer)) return null;
                return .computed;
            }
            return .returned;
        }
    };

    const LiveSlots = struct {
        vb: *const Context,

        fn matches(self: LiveSlots, at: u32, required: Expected) bool {
            return typed(self.vb, at, required);
        }
    };

    // One walk: each scalar has exactly one current producer. Check the
    // frozen input, result symbol or calculation, and actual typed mask
    // against that very binding. A spent resource is never a scalar.
    fn partition(self: *const IntegerFacts, state: *const ledger.Ledger, decl: *const sig.FunctionSig, terminal: Terminal, slots: anytype) bool {
        const first = decl.params.len;
        const limit = decl.reg_ids.len;
        if (!state.resourcesReleased(first, limit)) return false;
        if (terminal.returned) |slot| {
            if (slot >= limit or state.bindings.contains(slot)) return false;
        }
        if (terminal.named != null) {
            if (first == 0 or first > limit or decl.param_ids.len != first or self.initial == null or
                self.remaining.len != first - 1 or terminal.returned == null or terminal.number != null) return false;
            if (first > 1 and state.bindings.count() != 0) return false;
        } else if (self.initial != null or self.remaining.len != 0) return false;
        if (terminal.number) |issued| {
            if (!issued.matches(state, decl, terminal.returned orelse return false)) return false;
        }
        var locals: usize = 0;
        for (0..limit) |slot| {
            const at: u32 = @intCast(slot);
            if (state.bindings.contains(at)) {
                if (self.locals.contains(at)) return false;
                continue;
            }
            const value = self.lookup(state, decl, at) orelse return false;
            const required = terminal.expected(value) orelse return false;
            // Only a non-selected, still-active formal may differ from
            // the result. Its own declaration and entry snapshot must
            // agree exactly. All locals retain the original contract.
            const other_input = first > 1 and slot < first and terminal.named != null and required == .active;
            if (!other_input and value.ty != decl.return_ty) return false;
            if (slot < first and terminal.named != null) {
                const input = self.frozenInput(at) orelse return false;
                if (!std.meta.eql(value, input)) return false;
            }
            if (!slots.matches(at, required)) return false;
            if (slot >= first) locals += 1;
        }
        return locals == self.locals.count() and state.bindings.count() == limit - first - locals;
    }

    /// Called after typed return consumption and before invalidation.
    /// An unreturned integer stays a value; it never needs a fake release.
    pub fn localExit(self: *const IntegerFacts, vb: *const Context, terminal: ScalarResult, number: ?Calculated, named: ?u32) bool {
        const decl = if (vb.current_sig) |*sig_ptr| sig_ptr else return false;
        const state = &vb.local_owners;
        if (terminal.domain != state.session or terminal.scope != decl.id or terminal.ty != decl.return_ty) return false;
        const returned: ?u32 = switch (terminal.source) {
            .decimal => null,
            .binding => |bound| bound.at,
        };
        return self.partition(state, decl, .{ .returned = returned, .number = number, .named = named }, LiveSlots{ .vb = vb });
    }

    const Expected = enum { fresh, active, returned, computed, condition, returned_condition, fallible };

    fn accepts(slot: regs.LabelStateChange, expected: Expected) bool {
        if (slot.locks != 0 or slot.origins != null or slot.interior_parent != null or
            slot.interior_root != null or slot.interior_first_child != null) return false;
        return switch (expected) {
            .fresh => slot.state == 0 and slot.flags == 0,
            .active => slot.state == maskOf(.active) and slot.flags == regs.regFlagEphemeralScalar,
            .fallible => slot.state == maskOf(.fallible) and slot.flags == regs.regFlagEphemeralScalar,
            .returned => slot.state == maskOf(.consumed) and slot.flags == regs.regFlagEphemeralScalar,
            .computed => slot.state == maskOf(.untracked) and slot.flags == 0,
            .condition, .returned_condition => slot.state == maskOf(if (expected == .condition) .active else .consumed) and
                slot.flags == (regs.regFlagEphemeralScalar | regs.regFlagBranchCondition),
        };
    }

    fn typed(vb: *const Context, at: u32, expected: Expected) bool {
        if (at >= vb.state.len or vb.interior_next_sibling[at] != null or
            vb.interior_offset_known[at] or vb.alloc_size_known[at]) return false;
        return accepts(@import("clear_borrow_ctx.zig").liveBinding(vb, at), expected);
    }

    fn source(self: *const IntegerFacts, vb: *const Context, at: u32) ?IntegerBinding {
        if (!typed(vb, at, .active)) return null;
        return self.lookup(&vb.local_owners, &vb.current_sig.?, at);
    }

    fn result(self: *const IntegerFacts, vb: *const Context, at: u32, ty: sig.PrimType, expected: Expected) ?IntegerBinding {
        const decl = &vb.current_sig.?;
        if (at < decl.params.len or self.locals.contains(at) or !typed(vb, at, expected)) return null;
        const value = IntegerBinding.named(&vb.local_owners, decl, at, ty) orelse return null;
        return if (value.current(&vb.local_owners, decl.id)) value else null;
    }
};

/// Copies, reads and exact calculations each introduce one fresh integer.
/// A write consumes no register. None can discharge a resource obligation.
pub const ScalarAccess = struct {
    scalar: IntegerBinding,
    op: union(enum) { copy: IntegerBinding, read: IntegerField, write: IntegerField, calculation: Calculation },

    fn initialized(self: ScalarAccess, previous: ?IntegerField) bool {
        return self.op != .read or (previous != null and self.op.read.same(previous.?));
    }

    /// Only called after both typed captures, the exact delta check and
    /// registration of any fresh destination. Everything except this
    /// copy consumes the prior field, including another store.
    pub fn nextField(self: ScalarAccess, item: *const isa.Instruction, state: *const ledger.Ledger, previous: ?IntegerField) ?IntegerField {
        switch (self.op) {
            .write => |field| return field,
            .read, .calculation => return null,
            .copy => |source| {
                const field = previous orelse return null;
                if (!fieldTransparent(item) or item.operands[0].reg != self.scalar.at or item.operands[1].reg != source.at or
                    field.scope != self.scalar.scope or !field.current(state)) return null;
                return field;
            },
        }
    }

    pub fn capture(
        vb: *const @import("verify_body_ctx.zig").VerifyBodyCtx,
        facts: *const IntegerFacts,
        item: *const isa.Instruction,
        stored: ?u32,
        phase: AccessPhase,
        frozen: ?Calculation,
    ) ?ScalarAccess {
        const ops = item.operands;
        if (item.kind == .op) {
            const calc = frozen orelse (Calculation.capture(item) orelse return null);
            if (!calc.matches(item)) return null;
            const dest = facts.result(vb, ops[0].reg, .i64, if (phase == .before) .fresh else .computed) orelse return null;
            return .{ .scalar = dest, .op = .{ .calculation = calc } };
        }
        if (item.kind == .assign) {
            if (ops[0] != .reg or ops[1] != .reg or ops[0].reg == ops[1].reg) return null;
            const source = facts.source(vb, ops[1].reg) orelse return null;
            const dest = facts.result(vb, ops[0].reg, source.ty, if (phase == .before) .fresh else .active) orelse return null;
            return .{ .scalar = dest, .op = .{ .copy = source } };
        }
        const shape = FieldShape.decode(item) orelse return null;
        const ty = shape.ty;
        const read = item.kind == .load;
        const root = shape.root;
        if (root >= vb.state.len or !vb.alloc_size_known[root]) return null;
        const extent = vb.alloc_size[root];
        if (!shape.fits(extent)) return null;
        const decl = if (vb.current_sig) |*d| d else return null;
        const live = @import("clear_borrow_ctx.zig").liveBinding;
        const state = &vb.local_owners;
        const owner = localOwner(state, decl, live(vb, root)) orelse return null;
        if (vb.state[root] != maskOf(.active) or vb.interior_offset_known[root] or vb.interior_next_sibling[root] != null) return null;
        const field = IntegerField{
            .scope = decl.id,
            .owner = owner,
            .token = state.localHeap(root) orelse return null,
            .extent = extent,
            .offset = shape.offset,
            .ty = ty,
        };
        if (!field.current(state)) return null;
        if (read) {
            const dest = facts.result(vb, place(ops[0]) catch return null, ty, if (phase == .before) .fresh else .active) orelse return null;
            return .{ .scalar = dest, .op = .{ .read = field } };
        }
        const value = facts.source(vb, stored orelse return null) orelse return null;
        if (value.ty != ty) return null;
        return .{ .scalar = value, .op = .{ .write = field } };
    }

    fn confirm(self: ScalarAccess, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        const checked = evidence.scalar_access orelse return error.MissingProof;
        if (!self.initialized(evidence.previous_field)) return error.MissingProof;
        if (!std.meta.eql(self, checked) or !self.scalar.current(state, evidence.scope)) return error.StaleBinding;
        const at = self.scalar.at;
        const final = maskOf(if (self.op == .calculation) .untracked else .active);
        if (at >= after.len or after[at] != final) return error.MissingEvidence;
        switch (self.op) {
            .calculation => |calc| {
                const exact = evidence.frozen orelse (Calculation.exact(calc.op, calc.left, calc.right) orelse return error.MissingProof);
                if (self.scalar.ty != .i64 or !std.meta.eql(calc, exact)) return error.MissingProof;
            },
            .copy => |src| {
                if (!src.current(state, evidence.scope) or src.at == at or src.ty != self.scalar.ty) return error.StaleBinding;
                if (src.at >= after.len or after[src.at] != maskOf(.active)) return error.MissingEvidence;
            },
            .read, .write => |field| {
                if (field.scope != evidence.scope or field.ty != self.scalar.ty or !field.current(state)) return error.StaleBinding;
                try evidence.checkRoot(after, field.owner.place, 0, null);
            },
        }
        if (self.op == .write) {
            if (changes.len != 0) return error.UnexpectedChange;
        } else if (changes.len != 1 or changes[0].reg != at or changes[0].before != 0 or
            changes[0].after != final) return error.UnexpectedChange;
    }
};

/// The typed arm maintains these slices in place. Check them both before
/// and after the instruction: a second reader changes only a count, so a
/// mask delta alone does not suffice. A scope is a resolved declaration
/// in this verification session, not a line or an allocation identifier.
pub const LocalEvidence = struct {
    frozen: ?Calculation = null,
    strict_owner: ?struct {
        item: *const isa.Instruction,
        before: []const u16,
        default_immutable: bool,
        direct_dispositions: bool = false,
        sink: ?struct { gate: *ExitCoverage, raw: *const isa.Instruction } = null,
    } = null,
    visit: ?ReadVisit = null,
    plain: ?*PlainCall = null,
    one_way: ?Handoff = null,
    previous_field: ?IntegerField = null,
    scalar_access: ?ScalarAccess = null,
    previous_store: ?CheckedStore = null,
    loop_decl: ?*const sig.FunctionSig = null,
    alternatives: ?*ledger.Alternatives = null,
    scalar_result: ?ScalarResult = null,
    result: ?ResultSite = null,
    argument: ?ArgumentSite = null,
    scope: ?u32 = null,
    origins: []const ?u32 = &.{},
    locks: []const u16 = &.{},

    // A loop-control assignment may preserve the projection only for
    // actual by-value integer parameters, never an arbitrary unbound slot.
    fn controlType(self: LocalEvidence, state: *const ledger.Ledger, masks: []const u16, flags: []const u8, at: u32) ?sig.PrimType {
        const decl = self.loop_decl orelse return null;
        const formal = IntegerBinding.formal(state, decl, at) orelse return null;
        if (self.scope != formal.scope) return null;
        if (at >= masks.len or at >= flags.len or at >= self.origins.len or at >= self.locks.len) return null;
        if (state.current(at) != null or masks[at] != maskOf(.active) or self.origins[at] != null or self.locks[at] != 0) return null;
        if (flags[at] & ~regs.regFlagBranchCondition != regs.regFlagEphemeralScalar) return null;
        return formal.ty;
    }

    fn scalarControl(self: LocalEvidence, state: *const ledger.Ledger, item: *const isa.Instruction, masks: []const u16, flags: []const u8) bool {
        if (item.operands[0] != .reg) return false;
        const dst = self.controlType(state, masks, flags, item.operands[0].reg) orelse return false;
        return switch (item.operands[1]) {
            .reg => |src| self.controlType(state, masks, flags, src) == dst,
            .imm_i64, .imm_u64, .imm_int => true,
            else => false,
        };
    }

    pub fn checkRoot(self: LocalEvidence, masks: []const u16, at: u32, count: u32, mode: ?ledger.Access) !void {
        if (at >= masks.len or at >= self.origins.len or at >= self.locks.len) return error.MissingPlace;
        if (self.origins[at] != null or self.locks[at] != count) return error.MissingEvidence;
        try checkRootMask(masks[at], count, mode);
    }

    fn checkRootMask(actual: u16, count: u32, mode: ?ledger.Access) !void {
        const mask = actual & ~maskOf(.immutable);
        if (count == 0) {
            if (mask != maskOf(.active)) return error.MissingEvidence;
        } else if (mask == maskOf(.locked_mut)) {
            // A checked write through a sole view may upgrade a shared
            // lock. This does not grant any additional disposal rights.
            if (count != 1 or mode == .shared) return error.MissingEvidence;
        } else if (mask != maskOf(.locked_read) or mode == .exclusive) return error.MissingEvidence;
    }

    fn viewMask(live: bool) u16 {
        return if (live) maskOf(.active) | maskOf(.borrow_view) else 0;
    }

    fn checkView(self: LocalEvidence, masks: []const u16, at: u32, parent: ?u32) !void {
        if (at >= masks.len or at >= self.origins.len or at >= self.locks.len) return error.MissingPlace;
        if (self.origins[at] != parent or self.locks[at] != 0) return error.MissingEvidence;
        if (masks[at] != viewMask(parent != null)) return error.MissingEvidence;
    }

    // A typed view alone does not identify its parent or its scope.
    // Use the same live relation at the end site and on forward edges.
    pub fn viewParent(self: LocalEvidence, state: *const ledger.Ledger, masks: []const u16, ref: ledger.Ref) !ledger.Ref {
        const root = try state.directParent(ref, self.scope);
        try self.checkView(masks, ref.place, root.place);
        return root;
    }

    const DirectLoan = struct { root: ledger.Ref, view: u32, prior: u32 };

    fn ended(self: LocalEvidence, state: *const ledger.Ledger, after: []const u16, ref: ledger.Ref) !DirectLoan {
        const root = try state.directParent(ref, self.scope);
        const prior = try state.directCount(root);
        try self.checkView(after, ref.place, null);
        try self.checkRoot(after, root.place, prior - 1, null);
        return .{ .root = root, .view = ref.place, .prior = prior };
    }
};

/// A plan selects a contract *before* the typed arm runs. The typed arm
/// still checks its own access, type and shape preconditions, but cannot
/// turn a failed ownership transition into a successful annotation.
pub const LocalPlan = union(enum) {
    no_resource,
    action: ledger.Action,
    conditional_release: struct { scope: u32, before: u16, drops: [2]ledger.Alternatives.Drop },
    inspect: ReadVisit,
    delivered: Handoff,
    returned_input: ReturnedInput,
    scalar_access: ScalarAccess,
    plain_call: *PlainCall,
    scalar_call: ScalarPair,
    scalar_result: ScalarResult,
    scalar_unwrap: ScalarPair,
    // Not projected here. Preserve the reason; this is not a no-op.
    needs: Rule,
    boundary: Rule,

    fn expectOwner(after: []const u16, at: u32) !void {
        if (at >= after.len or (after[at] != maskOf(.active) and after[at] != regs.allocDefaultMask(true)))
            return error.MissingDestination;
    }

    fn expectConsumed(after: []const u16, at: u32) !void {
        if (at >= after.len or after[at] != maskOf(.consumed)) return error.MissingConsumption;
    }

    /// A one-step read-only comparison, not a cleanup command or a
    /// second ledger. Checked typed deltas establish what should happen;
    /// the exact identity in the committed ledger must independently
    /// agree. No reference outlives this worker's current transition.
    const Post = union(enum) {
        acquire: u32,
        move: struct { prior: ledger.Ledger.Single, to: u32 },
        release: ledger.Ledger.Single,
        open_view: struct { owner: ledger.Ref, token: ledger.ResourceId, at: u32, scope: u32, count: u32 },
        end_view: struct { owner: ledger.Ref, token: ledger.ResourceId, view: ledger.Ref, remaining: u32 },

        fn confirm(self: Post, action: ledger.Action, state: *const ledger.Ledger, updated: ?ledger.Ref) !ExitPlan.DirectDisposition.Confirmed {
            const D = ExitPlan.DirectDisposition;
            switch (self) {
                .acquire, .move => {
                    const next = updated orelse return error.MissingDestination;
                    const at = if (self == .acquire) self.acquire else self.move.to;
                    const held = ledger.Ledger.Single.captureAt(state, .heap, at) orelse return error.MissingProof;
                    if (!held.ref.same(next)) return error.MissingProof;
                    if (self == .move) {
                        const prior = self.move.prior;
                        if (action != .move or !action.move.from.same(prior.ref) or action.move.to != at or
                            prior.ref.domain != next.domain or prior.ref.generation == next.generation or
                            state.current(prior.ref.place) != null or !state.bindings.contains(prior.ref.place) or
                            held.root != prior.root) return error.MissingProof;
                        return .{ .move = .{
                            .prior = D.Owner.capture(prior.ref, prior.root),
                            .next = D.Owner.capture(held.ref, held.root),
                        } };
                    }
                    if (action != .acquire or action.acquire.at != at or action.acquire.origin != .heap) return error.MissingProof;
                    return .{ .acquire = D.Owner.capture(held.ref, held.root) };
                },
                .release => |owner| {
                    if (action != .release or !owner.ref.same(action.release) or updated != null or
                        !owner.releasedHere(state)) return error.MissingLocalDischarge;
                    return .{ .release = D.Owner.capture(owner.ref, owner.root) };
                },
                .open_view => |loan| {
                    const view = updated orelse return error.MissingDestination;
                    if (action != .lend or !action.lend.from.same(loan.owner) or action.lend.to != loan.at or
                        action.lend.scope != loan.scope or view.place != loan.at or
                        !(try state.directParent(view, loan.scope)).same(loan.owner) or
                        state.localHeap(loan.owner.place) != loan.token or try state.directCount(loan.owner) != loan.count)
                        return error.MissingProof;
                    return .{ .open_view = try D.Loan.capture(loan.owner, loan.token, view) };
                },
                .end_view => |loan| {
                    // The view alone is spent. The exact owner must still
                    // be local, even if a sibling keeps its mask locked.
                    if (action != .end or !loan.view.same(action.end) or updated != null or loan.view.domain != state.session or
                        !state.bindings.contains(loan.view.place) or state.current(loan.view.place) != null or
                        state.localHeap(loan.owner.place) != loan.token or
                        try state.directCount(loan.owner) != loan.remaining) return error.MissingLocalDischarge;
                    return .{ .end_view = try D.Loan.capture(loan.owner, loan.token, loan.view) };
                },
            }
        }
    };

    /// Bind the localized instruction, the real pre/post masks and the
    /// exact delta before mutating the ledger. Compatibility, induction
    /// and linked-call paths keep their existing disposition checks.
    fn checkOwner(action: ledger.Action, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !?Post {
        if (evidence.strict_owner) |typed| {
            if (typed.before.len != after.len or state.incomplete or state.trial != null) return error.MissingEvidence;
        }
        switch (action) {
            .acquire => |op| {
                try expectOwner(after, op.at);
                const typed = evidence.strict_owner orelse return null;
                const mask = regs.allocDefaultMask(typed.default_immutable);
                if (typed.item.kind != .alloc or try place(typed.item.operands[0]) != op.at or op.origin != .heap or
                    state.bindings.contains(op.at) or typed.before[op.at] != 0 or after[op.at] != mask or
                    !onlyChange(changes, op.at, 0, mask)) return error.UnexpectedChange;
                if (typed.direct_dispositions) return .{ .acquire = op.at };
            },
            .release => |ref| {
                try expectConsumed(after, ref.place);
                const typed = evidence.strict_owner orelse return null;
                const prior = typed.before[ref.place];
                // A receiver formal is plain active. A local owner may
                // also be an immutable binding, unlike hard const data.
                if (typed.item.kind != .release or try place(typed.item.operands[0]) != ref.place or
                    (prior != maskOf(.active) and (prior != regs.allocDefaultMask(true) or state.localHeap(ref.place) == null)) or
                    !onlyChange(changes, ref.place, prior, maskOf(.consumed))) return error.UnexpectedChange;
                if (typed.direct_dispositions) {
                    const owner = ledger.Ledger.Single.captureAt(state, .heap, ref.place) orelse return error.MissingProof;
                    if (!owner.ref.same(ref)) return error.StaleBinding;
                    return .{ .release = owner };
                }
            },
            .move => |op| {
                try expectConsumed(after, op.from.place);
                try expectOwner(after, op.to);
                const typed = evidence.strict_owner orelse return null;
                const item = typed.item;
                if (typed.default_immutable or !fieldTransparent(item) or item.operands[1].reg != op.from.place or item.operands[0].reg != op.to or
                    state.bindings.contains(op.to) or typed.before[op.from.place] != maskOf(.active) or
                    typed.before[op.to] != 0 or after[op.to] != maskOf(.active) or
                    !retiredInto(op.from.place, op.to, maskOf(.active), changes)) return error.UnexpectedChange;
                try evidence.checkRoot(after, op.to, 0, null);
                const prior = ledger.Ledger.Single.captureAt(state, .heap, op.from.place) orelse return error.MissingProof;
                if (!prior.ref.same(op.from)) return error.StaleBinding;
                return .{ .move = .{ .prior = prior, .to = op.to } };
            },
            .lend, .end, .handoff => return error.WrongSite,
        }
        return null;
    }

    fn checkLoan(action: ledger.Action, evidence: LocalEvidence, state: *const ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !?Post {
        const link: LocalEvidence.DirectLoan = switch (action) {
            .lend => |op| blk: {
                if (op.scope == null or op.scope != evidence.scope) return error.MissingScope;
                const prior = try state.directCount(op.from);
                if (prior >= std.math.maxInt(u16)) return error.LoanLimit;
                try evidence.checkRoot(after, op.from.place, prior + 1, op.access);
                try evidence.checkView(after, op.to, op.from.place);
                break :blk .{ .root = op.from, .view = op.to, .prior = prior };
            },
            .end => |ref| try evidence.ended(state, after, ref),
            else => return error.WrongSite,
        };
        const typed = evidence.strict_owner orelse return null;
        if (typed.before.len != after.len or state.incomplete or state.trial != null) return error.MissingEvidence;
        const opening = action == .lend;
        if (typed.item.kind != (if (opening) isa.InstKind.borrow else isa.InstKind.release) or
            !std.meta.eql(action, try localAction(state, typed.item, evidence) orelse return error.MissingProof))
            return error.UnexpectedChange;

        // diffState records only mask edits, in slot order. The typed
        // lock count was checked above, even for a shared sibling where
        // only the view changes. Never turn an unlocked root into a drop.
        const root = link.root.place;
        const view = link.view;
        const before = typed.before;
        try LocalEvidence.checkRootMask(before[root], link.prior, null);
        const changes_lock = if (opening) link.prior == 0 else link.prior == 1;
        if (root == view or before[view] != LocalEvidence.viewMask(!opening) or
            changes_lock != (before[root] != after[root]) or
            (before[root] ^ after[root]) & maskOf(.immutable) != 0) return error.UnexpectedChange;
        var cursor: usize = 0;
        for ([_]u32{ @min(root, view), @max(root, view) }) |at| {
            if (before[at] == after[at]) continue;
            if (cursor >= changes.len or !onlyChange(changes[cursor..][0..1], at, before[at], after[at])) return error.UnexpectedChange;
            cursor += 1;
        }
        if (cursor != changes.len) return error.UnexpectedChange;
        if (!typed.direct_dispositions) return null;
        const token = state.localHeap(root) orelse return error.MissingProof;
        if (opening) return .{ .open_view = .{
            .owner = link.root,
            .token = token,
            .at = view,
            .scope = action.lend.scope orelse return error.MissingScope,
            .count = link.prior + 1,
        } };
        return .{ .end_view = .{
            .owner = link.root,
            .token = token,
            .view = action.end,
            .remaining = link.prior - 1,
        } };
    }

    fn checkArgument(evidence: LocalEvidence, from: ledger.Ref, target: ledger.Formal) !void {
        const argument = evidence.argument orelse return error.MissingProof;
        if (argument.scope != evidence.scope) return error.MissingScope;
        if (!argument.from.same(from)) return error.StaleBinding;
        if (!std.meta.eql(target, argument.target)) return error.MissingDestination;
    }

    /// Called after the typed argument consumption but before assigning
    /// the destination. Unknown results keep only the existing handoff.
    pub fn commitArgument(self: LocalPlan, evidence: LocalEvidence, state: *ledger.Ledger, after: []const u16, dest: ?regs.LabelStateChange) !?ReturnedInput {
        if (self != .action or self.action != .handoff) return error.MissingProof;
        const op = self.action.handoff;
        const recipient = op.recipient orelse return error.MissingProof;
        if (recipient != .callee) return error.MissingProof;
        const argument = evidence.argument orelse return error.MissingProof;
        if (dest) |d| {
            if (argument.returned_by != null and d.reg != op.from.place and d.state == 0 and
                d.flags == 0 and d.origins == null and d.locks == 0 and d.interior_parent == null and
                d.interior_root == null and d.interior_first_child == null and state.current(d.reg) == null)
            {
                try checkArgument(evidence, op.from, recipient.callee);
                try expectConsumed(after, op.from.place);
                const root = state.localHeap(op.from.place) orelse return error.MissingProof;
                return .{ .site = argument, .root = root, .to = d.reg };
            }
        }
        try self.commit(evidence, state, after, &.{});
        return null;
    }

    /// Commit a local transition only if the completed, typed register
    /// update agrees at both ends. On disagreement there is no annotation,
    /// ledger fallback, or continuation to another instruction.
    pub fn commit(self: LocalPlan, evidence: LocalEvidence, state: *ledger.Ledger, after: []const u16, changes: []const regs.RegStateChange) !void {
        switch (self) {
            .no_resource => if (changes.len != 0) return error.UnexpectedChange,
            .conditional_release => |p| {
                const paths = evidence.alternatives orelse return error.MissingProof;
                if (p.scope != evidence.scope) return error.MissingScope;
                if (changes.len != 1 or changes[0].reg != paths.at or changes[0].before != p.before or
                    changes[0].after != maskOf(.consumed)) return error.UnexpectedChange;
                try expectConsumed(after, paths.at);
                try paths.confirm(p.drops, state);
                if (evidence.strict_owner) |typed| if (typed.sink) |sink| {
                    if (sink.gate.plan.alternativeJoin() == null) return error.WrongTextDisposition;
                    const trace = sink.gate.plan.shared_trace orelse return error.MissingTextDisposition;
                    try trace.confirmPaths(sink.raw, p.drops, changes[0]);
                };
            },
            .inspect => |reading| try reading.confirm(evidence, state, after, changes),
            .delivered => |handoff| try handoff.confirm(evidence, state, after, changes),
            .returned_input => |input| try input.confirm(evidence.scope, state, after, changes),
            .scalar_access => |access| try access.confirm(evidence, state, after, changes),
            .plain_call => |live| try live.confirm(evidence, state, after, changes),
            .scalar_call => |pair| try pair.confirm(false, evidence.scope, state, after, changes),
            .scalar_result => |result| try result.confirm(evidence, state, after, changes),
            .scalar_unwrap => |pair| try pair.confirm(true, evidence.scope, state, after, changes),
            .action => |a| {
                var post: ?Post = null;
                switch (a) {
                    .acquire, .move, .release => post = try checkOwner(a, evidence, state, after, changes),
                    .lend, .end => post = try checkLoan(a, evidence, state, after, changes),
                    .handoff => |op| {
                        const to = op.recipient orelse return error.MissingProof;
                        switch (to) {
                            .caller => {
                                const result = evidence.result orelse return error.MissingProof;
                                if (result.scope != evidence.scope) return error.MissingScope;
                                if (!result.from.same(op.from)) return error.StaleBinding;
                            },
                            .container => |receiver| {
                                const pair = evidence.previous_store orelse return error.MissingProof;
                                if (!pair.into.same(receiver) or !pair.from.same(op.from)) return error.StaleBinding;
                                const dest = receiver.place;
                                if (dest >= after.len or after[dest] != (maskOf(.active) | maskOf(.owns_children)))
                                    return error.MissingDestination;
                            },
                            .callee => |target| try checkArgument(evidence, op.from, target),
                        }
                        try expectConsumed(after, op.from.place);
                    },
                }
                const updated = try state.apply(a);
                if (post) |expected| {
                    const role = try expected.confirm(a, state, updated);
                    const typed = evidence.strict_owner orelse return error.MissingEvidence;
                    if (typed.sink) |sink| {
                        const gate = sink.gate;
                        const direct = gate.plan.direct orelse return error.WrongTextDisposition;
                        if (gate.recorded >= direct.slots.len) return error.WrongTextDisposition;
                        try direct.slots[gate.recorded].record(sink.raw, role, changes);
                        gate.recorded += 1;
                    }
                }
            },
            .boundary => state.restartProjection(),
            .needs => {
                // An externally checked transition can end a local
                // binding without proving that somebody acquired it.
                for (changes) |change| {
                    if (change.after != 0 and change.after != maskOf(.consumed) and change.after != maskOf(.untracked)) continue;
                    const current = state.current(change.reg) orelse continue;
                    if (current.is_loan) {
                        // Even if the typed arm ended this view implicitly,
                        // only the local end is proved. Do not manufacture a
                        // new view or rights for an unverified recipient.
                        _ = try evidence.ended(state, after, current.ref);
                        _ = try state.apply(.{ .end = current.ref });
                        state.incomplete = true;
                    } else try state.awaitProof(current.ref);
                }
            },
        }
    }
};

pub fn planLocal(state: *const ledger.Ledger, item: *const isa.Instruction, before: []const u16, flags: []const u8, evidence: LocalEvidence) !LocalPlan {
    const why = rule(item.kind);
    if (evidence.plain) |live| {
        if (item.kind != .call or item.operands[0] != .reg or item.operands[0].reg != live.result.at or
            !live.result.current(state, evidence.scope) or evidence.visit != null or evidence.one_way != null or
            evidence.argument != null) return error.MissingProof;
        return .{ .plain_call = live };
    }
    if (evidence.visit) |read| {
        if (item.kind != (if (read.field == null) isa.InstKind.load else isa.InstKind.call) or
            !read.live(state, evidence.scope)) return error.MissingProof;
        return .{ .inspect = read };
    }
    switch (why) {
        .operation => {
            const access = evidence.scalar_access orelse return .{ .needs = why };
            if (access.op != .calculation or !access.op.calculation.matches(item) or
                item.operands[0].reg != access.scalar.at) return error.NeedsValueProof;
            return .{ .scalar_access = access };
        },
        .read, .write => {
            const access = evidence.scalar_access orelse return .{ .needs = why };
            if (!((access.op == .read and item.kind == .load) or
                (access.op == .write and item.kind == .store))) return error.NeedsAccessProof;
            if (!access.initialized(evidence.previous_field)) return .{ .needs = why };
            return .{ .scalar_access = access };
        },
        .no_resource, .acquire => {},
        .lend => {
            const source = if (item.operands[1] == .reg) item.operands[1] else item.operands[2];
            if (source != .reg or state.localHeap(source.reg) == null) return .{ .needs = why };
            const src = source.reg;
            if (src >= before.len or src >= flags.len) return error.MissingPlace;
            if (flags[src] & (regs.regFlagRawPointer | regs.regFlagEphemeralScalar) != 0) return .{ .needs = why };
            // No parent proof for a container, derived address, caller's
            // loan or reborrow. Their separate access rules still apply.
            const mask = before[src] & ~maskOf(.immutable);
            if (mask != maskOf(.active) and mask != maskOf(.locked_read) and mask != maskOf(.locked_mut))
                return .{ .needs = why };
            const owner = state.current(src) orelse return error.MissingBinding;
            const count = try state.directCount(owner.ref);
            if (count >= std.math.maxInt(u16)) return error.LoanLimit;
            try evidence.checkRoot(before, src, count, null);
            if (evidence.strict_owner != null) try evidence.checkView(before, try place(item.operands[0]), null);
        },
        .end_or_release => {
            const src = try place(item.operands[0]);
            if (evidence.alternatives) |paths| {
                if (src != paths.at) return .{ .needs = why };
                if (src >= flags.len or flags[src] != 0) return error.MissingProof;
                try evidence.checkRoot(before, src, 0, null);
                return .{ .conditional_release = .{
                    .scope = evidence.scope orelse return error.MissingScope,
                    .before = before[src],
                    .drops = try paths.plan(),
                } };
            }
            const value = state.current(src) orelse return .{ .needs = why };
            if (value.is_loan) {
                const parent = try evidence.viewParent(state, before, value.ref);
                try evidence.checkRoot(before, parent.place, try state.directCount(parent), null);
            } else {
                if (state.localHeap(src) == null) {
                    const inbound = evidence.one_way orelse return .{ .needs = why };
                    if (inbound.edge.target.declaration != evidence.scope or !value.ref.same(inbound.token.ref) or
                        !std.meta.eql(inbound.token, ledger.Ledger.Single.capture(state, .owned_parameter) orelse return error.MissingProof))
                        return error.MissingProof;
                }
                if (src >= flags.len) return error.MissingPlace;
                if (flags[src] & (regs.regFlagRawPointer | regs.regFlagEphemeralScalar) != 0) return .{ .needs = why };
            }
        },
        .copy_or_move => {
            // The typed assignment must also leave the state delta empty.
            if (state.trial != null and evidence.scalarControl(state, item, before, flags)) return .no_resource;
            if (evidence.scalar_access) |access| {
                if (access.op != .copy or item.operands[0] != .reg or item.operands[1] != .reg or
                    item.operands[0].reg != access.scalar.at or item.operands[1].reg != access.op.copy.at)
                    return error.NeedsValueProof;
                return .{ .scalar_access = access };
            }
            // Select only direct, known local heap owners. Do not infer
            // an owner from a register spelling, a mask or a missing token.
            const op = item.operands[1];
            if (op != .reg or state.localHeap(op.reg) == null) return .{ .needs = why };
            if (op.reg >= before.len or op.reg >= flags.len) return error.MissingPlace;
            if (flags[op.reg] & (regs.regFlagRawPointer | regs.regFlagEphemeralScalar) != 0) return .{ .needs = why };
            // The existing immutable assignment is a copy, not a move.
            if (regs.isImmutableConst(before, flags, op.reg)) return .{ .needs = why };
        },
        .into_container => {
            // No matching store means this transfer is still outside the
            // proved set. A matching pair MUST pass both generation checks
            // at commit; never retry it as an unresolved handoff.
            const pair = evidence.previous_store orelse return .{ .needs = why };
            if (!pair.matches(item)) return .{ .needs = why };
        },
        .normal_exit => {
            if (evidence.scalar_result) |result| {
                if (evidence.result != null or result.scope != evidence.scope or state.session != result.domain or
                    !result.matches(item.operands[0])) return error.MissingProof;
                return .{ .scalar_result = result };
            }
            if (evidence.result == null) return .{ .needs = why };
        },
        // The argument arm still commits the handoff before the
        // destination. Only the linked single sink can additionally
        // prove a complete typed call using that exact transfer.
        .call => if (evidence.argument == null) {
            const sender = evidence.one_way orelse return .{ .boundary = why };
            if (sender.edge.caller != evidence.scope or
                !std.meta.eql(sender.token, ledger.Ledger.Single.captureAt(state, sender.edge.sourceOrigin(), (sender.edge.point orelse return error.MissingProof).root) orelse return error.MissingProof))
                return error.MissingProof;
            return .{ .delivered = sender };
        },
        .indirect_call => return .{ .boundary = why },
        .unsupported_boundary => switch (item.kind) {
            .native, .assume_safe, .assume_borrow => return .{ .boundary = why },
            .raw_cast, .va_start, .va_arg, .va_end => return .{ .needs = why },
            else => return error.WrongSite,
        },
        .function, .foreign_declaration, .other_declaration, .join => return error.WrongSite,
        .jump, .branch, .success_or_early_exit => return .{ .needs = why },
        .frame, .take, .read_write, .handoff, .projection, .abnormal_exit => return .{ .needs = why },
    }
    const action = try localAction(state, item, evidence);
    if (action) |a| return .{ .action = a };
    if (why != .no_resource) return error.MissingProof;
    return .no_resource;
}

test "text dispatch: local declaration receipts follow transferred headers, not ordinals" {
    // Abstract declaration identities. No body is parsed or executed.
    const issuers = [_]u8{ 0, 0 };
    const ids = [_]u32{ 17, 17 };
    const tags: [2]isa.Instruction = @splat(isa.makeInstruction(.return_, 1, 1, null, ""));
    const decl = sig.FunctionSig{
        .id = 0,
        .name = "quote",
        .params = &.{},
        .kind = .exported,
        .return_cap = null,
        .return_ty = .i64,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .reg_ids = ids[0..1],
    };
    const worker = ExitPlan.Scope{ .issuer = &issuers[0], .input = &tags, .decl = &decl };
    var moved = decl;
    const current = ExitPlan.Scope{ .issuer = worker.issuer, .input = worker.input, .decl = &moved };
    var receipt: ExitPlan.LocalDeclaration = .{};
    try testing.expectError(error.MissingTextDeclaration, receipt.require(current));
    try receipt.record(worker, &tags[1], null);
    try testing.expectError(error.DuplicateTextDeclaration, receipt.record(worker, &tags[1], null));
    try receipt.require(current);
    moved.return_ty = .u64;
    try testing.expectError(error.WrongTextDeclaration, receipt.require(current));
    moved = decl;
    moved.reg_ids = ids[1..];
    try testing.expectError(error.WrongTextDeclaration, receipt.require(current));
    moved = decl;
    var other = current;
    other.issuer = &issuers[1];
    try testing.expectError(error.WrongTextDeclaration, receipt.require(other));
    other = current;
    other.input = tags[1..];
    try testing.expectError(error.WrongTextDeclaration, receipt.require(other));
    var partial: ExitPlan.LocalDeclaration = .{};
    try partial.record(worker, &tags[0], null);
    try testing.expectError(error.WrongTextDeclaration, partial.require(current));
}

test "text dispatch: a numeric operation needs an exact producer and a fresh typed delta" {
    const expect = testing.expect;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const owner = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
    const dest = IntegerBinding{ .domain = &session, .scope = 11, .at = 1, .symbol = 21, .ty = .i64 };
    const arithmetic = Calculation.exact(.add, 3, 8).?;
    try expect(arithmetic.value == 11 and Calculation.exact(.sub, 8, 3).?.value == 5 and
        Calculation.exact(.mul, 3, 8).?.value == 24);
    try expect(Calculation.exact(.sdiv, 8, 2) == null);
    const access = ScalarAccess{ .scalar = dest, .op = .{ .calculation = arithmetic } };
    const plan = LocalPlan{ .scalar_access = access };
    const after = [_]u16{ maskOf(.active), maskOf(.untracked) };
    const delta = [_]regs.RegStateChange{.{ .reg = 1, .before = 0, .after = maskOf(.untracked) }};
    var evidence = LocalEvidence{ .scope = 11, .scalar_access = access };
    try plan.commit(evidence, &state, &after, &delta);
    try expect(state.exit().owed.same(owner));
    try testing.expectError(error.UnexpectedChange, plan.commit(evidence, &state, &after, &.{}));
    evidence.scalar_access.?.op.calculation = Calculation.exact(.add, 4, 7).?;
    try testing.expectError(error.StaleBinding, plan.commit(evidence, &state, &after, &delta));
    evidence.scalar_access = null;
    try testing.expectError(error.MissingProof, plan.commit(evidence, &state, &after, &delta));
    const result = Calculated{ .dest = dest, .expression = arithmetic };
    var decl = sig.FunctionSig{ .id = 11, .name = "total", .params = &.{}, .kind = .normal, .return_cap = null, .return_ty = .i64, .entry_inst_idx = 0, .is_ffi_wrapper = false, .reg_ids = &.{ 20, 21 } };
    try expect(result.matches(&state, &decl, 1) and !result.matches(&state, &decl, 0));
    decl.return_ty = .u64;
    try expect(!result.matches(&state, &decl, 1));
    decl.return_ty = .i64;
    decl.id = 12;
    try expect(!result.matches(&state, &decl, 1));
}

test "text dispatch: scalar terminal evidence belongs to one declaration and exact value" {
    const expect = testing.expect;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var other: ledger.Session = .{};
    var second = other.start(testing.allocator);
    defer second.deinit();
    var decl = sig.FunctionSig{
        .id = 27,
        .name = "quantity",
        .params = &.{},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i16,
        .return_cap = null,
    };
    const number = isa.Operand{ .text = "14" };
    const proof = ScalarResult{
        .domain = &session,
        .scope = decl.id,
        .ty = decl.return_ty,
        .source = ScalarResult.literal(&decl, number).?,
    };
    try expect(proof.matches(number));
    try expect(!proof.matches(.{ .text = "15" }) and !proof.matches(.{ .reg = 1 }));
    try expect(ScalarResult.literal(&decl, .none) == null);
    decl.return_nominal = "Item";
    try expect(ScalarResult.literal(&decl, number) == null);
    decl.return_nominal = null;
    decl.return_cap = .borrow;
    try expect(ScalarResult.literal(&decl, number) == null);
    decl.return_cap = null;
    decl.return_ty = .ptr;
    try expect(ScalarResult.literal(&decl, number) == null);
    const plan = LocalPlan{ .scalar_result = proof };
    var evidence = LocalEvidence{ .scope = proof.scope, .scalar_result = proof };
    try plan.commit(evidence, &state, &.{}, &.{});
    try testing.expectError(error.StaleBinding, plan.commit(evidence, &second, &.{}, &.{}));
    evidence.scalar_result.?.ty = .u16;
    try testing.expectError(error.MissingProof, plan.commit(evidence, &state, &.{}, &.{}));
    evidence.scalar_result = proof;
    const held = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    try testing.expectError(error.MissingProof, plan.commit(evidence, &state, &.{}, &.{}));
    try expect(state.exit().owed.same(held));
}

test "text dispatch: integer copies need a named source and a fresh typed destination" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var facts: IntegerFacts = .{};
    defer facts.deinit(testing.allocator);
    const holder = (try state.apply(.{ .acquire = .{ .at = 2, .origin = .heap } })).?;
    const token = state.localHeap(2).?;
    const decl = sig.FunctionSig{
        .id = 35,
        .name = "measure",
        .params = &.{.{ .name = "amount", .ty = .i32, .cap = .by_value }},
        .param_ids = &.{16},
        .reg_ids = &.{ 16, 17, 18 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i32,
        .return_cap = null,
    };
    var slot = regs.LabelStateChange{ .reg = 1, .state = maskOf(.untracked), .flags = regs.regFlagEphemeralScalar, .locks = 0 };
    try testing.expect(!IntegerFacts.accepts(slot, .active));
    slot.state = maskOf(.active);
    try testing.expect(IntegerFacts.accepts(slot, .active) and !IntegerFacts.accepts(slot, .fresh));
    // Even that valid scalar shape is not a type or a definition.
    try testing.expect(facts.lookup(&state, &decl, slot.reg) == null);
    const src = facts.lookup(&state, &decl, 0).?;
    const dst = IntegerBinding.named(&state, &decl, 1, src.ty).?;
    const copy = LocalPlan{ .scalar_access = .{ .scalar = dst, .op = .{ .copy = src } } };
    const active = maskOf(.active);
    const after = [_]u16{ active, active, active };
    const change = [_]regs.RegStateChange{.{ .reg = 1, .before = 0, .after = active }};
    const evidence = LocalEvidence{ .scope = decl.id, .scalar_access = copy.scalar_access };
    var changed = evidence;
    changed.scalar_access.?.op.copy.ty = .u32;
    try testing.expectError(error.StaleBinding, copy.commit(changed, &state, &after, &change));
    try testing.expectError(error.UnexpectedChange, copy.commit(evidence, &state, &after, &.{}));
    try testing.expect(facts.lookup(&state, &decl, 1) == null);
    try copy.commit(evidence, &state, &after, &change);
    try facts.remember(testing.allocator, copy.scalar_access.scalar);
    try testing.expectEqual(dst, facts.lookup(&state, &decl, 1).?);
    try testing.expectError(error.Occupied, facts.remember(testing.allocator, dst));
    var other = decl;
    other.reg_ids = &.{ 16, 19, 18 };
    try testing.expect(facts.lookup(&state, &other, 1) == null);
    other = decl;
    other.id += 1;
    try testing.expect(facts.lookup(&state, &other, 1) == null);
    var next_session: ledger.Session = .{};
    var next = next_session.start(testing.allocator);
    defer next.deinit();
    try testing.expect(facts.lookup(&next, &decl, 1) == null);
    try testing.expectEqual(token, state.localHeap(2).?);
    try testing.expectEqual(1, state.outstanding());
    // Reuse for a real ledger binding permanently retires the scalar proof.
    const view = (try state.apply(.{ .lend = .{ .from = holder, .to = 1, .scope = decl.id, .access = .shared } })).?;
    try testing.expect(facts.lookup(&state, &decl, 1) == null);
    _ = try state.apply(.{ .end = view });
    try testing.expect(facts.lookup(&state, &decl, 1) == null);
    _ = try state.apply(.{ .release = holder });
    try state.checkExit();
}

test "text dispatch: named integer inputs need each frozen slot and the actual selected result" {
    const expect = testing.expect;
    const Rows = struct {
        consumed: u32,
        fn matches(self: @This(), at: u32, required: IntegerFacts.Expected) bool {
            return required == (if (self.consumed == at) IntegerFacts.Expected.returned else .active);
        }
    };
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const decl = sig.FunctionSig{
        .id = 30,
        .name = "pick_quantity",
        .params = &.{
            .{ .name = "packed", .ty = .u32, .cap = .by_value },
            .{ .name = "shipped", .ty = .u32, .cap = .by_value },
            .{ .name = "due", .ty = .u32, .cap = .by_value },
        },
        .param_ids = &.{ 26, 17, 23 },
        .reg_ids = &.{ 26, 17, 23 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
    };
    const first = IntegerBinding.formal(&state, &decl, 0).?;
    const middle = IntegerBinding.formal(&state, &decl, 1).?;
    const last = IntegerBinding.formal(&state, &decl, 2).?;
    const rows = Rows{ .consumed = middle.at };
    const terminal = IntegerFacts.Terminal{ .returned = middle.at, .named = middle.symbol };
    // Only borrowed test data in this table; no owned allocation.
    var facts = IntegerFacts{ .initial = first, .remaining = &.{ middle, last } };
    try expect(facts.partition(&state, &decl, terminal, rows));
    try expect(!facts.partition(&state, &decl, terminal, Rows{ .consumed = first.at }));
    try expect(!facts.partition(&state, &decl, .{ .returned = middle.at, .named = last.symbol }, rows));
    for ([_][]const IntegerBinding{ &.{middle}, &.{ middle, middle }, &.{ last, middle } }) |other| {
        facts.remaining = other;
        try expect(!facts.partition(&state, &decl, terminal, rows));
    }
    // The unreturned input is part of the same proof as the chosen one.
    var other_session: ledger.Session = .{};
    var frozen = [_]IntegerBinding{ middle, last };
    facts.remaining = &frozen;
    frozen[1].domain = &other_session;
    try expect(!facts.partition(&state, &decl, terminal, rows));
    frozen[1] = last;
    frozen[1].scope += 1;
    try expect(!facts.partition(&state, &decl, terminal, rows));
    frozen[1] = last;
    frozen[1].ty = .i32;
    try expect(!facts.partition(&state, &decl, terminal, rows));
    frozen[1] = last;
    frozen[1].symbol = first.symbol;
    try expect(!facts.partition(&state, &decl, terminal, rows));
}

test "text dispatch: direct input receipt joins the original formal to the actual terminal edit" {
    const Local = ExitPlan.LocalDeclaration;
    const capture = Local.DirectInput.capture;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const decl = sig.FunctionSig{
        .id = 7,
        .name = "fee",
        .params = &.{
            .{ .name = "total", .ty = .i32, .cap = .by_value },
            .{ .name = "tax", .ty = .i32, .cap = .by_value },
        },
        .param_ids = &.{ 42, 12 },
        .reg_ids = &.{ 42, 12 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i32,
        .return_cap = null,
    };
    const first = IntegerBinding.formal(&state, &decl, 0).?;
    const second = IntegerBinding.formal(&state, &decl, 1).?;
    var facts = IntegerFacts{ .initial = first, .remaining = &.{second} };
    const result = ScalarResult{ .domain = &session, .scope = decl.id, .ty = .i32, .source = .{ .binding = .{ .at = 1, .name = "tax" } } };
    const original = capture(&decl, &state, &facts, second.symbol, result, null) orelse return error.TestUnexpectedResult;
    try testing.expect(original.formal == 1 and original.slot == 1 and original.symbol == 12 and original.ty == .i32);
    try testing.expect(capture(&decl, &state, &facts, first.symbol, result, null) == null);
    facts.remaining = &.{first};
    try testing.expect(capture(&decl, &state, &facts, second.symbol, result, null) == null);

    const sites = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.return_, 2, 1, null, ""),
    };
    const issuer: u8 = 0;
    const scope = ExitPlan.Scope{ .issuer = &issuer, .decl = &decl, .input = &sites };
    const moved = decl;
    const transferred = ExitPlan.Scope{ .issuer = &issuer, .decl = &moved, .input = &sites };
    var plan = ExitPlan{ .scope = scope, .named_result = second.symbol };
    var receipt: Local = .{};
    try receipt.record(scope, &sites[1], original);
    var delta = [_]regs.RegStateChange{.{ .reg = 1, .before = maskOf(.active), .after = maskOf(.consumed) }};
    var body = [_]regs.AnnotatedInstruction{
        .{ .base = sites[0], .delta = regs.emptyRegStateDelta(), .gas_step_cost = 0 },
        .{ .base = sites[1], .delta = regs.emptyRegStateDelta(), .gas_step_cost = 1 },
    };
    try testing.expectError(error.WrongTextValueDelta, receipt.requireMerged(transferred, &plan, &body));
    body[1].delta.changes = &delta;
    try receipt.requireMerged(transferred, &plan, &body);
    delta[0].reg = 0;
    try testing.expectError(error.WrongTextValueDelta, receipt.requireMerged(transferred, &plan, &body));
    delta[0].reg = 1;
    const Mismatch = enum { formal, slot, symbol, ty };
    for (std.enums.values(Mismatch)) |part| {
        var other = receipt;
        const value = &other.end.?.original.?;
        switch (part) {
            .formal => value.formal = 0,
            .slot => value.slot = 0,
            .symbol => value.symbol = first.symbol,
            .ty => value.ty = .u32,
        }
        try testing.expectError(error.WrongTextValueDelta, other.requireMerged(transferred, &plan, &body));
    }
    plan.named_result = null;
    try testing.expectError(error.WrongTextDeclaration, receipt.requireMerged(transferred, &plan, &body));
    plan.named_result = second.symbol;
    receipt.end.?.original = null;
    try testing.expectError(error.MissingTextSource, receipt.requireMerged(transferred, &plan, &body));
}

test "text dispatch: local input receipt binds the confirmed copy to both merged edits" {
    const Local = ExitPlan.LocalDeclaration;
    const capture = Local.DirectInput.capture;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const decl = sig.FunctionSig{
        .id = 3,
        .name = "quote",
        .params = &.{
            .{ .name = "cost", .ty = .u32, .cap = .by_value },
            .{ .name = "fee", .ty = .u32, .cap = .by_value },
        },
        .reg_ids = &.{ 31, 18, 26 },
        .param_ids = &.{ 31, 18 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
    };
    const first = IntegerBinding.formal(&state, &decl, 0).?;
    const second = IntegerBinding.formal(&state, &decl, 1).?;
    const dest = IntegerBinding.named(&state, &decl, 2, .u32).?;
    var facts = IntegerFacts{ .initial = first, .remaining = &.{second} };
    defer facts.locals.deinit(testing.allocator);
    try facts.remember(testing.allocator, dest);
    const result = ScalarResult{ .domain = &session, .scope = decl.id, .ty = .u32, .source = .{ .binding = .{ .at = dest.at, .name = "total" } } };
    const confirmed = Local.DirectInput.Copy{ .from = second, .to = dest };
    const origin = capture(&decl, &state, &facts, dest.symbol, result, confirmed) orelse return error.TestUnexpectedResult;
    try testing.expect(origin.formal == 1 and origin.slot == 2 and origin.symbol == 18);
    try testing.expect(capture(&decl, &state, &facts, dest.symbol, result, null) == null);
    var stale = confirmed;
    var other_session: ledger.Session = .{};
    stale.from.domain = &other_session;
    try testing.expect(capture(&decl, &state, &facts, dest.symbol, result, stale) == null);
    stale = confirmed;
    stale.to.ty = .i32;
    try testing.expect(capture(&decl, &state, &facts, dest.symbol, result, stale) == null);
    facts.remaining = &.{first};
    try testing.expect(capture(&decl, &state, &facts, dest.symbol, result, confirmed) == null);

    // Same fresh edit and terminal for either equally typed input. The
    // localized source must match the worker even after a header move.
    var sites = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.assign, 2, 1, null, ""),
        isa.makeInstruction(.return_, 3, 1, null, ""),
    };
    sites[1].operands[0] = .{ .reg = dest.symbol };
    sites[1].operands[1] = .{ .reg = second.symbol };
    sites[2].operands[0] = .{ .reg = dest.symbol };
    var edits = [_]regs.RegStateChange{
        .{ .reg = 2, .before = 0, .after = maskOf(.active) },
        .{ .reg = 2, .before = maskOf(.active), .after = maskOf(.consumed) },
    };
    var body: [3]regs.AnnotatedInstruction = undefined;
    for (&body, &sites, 0..) |*item, raw, i| {
        item.* = .{ .base = raw, .delta = regs.emptyRegStateDelta(), .gas_step_cost = @intFromBool(i != 0) };
        if (i == 0) continue;
        item.base.operands[0] = .{ .reg = 2 };
        item.delta.changes = edits[i - 1 ..][0..1];
    }
    body[1].base.operands[1] = .{ .reg = 1 };
    const issuer: u8 = 0;
    const moved = decl;
    const scope = ExitPlan.Scope{ .issuer = &issuer, .input = &sites, .decl = &decl };
    const transferred = ExitPlan.Scope{ .issuer = &issuer, .input = &sites, .decl = &moved };
    var plan = ExitPlan{ .scope = scope, .named_result = dest.symbol };
    var receipt: Local = .{};
    try receipt.record(scope, &sites[2], origin);
    try receipt.requireMerged(transferred, &plan, &body);
    const Mismatch = enum { formal, actual, destination, creation, terminal, omitted };
    for (std.enums.values(Mismatch)) |part| {
        var saved = receipt;
        var copy = body;
        switch (part) {
            .formal => {
                saved.end.?.original.?.formal = 0;
                saved.end.?.original.?.symbol = first.symbol;
            },
            .actual => copy[1].base.operands[1] = .{ .reg = 0 },
            .destination => copy[1].base.operands[0] = .{ .reg = 1 },
            .creation => copy[1].delta = regs.emptyRegStateDelta(),
            .terminal => copy[2].delta = regs.emptyRegStateDelta(),
            .omitted => saved.end.?.original = null,
        }
        try testing.expectError(if (part == .omitted) error.MissingTextSource else error.WrongTextValueDelta, saved.requireMerged(transferred, &plan, &copy));
    }
    plan.named_result = first.symbol;
    try testing.expect(plan.inputProjection() == null);
}

test "text dispatch: ordinary value relation needs an exact local leaf and distinct ordered facts" {
    const Edge = ExitPlan.CallProof.PlainValue;
    const expect = testing.expect;
    const params = [_]sig.ParamSpec{
        .{ .name = "amount", .ty = .i32, .cap = .by_value },
        .{ .name = "tax", .ty = .i32, .cap = .by_value },
    };
    var decls = [_]sig.FunctionSig{
        .{ .id = 0, .name = "invoice", .kind = .exported, .params = &params, .param_ids = &.{ 8, 4 }, .reg_ids = &.{ 8, 4, 13 }, .return_ty = .i32, .return_cap = null, .entry_inst_idx = 0, .is_ffi_wrapper = false },
        .{ .id = 1, .name = "price", .kind = .normal, .params = &params, .param_ids = &.{ 21, 32 }, .reg_ids = &.{ 21, 32 }, .return_ty = .i32, .return_cap = null, .entry_inst_idx = 3, .is_ffi_wrapper = false },
    };
    // Abstract positions and deltas only. No program, parser, worker,
    // observed frame, graph preparation or signature issuance.
    var sites: [5]isa.Instruction = undefined;
    var body: [5]regs.AnnotatedInstruction = undefined;
    for (&sites, &body, [_]isa.InstKind{ .export_decl, .call, .return_, .func_decl, .return_ }) |*raw, *item, kind| {
        raw.* = isa.makeInstruction(kind, 1, 1, null, "");
        item.* = .{ .base = raw.*, .delta = regs.emptyRegStateDelta(), .gas_step_cost = 0 };
    }
    sites[1].operands[0] = .{ .reg = 13 };
    sites[2].operands[0] = .{ .reg = 13 };
    sites[4].operands[0] = .{ .reg = 32 };
    var edits = [_]regs.RegStateChange{
        .{ .reg = 2, .before = 0, .after = maskOf(.active) },
        .{ .reg = 2, .before = maskOf(.active), .after = maskOf(.consumed) },
        .{ .reg = 1, .before = maskOf(.active), .after = maskOf(.consumed) },
    };
    for ([_]usize{ 1, 2, 4 }, 0..) |at, i| {
        body[at].base.operands[0] = .{ .reg = edits[i].reg };
        body[at].delta.changes = edits[i..][0..1];
        body[at].gas_step_cost = 1;
    }
    var merged: regs.VerifyOk = undefined;
    merged.function_sigs = &decls;
    merged.annotated = &body;
    var owner: regs.CollectResult = undefined;
    var starts = [_]usize{ 0, 3 };
    owner.function_starts.items = &starts;
    var leaf: ExitPlan.LocalDeclaration = .{};
    var plans = [_]ExitPlan{
        .{ .scope = .{ .issuer = &owner, .input = sites[0..3], .decl = &decls[0] }, .plain = .{ .target = 1 }, .named_result = 13 },
        .{ .scope = .{ .issuer = &owner, .input = sites[3..], .decl = &decls[1] }, .named_result = 32, .local_declaration = &leaf },
    };
    owner.exit_plans = &plans;
    const resolved = Edge.Resolved{ .issuer = &owner, .call = &sites[1], .target = 1, .slots = &.{ 1, 0 } };
    const arguments = [_]Edge.Argument{
        .{ .position = 1, .formal_symbol = 32, .source = .{ .formal = 0, .slot = 0, .symbol = 8, .ty = .i32 } },
        .{ .position = 0, .formal_symbol = 21, .source = .{ .formal = 1, .slot = 1, .symbol = 4, .ty = .i32 } },
    };
    const edge = Edge{
        .issuer = &owner,
        .signature = decls[0],
        .input = sites[0..3],
        .terminal = &sites[2],
        .leaf = &leaf,
        .site = &sites[1],
        .arguments = &arguments,
        .result_symbol = 13,
        .result_type = .i32,
        .created = edits[0],
        .use = .{ .returned = edits[1] },
    };
    try expect(edge.origin(resolved, &sites, &merged) == null);
    try leaf.record(plans[1].scope, &sites[4], .{ .formal = 1, .slot = 1, .symbol = 32, .ty = .i32 });
    const original = edge.origin(resolved, &sites, &merged) orelse return error.TestUnexpectedResult;
    try expect(original.formal == 0 and original.slot == 0 and original.symbol == 8 and original.ty == .i32);

    // Bind that same relation to the real dependency resolver. A
    // predeclared slot is not a worker result. An unrelated leaf or
    // a second redemption must not stand in for this invocation.
    const graph = try ExitPlan.CallProof.Plan.prepare(testing.allocator, &plans, 1);
    defer graph.deinit(testing.allocator);
    @memcpy(graph.positions, resolved.slots);
    @memcpy(graph.arguments, &arguments);
    const sender = plans[0].plain.?.at(0).?.proof;
    const target = sender.node.recipient.?;
    try expect(graph.first == target and target.node.local == &leaf);
    try expect(!graph.resolve(&owner, &sites, &merged));
    try expect(target.final == .local_leaf and sender.final == .pending);
    try expect(!graph.ready(sender)); // no finished endpoint
    sender.finished = .{ .value = edge };
    try expect(graph.ready(sender));
    var other_target = target.*;
    sender.node.recipient = &other_target;
    try expect(!graph.ready(sender)); // same values, not this graph
    sender.node.recipient = target;
    target.final = .pending;
    try expect(!graph.ready(sender));
    try expect(!graph.resolve(&owner, &sites, &merged)); // different argument storage
    target.final = .pending;
    sender.finished.?.value.arguments = graph.arguments;
    try expect(graph.resolve(&owner, &sites, &merged));
    try expect(sender.final == .value and std.meta.eql(sender.final.value, original));
    try expect(!graph.ready(sender)); // cannot redeem a second time
    try expect(!graph.resolve(&owner, &sites, &merged));

    const Mismatch = enum { stale, position, missing, repeated, unselected, callee, terminal, symbol, ty, created, returned, old, question, resource, compatible, site, ordinal, retained };
    const other: u8 = 0;
    var old: ExitPlan.CallProof = .{};
    for (std.enums.values(Mismatch)) |part| {
        var changed = edge;
        var source = resolved;
        var args = arguments;
        changed.arguments = &args;
        defer {
            owner.exit_plans = &plans;
            plans[0].scalar_proof = null;
            plans[0].send = null;
            decls[0] = edge.signature;
        }
        switch (part) {
            .stale => changed.issuer = &other,
            .position => source.slots = &.{ 0, 1 },
            .missing => changed.arguments = args[1..],
            .repeated => source.slots = &.{ 1, 1 },
            .unselected => args[1].source.ty = .u32,
            .callee => args[0].formal_symbol = 21,
            .terminal => changed.terminal = &sites[4],
            .symbol => changed.result_symbol = 8,
            .ty => changed.result_type = .u32,
            .created => changed.created.before = maskOf(.active),
            .returned => changed.use.returned.reg = 0,
            .site => changed.site = &sites[2],
            .ordinal => source.ordinal = 1,
            .retained => changed.use = .{ .retained = &sites[2] },
            .old => plans[0].scalar_proof = &old,
            .question => {
                decls[0].return_fallible = true;
                changed.signature = decls[0];
            },
            .resource => plans[0].send = .{ .caller = 0, .target = .{ .declaration = 1, .symbol = 21 }, .ty = .i32 },
            .compatible => owner.exit_plans = &.{},
        }
        try expect(changed.origin(source, &sites, &merged) == null);
    }
    for ([_]usize{ 1, 2, 4 }) |at| {
        const delta = body[at].delta;
        body[at].delta = regs.emptyRegStateDelta();
        try expect(edge.origin(resolved, &sites, &merged) == null);
        body[at].delta = delta;
    }
    try expect(old.finished == null and old.final == .pending);

    // The caller projects the call result through one actual copy. Check
    // the merged operands as well as the masks: copying a different input
    // of the very same type would have an identical destination delta.
    {
        var input = sites[0..2].* ++ sites[1..2].* ++ sites[2..].*;
        var view = body[0..2].* ++ body[1..2].* ++ body[2..].*;
        var sigs = decls;
        sigs[0].reg_ids = &.{ 8, 4, 13, 20 };
        sigs[1].entry_inst_idx += 1;
        var offsets = [_]usize{ 0, 4 };
        owner.function_starts.items = &offsets;
        merged.function_sigs = &sigs;
        merged.annotated = &view;
        input[2] = isa.makeInstruction(.assign, 1, 1, null, "");
        input[2].operands[0] = .{ .reg = 20 };
        input[2].operands[1] = .{ .reg = 13 };
        input[3].operands[0] = .{ .reg = 20 };
        view[2].base = input[2];
        view[2].base.operands[0] = .{ .reg = 3 };
        view[2].base.operands[1] = .{ .reg = 2 };
        view[3].base.operands[0] = .{ .reg = 3 };
        var copy_deltas = edits[0..2].*;
        for (&copy_deltas, 2..) |*change, at| {
            change.reg = 3;
            view[at].delta.changes = change[0..1];
        }
        var recipient: ExitPlan.LocalDeclaration = .{};
        var paths = [_]ExitPlan{
            .{ .scope = .{ .issuer = &owner, .input = input[0..4], .decl = &sigs[0] }, .plain = .{ .target = 1, .copy = &input[2] }, .named_result = 20 },
            .{ .scope = .{ .issuer = &owner, .input = input[4..], .decl = &sigs[1] }, .named_result = 32, .local_declaration = &recipient },
        };
        owner.exit_plans = &paths;
        const dag = try ExitPlan.CallProof.Plan.prepare(testing.allocator, &paths, 1);
        defer dag.deinit(testing.allocator);
        try expect(dag.slots.len == 2 and dag.positions.len == 2);
        @memcpy(dag.positions, resolved.slots);
        @memcpy(dag.arguments, &arguments);
        const slot = paths[0].plain.?.at(0).?.proof;
        var issued = edge;
        issued.signature = sigs[0];
        issued.input = input[0..4];
        issued.terminal = &input[3];
        issued.leaf = &recipient;
        issued.site = &input[1];
        issued.arguments = dag.arguments;
        issued.use = .{ .copied = .{
            .site = &input[2],
            .source = 2,
            .symbol = 20,
            .ty = .i32,
            .created = copy_deltas[0],
            .returned = copy_deltas[1],
        } };
        // A complete local chain cannot independently choose an input.
        slot.finished = .{ .value = issued };
        try expect(!dag.resolve(&owner, &input, &merged) and slot.final == .pending);
        try recipient.record(paths[1].scope, &input[5], leaf.end.?.original);
        const Missing = enum { second_call, order, from, type, symbol, annotation, creation, returned, no_copy };
        for (std.enums.values(Missing)) |part| {
            defer {
                paths[0].plain.?.count = 1;
                slot.finished = .{ .value = issued };
                slot.node.recipient.?.final = .pending;
                view[2].base.operands[1] = .{ .reg = 2 };
            }
            const row = &slot.finished.?.value;
            switch (part) {
                .second_call => paths[0].plain.?.count = 2,
                .order => row.use.copied.site = &input[1],
                .from => row.use.copied.source = 0,
                .type => row.use.copied.ty = .u32,
                .symbol => row.use.copied.symbol = 13,
                .annotation => view[2].base.operands[1] = .{ .reg = 1 },
                .creation => row.use.copied.created.before = maskOf(.active),
                .returned => row.use.copied.returned.reg = 2,
                .no_copy => row.use = edge.use,
            }
            try expect(!dag.resolve(&owner, &input, &merged) and slot.final == .pending);
        }
        try expect(dag.resolve(&owner, &input, &merged));
        try expect(slot.final == .value and std.meta.eql(slot.final.value, original) and !dag.ready(slot));
    }

    // Reuse the abstract relation twice with the same local numbers,
    // types and argument contents. Only the original leaf is shareable.
    var headers = decls ++ [_]sig.FunctionSig{decls[0]};
    headers[2].id = 2;
    headers[2].name = "quote";
    headers[2].entry_inst_idx = sites.len;
    var rows = sites ++ sites[0..3].*;
    var annotations = body ++ body[0..3].*;
    var offsets = [_]usize{ 0, 3, 5 };
    owner.function_starts.items = &offsets;
    merged.function_sigs = &headers;
    merged.annotated = &annotations;
    var local: ExitPlan.LocalDeclaration = .{};
    var shared = [_]ExitPlan{
        .{ .scope = .{ .issuer = &owner, .input = rows[0..3], .decl = &headers[0] }, .plain = .{ .target = 1 }, .named_result = 13 },
        .{ .scope = .{ .issuer = &owner, .input = rows[3..5], .decl = &headers[1] }, .named_result = 32, .local_declaration = &local },
        .{ .scope = .{ .issuer = &owner, .input = rows[5..], .decl = &headers[2] }, .plain = .{ .target = 1 }, .named_result = 13 },
    };
    owner.exit_plans = &shared;
    const batch = try ExitPlan.CallProof.Plan.prepare(testing.allocator, &shared, 2);
    defer batch.deinit(testing.allocator);
    try expect(batch.slots.len == 3 and batch.positions.len == 4 and batch.arguments.len == 4);
    try local.record(shared[1].scope, &rows[4], leaf.end.?.original);
    for ([_]usize{ 0, 2 }) |id| {
        const call_edge = shared[id].plain.?.at(0).?;
        @memcpy(call_edge.positions, resolved.slots);
        @memcpy(call_edge.arguments, &arguments);
        var value = edge;
        value.signature = headers[id];
        value.input = shared[id].scope.input;
        value.site = &value.input[1];
        value.terminal = &value.input[2];
        value.leaf = &local;
        value.arguments = call_edge.arguments;
        call_edge.proof.finished = .{ .value = value };
        try expect(batch.ownsWindow(call_edge.proof, call_edge, &value));
    }
    const left = shared[0].plain.?.at(0).?;
    const right = shared[2].plain.?.at(0).?;
    const first = left.proof;
    const second = right.proof;
    try expect(first != second and first.node.recipient == second.node.recipient);
    try expect(left.positions.ptr + left.positions.len == right.positions.ptr);
    try expect(left.arguments.ptr + left.arguments.len == right.arguments.ptr);
    var mixed = right;
    mixed.positions = left.positions;
    try expect(!batch.ownsWindow(second, mixed, &second.finished.?.value));
    mixed = right;
    mixed.arguments = left.arguments;
    try expect(!batch.ownsWindow(second, mixed, &second.finished.?.value));
    try expect(!batch.ownsWindow(second, right, &first.finished.?.value));
    // Even equal argument bytes in another caller's receipt cannot
    // complete this batch. The first is consumed; the second isn't.
    second.finished.?.value.arguments = left.arguments;
    try expect(!batch.resolve(&owner, &rows, &merged));
    try expect(first.final == .value and second.final == .pending and !batch.ready(first));
}

test "text dispatch: leaf projection keeps the selected copy in its original session and span" {
    const expect = testing.expect;
    const Local = ExitPlan.LocalDeclaration;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const decl = sig.FunctionSig{
        .id = 7,
        .name = "quote",
        .params = &.{
            .{ .name = "cost", .ty = .u32, .cap = .by_value },
            .{ .name = "fee", .ty = .u32, .cap = .by_value },
        },
        .reg_ids = &.{ 31, 18, 26 },
        .param_ids = &.{ 31, 18 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
    };
    const first = IntegerBinding.formal(&state, &decl, 0).?;
    const second = IntegerBinding.formal(&state, &decl, 1).?;
    const dest = IntegerBinding.named(&state, &decl, 2, .u32).?;
    var facts = IntegerFacts{ .initial = first, .remaining = &.{second} };
    defer facts.locals.deinit(testing.allocator);
    try facts.remember(testing.allocator, dest);
    const issuers = [_]u8{ 0, 0 };
    var sites = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.assign, 2, 1, null, ""),
        isa.makeInstruction(.return_, 3, 1, null, ""),
    };
    sites[1].operands[0] = .{ .reg = dest.symbol };
    sites[1].operands[1] = .{ .reg = second.symbol };
    const scope = ExitPlan.Scope{ .issuer = &issuers[0], .input = &sites, .decl = &decl };
    const result = ScalarResult{ .domain = &session, .scope = decl.id, .ty = .u32, .source = .{ .binding = .{ .at = 2, .name = "sum" } } };
    const copy = Local.Projection.Copy{ .at = 1, .from = second, .to = dest };
    const capture = Local.Projection.freeze;
    var local: Local = .{};
    try local.record(scope, &sites[2], null);
    local.end.?.projection = capture(scope, &state, &facts, dest.symbol, result, copy);
    const selected = local.projectedInput(scope, 2) orelse return error.TestUnexpectedResult;
    try expect(selected.formal == 1 and selected.symbol == 18 and selected.result_slot == 2 and selected.copied_at == 1);
    try expect(local.projectedInput(scope, 1) == null);
    var other = scope;
    other.issuer = &issuers[1];
    try expect(local.projectedInput(other, 2) == null);
    var wrong = copy;
    wrong.from = first;
    try expect(capture(scope, &state, &facts, dest.symbol, result, wrong) == null);
    wrong = copy;
    var another: ledger.Session = .{};
    wrong.from.domain = &another;
    try expect(capture(scope, &state, &facts, dest.symbol, result, wrong) == null);
    wrong = copy;
    wrong.from.scope += 1;
    try expect(capture(scope, &state, &facts, dest.symbol, result, wrong) == null);
    try expect(capture(scope, &state, &facts, dest.symbol, result, null) == null);
}

test "text dispatch: a heterogeneous integer projection checks every input against its own declaration" {
    const expect = testing.expect;
    const Rows = struct {
        consumed: u32,
        fn matches(self: @This(), at: u32, required: IntegerFacts.Expected) bool {
            return required == (if (self.consumed == at) IntegerFacts.Expected.returned else .active);
        }
    };
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var params = [_]sig.ParamSpec{
        .{ .name = "total", .ty = .u64, .cap = .by_value },
        .{ .name = "fee", .ty = .i32, .cap = .by_value },
        .{ .name = "units", .ty = .u32, .cap = .by_value },
    };
    var decl = sig.FunctionSig{
        .id = 30,
        .name = "item_fee",
        .params = &params,
        .param_ids = &.{ 9, 31, 14 },
        .reg_ids = &.{ 9, 31, 14 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i32,
        .return_cap = null,
    };
    var rest = [_]IntegerBinding{ IntegerBinding.formal(&state, &decl, 1).?, IntegerBinding.formal(&state, &decl, 2).? };
    var facts = IntegerFacts{ .initial = IntegerBinding.formal(&state, &decl, 0).?, .remaining = &rest };
    const result = IntegerFacts.Terminal{ .returned = 1, .named = 31 };
    const rows = Rows{ .consumed = 1 };
    try expect(facts.partition(&state, &decl, result, rows));
    try expect(!facts.partition(&state, &decl, result, Rows{ .consumed = 2 }));
    for ([_]sig.PrimType{ .u32, .i64 }) |other| {
        decl.return_ty = other;
        try expect(!facts.partition(&state, &decl, result, rows));
    }
    decl.return_ty = .i32;
    // Even a type which matches the result cannot replace the original
    // declaration type of a different active parameter.
    rest[1].ty = .i32;
    try expect(!facts.partition(&state, &decl, result, rows));
    rest[1].ty = .u32;
    params[0].ty = .u32;
    try expect(!facts.partition(&state, &decl, result, rows));
    // The special one-bit control type isn't a general integer input,
    // even if the entry snapshot agrees with the declared type.
    params[0].ty = .i1;
    facts.initial = IntegerBinding.formal(&state, &decl, 0).?;
    try expect(!facts.partition(&state, &decl, result, rows));
}

test "text dispatch: the local exit partition covers exact slots rather than matching totals" {
    const expect = testing.expect;
    const Rows = struct {
        consumed: u32,
        visits: [4]u8 = @splat(0),

        fn matches(self: *@This(), at: u32, required: IntegerFacts.Expected) bool {
            self.visits[at] += 1;
            return IntegerFacts.accepts(.{
                .reg = at,
                .state = if (self.consumed == at) maskOf(.consumed) else maskOf(.active),
                .flags = regs.regFlagEphemeralScalar,
                .locks = 0,
            }, required);
        }

        fn check(table: *const IntegerFacts, book: *const ledger.Ledger, signature: *const sig.FunctionSig, at: u32, name: ?u32) bool {
            var rows = @This(){ .consumed = at };
            return table.partition(book, signature, .{ .returned = at, .named = name }, &rows);
        }
    };
    const check = Rows.check;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var facts: IntegerFacts = .{};
    defer facts.deinit(testing.allocator);
    var decl = sig.FunctionSig{
        .id = 35,
        .name = "measure",
        .params = &.{.{ .name = "amount", .ty = .i32, .cap = .by_value }},
        .param_ids = &.{16},
        .reg_ids = &.{ 16, 17, 18, 19 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i32,
        .return_cap = null,
    };
    const owner = (try state.apply(.{ .acquire = .{ .at = 2, .origin = .heap } })).?;
    const source = IntegerBinding.formal(&state, &decl, 0).?;
    const copy = IntegerBinding.named(&state, &decl, 1, source.ty).?;
    const read = IntegerBinding.named(&state, &decl, 3, source.ty).?;
    try facts.remember(testing.allocator, copy);
    try facts.remember(testing.allocator, read);
    try expect(!check(&facts, &state, &decl, 3, null));
    _ = try state.apply(.{ .release = owner });
    try expect(check(&facts, &state, &decl, 3, null));
    try expect(check(&facts, &state, &decl, 0, null));
    try expect(!check(&facts, &state, &decl, 2, null));
    // A valid partition alone cannot vouch for a named return. Only
    // the typed input of this declaration can seed the source chain.
    try expect(!check(&facts, &state, &decl, source.at, source.symbol));
    facts.initial = source;
    for ([_]IntegerBinding{ source, copy, read }) |value| {
        const terminal = IntegerFacts.Terminal{ .returned = value.at, .named = value.symbol };
        var rows = Rows{ .consumed = value.at };
        try expect(facts.partition(&state, &decl, terminal, &rows));
        try testing.expectEqual([_]u8{ 1, 1, 0, 1 }, rows.visits);
        var other = Rows{ .consumed = if (value.at == 0) 1 else 0 };
        try expect(!facts.partition(&state, &decl, terminal, &other));
        try expect(!check(&facts, &state, &decl, value.at, value.symbol + 1));
    }
    try expect(!check(&facts, &state, &decl, copy.at, source.symbol));
    try expect(!check(&facts, &state, &decl, copy.at, null));
    var sibling = decl;
    sibling.id += 1;
    try expect(!check(&facts, &state, &sibling, source.at, source.symbol));
    sibling = decl;
    sibling.param_ids = &.{17};
    try expect(!check(&facts, &state, &sibling, copy.at, copy.symbol));
    sibling = decl;
    sibling.params = &.{.{ .name = "amount", .ty = .i32, .cap = .borrow }};
    try expect(!check(&facts, &state, &sibling, source.at, source.symbol));
    var another: ledger.Session = .{};
    facts.initial.?.domain = &another;
    try expect(!check(&facts, &state, &decl, source.at, source.symbol));
    facts.initial = source;
    // A missing scalar and a double-classified place keep the same
    // aggregate counts as the proved state. Neither is admissible.
    try expect(facts.locals.remove(3));
    try expect(!check(&facts, &state, &decl, copy.at, copy.symbol));
    try facts.remember(testing.allocator, IntegerBinding.named(&state, &decl, 2, source.ty).?);
    try expect(!check(&facts, &state, &decl, copy.at, copy.symbol));
    try expect(facts.locals.remove(2));
    try facts.remember(testing.allocator, read);
    decl.return_ty = .u32;
    try expect(!check(&facts, &state, &decl, read.at, read.symbol));
    decl.return_ty = .i32;
    decl.reg_ids = &.{ 16, 17, 18, 20 };
    try expect(!check(&facts, &state, &decl, read.at, read.symbol));
    var scalar = regs.LabelStateChange{ .reg = 1, .state = maskOf(.active), .flags = regs.regFlagEphemeralScalar, .locks = 0 };
    try expect(!IntegerFacts.accepts(scalar, .returned));
    scalar.state = maskOf(.consumed);
    try expect(IntegerFacts.accepts(scalar, .returned) and !IntegerFacts.accepts(scalar, .active));
    scalar.flags = 0;
    try expect(!IntegerFacts.accepts(scalar, .returned));
}

test "text dispatch: confirmed copies carry one matching field and no new duty" {
    const a = testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const postage =
        \\@export postage(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, weight as u64
        \\    recorded = weight
        \\    quote = load parcel+0 as u64
        \\    !parcel
        \\    return quote
        \\
    ;
    const cost =
        \\@export cost(amount: i32) -> i32:
        \\    receipt = alloc 8
        \\    store receipt+4, amount as i32
        \\    copy = amount
        \\    saved = copy
        \\    total = load receipt+4 as i32
        \\    !receipt
        \\    return total
        \\
    ;
    for ([_][]const u8{ postage ++ cost, cost ++ postage }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try testing.expect(out.admission == .strict);
            try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: integer fields retain the actual owner only with matching typed evidence" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const root = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const token = state.localHeap(1).?;
    const field = IntegerField{ .scope = 11, .owner = root, .token = token, .offset = 4, .extent = 8, .ty = .i32 };
    const input = IntegerBinding{ .domain = &session, .scope = 11, .at = 0, .symbol = 13, .ty = .i32 };
    const output = IntegerBinding{ .domain = &session, .scope = 11, .at = 2, .symbol = 15, .ty = .i32 };
    const writer = LocalPlan{ .scalar_access = .{ .op = .{ .write = field }, .scalar = input } };
    const reader = LocalPlan{ .scalar_access = .{ .op = .{ .read = field }, .scalar = output } };
    const active = maskOf(.active);
    const loaded = [_]u16{ active, active, active };
    const delta = [_]regs.RegStateChange{.{ .reg = 2, .before = 0, .after = active }};
    var proof = LocalEvidence{
        .scope = 11,
        .origins = &.{ null, null, null },
        .locks = &.{ 0, 0, 0 },
        .scalar_access = writer.scalar_access,
    };
    try writer.commit(proof, &state, &.{ active, active, 0 }, &.{});
    try testing.expectError(error.UnexpectedChange, writer.commit(proof, &state, &loaded, &delta));
    var item = isa.makeInstruction(.assign, 1, 1, null, "recorded = amount");
    item.operands[0] = .{ .reg = 2 };
    item.operands[1] = .{ .reg = 0 };
    const copy = ScalarAccess{ .op = .{ .copy = input }, .scalar = output };
    const projected = LocalPlan{ .scalar_access = copy };
    proof.scalar_access = copy;
    try projected.commit(proof, &state, &loaded, &delta);
    try testing.expect(copy.nextField(&item, &state, null) == null);
    try testing.expect(copy.nextField(&item, &state, field).?.same(field));
    var other = field;
    other.scope += 1;
    try testing.expect(copy.nextField(&item, &state, other) == null);
    try testing.expect(reader.scalar_access.nextField(&item, &state, field) == null);
    proof.scalar_access = reader.scalar_access;
    try testing.expectError(error.MissingProof, reader.commit(proof, &state, &loaded, &delta));
    proof.previous_field = field;
    proof.previous_field.?.offset = 0;
    try testing.expect(!reader.scalar_access.initialized(proof.previous_field));
    proof.previous_field = field;
    proof.previous_field.?.ty = .u32;
    try testing.expect(!reader.scalar_access.initialized(proof.previous_field));
    proof.previous_field = field;
    try testing.expectError(error.UnexpectedChange, reader.commit(proof, &state, &loaded, &.{}));
    try reader.commit(proof, &state, &loaded, &delta);
    try testing.expectEqual(token, state.localHeap(1).?);
    try testing.expectEqual(1, state.outstanding());
    const loan = (try state.apply(.{ .lend = .{ .from = root, .to = 3, .scope = 11, .access = .shared } })).?;
    try testing.expect(!field.current(&state));
    try testing.expect(copy.nextField(&item, &state, field) == null);
    _ = try state.apply(.{ .end = loan });
    _ = try state.apply(.{ .release = root });
    const next = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    try testing.expect(copy.nextField(&item, &state, field) == null);
    try testing.expectError(error.StaleBinding, reader.commit(proof, &state, &loaded, &delta));
    try testing.expectEqual(1, state.outstanding());
    _ = try state.apply(.{ .release = next });
    try state.checkExit();
}

test "text dispatch: strict owner delta requires the exact operation and both masks before changing a duty" {
    const expect = testing.expect;
    const expectError = testing.expectError;
    var allocation = isa.makeInstruction(.alloc, 1, 1, null, "");
    allocation.operands[0] = .{ .reg = 0 };
    var drop = isa.makeInstruction(.release, 2, 1, null, "");
    drop.operands[0] = .{ .reg = 0 };
    const spent = maskOf(.consumed);
    for ([_]bool{ false, true }) |immutable| {
        var session: ledger.Session = .{};
        var state = session.start(testing.allocator);
        defer state.deinit();
        const live = regs.allocDefaultMask(immutable);
        const acquire = LocalPlan{ .action = .{ .acquire = .{ .at = 0, .origin = .heap } } };
        const start = LocalEvidence{ .strict_owner = .{ .item = &allocation, .before = &.{ 0, 0 }, .default_immutable = immutable, .direct_dispositions = true } };
        const plus = [_]regs.RegStateChange{
            .{ .reg = 0, .before = 0, .after = live },
            .{ .reg = 1, .before = 0, .after = live },
        };
        try expectError(error.UnexpectedChange, acquire.commit(start, &state, &.{ live, 0 }, &.{}));
        try expectError(error.UnexpectedChange, acquire.commit(start, &state, &.{ live, 0 }, plus[1..]));
        try expectError(error.UnexpectedChange, acquire.commit(start, &state, &.{ live, live }, &plus));
        try expect(state.bindings.count() == 0 and state.resources.count() == 0);
        try acquire.commit(start, &state, &.{ live, 0 }, plus[0..1]);
        const token = state.localHeap(0).?;
        const release = LocalPlan{ .action = .{ .release = state.current(0).?.ref } };
        const end = LocalEvidence{ .strict_owner = .{ .item = &drop, .before = &.{ live, 0 }, .default_immutable = immutable, .direct_dispositions = true } };
        const minus = [_]regs.RegStateChange{.{ .reg = 0, .before = live, .after = spent }};
        var wrong = end;
        wrong.strict_owner.?.item = &allocation;
        try expectError(error.UnexpectedChange, release.commit(wrong, &state, &.{ spent, 0 }, &minus));
        wrong = end;
        wrong.strict_owner.?.before = &.{ regs.allocDefaultMask(!immutable), 0 };
        try expectError(error.UnexpectedChange, release.commit(wrong, &state, &.{ spent, 0 }, &minus));
        try expectError(error.UnexpectedChange, release.commit(end, &state, &.{ spent, 0 }, &.{}));
        try expect(state.localHeap(0) == token and state.outstanding() == 1);
        const receipt = (try LocalPlan.checkOwner(release.action, end, &state, &.{ spent, 0 }, &minus)).?;
        try expect(receipt == .release and receipt.release.root == token);
        // Two ordinary abstract outcomes are both settled. A handoff
        // cannot be used as the receipt for a local release.
        var outgoing = try state.fork();
        defer outgoing.deinit();
        _ = try outgoing.apply(.{ .handoff = .{ .from = receipt.release.ref, .recipient = .caller } });
        try expect(outgoing.exit() == .settled);
        try expectError(error.MissingLocalDischarge, receipt.confirm(release.action, &outgoing, null));
        try release.commit(end, &state, &.{ spent, 0 }, &minus);
        const confirmed = try receipt.confirm(release.action, &state, null);
        try expect(confirmed == .release and confirmed.release.root == token and confirmed.release.generation == receipt.release.ref.generation);
        try expect(state.resourcesReleased(0, 1));
    }
}

test "text dispatch: straight scalar and owner receipts partition every committed site" {
    const V = ExitPlan.ValueDelta;
    const D = ExitPlan.DirectDisposition;
    const expectError = testing.expectError;
    // Abstract instruction positions and mask edits only. A zero edit
    // is a positive receipt, and cannot stand for a different zero edit.
    var sites = [_]isa.Instruction{
        isa.makeInstruction(.store, 1, 1, null, ""),
        isa.makeInstruction(.store, 1, 1, null, ""),
        isa.makeInstruction(.load, 2, 1, null, ""),
        isa.makeInstruction(.return_, 3, 1, null, ""),
    };
    const ty = isa.Operand{ .ty = @backingInt(sig.PrimType.i32) };
    sites[0].operands = .{ .{ .reg = 1 }, .{ .imm_u64 = 4 }, .{ .text = "amount" }, ty };
    sites[1].operands = sites[0].operands;
    sites[2].operands = .{ .{ .reg = 4 }, .{ .reg = 1 }, .{ .imm_u64 = 4 }, ty };
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const ref = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const checked = IntegerField{ .scope = 11, .owner = ref, .token = state.localHeap(1).?, .offset = 4, .extent = 8, .ty = .i32 };
    const field = try V.Field.capture(&state, 11, checked);
    try expectError(error.WrongTextValueDelta, V.Field.capture(&state, 12, checked));
    const active = maskOf(.active);
    var edits = [_]regs.RegStateChange{
        .{ .reg = 4, .before = 0, .after = active },
        .{ .reg = 4, .before = active, .after = maskOf(.consumed) },
    };
    var bank: [3]V = @splat(.{});
    var joined = D.Joined.init(testing.allocator);
    defer joined.deinit();
    var duties: []const D = &.{};
    var rest = V.Cursor{ .declaration = 11, .remaining = &bank };
    var actual = regs.AnnotatedInstruction{ .base = sites[0], .delta = regs.emptyRegStateDelta(), .gas_step_cost = 1 };
    try expectError(error.MissingTextValueDelta, V.consume(&rest, &duties, &sites[0], &actual, &joined));
    try expectError(error.WrongTextValueDelta, bank[0].record(&sites[0], &.{}, null));
    try bank[0].record(&sites[0], &.{}, field);
    try expectError(error.WrongTextValueDelta, bank[0].record(&sites[1], &.{}, field));
    try expectError(error.WrongTextValueDelta, bank[1].record(&sites[2], &edits, field));
    try bank[1].record(&sites[2], edits[0..1], field);
    try bank[2].record(&sites[3], edits[1..], null);
    try expectError(error.MissingTextValueDelta, V.consume(&rest, &duties, &sites[1], &actual, &joined));
    const duplicate = [_]D{.{ .source = &sites[0] }};
    var overlap: []const D = &duplicate;
    try expectError(error.WrongTextValueDelta, V.consume(&rest, &overlap, &sites[0], &actual, &joined));
    actual.delta.changes = edits[0..1];
    try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, &sites[0], &actual, &joined));
    actual.delta = regs.emptyRegStateDelta();
    // A zero edit alone does not certify its owner. Neither do the same
    // slot and shape if the declaration, root or binding has changed.
    try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, &sites[0], &actual, &joined));
    const birth = D.Confirmed{ .acquire = D.Owner.capture(ref, checked.token) };
    try birth.pair(&joined);
    const Difference = enum { root, slot, generation, declaration, offset, ty, absent };
    for (std.enums.values(Difference)) |part| {
        var wrong = field;
        switch (part) {
            .root => wrong.holder.root = @fromBackingInt(99),
            .slot => wrong.holder.at = 2,
            .generation => wrong.holder.generation = @fromBackingInt(78),
            .declaration => wrong.declaration += 1,
            .offset => wrong.offset = 0,
            .ty => wrong.ty = .u32,
            .absent => {},
        }
        bank[0].field = if (part == .absent) null else wrong;
        try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, &sites[0], &actual, &joined));
        try testing.expect(rest.written == null and rest.remaining.len == 3);
    }
    bank[0].field = field;
    const view = (try state.apply(.{ .lend = .{ .from = ref, .to = 2, .scope = 11, .access = .shared } })).?;
    const loan = try D.Loan.capture(ref, checked.token, view);
    try (D.Confirmed{ .open_view = loan }).pair(&joined);
    try expectError(error.WrongTextValueDelta, V.Field.capture(&state, 11, checked));
    try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, &sites[0], &actual, &joined));
    _ = try state.apply(.{ .end = view });
    try (D.Confirmed{ .end_view = loan }).pair(&joined);
    try V.consume(&rest, &duties, &sites[0], &actual, &joined);
    var unpaired = V.Cursor{ .declaration = 11, .remaining = &.{}, .written = rest.written };
    try testing.expect(!unpaired.complete());
    unpaired.remaining = rest.remaining;
    unpaired.written = null;
    actual.base = sites[2];
    actual.delta.changes = edits[0..1];
    try expectError(error.MissingTextValueDelta, V.consume(&unpaired, &duties, &sites[2], &actual, &joined));
    // Both extents cover this field, yet the read must match THIS write.
    bank[1].field.?.extent = 16;
    try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, &sites[2], &actual, &joined));
    try testing.expect(rest.written == &bank[0] and rest.remaining.len == 2);
    bank[1].field = field;
    for (sites[2..], 0..) |*position, i| {
        actual.base = position.*;
        actual.delta = regs.emptyRegStateDelta();
        try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, position, &actual, &joined));
        actual.delta.changes = edits[i..][0..1];
        edits[i].reg += 1;
        try expectError(error.WrongTextValueDelta, V.consume(&rest, &duties, position, &actual, &joined));
        edits[i].reg -= 1;
        try V.consume(&rest, &duties, position, &actual, &joined);
        try expectError(error.MissingTextValueDelta, V.consume(&rest, &duties, position, &actual, &joined));
    }
    try testing.expect(rest.complete() and joined.count() == 1);
    _ = try state.apply(.{ .release = ref });
    try (D.Confirmed{ .release = birth.acquire }).pair(&joined);
    try testing.expect(joined.count() == 0);
    try state.checkExit();
}

test "text dispatch: direct dispositions match each merged sparse edit at exactly one source site" {
    const D = ExitPlan.DirectDisposition;
    const expectError = testing.expectError;
    // Only abstract typed records. Two ordinary end sites may have the
    // same spelling but cannot exchange their disposition or source.
    const root_mask = maskOf(.active);
    const view_mask = LocalEvidence.viewMask(true);
    const sites = [_]isa.Instruction{
        isa.makeInstruction(.release, 1, 1, null, ""),
        isa.makeInstruction(.release, 1, 1, null, ""),
    };
    var changes = [_]regs.RegStateChange{
        .{ .reg = 0, .before = maskOf(.locked_read), .after = root_mask },
        .{ .reg = 1, .before = view_mask, .after = LocalEvidence.viewMask(false) },
    };
    var joined = regs.AnnotatedInstruction{ .base = sites[0], .delta = .{ .changes = &changes }, .gas_step_cost = 1 };
    joined.base.operands[0] = .{ .reg = 1 };
    var views = D.Joined.init(testing.allocator);
    defer views.deinit();
    const key = D.Loan{ .parent = .{ .root = @fromBackingInt(2), .at = 0, .generation = @fromBackingInt(1) }, .view = 1, .view_generation = @fromBackingInt(3) };
    try (D.Confirmed{ .acquire = key.parent }).pair(&views);
    try (D.Confirmed{ .open_view = key }).pair(&views);
    const slot = D{ .source = &sites[0], .role = .{ .end_view = key }, .len = 2, .edits = changes };
    var copies = [_]D{.{}};
    var rest: []const D = &copies;
    try expectError(error.MissingTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
    copies[0] = slot;
    try expectError(error.WrongTextDisposition, D.consume(&rest, &sites[1], &joined, &views));
    copies[0].role = .{ .release = key.parent };
    try expectError(error.WrongTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
    copies[0] = slot;
    joined.delta.changes = changes[1..];
    try expectError(error.WrongTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
    joined.delta.changes = &changes;
    changes[0].after = regs.allocDefaultMask(true);
    try expectError(error.WrongTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
    changes[0].after = root_mask;
    std.mem.swap(regs.RegStateChange, &changes[0], &changes[1]);
    try expectError(error.WrongTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
    std.mem.swap(regs.RegStateChange, &changes[0], &changes[1]);
    try testing.expectEqual(@as(usize, 1), rest.len);
    try D.consume(&rest, &sites[0], &joined, &views);
    try testing.expect(views.count() == 1);
    try (D.Confirmed{ .release = key.parent }).pair(&views);
    try testing.expect(views.count() == 0);
    try testing.expectEqual(@as(usize, 0), rest.len);
    try expectError(error.MissingTextDisposition, D.consume(&rest, &sites[0], &joined, &views));
}

test "text dispatch: joining a direct view requires the same token and both binding generations" {
    const D = ExitPlan.DirectDisposition;
    const expectError = testing.expectError;
    const a = testing.allocator;
    var session: ledger.Session = .{};
    var state = session.start(a);
    defer state.deinit();
    const owner = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
    const token = state.localHeap(0).?;
    const first = (try state.apply(.{ .lend = .{ .from = owner, .to = 1, .access = .shared, .scope = 3 } })).?;
    const second = (try state.apply(.{ .lend = .{ .from = owner, .to = 2, .access = .shared, .scope = 3 } })).?;
    const key = try D.Loan.capture(try state.directParent(second, 3), token, second);
    // Abstract receipts only. The sibling keeps the root locked; both
    // sides therefore edit the view alone. Matching masks aren't identity.
    const opened = isa.makeInstruction(.borrow, 1, 1, null, "");
    const closed = isa.makeInstruction(.release, 2, 1, null, "");
    const live = LocalEvidence.viewMask(true);
    var edits = [_]regs.RegStateChange{ .{ .reg = 2, .before = 0, .after = live }, .{ .reg = 2, .before = live, .after = 0 } };
    var begin = regs.AnnotatedInstruction{ .base = opened, .delta = .{ .changes = edits[0..1] }, .gas_step_cost = 1 };
    begin.base.operands[0] = .{ .reg = 2 };
    begin.base.operands[1] = .{ .reg = 0 };
    var end = regs.AnnotatedInstruction{ .base = closed, .delta = .{ .changes = edits[1..] }, .gas_step_cost = 1 };
    end.base.operands[0] = .{ .reg = 2 };
    var slots = [_]D{
        .{ .source = &opened, .role = .{ .open_view = key }, .len = 1, .edits = .{ edits[0], undefined } },
        .{ .source = &closed, .role = .{ .end_view = key }, .len = 1, .edits = .{ edits[1], undefined } },
    };
    var views = D.Joined.init(a);
    defer views.deinit();
    var pending: []const D = &slots;
    try expectError(error.MissingTextDisposition, D.consume(&pending, &opened, &begin, &views));
    try (D.Confirmed{ .acquire = key.parent }).pair(&views);
    const sibling = try D.Loan.capture(try state.directParent(first, 3), token, first);
    try (D.Confirmed{ .open_view = sibling }).pair(&views);
    try D.consume(&pending, &opened, &begin, &views);
    var again: []const D = &slots;
    try expectError(error.WrongTextDisposition, D.consume(&again, &opened, &begin, &views));
    var other = D.Joined.init(a);
    defer other.deinit();
    try expectError(error.MissingTextDisposition, D.consume(&pending, &closed, &end, &other));
    const Difference = enum { root, owner, owner_generation, view_generation };
    for (std.enums.values(Difference)) |field| {
        var wrong = key;
        switch (field) {
            .root => wrong.parent.root = @fromBackingInt(8),
            .owner => wrong.parent.at = 1,
            .owner_generation => wrong.parent.generation = first.generation,
            .view_generation => wrong.view_generation = first.generation,
        }
        slots[1].role.end_view = wrong;
        try expectError(error.WrongTextDisposition, D.consume(&pending, &closed, &end, &views));
        try testing.expect(pending.len == 1 and views.count() == 3);
    }
    slots[1].role.end_view = key;
    try D.consume(&pending, &closed, &end, &views);
    try testing.expect(pending.len == 0 and views.count() == 2);
    try expectError(error.WrongTextDisposition, (D.Confirmed{ .release = key.parent }).pair(&views));
    try (D.Confirmed{ .end_view = sibling }).pair(&views);
    try (D.Confirmed{ .release = key.parent }).pair(&views);
    try testing.expect(views.count() == 0);
    _ = try state.apply(.{ .end = second });
    _ = try state.apply(.{ .end = first });
    _ = try state.apply(.{ .release = owner });
    try state.checkExit();
}

test "text dispatch: linear issuance is unique across slots and tolerates hidden loan serials" {
    const D = ExitPlan.DirectDisposition;
    const V = ExitPlan.ValueDelta;
    const expect = testing.expect;
    const expectError = testing.expectError;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var joined = D.Joined.init(testing.allocator);
    defer joined.deinit();
    var cursor = V.Cursor{ .declaration = 7, .remaining = &.{} };
    var roots: [2]D.Owner = undefined;
    // The second, lower-numbered place is new. Neither of its identities
    // may be recycled from the first, even with the right localized edit.
    for (&roots, [_]u32{ 3, 0 }, 0..) |*key, at, i| {
        const op = ledger.Action{ .acquire = .{ .at = at, .origin = .heap } };
        const next = try state.apply(op);
        const role = try (LocalPlan.Post{ .acquire = at }).confirm(op, &state, next);
        key.* = role.acquire;
        const raw = isa.makeInstruction(.alloc, 1, 1, null, "");
        var edits = [_]regs.RegStateChange{.{ .reg = at, .before = 0, .after = maskOf(.active) }};
        var actual = regs.AnnotatedInstruction{ .base = raw, .delta = .{ .changes = &edits }, .gas_step_cost = 1 };
        actual.base.operands[0] = .{ .reg = at };
        var slots = [_]D{.{}};
        try slots[0].record(&raw, role, &edits);
        var pending: []const D = &slots;
        const prior = cursor.issued;
        if (i == 1) {
            slots[0].role.acquire.root = roots[0].root;
            try expectError(error.WrongTextDisposition, V.consume(&cursor, &pending, &raw, &actual, &joined));
            slots[0].role = role;
            slots[0].role.acquire.generation = roots[0].generation;
            try expectError(error.WrongTextDisposition, V.consume(&cursor, &pending, &raw, &actual, &joined));
            slots[0].role = role;
        }
        actual.delta.changes = &.{};
        try expectError(error.WrongTextDisposition, V.consume(&cursor, &pending, &raw, &actual, &joined));
        try expect(std.meta.eql(cursor.issued, prior) and pending.len == 1 and joined.count() == i);
        actual.delta.changes = &edits;
        try V.consume(&cursor, &pending, &raw, &actual, &joined);
        try expect(cursor.issued.through == session.serial and pending.len == 0);
    }
    const root = state.current(3).?.ref;
    var views: [2]ledger.Ref = undefined;
    for (&views, [_]u32{ 2, 1 }, 0..) |*view, at, i| {
        const op = ledger.Action{ .lend = .{ .from = root, .to = at, .access = .shared, .scope = 7 } };
        view.* = (try state.apply(op)).?;
        const opened = try (LocalPlan.Post{ .open_view = .{ .owner = root, .token = roots[0].root, .at = at, .scope = 7, .count = @intCast(i + 1) } }).confirm(op, &state, view.*);
        cursor.issued = try opened.after(cursor.issued);
        try opened.pair(&joined);
        try expectError(error.WrongTextDisposition, opened.after(cursor.issued));
        try expect(cursor.issued.through < session.serial); // loan ID not projected
    }
    for (views, 0..) |view, i| {
        const op = ledger.Action{ .end = view };
        const done = try state.apply(op);
        const ended = try (LocalPlan.Post{ .end_view = .{ .owner = root, .token = roots[0].root, .view = view, .remaining = @intCast(1 - i) } }).confirm(op, &state, done);
        try expect(std.meta.eql(cursor.issued, try ended.after(cursor.issued)));
        try ended.pair(&joined);
    }
    // The original resource survives moving its holder. There are gaps
    // from both loan IDs and the revision of the remaining sibling.
    const before = ledger.Ledger.Single.captureAt(&state, .heap, 3).?;
    const move = ledger.Action{ .move = .{ .from = root, .to = 4 } };
    const held = try state.apply(move);
    const moved = try (LocalPlan.Post{ .move = .{ .prior = before, .to = 4 } }).confirm(move, &state, held);
    try expect(moved.move.next.root == roots[0].root and session.serial > cursor.issued.through + 1);
    cursor.issued = try moved.after(cursor.issued);
    try moved.pair(&joined);
    try expectError(error.WrongTextDisposition, moved.after(cursor.issued));
    for ([_]u32{ 0, 4 }) |at| {
        const owner = ledger.Ledger.Single.captureAt(&state, .heap, at).?;
        const drop = ledger.Action{ .release = owner.ref };
        const done = try state.apply(drop);
        const released = try (LocalPlan.Post{ .release = owner }).confirm(drop, &state, done);
        try expect(std.meta.eql(cursor.issued, try released.after(cursor.issued)) and cursor.issued.through == session.serial);
        try released.pair(&joined);
    }
    try expect(joined.count() == 0 and state.resourcesReleased(0, 5));
}

test "text dispatch: direct owner receipts join exact acquisition through all view pairs to discharge" {
    const D = ExitPlan.DirectDisposition;
    const expectError = testing.expectError;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var joined = D.Joined.init(testing.allocator);
    defer joined.deinit();
    var held: [2]ledger.Ledger.Single = undefined;
    for (&held, 0..) |*entry, i| {
        const slot: u32 = @intCast(i);
        const action = ledger.Action{ .acquire = .{ .at = slot, .origin = .heap } };
        const updated = try state.apply(action);
        const receipt = try (LocalPlan.Post{ .acquire = slot }).confirm(action, &state, updated);
        entry.* = ledger.Ledger.Single.captureAt(&state, .heap, slot).?;
        try testing.expect(receipt == .acquire and receipt.acquire.root == entry.root and receipt.acquire.generation == entry.ref.generation);
        try receipt.pair(&joined);
        try expectError(error.WrongTextDisposition, receipt.pair(&joined));
    }
    const view = (try state.apply(.{ .lend = .{ .from = held[0].ref, .to = 2, .access = .shared, .scope = 7 } })).?;
    const loan = try D.Loan.capture(try state.directParent(view, 7), held[0].root, view);
    for ([_]bool{ false, true }) |swap_root| {
        var other = loan;
        if (swap_root) other.parent.root = held[1].root else other.parent.generation = held[1].ref.generation;
        try expectError(error.WrongTextDisposition, (D.Confirmed{ .open_view = other }).pair(&joined));
        try expectError(error.WrongTextDisposition, (D.Confirmed{ .release = other.parent }).pair(&joined));
    }
    try (D.Confirmed{ .open_view = loan }).pair(&joined);
    // The second owner's real receipt is independent of the first loan.
    for ([_]usize{ 1, 0 }) |i| {
        if (i == 0) {
            _ = try state.apply(.{ .end = view });
            try (D.Confirmed{ .end_view = loan }).pair(&joined);
        }
        const action = ledger.Action{ .release = held[i].ref };
        const updated = try state.apply(action);
        const receipt = try (LocalPlan.Post{ .release = held[i] }).confirm(action, &state, updated);
        try receipt.pair(&joined);
        try expectError(error.MissingTextDisposition, receipt.pair(&joined));
    }
    try testing.expect(joined.count() == 0);
    try state.checkExit();
}

test "text dispatch: an independent holder change preserves another root's open view in either order" {
    // Receipt algebra only. No text selection, typed masks, or emission:
    // disjoint_move still excludes this combination from admission.
    const D = ExitPlan.DirectDisposition;
    const expect = testing.expect;
    const expectError = testing.expectError;
    const step = struct {
        fn apply(state: *ledger.Ledger, action: ledger.Action, post: LocalPlan.Post) !D.Confirmed {
            const updated = try state.apply(action);
            return post.confirm(action, state, updated);
        }
    }.apply;
    var session: ledger.Session = .{};
    var prefix = session.start(testing.allocator);
    defer prefix.deinit();
    const left = try step(&prefix, .{ .acquire = .{ .at = 0, .origin = .heap } }, .{ .acquire = 0 });
    const right = try step(&prefix, .{ .acquire = .{ .at = 1, .origin = .heap } }, .{ .acquire = 1 });
    try expect(left.acquire.root != right.acquire.root);
    const parent = prefix.current(0).?.ref;
    var earlier: ?struct { ended: D.Confirmed, released: D.Confirmed } = null;
    for ([_]bool{ false, true }) |move_first| {
        // Same prefix and token issuer, but each new binding gets its
        // own generation. Compare obligations, not serial numbers.
        var state = try prefix.fork();
        defer state.deinit();
        var joined = D.Joined.init(testing.allocator);
        defer joined.deinit();
        try left.pair(&joined);
        try right.pair(&joined);
        for ([_]bool{ move_first, !move_first }) |moving| {
            const item = if (moving) move: {
                const prior = ledger.Ledger.Single.captureAt(&state, .heap, 1).?;
                break :move try step(&state, .{ .move = .{ .from = prior.ref, .to = 3 } }, .{
                    .move = .{ .prior = prior, .to = 3 },
                });
            } else try step(&state, .{ .lend = .{ .from = parent, .to = 2, .access = .shared, .scope = 7 } }, .{
                .open_view = .{ .owner = parent, .token = left.acquire.root, .at = 2, .scope = 7, .count = 1 },
            });
            try item.pair(&joined);
            try expect(state.outstanding() == 2);
        }
        const view = state.current(2).?.ref;
        const held = ledger.Ledger.Single.captureAt(&state, .heap, 3).?;
        try expect(held.root == right.acquire.root and held.ref.generation != right.acquire.generation);
        try expect(state.current(1) == null and !joined.contains(1) and joined.count() == 3);
        try expect((try state.directParent(view, 7)).same(parent) and (try left.acquire.match(&joined)).views == 1);
        try expect((try D.Owner.capture(held.ref, held.root).match(&joined)).views == 0);

        // Both alternate receipts are genuine, with matching roots and
        // positions. Neither can discharge this order's new generations.
        if (earlier) |old| {
            try expectError(error.WrongTextDisposition, old.released.pair(&joined));
            try expectError(error.WrongTextDisposition, old.ended.pair(&joined));
        }
        const drop = try step(&state, .{ .release = held.ref }, .{ .release = held });
        var wrong = drop;
        wrong.release.root = left.acquire.root;
        try expectError(error.WrongTextDisposition, wrong.pair(&joined));
        try expect(joined.count() == 3 and (try left.acquire.match(&joined)).views == 1);
        try drop.pair(&joined);
        try expect(state.outstanding() == 1 and joined.count() == 2 and try state.directCount(parent) == 1);
        const end = try step(&state, .{ .end = view }, .{
            .end_view = .{ .owner = parent, .token = left.acquire.root, .view = view, .remaining = 0 },
        });
        try end.pair(&joined);
        try expect(state.outstanding() == 1 and joined.count() == 1 and (try left.acquire.match(&joined)).views == 0);
        const remaining = ledger.Ledger.Single.captureAt(&state, .heap, 0).?;
        const last = try step(&state, .{ .release = remaining.ref }, .{ .release = remaining });
        try last.pair(&joined);
        try expect(joined.count() == 0 and state.resourcesReleased(0, 4));
        try expectError(error.MissingTextDisposition, drop.pair(&joined));
        try expectError(error.MissingTextDisposition, last.pair(&joined));
        earlier = .{ .ended = end, .released = drop };
    }
}

test "text dispatch: strict assignment checks both deltas and keeps one outstanding identity" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const active = maskOf(.active);
    const spent = maskOf(.consumed);
    const prior = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
    const root = state.localHeap(0).?;
    var assignment = isa.makeInstruction(.assign, 1, 1, null, "");
    assignment.operands[0] = .{ .reg = 1 };
    assignment.operands[1] = .{ .reg = 0 };
    const evidence = LocalEvidence{
        .strict_owner = .{ .item = &assignment, .before = &.{ active, 0 }, .default_immutable = false },
        .scope = 5,
        .locks = &.{ 0, 0 },
        .origins = &.{ null, null },
    };
    const plan = try planLocal(&state, &assignment, &.{ active, 0 }, &.{ 0, 0 }, evidence);
    const delta = [_]regs.RegStateChange{
        .{ .reg = 0, .before = active, .after = spent },
        .{ .reg = 1, .before = 0, .after = active },
    };
    try testing.expect(plan == .action and plan.action == .move);
    for (0..2) |i| {
        try testing.expectError(error.UnexpectedChange, plan.commit(evidence, &state, &.{ spent, active }, delta[i..][0..1]));
        try testing.expect(state.current(0).?.ref.same(prior) and state.current(1) == null);
    }
    try plan.commit(evidence, &state, &.{ spent, active }, &delta);
    const next = state.current(1).?.ref;
    try testing.expect(state.current(0) == null and prior.generation != next.generation and state.localHeap(1).? == root);
    try testing.expect(state.outstanding() == 1 and !state.resourcesReleased(0, 2));
    const release = LocalPlan{ .action = .{ .release = next } };
    try release.commit(.{}, &state, &.{ spent, spent }, &.{.{ .reg = 1, .before = active, .after = spent }});
    try testing.expect(state.outstanding() == 0 and state.resourcesReleased(0, 2));
}

test "text dispatch: merged direct moves retire one holder without retiring the root" {
    const D = ExitPlan.DirectDisposition;
    const expectError = testing.expectError;
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    var joined = D.Joined.init(testing.allocator);
    defer joined.deinit();
    const acquire = ledger.Action{ .acquire = .{ .at = 0, .origin = .heap } };
    const prior = (try state.apply(acquire)).?;
    const birth = try (LocalPlan.Post{ .acquire = 0 }).confirm(acquire, &state, prior);
    try birth.pair(&joined);
    const proof = ledger.Ledger.Single.captureAt(&state, .heap, 0).?;
    const move = ledger.Action{ .move = .{ .from = prior, .to = 1 } };
    const next = (try state.apply(move)).?;
    const receipt = try (LocalPlan.Post{ .move = .{ .prior = proof, .to = 1 } }).confirm(move, &state, next);
    try testing.expect(receipt == .move and receipt.move.next.root == birth.acquire.root and
        receipt.move.prior.generation == prior.generation and receipt.move.next.generation == next.generation);

    // The final localized annotation must carry both edits at this site.
    const raw = isa.makeInstruction(.assign, 1, 1, null, "");
    var delta = [_]regs.RegStateChange{
        .{ .reg = 0, .before = maskOf(.active), .after = maskOf(.consumed) },
        .{ .reg = 1, .before = 0, .after = maskOf(.active) },
    };
    var actual = regs.AnnotatedInstruction{ .base = raw, .delta = .{ .changes = &delta }, .gas_step_cost = 1 };
    actual.base.operands[0] = .{ .reg = 1 };
    actual.base.operands[1] = .{ .reg = 0 };
    var slots = [_]D{.{}};
    var pending: []const D = &slots;
    try expectError(error.MissingTextDisposition, D.consume(&pending, &raw, &actual, &joined));
    try slots[0].record(&raw, receipt, &delta);
    actual.delta.changes = delta[1..];
    try expectError(error.WrongTextDisposition, D.consume(&pending, &raw, &actual, &joined));
    actual.delta.changes = &delta;
    const Difference = enum { prior, reused, other_root, source };
    for (std.enums.values(Difference)) |field| {
        slots[0].role = receipt;
        switch (field) {
            .prior => slots[0].role.move.prior.generation = next.generation,
            .reused => slots[0].role.move.next.generation = prior.generation,
            .other_root => slots[0].role.move.next.root = @fromBackingInt(8),
            .source => actual.base.operands[1] = .{ .reg = 2 },
        }
        try expectError(error.WrongTextDisposition, D.consume(&pending, &raw, &actual, &joined));
        actual.base.operands[1] = .{ .reg = 0 };
        try testing.expect(pending.len == 1 and joined.count() == 1 and joined.contains(0));
    }
    slots[0].role = receipt;
    try D.consume(&pending, &raw, &actual, &joined);
    try testing.expect(pending.len == 0 and joined.count() == 1 and !joined.contains(0));
    try expectError(error.MissingTextDisposition, D.consume(&pending, &raw, &actual, &joined));
    try expectError(error.MissingTextDisposition, (D.Confirmed{ .release = birth.acquire }).pair(&joined));
    const final = ledger.Ledger.Single.captureAt(&state, .heap, 1).?;
    const drop = ledger.Action{ .release = next };
    const updated = try state.apply(drop);
    const discharged = try (LocalPlan.Post{ .release = final }).confirm(drop, &state, updated);
    try discharged.pair(&joined);
    try testing.expect(joined.count() == 0);
    try state.checkExit();
}

test "text dispatch: local plans bind both sides before committing, with no fallback" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const active = maskOf(.active);
    const consumed = maskOf(.consumed);
    const flags = [_]u8{ 0, 0 };
    const acquire = LocalPlan{ .action = .{ .acquire = .{ .at = 0, .origin = .heap } } };
    try acquire.commit(.{}, &state, &.{ active, 0 }, &.{});
    const first = state.localHeap(0).?;
    const old = state.current(0).?.ref;
    const move = LocalPlan{ .action = .{ .move = .{ .from = old, .to = 1 } } };
    try testing.expectError(error.MissingConsumption, move.commit(.{}, &state, &.{ active, active }, &.{}));
    try testing.expectError(error.MissingDestination, move.commit(.{}, &state, &.{ consumed, 0 }, &.{}));
    try testing.expectEqual(first, state.localHeap(0).?);
    try testing.expect(state.current(1) == null);
    try move.commit(.{}, &state, &.{ consumed, active }, &.{});
    try testing.expectEqual(first, state.localHeap(1).?);
    try testing.expect(state.current(0) == null);
    try acquire.commit(.{}, &state, &.{ active, active }, &.{});
    const next = state.localHeap(0).?;
    try testing.expect(first != next);
    try testing.expectError(error.StaleBinding, move.commit(.{}, &state, &.{ consumed, active }, &.{}));
    try testing.expectEqual(first, state.localHeap(1).?);
    try testing.expectEqual(next, state.localHeap(0).?);

    var fence = isa.makeInstruction(.fence, 1, 1, null, "fence seq_cst");
    fence.atomic_ordering = .seq_cst;
    const plan = try planLocal(&state, &fence, &.{ active, active }, &flags, .{});
    try testing.expect(plan == .no_resource);
    try plan.commit(.{}, &state, &.{ active, active }, &.{});
    try testing.expectError(error.UnexpectedChange, plan.commit(.{}, &state, &.{ active, active }, &.{.{ .reg = 1, .before = 0, .after = active }}));
    const released = LocalPlan{ .action = .{ .release = state.current(1).?.ref } };
    try released.commit(.{}, &state, &.{ active, consumed }, &.{});
    try testing.expectEqual(1, state.outstanding());
    const unknown = LocalPlan{ .needs = .handoff };
    try unknown.commit(.{}, &state, &.{ consumed, consumed }, &.{.{ .reg = 0, .before = active, .after = consumed }});
    try testing.expect(state.current(0) == null);
    try testing.expectError(error.UnsettledDuty, state.checkExit());
}

const testing = std.testing;

test "text inventory: text forms cover the ISA with one explicit early-exit alias" {
    const kinds = std.meta.tags(isa.InstKind);
    var seen: [kinds.len]bool = @splat(false);
    for (std.meta.tags(text.LineKind)) |kind| {
        if (kind == .instruction) continue;
        if (kind == .unknown) {
            try testing.expectError(error.UnknownLine, classifyLine(kind, null));
            continue;
        }
        const line = try classifyLine(kind, null);
        if (line == .emitted) seen[@backingInt(line.emitted)] = true;
    }
    try testing.expectError(error.MissingForm, classifyLine(.instruction, null));
    for (std.meta.tags(text.InstructionForm)) |form| {
        if (form == .unknown) {
            try testing.expectError(error.UnknownForm, classifyLine(.instruction, form));
            continue;
        }
        const kind = (try classifyLine(.instruction, form)).emitted;
        try testing.expect(!seen[@backingInt(kind)]);
        seen[@backingInt(kind)] = true;
        if (form == .try_) {
            try testing.expectEqual(isa.InstKind.early_return, kind);
        } else try testing.expectEqualStrings(@tagName(form), @tagName(kind));
    }
    var declarations: usize = 0;
    var executable: usize = 0;
    for (kinds) |kind| {
        switch (site(kind)) {
            .declaration => declarations += 1,
            .label => try testing.expectEqual(isa.InstKind.label, kind),
            .execute => executable += 1,
        }
        try testing.expectEqual(kind != .try_, seen[@backingInt(kind)]);
        try testing.expectEqual(kind == .fence, rule(kind) == .no_resource);
    }
    try testing.expectEqual(std.meta.tags(sig.FunctionKind).len, declarations);
    try testing.expectEqual(kinds.len, executable + declarations + 1);
    try testing.expectEqual(rule(.early_return), rule(.try_));
    try testing.expectEqual(Rule.success_or_early_exit, rule(.early_return));
    try testing.expectEqual(Rule.normal_exit, rule(.return_));
    try testing.expectEqual(Rule.abnormal_exit, rule(.panic));
    try testing.expectEqual(Rule.abnormal_exit, rule(.panic_msg));
    try testing.expectEqual(Rule.read_write, rule(.memcpy));
    try testing.expectEqual(Rule.read_write, rule(.memmove));
    try testing.expectEqual(Rule.write, rule(.memset));
}

test "text inventory: typed operations and formal capabilities do not grant implicit copies" {
    for (std.meta.tags(isa.OpKind)) |op| {
        try testing.expectEqual(op == .bitcast, operation(op) == .preserve_origin);
    }
    const plain = sig.ParamSpec{ .name = "count", .ty = .i32, .cap = .by_value };
    var wrapped = plain;
    wrapped.nominal = "Ticket";
    try testing.expectEqual(Parameter.scalar, parameter(plain));
    try testing.expectEqual(Parameter.owner, parameter(wrapped));
    try testing.expectEqual(Parameter.owner, parameter(.{ .name = "item", .ty = .ptr, .cap = .move }));
    try testing.expectEqual(Parameter.incoming_loan, parameter(.{ .name = "view", .ty = .ptr, .cap = .borrow }));
    try testing.expectEqual(Parameter.unsupported_boundary, parameter(.{ .name = "external", .ty = .ptr, .cap = .raw }));
}

test "text inventory: ordinary flattened local actions select exactly one ledger transition" {
    const source =
        \\@export route_by_assign(weight: u64) -> ^ptr:
        \\    parcel = alloc 8
        \\    store parcel+0, weight as u64
        \\    label = &parcel
        \\    observed = load label+0 as u64
        \\    !label
        \\    !observed
        \\    delivery = parcel
        \\    return delivery
        \\
        \\@export route_by_release(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, weight as u64
        \\    label = &parcel
        \\    measured = load label+0 as u64
        \\    !label
        \\    !measured
        \\    !parcel
        \\    return weight
    ;
    const Expected = enum { declaration, acquire, access, lend, end, value, move, release, exit };
    const steps = [_]Expected{
        .declaration, .acquire, .access, .lend, .access, .end, .value, .move,    .exit,
        .declaration, .acquire, .access, .lend, .access, .end, .value, .release, .exit,
    };
    var flat = try @import("../flattener.zig").flatten(testing.allocator, source);
    defer flat.deinit(testing.allocator);
    try testing.expectEqual(steps.len, flat.instructions.len);
    for (0..2) |i| {
        var session: ledger.Session = .{};
        var state = session.start(testing.allocator);
        defer state.deinit();
        const start = 9 * i;
        for (steps[start..][0..9], flat.instructions[start..][0..9]) |expected, *item| {
            const parsed = text.classifyLine(item.raw_text);
            const line = try classifyLine(parsed.kind, parsed.inst_form);
            try testing.expectEqual(item.kind, line.emitted);
            const result = localAction(&state, item, .{ .scope = 1 });
            switch (expected) {
                .declaration => try testing.expectError(error.NeedsContract, result),
                .access => try testing.expectError(error.NeedsAccessProof, result),
                .value => try testing.expectError(error.NeedsValueProof, result),
                .exit => try testing.expectError(error.NeedsSuccessors, result),
                .acquire, .lend, .end, .move, .release => {
                    const action = (try result) orelse return error.TestUnexpectedResult;
                    try testing.expectEqualStrings(@tagName(expected), @tagName(action));
                    _ = try state.apply(action);
                    try testing.expectEqual(@as(usize, if (expected == .release) 0 else 1), state.outstanding());
                },
            }
        }
        // This is the local projection, NOT a whole-function approval:
        // a returned owner still needs the separate exit proof.
        if (i == 0) try testing.expectError(error.UnsettledDuty, state.checkExit()) else try state.checkExit();
    }
}

test "text dispatch: strict direct loans require exactly the sparse root and view edits" {
    const view = maskOf(.active) | maskOf(.borrow_view);
    for ([_]bool{ false, true }) |immutable| {
        var session: ledger.Session = .{};
        var state = session.start(testing.allocator);
        defer state.deinit();
        // Put the two views on opposite sides of the owner in slot order.
        const root = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
        const id = state.localHeap(1).?;
        const active = regs.allocDefaultMask(immutable);
        const read = maskOf(.locked_read) | (active & maskOf(.immutable));
        const snapshots = [_][3]u16{
            .{ 0, active, 0 },
            .{ view, read, 0 },
            .{ view, read, view },
            .{ 0, read, view },
            .{ 0, active, 0 },
        };
        var origins = [_]?u32{ null, null, null };
        var locks = [_]u16{ 0, 0, 0 };
        for ([_]u32{ 0, 2, 0, 2 }, [_]u16{ 1, 2, 1, 0 }, [_]usize{ 2, 1, 1, 2 }, 0..) |slot, count, edits, i| {
            const opening = i < 2;
            var item = isa.makeInstruction(if (opening) .borrow else .release, 1, 1, null, "");
            item.operands[0] = .{ .reg = slot };
            if (opening) {
                item.operands[1] = .{ .reg = 1 };
                item.operands[2] = .{ .text = "read" };
                item.operands[3] = .{ .cap_prefix = .borrow };
            }
            const before = &snapshots[i];
            const after = &snapshots[i + 1];
            const evidence = LocalEvidence{
                .scope = 31,
                .origins = &origins,
                .locks = &locks,
                .strict_owner = .{ .item = &item, .before = before, .default_immutable = immutable, .direct_dispositions = true },
            };
            const plan = try planLocal(&state, &item, before, &.{ 0, 0, 0 }, evidence);
            const prior = try state.directCount(root);
            origins[slot] = if (opening) 1 else null;
            locks[1] = count;
            var delta = try @import("clear_borrow_ctx.zig").diffState(testing.allocator, before, after);
            defer delta.deinit(testing.allocator);
            try testing.expectEqual(edits, delta.changes.len);
            try testing.expectError(error.UnexpectedChange, plan.commit(evidence, &state, after, delta.changes[0 .. edits - 1]));
            if (edits == 1) {
                const extra = [_]regs.RegStateChange{ .{ .reg = 1, .before = read, .after = read }, delta.changes[0] };
                try testing.expectError(error.UnexpectedChange, plan.commit(evidence, &state, after, &extra));
            }
            try testing.expectEqual(prior, try state.directCount(root));
            const effect = (try LocalPlan.checkLoan(plan.action, evidence, &state, after, delta.changes)).?;
            try plan.commit(evidence, &state, after, delta.changes);
            if (opening) {
                const opened = state.current(slot).?.ref;
                try testing.expect(effect == .open_view and effect.open_view.owner.same(root) and
                    effect.open_view.token == id and effect.open_view.at == slot and effect.open_view.count == count);
                const confirmed = try effect.confirm(plan.action, &state, opened);
                try testing.expect(confirmed == .open_view and confirmed.open_view.parent.root == id);
                var wrong = effect;
                wrong.open_view.count += 1;
                try testing.expectError(error.MissingProof, wrong.confirm(plan.action, &state, opened));
                try testing.expectError(error.MissingDestination, effect.confirm(plan.action, &state, null));
            } else {
                try testing.expect(effect == .end_view and effect.end_view.owner.same(root) and
                    effect.end_view.token == id and effect.end_view.view.place == slot and effect.end_view.remaining == count);
                const confirmed = try effect.confirm(plan.action, &state, null);
                try testing.expect(confirmed == .end_view and confirmed.end_view.parent.root == id);
                var wrong = effect;
                wrong.end_view.remaining += 1;
                try testing.expectError(error.MissingLocalDischarge, wrong.confirm(plan.action, &state, null));
                wrong = effect;
                wrong.end_view.view.generation = root.generation;
                try testing.expectError(error.MissingLocalDischarge, wrong.confirm(plan.action, &state, null));
            }
            try testing.expectEqual(@as(u32, count), try state.directCount(root));
            try testing.expect(state.localHeap(1) == id and state.outstanding() == 1);
        }
        _ = try state.apply(.{ .release = root });
        try state.checkExit();
    }
}

test "text dispatch: typed local loans carry one duty across sibling and exclusive views" {
    const active = maskOf(.active);
    const read = maskOf(.locked_read);
    const write = maskOf(.locked_mut);
    const view = active | maskOf(.borrow_view);
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const root = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
    const id = state.localHeap(0).?;
    var origins = [_]?u32{ null, 0, null };
    var locks = [_]u16{ 1, 0, 0 };
    const evidence = LocalEvidence{ .scope = 31, .origins = &origins, .locks = &locks };
    const first = LocalPlan{ .action = .{ .lend = .{ .from = root, .to = 1, .access = .shared, .scope = 31 } } };
    const second = LocalPlan{ .action = .{ .lend = .{ .from = root, .to = 2, .access = .shared, .scope = 31 } } };
    var different = evidence;
    different.scope = 32;
    try testing.expectError(error.MissingScope, first.commit(different, &state, &.{ read, view, 0 }, &.{}));
    try testing.expectEqual(0, try state.directCount(root));
    try first.commit(evidence, &state, &.{ read, view, 0 }, &.{});
    const left = state.current(1).?.ref;
    try testing.expectError(error.MissingScope, state.directParent(left, null));
    origins[2] = 0;
    try testing.expectError(error.MissingEvidence, second.commit(evidence, &state, &.{ read, view, view }, &.{}));
    try testing.expect(state.current(2) == null);
    locks[0] = 2;
    try second.commit(evidence, &state, &.{ read, view, view }, &.{});
    try testing.expectEqual(1, state.outstanding());
    try testing.expectEqual(2, try state.directCount(root));
    const right = state.current(2).?.ref;
    const end_left = LocalPlan{ .action = .{ .end = left } };
    const end_right = LocalPlan{ .action = .{ .end = right } };
    origins[1] = null;
    locks[0] = 1;
    try end_left.commit(evidence, &state, &.{ read, 0, view }, &.{});
    try testing.expectEqual(1, try state.directCount(root));
    try testing.expect(state.current(2).?.is_loan);
    origins[2] = null;
    locks[0] = 0;
    try end_right.commit(evidence, &state, &.{ active, 0, 0 }, &.{});

    const exclusive = LocalPlan{ .action = .{ .lend = .{ .from = root, .to = 1, .access = .exclusive, .scope = 31 } } };
    locks[0] = 1;
    origins[1] = 0;
    try testing.expectError(error.MissingEvidence, exclusive.commit(evidence, &state, &.{ read, view, 0 }, &.{}));
    try exclusive.commit(evidence, &state, &.{ write, view, 0 }, &.{});
    const end_exclusive = LocalPlan{ .action = .{ .end = state.current(1).?.ref } };
    origins[1] = null;
    locks[0] = 0;
    try testing.expectError(error.StaleBinding, end_left.commit(evidence, &state, &.{ active, 0, 0 }, &.{}));
    try end_exclusive.commit(evidence, &state, &.{ active, 0, 0 }, &.{});
    try testing.expectEqual(id, state.localHeap(0).?);
    try testing.expectEqual(1, state.outstanding());
    _ = try state.apply(.{ .release = root });
    try state.checkExit();
}

test "text dispatch: only a matching checked store plans a container receipt" {
    const source =
        \\@export route_by_transfer(weight: u64) -> ^ptr:
        \\    box = alloc 8
        \\    item = alloc 8
        \\    store item+0, weight as u64
        \\    ticket = &item
        \\    measured = load ticket+0 as u64
        \\    !ticket
        \\    !measured
        \\    store box+0, item as ptr
        \\    transfer box, item
        \\    return box
    ;
    var flat = try @import("../flattener.zig").flatten(testing.allocator, source);
    defer flat.deinit(testing.allocator);
    try testing.expectEqual(11, flat.instructions.len);
    const store = &flat.instructions[8];
    const transfer = &flat.instructions[9];
    const box = try place(flat.instructions[1].operands[0]);
    const item = try place(flat.instructions[2].operands[0]);
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    _ = try state.apply(.{ .acquire = .{ .at = box, .origin = .heap } });
    _ = try state.apply(.{ .acquire = .{ .at = item, .origin = .heap } });
    const end = @as(usize, @max(box, item)) + 1;
    const masks = try testing.allocator.alloc(u16, end);
    defer testing.allocator.free(masks);
    const flags = try testing.allocator.alloc(u8, end);
    defer testing.allocator.free(flags);
    @memset(flags, 0);
    @memset(masks, 0);
    masks[item] = maskOf(.active);
    masks[box] = maskOf(.active);
    const known = CheckedStore.capture(&state, store, item, flags) orelse return error.TestUnexpectedResult;
    const evidence = LocalEvidence{ .previous_store = known };
    const absent = try planLocal(&state, transfer, masks, flags, .{});
    try testing.expect(absent == .needs and absent.needs == .into_container);
    const plan = try planLocal(&state, transfer, masks, flags, evidence);
    try testing.expect(plan == .action and plan.action == .handoff);
    masks[item] = maskOf(.consumed);
    try testing.expectError(error.MissingDestination, plan.commit(evidence, &state, masks, &.{}));
    try testing.expectEqual(2, state.outstanding());
    masks[box] |= maskOf(.owns_children);
    try testing.expectError(error.MissingProof, plan.commit(.{}, &state, masks, &.{}));
    try testing.expectEqual(2, state.outstanding());
    try plan.commit(evidence, &state, masks, &.{});
    try testing.expect(state.receivedAt(box) and state.current(item) == null);
    try testing.expectEqual(1, state.outstanding());
}

test "text dispatch: a final owned result hands the current heap duty to the caller exactly once" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const first = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
    const root = state.localHeap(0).?;
    const moved = (try state.apply(.{ .move = .{ .from = first, .to = 1 } })).?;
    const decl = sig.FunctionSig{
        .id = 9,
        .name = "deliver",
        .params = &.{},
        .reg_ids = &.{ 17, 18 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .ptr,
        .return_cap = .move,
    };
    const active = maskOf(.active);
    const consumed = maskOf(.consumed);
    const owner = regs.LabelStateChange{ .reg = 1, .state = active, .flags = 0, .locks = 0 };
    const result = ResultSite.capture(&state, &decl, owner, "parcel", .export_decl).?;
    try testing.expect(result.from.same(moved));
    const evidence = LocalEvidence{ .result = result, .scope = decl.id };
    var item = isa.makeInstruction(.return_, 1, 1, null, "return parcel");
    const flags = [_]u8{ 0, 0 };
    const before = [_]u16{ consumed, active };
    const after = [_]u16{ consumed, consumed };
    for ([_]isa.Operand{ .{ .reg = 1 }, .{ .text = "parcel" } }) |op| {
        var edge = try state.fork();
        defer edge.deinit();
        item.operands[0] = op;
        const plan = try planLocal(&edge, &item, &before, &flags, evidence);
        try testing.expect(plan == .action and plan.action == .handoff and plan.action.handoff.recipient.? == .caller);
        try testing.expectError(error.MissingProof, plan.commit(.{}, &edge, &after, &.{}));
        var other = evidence;
        other.scope = decl.id + 1;
        try testing.expectError(error.MissingScope, plan.commit(other, &edge, &after, &.{}));
        try testing.expectError(error.MissingConsumption, plan.commit(evidence, &edge, &before, &.{}));
        const loan = (try edge.apply(.{ .lend = .{ .from = moved, .to = 2, .scope = decl.id, .access = .shared } })).?;
        try testing.expectError(error.BorrowConflict, plan.commit(evidence, &edge, &after, &.{}));
        _ = try edge.apply(.{ .end = loan });
        try testing.expectEqual(root, edge.localHeap(1).?);
        try plan.commit(evidence, &edge, &after, &.{});
        try testing.expect(edge.resources.get(root).?.duty.handed == .caller);
        try edge.checkExit();
        const next = (try edge.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
        try testing.expectError(error.StaleBinding, plan.commit(evidence, &edge, &after, &.{}));
        try testing.expect(edge.current(1).?.ref.same(next));
    }
    try testing.expectEqual(root, state.localHeap(1).?);
    const unresolved = try planLocal(&state, &item, &before, &flags, .{ .scope = decl.id });
    try testing.expect(unresolved == .needs and unresolved.needs == .normal_exit);
    try testing.expect(ResultSite.capture(&state, &decl, owner, "parcel", .label) == null);
    var other = decl;
    other.return_fallible = true;
    try testing.expect(ResultSite.capture(&state, &other, owner, "parcel", null) == null);
    other = decl;
    other.return_cap = .borrow;
    try testing.expect(ResultSite.capture(&state, &other, owner, "parcel", null) == null);
    other = decl;
    other.return_nominal = "Box";
    try testing.expect(ResultSite.capture(&state, &other, owner, "parcel", null) == null);
    var input = session.start(testing.allocator);
    defer input.deinit();
    _ = try input.apply(.{ .acquire = .{ .at = 1, .origin = .owned_parameter } });
    try testing.expect(ResultSite.capture(&input, &decl, owner, "parcel", null) == null);
}

test "text dispatch: a requested single formal is not a receiver proof" {
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const ref = (try state.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const resource = state.localHeap(1).?;
    const caller = sig.FunctionSig{
        .id = 9,
        .name = "deliver",
        .params = &.{},
        .reg_ids = &.{ 17, 18, 19 },
        .kind = .exported,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .ptr,
        .return_cap = .move,
    };
    const formal = sig.ParamSpec{ .name = "book", .ty = .ptr, .cap = .move };
    const target = sig.FunctionSig{
        .id = 4,
        .name = "keep",
        .params = &.{formal},
        .reg_ids = &.{27},
        .param_ids = &.{27},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .ptr,
        .return_cap = .move,
    };
    const active = maskOf(.active);
    const owner = regs.LabelStateChange{ .reg = 1, .state = active, .flags = 0, .locks = 0 };
    var receivers = Receivers{};
    defer receivers.deinit(testing.allocator);
    try receivers.request(testing.allocator, target.name);
    try testing.expect(ArgumentSite.capture(&state, &caller, owner, &receivers, &target, 2) == null);
    const checked = Receivers.formal(&target).?;
    receivers.entries.getPtr(target.name).?.* = .{ .owned = checked };
    var other = target;
    other.kind = .external;
    try testing.expect(Receivers.formal(&other) == null);
    other = target;
    other.params = &.{ formal, formal };
    try testing.expect(Receivers.formal(&other) == null);
    other = target;
    other.id = 5;
    try testing.expect(ArgumentSite.capture(&state, &caller, owner, &receivers, &other, 2) == null);
    try testing.expect(ArgumentSite.capture(&state, &caller, owner, &receivers, &target, 1) == null);
    var unknown = owner;
    unknown.reg = 0;
    try testing.expect(ArgumentSite.capture(&state, &caller, unknown, &receivers, &target, 2) == null);
    const site_proof = ArgumentSite.capture(&state, &caller, owner, &receivers, &target, 2).?;
    try testing.expect(site_proof.from.same(ref));

    const direct = isa.makeInstruction(.call, 1, 1, null, "result = call @keep(^book)");
    const ev = LocalEvidence{ .scope = caller.id, .argument = site_proof };
    const masks = [_]u16{ 0, active, 0 };
    const flags = [_]u8{ 0, 0, 0 };
    const after = [_]u16{ 0, maskOf(.consumed), 0 };
    const step = try planLocal(&state, &direct, &masks, &flags, ev);
    try testing.expect(step == .action and step.action == .handoff);
    try testing.expectError(error.MissingConsumption, step.commit(ev, &state, &masks, &.{}));
    var different = ev;
    different.argument.?.target.symbol = 7;
    try testing.expectError(error.MissingDestination, step.commit(different, &state, &after, &.{}));
    try testing.expectEqual(resource, state.localHeap(1).?);
    // A receiver proof alone is still a one-way handoff, even with
    // a fresh result and identical parameter and return types.
    try testing.expect(site_proof.returned_by == null);
    var tracked = try state.fork();
    defer tracked.deinit();
    const fresh = regs.LabelStateChange{ .reg = 2, .state = 0, .flags = 0, .locks = 0 };
    receivers.entries.getPtr(target.name).?.* = .{ .returns_input = checked };
    const paired = ArgumentSite.capture(&tracked, &caller, owner, &receivers, &target, 2).?;
    const event = LocalEvidence{ .scope = caller.id, .argument = paired };
    const checked_step = try planLocal(&tracked, &direct, &masks, &flags, event);
    const input = (try checked_step.commitArgument(event, &tracked, &after, fresh)).?;
    const transition = LocalPlan{ .returned_input = input };
    const changed = [_]regs.RegStateChange{
        .{ .reg = 1, .before = active, .after = maskOf(.consumed) },
        .{ .reg = 2, .before = 0, .after = active },
    };
    const completed = [_]u16{ 0, maskOf(.consumed), active };
    var wrong = transition;
    wrong.returned_input.site.target.symbol += 1;
    try testing.expectError(error.MissingProof, wrong.commit(event, &tracked, &completed, &changed));
    wrong = transition;
    wrong.returned_input.to = 0;
    try testing.expectError(error.MissingDestination, wrong.commit(event, &tracked, &completed, &changed));
    try testing.expectError(error.UnexpectedChange, transition.commit(event, &tracked, &completed, changed[0..1]));
    try testing.expectEqual(resource, tracked.localHeap(1).?);
    try testing.expect(tracked.current(2) == null);
    try transition.commit(event, &tracked, &completed, &changed);
    try testing.expectEqual(resource, tracked.localHeap(2).?);
    try testing.expectEqual(1, tracked.outstanding());
    try testing.expect(tracked.current(1) == null);
    try testing.expectError(error.StaleBinding, transition.commit(event, &tracked, &completed, &changed));
    _ = try tracked.apply(.{ .release = tracked.current(2).?.ref });
    try tracked.checkExit();

    try step.commit(ev, &state, &after, &.{});
    try testing.expectEqualDeep(checked, state.resources.get(resource).?.duty.handed.callee);
    try testing.expect(state.current(2) == null);
    try testing.expectError(error.StaleBinding, step.commit(ev, &state, &after, &.{}));
    const boundary = try planLocal(&state, &direct, &masks, &flags, .{});
    try testing.expect(boundary == .boundary);
    try boundary.commit(.{}, &state, &after, &.{});
    try testing.expectError(error.MissingEvidence, state.checkExit());
}

test "text ledger: a scalar failure exit sees the original obligation, not a later settlement" {
    const param = sig.ParamSpec{ .name = "cents", .ty = .u64, .cap = .by_value };
    const leaf = sig.FunctionSig{
        .id = 4,
        .name = "subtotal",
        .params = &.{param},
        .reg_ids = &.{31},
        .param_ids = &.{31},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u64,
        .return_cap = null,
        .return_fallible = true,
    };
    var caller = leaf;
    caller.id = 17;
    caller.reg_ids = &.{ 31, 32, 33, 34 };
    var checked = Receivers{};
    defer checked.deinit(testing.allocator);
    try checked.request(testing.allocator, leaf.name);
    try testing.expect(ScalarPair.capture(&caller, 0, &checked, &leaf, 1, 2) == null);
    const formal = Receivers.scalar(&leaf).?;
    checked.entries.getPtr(leaf.name).?.* = .{ .owned = formal };
    try testing.expect(ScalarPair.capture(&caller, 0, &checked, &leaf, 1, 2) == null);
    checked.entries.getPtr(leaf.name).?.* = .{ .scalar = formal };
    try testing.expect(ScalarPair.capture(&caller, 0, &checked, &leaf, 1, 1) == null);
    var changed = leaf;
    changed.id += 1;
    try testing.expect(ScalarPair.capture(&caller, 0, &checked, &changed, 1, 2) == null);
    changed = leaf;
    changed.return_cap = .borrow;
    try testing.expect(ScalarPair.capture(&caller, 0, &checked, &changed, 1, 2) == null);

    const pair = ScalarPair.capture(&caller, 0, &checked, &leaf, 1, 2).?;
    const active = maskOf(.active);
    const maybe = maskOf(.fallible);
    var session: ledger.Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const owner = (try state.apply(.{ .acquire = .{ .at = 3, .origin = .heap } })).?;
    const call = LocalPlan{ .scalar_call = pair };
    const ev = LocalEvidence{ .scope = caller.id };
    try call.commit(ev, &state, &.{ active, maybe, 0, active }, &.{.{ .reg = 1, .before = 0, .after = maybe }});
    const early = state.exit();
    try testing.expect(early.owed.same(owner));
    _ = try state.apply(.{ .release = owner });
    try testing.expect(state.exit() == .settled);
    try testing.expect(early.owed.same(owner));
    const success = LocalPlan{ .scalar_unwrap = pair };
    try testing.expectError(error.UnexpectedChange, success.commit(ev, &state, &.{ active, maybe, active, 0 }, &.{}));
    try testing.expectError(error.MissingProof, success.commit(.{}, &state, &.{ active, maybe, active, 0 }, &.{}));
}

test "text dispatch: exact terminal pairs cannot be replaced by last success" {
    const expect = std.testing.expect;
    const T = ExitCoverage;
    // Opaque live identities, never interpreted as instructions.
    var sites: [9]isa.Instruction = undefined;
    var issuers = [_]u8{ 1, 1 };
    var session: ledger.Session = .{};
    var book = session.start(std.testing.allocator);
    defer book.deinit();
    const owner = (try book.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const decl = sig.FunctionSig{
        .name = "fee",
        .id = 2,
        .kind = .exported,
        .params = &.{.{ .name = "priority", .ty = .u8, .cap = .by_value }},
        .return_cap = null,
        .return_ty = .u16,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{4},
        .reg_ids = &.{ 4, 5 },
    };
    var other = decl;
    const root = T.Origin{
        .signature = &decl,
        .control = IntegerBinding.formal(&book, &decl, 0).?,
        .duties = .{ .single = .{ .ref = owner, .root = book.localHeap(1).? } },
    };
    const scope = ExitPlan.Scope{ .issuer = &issuers[0], .decl = &decl, .input = &sites };
    const plan = ExitPlan{
        .scope = scope,
        .fork = .{
            .branch = &sites[2],
            .successors = .{ 17, 14 },
            .flow = .{ .separate = .{
                .{ .head = &sites[3], .label = 14, .release = &sites[4], .terminal = &sites[5], .result = .{ .amount = 3 } },
                .{ .head = &sites[6], .label = 17, .release = &sites[7], .terminal = &sites[8], .result = .{ .amount = 7 } },
            } },
        },
    };
    var rows: [2]T.Receipt = undefined;
    for (&rows, plan.fork.?.flow.separate) |*row, arm| row.* = .{
        .discharge = .{ .origin = root, .label = arm.label, .release = arm.release },
        .terminal = arm.terminal,
        .result = .{ .domain = &session, .scope = decl.id, .ty = .u16, .source = .{ .decimal = arm.result.amount } },
    };
    const events = [_]ExitPlan.Event{
        .{ .edge = .{ .from = &sites[2], .operand = 0, .target = 17 } },
        .{ .edge = .{ .from = &sites[2], .operand = 1, .target = 14 } },
        .{ .restored = .{ .head = &sites[3], .label = 14 } },
        .{ .terminal = &sites[5] },
        .{ .restored = .{ .head = &sites[6], .label = 17 } },
        .{ .terminal = &sites[8] },
    };
    // Matching control events in the absence of real terminal evidence
    // still cannot establish local discharge. Order and identity matter.
    const draft = T{ .plan = &plan };
    var empty = draft;
    for (events) |event| try expect(empty.observe(scope, event, if (event == .terminal) null else root));
    try expect(empty.seal() == null);
    for (events, 0..) |event, i| {
        var missing = draft;
        var repeated = draft;
        for (events, 0..) |current, j| {
            if (current == .terminal) {
                const row = rows[if (j == 3) @as(usize, 0) else 1];
                if (i != j) _ = missing.record(scope, row);
                _ = repeated.record(scope, row);
                if (i == j) try expect(!repeated.record(scope, row));
            } else {
                if (i != j) _ = missing.observe(scope, current, root);
                _ = repeated.observe(scope, current, root);
                if (i == j) try expect(!repeated.observe(scope, event, root));
            }
        }
        try expect(missing.seal() == null and repeated.seal() == null);
    }
    const Change = enum { issuer, signature, input, ordinal, target, restored, from };
    for (std.enums.values(Change)) |what| {
        var changed = draft;
        var source = scope;
        var steps = events;
        switch (what) {
            .issuer => source.issuer = &issuers[1],
            .signature => source.decl = &other,
            .input => source.input = sites[1..],
            .ordinal => steps[0].edge.operand = 1,
            .target => steps[1].edge.target = 17,
            .restored => steps[2].restored.head = &sites[6],
            .from => steps[0].edge.from = &sites[1],
        }
        for (steps) |event| _ = changed.observe(source, event, if (event == .terminal) null else root);
        try expect(changed.invalid and changed.seal() == null);
    }
    var opened = draft;
    for (events[0..3]) |event| try expect(opened.observe(scope, event, root));
    var reversed = opened;
    try expect(!reversed.record(scope, rows[1]) and !reversed.record(scope, rows[0]) and reversed.seal() == null);
    var partial = opened;
    try expect(partial.record(scope, rows[0]) and partial.seal() == null);
    try expect(partial.observe(scope, events[4], root) and partial.seal() == null);
    var good = partial;
    try expect(good.record(scope, rows[1]) and good.seal() != null);
    // These are abstract annotation records for the two checked rows
    // above. Both masks coincide; neither terminal can sign for the other.
    const D = ExitPlan.DirectDisposition;
    const key = D.Owner.capture(owner, root.duties.single.root);
    const active = maskOf(.active);
    const acquired = regs.RegStateChange{ .reg = key.at, .before = 0, .after = active };
    const spent = regs.RegStateChange{ .reg = key.at, .before = active, .after = maskOf(.consumed) };
    var slots = [_]D{ .{}, .{}, .{} };
    var merged = plan;
    merged.direct = .{ .count = slots.len, .slots = &slots };
    sites[1] = isa.makeInstruction(.alloc, 1, 1, null, "");
    sites[4] = isa.makeInstruction(.release, 1, 1, null, "");
    sites[7] = sites[4];
    try slots[0].record(&sites[1], .{ .acquire = key }, &.{acquired});
    var edits = [_]regs.RegStateChange{acquired};
    var actual = regs.AnnotatedInstruction{ .base = sites[1], .delta = .{ .changes = &edits }, .gas_step_cost = 1 };
    actual.base.operands[0] = .{ .reg = key.at };
    var pending: []const D = &slots;
    try merged.consumeSeparate(&pending, &sites[1], &actual);
    const expectError = std.testing.expectError;
    actual.base.kind = .release;
    edits[0] = spent;
    for (good.receipts, 0..) |signed, i| {
        const row = signed.?;
        const release = row.discharge.?.release;
        const slot = &slots[i + 1];
        try slot.record(release, .{ .release = key }, &.{spent});
        try expectError(error.WrongTextDisposition, merged.consumeSeparate(&pending, release, &actual));
        try expectError(error.WrongTextDisposition, slot.bindReturn(rows[1 - i]));
        try slot.bindReturn(row);
        try expectError(error.WrongTextDisposition, slot.bindReturn(row));
        const saved = slot.*;
        const Mismatch = enum { label, terminal, amount, token, generation, edit, missing };
        for (std.enums.values(Mismatch)) |field| {
            const receipt = &slot.role.returned;
            switch (field) {
                .label => receipt.label = rows[1 - i].discharge.?.label,
                .terminal => receipt.terminal = rows[1 - i].terminal,
                .amount => receipt.amount = rows[1 - i].result.source.decimal,
                .token => receipt.key.root = @fromBackingInt(0),
                .generation => receipt.key.generation = @fromBackingInt(0),
                .edit => edits[0].before = 0,
                .missing => slot.source = null,
            }
            if (field == .missing)
                try expectError(error.MissingTextDisposition, merged.consumeSeparate(&pending, release, &actual))
            else
                try expectError(error.WrongTextDisposition, merged.consumeSeparate(&pending, release, &actual));
            try expect(pending.len == 2 - i);
            slot.* = saved;
            edits[0] = spent;
        }
        try merged.consumeSeparate(&pending, release, &actual);
    }
    try expect(pending.len == 0);
    try expect(!good.record(scope, rows[1]) and good.seal() == null);
    const later = (try book.apply(.{ .acquire = .{ .at = 2, .origin = .heap } })).?;
    const Difference = enum { repeated, release, terminal, signature, control, generation, object, result, amount, absent };
    for (std.enums.values(Difference)) |what| {
        var test_case = partial;
        var wrong = rows[1];
        switch (what) {
            .repeated => wrong = rows[0],
            .absent => wrong.discharge = null,
            .release => wrong.discharge.?.release = rows[0].discharge.?.release,
            .terminal => wrong.terminal = rows[0].terminal,
            .signature => wrong.discharge.?.origin.signature = &other,
            .control => wrong.discharge.?.origin.control.symbol += 1,
            .generation => wrong.discharge.?.origin.duties.single.ref.generation = later.generation,
            .object => wrong.discharge.?.origin.duties.single.root = book.localHeap(2).?,
            .result => wrong.result.ty = .i16,
            .amount => wrong.result.source.decimal = 3,
        }
        try expect(!test_case.record(scope, wrong));
        try expect(!test_case.record(scope, rows[1]) and test_case.seal() == null);
    }
    // A direct path can only spend its sole terminal obligation.
    const single = ExitPlan{ .scope = scope };
    var leaf = T{ .plan = &single };
    var finish = rows[1];
    finish.discharge = null;
    try expect(leaf.seal() == null);
    try expect(leaf.record(scope, finish) and leaf.seal() != null);
    try expect(!leaf.record(scope, finish) and leaf.seal() == null);
}

test "text dispatch: same root at the same place requires this path's final holder" {
    const T = ExitCoverage;
    const expect = std.testing.expect;
    var session: ledger.Session = .{};
    var base = session.start(std.testing.allocator);
    defer base.deinit();
    const initial = (try base.apply(.{ .acquire = .{ .at = 2, .origin = .heap } })).?;
    const root = base.localHeap(2).?;

    // Two genuine local transitions, not two different source programs.
    // Both ranges balance and the root, place and session all agree.
    var left = try base.fork();
    defer left.deinit();
    var right = try base.fork();
    defer right.deinit();
    var drops: [2]T.Drop = undefined;
    for ([_]*ledger.Ledger{ &left, &right }, &drops) |side, *drop| {
        const next = (try side.apply(.{ .move = .{ .from = initial, .to = 1 } })).?;
        drop.* = .{ .ref = next, .root = root };
        _ = try side.apply(.{ .release = next });
        try expect(side.resourcesReleased(1, 3) and T.releasedRange(side, drop.*, 1, 3));
    }
    try expect(drops[0].ref.generation != drops[1].ref.generation);
    try expect(!T.releasedRange(&left, drops[1], 1, 3) and !T.releasedRange(&right, drops[0], 1, 3));

    // Only the actual post-invariant release of the carried owner can
    // yield a normal exit receipt, not a balanced temporary in the trial.
    var header = ledger.Incoming{ .expected = 2 };
    defer header.deinit();
    try header.observe(&base);
    var body = (try header.beginTrial()).?;
    defer body.deinit();
    const local = (try body.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const temp = T.Drop{ .ref = local, .root = body.localHeap(1).? };
    _ = try body.apply(.{ .release = local });
    try expect(!T.exactRelease(&body, temp));
    try expect(header.confirmTrial(&body) != null);
    _ = try body.apply(.{ .release = initial });
    try expect(body.resourcesReleased(1, 3) and !T.exactRelease(&body, temp));
    try expect(T.exactRelease(&body, .{ .ref = initial, .root = root }));
}

test "text dispatch: both exact committed predecessors must reach the common release" {
    const expect = std.testing.expect;
    const T = ExitCoverage;
    // Source and declaration identities only; no instruction here is executed.
    var sites: [10]isa.Instruction = undefined;
    var issuer: u8 = 0;
    const decl = sig.FunctionSig{
        .name = "delivery",
        .id = 2,
        .kind = .exported,
        .params = &.{.{ .name = "priority", .ty = .u8, .cap = .by_value }},
        .return_cap = null,
        .return_ty = .u16,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{4},
        .reg_ids = &.{ 4, 5 },
    };
    const scope = ExitPlan.Scope{ .issuer = &issuer, .decl = &decl, .input = &sites };
    const plan = ExitPlan{ .scope = scope, .fork = .{
        .branch = &sites[2],
        .successors = .{ 17, 14 },
        .flow = .{ .joined = .{
            .incoming = .{
                .{ .head = &sites[3], .label = 14, .jump = &sites[4] },
                .{ .head = &sites[5], .label = 17, .jump = &sites[6] },
            },
            .exit = .{ .head = &sites[7], .label = 22, .release = &sites[8], .terminal = &sites[9], .result = .{ .amount = 5 } },
        } },
    } };
    const steps = [_]ExitPlan.Event{
        .{ .edge = .{ .from = &sites[2], .operand = 0, .target = 17 } },
        .{ .edge = .{ .from = &sites[2], .operand = 1, .target = 14 } },
        .{ .restored = .{ .head = &sites[3], .label = 14 } },
        .{ .edge = .{ .from = &sites[4], .operand = 0, .target = 22, .predecessor = 14 } },
        .{ .restored = .{ .head = &sites[5], .label = 17 } },
        .{ .edge = .{ .from = &sites[6], .operand = 0, .target = 22, .predecessor = 17 } },
        .{ .restored = .{ .head = &sites[7], .label = 22, .predecessors = 2 } },
    };
    var session: ledger.Session = .{};
    var book = session.start(std.testing.allocator);
    defer book.deinit();
    var other = session.start(std.testing.allocator);
    defer other.deinit();
    const acquire = ledger.Action{ .acquire = .{ .at = 1, .origin = .heap } };
    const root = T.Origin{
        .signature = &decl,
        .control = IntegerBinding.formal(&book, &decl, 0).?,
        .duties = .{ .single = .{ .ref = (try book.apply(acquire)).?, .root = book.localHeap(1).? } },
    };
    var different = root;
    different.duties.single.ref = (try other.apply(acquire)).?;
    different.duties.single.root = other.localHeap(1).?;
    const row = T.Receipt{
        .discharge = .{ .origin = root, .label = 22, .release = &sites[8] },
        .terminal = &sites[9],
        .result = .{ .domain = &session, .scope = decl.id, .ty = .u16, .source = .{ .decimal = 5 } },
    };

    var valid = T{ .plan = &plan };
    for (steps, 0..) |step, i| {
        var missing = valid;
        for (steps[i + 1 ..]) |later| _ = missing.observe(scope, later, root);
        try expect(!missing.record(scope, row) and missing.seal() == null);
        var unknown = valid;
        try expect(!unknown.observe(scope, step, null) and unknown.seal() == null);
        if (i > 0) {
            var mismatch = valid;
            try expect(!mismatch.observe(scope, step, different));
            try expect(!mismatch.observe(scope, step, root) and mismatch.seal() == null);
        }
        if (i == 5) {
            var duplicate = valid;
            try expect(!duplicate.observe(scope, steps[3], root));
            var wrong = valid;
            var renamed = step;
            renamed.edge.predecessor = 14;
            try expect(!wrong.observe(scope, renamed, root));
        }
        if (i == 6) {
            var partial = valid;
            var single = step;
            single.restored.predecessors = 1;
            try expect(!partial.observe(scope, single, root));
        }
        try expect(valid.observe(scope, step, root) and valid.seal() == null);
    }
    try expect(valid.record(scope, row) and valid.seal() != null);
    try expect(!valid.record(scope, row) and valid.seal() == null);

    // The join must still be checkable after the worker's references
    // have gone away. Model only receipts for the same seven events.
    const D = ExitPlan.DirectDisposition;
    const key = D.Owner.capture(root.duties.single.ref, root.duties.single.root);
    const active = maskOf(.active);
    var slots = [_]D{ .{}, .{} };
    try slots[0].record(&sites[1], .{ .acquire = key }, &.{.{ .reg = key.at, .before = 0, .after = active }});
    try slots[1].record(&sites[8], .{ .release = key }, &.{.{ .reg = key.at, .before = active, .after = maskOf(.consumed) }});
    var tracked = plan;
    tracked.direct = .{ .count = slots.len, .slots = &slots };
    const expectError = std.testing.expectError;
    try expectError(error.MissingTextDisposition, tracked.requireSharedTrace());
    var trace = ExitPlan.SharedTrace{};
    tracked.shared_trace = &trace;
    for (steps) |step| {
        try expectError(error.MissingTextDisposition, tracked.requireSharedTrace());
        try trace.observe(step, key, active, null);
    }
    try tracked.requireSharedTrace();
    try expectError(error.WrongTextSuccessor, trace.observe(steps[6], key, active, null));
    const snapshots = trace;
    for (0..2) |leg| {
        trace.incoming[leg] = null;
        try expectError(error.MissingTextDisposition, tracked.requireSharedTrace());
        trace.incoming[leg] = snapshots.incoming[1 - leg];
        try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
        trace = snapshots;
        trace.incoming[leg].?.key.root = different.duties.single.root;
        try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
        trace = snapshots;
        trace.incoming[leg].?.key.generation = different.duties.single.ref.generation;
        try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
        trace = snapshots;
        trace.incoming[leg].?.mask = 0;
        try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
        trace = snapshots;
    }
    trace.restored.?.single.site = &sites[3];
    try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
    trace = snapshots;
    slots[1].edits[0].before = 0;
    try expectError(error.WrongTextDisposition, tracked.requireSharedTrace());
    slots[1].edits[0].before = active;
    try tracked.requireSharedTrace();

    // Reuse those seven actual edge obligations for a shared view. Its
    // binding, not just its parent, must agree at both jumps. Recording
    // the root release alone can never attest to the view ending.
    var borrowed = plan;
    var shared_decl = decl;
    shared_decl.return_ty = .u8;
    shared_decl.reg_ids = &.{ 4, 5, 6 };
    borrowed.scope.decl = &shared_decl;
    var end_site: isa.Instruction = undefined;
    borrowed.fork.?.flow.joined.exit.result = .{ .end_view = &end_site };
    var held = try book.fork();
    defer held.deinit();
    var separate = try book.fork();
    defer separate.deinit();
    const lend = ledger.Action{ .lend = .{ .from = root.duties.single.ref, .to = 2, .access = .shared, .scope = decl.id } };
    var at_edge = root;
    at_edge.signature = &shared_decl;
    at_edge.view = (try held.apply(lend)).?;
    var another_view = at_edge;
    another_view.view = (try separate.apply(lend)).?;
    var schedule = T{ .plan = &borrowed };
    for (steps[0..5]) |step| try expect(schedule.observe(borrowed.scope, step, at_edge));
    var mismatch = schedule;
    try expect(!mismatch.observe(borrowed.scope, steps[5], another_view) and mismatch.seal() == null);
    var absent = schedule;
    try expect(!absent.observe(borrowed.scope, steps[5], null) and absent.seal() == null);
    for (steps[5..]) |step| try expect(schedule.observe(borrowed.scope, step, at_edge));
    var ticket = row;
    ticket.discharge.?.origin = at_edge;
    ticket.result.ty = .u8;
    ticket.result.source = .{ .binding = .{ .at = 0, .name = "priority" } };
    var incomplete = schedule;
    try expect(!incomplete.record(borrowed.scope, ticket) and incomplete.seal() == null);
    ticket.discharge.?.ended = &end_site;
    try expect(schedule.record(borrowed.scope, ticket) and schedule.seal() != null);

    // The merged interval is bracketed by two distinct loan actions.
    // Alter only abstract receipts, not programs or generated code.
    var open_site: isa.Instruction = undefined;
    const held_view = ExitPlan.SharedTrace.View{
        .loan = try D.Loan.capture(root.duties.single.ref, key.root, at_edge.view.?),
        .mask = LocalEvidence.viewMask(true),
        .control = root.control.at,
    };
    const locked = maskOf(.locked_read);
    const view_at = held_view.loan.view;
    var actions = [_]D{ slots[0], .{}, .{}, slots[1] };
    try actions[1].record(&open_site, .{ .open_view = held_view.loan }, &.{
        .{ .reg = key.at, .before = active, .after = locked },
        .{ .reg = view_at, .before = 0, .after = held_view.mask },
    });
    try actions[2].record(&end_site, .{ .end_view = held_view.loan }, &.{
        .{ .reg = key.at, .before = locked, .after = active },
        .{ .reg = view_at, .before = held_view.mask, .after = 0 },
    });
    var loan_trace = ExitPlan.SharedTrace{};
    var with_view = borrowed;
    with_view.direct = .{ .count = actions.len, .slots = &actions };
    with_view.shared_trace = &loan_trace;
    for (steps) |step| try loan_trace.observe(step, key, locked, held_view);
    try with_view.requireSharedTrace();
    const returned = [_]regs.RegStateChange{.{ .reg = held_view.control, .before = active, .after = maskOf(.consumed) }};
    try loan_trace.requireDelta(.return_, &returned);
    try expectError(error.WrongTextDisposition, loan_trace.requireDelta(.return_, &.{}));
    try expectError(error.WrongTextDisposition, loan_trace.requireDelta(.jmp, &returned));
    const both = loan_trace;
    for (0..2) |leg| {
        loan_trace.incoming[leg].?.view = null;
        try expectError(error.WrongTextDisposition, with_view.requireSharedTrace());
        loan_trace = both;
        loan_trace.incoming[leg].?.view.?.loan.view_generation = another_view.view.?.generation;
        try expectError(error.WrongTextDisposition, with_view.requireSharedTrace());
        loan_trace = both;
        loan_trace.incoming[leg].?.mask = active;
        try expectError(error.WrongTextDisposition, with_view.requireSharedTrace());
        loan_trace = both;
    }
    loan_trace.restored.?.single.view = null;
    try expectError(error.MissingTextDisposition, with_view.requireSharedTrace());
    loan_trace = both;
    actions[2].edits[1].before = 0;
    try expectError(error.WrongTextDisposition, with_view.requireSharedTrace());
    actions[2].edits[1].before = held_view.mask;
    actions[2].role.end_view.parent.generation = different.duties.single.ref.generation;
    try expectError(error.WrongTextDisposition, with_view.requireSharedTrace());

    // Same control obligations, but a separate token arrives from each
    // predecessor. The common projection can never serve as either one.
    var paired = plan;
    paired.fork.?.flow.joined.per_path = true;
    var empty = root;
    empty.duties = .vacant;
    var route = T{ .plan = &paired };
    for (steps[0..3]) |step| try expect(route.observe(scope, step, empty));
    try expect(route.observe(scope, steps[3], root));
    try expect(route.observe(scope, steps[4], empty));
    var missing = route;
    try expect(!missing.observe(scope, steps[6], root) and missing.seal() == null);
    var unknown = route;
    try expect(!unknown.observe(scope, steps[5], null));
    var unbound = route;
    try expect(!unbound.observe(scope, steps[5], empty));
    var duplicate = route;
    try expect(duplicate.observe(scope, steps[5], root));
    try expect(route.observe(scope, steps[5], different));
    var pending = ledger.Incoming{ .expected = 2 };
    defer pending.deinit();
    try pending.observe(&book);
    try expect(try pending.takeAlternatives(&book) == null);
    var paths = (try pending.takeAlternatives(&other)).?;
    defer paths.deinit();
    const drops = try paths.plan();
    var joined = root;
    joined.duties = .{ .paths = drops };
    try expect(!duplicate.observe(scope, steps[6], joined));
    var missing_pair = route;
    try expect(!missing_pair.observe(scope, steps[6], root));
    var swapped = joined;
    swapped.duties.paths = .{ drops[1], drops[0] };
    var reversed = route;
    try expect(!reversed.observe(scope, steps[6], swapped));
    try expect(route.observe(scope, steps[6], joined) and route.seal() == null);
    const action = LocalPlan{ .conditional_release = .{
        .scope = decl.id,
        .before = maskOf(.active),
        .drops = drops,
    } };
    try expect(!T.committed(joined, action, &paths));
    var projection = session.start(std.testing.allocator);
    defer projection.deinit();
    projection.restartProjection();
    try action.commit(.{ .scope = decl.id, .alternatives = &paths }, &projection, &.{ maskOf(.active), maskOf(.consumed) }, &.{.{
        .reg = 1,
        .before = maskOf(.active),
        .after = maskOf(.consumed),
    }});
    try expect(projection.exit() == .settled and projection.current(1) == null and projection.resources.count() == 0);
    try expect(!T.committed(joined, action, null) and !T.committed(swapped, action, &paths));
    var stale = action;
    stale.conditional_release.drops[1] = drops[0];
    try expect(!T.committed(joined, stale, &paths));
    try expect(T.committed(joined, action, &paths));
    var single = route;
    try expect(!single.record(scope, row) and single.seal() == null);
    var complete = row;
    complete.discharge.?.origin = joined;
    try expect(route.record(scope, complete) and route.seal() != null);
    try expect(!route.record(scope, complete) and route.seal() == null);

    // Independent acquisition sites and an ordered pair at one typed
    // release. These are only abstract receipt and annotation records.
    var alternatives = paired;
    var allocated: [2]isa.Instruction = undefined;
    var arms = [_]D{ .{}, .{} };
    var exclusive = ExitPlan.SharedTrace{};
    alternatives.shared_trace = &exclusive;
    alternatives.direct = .{ .count = arms.len, .slots = &arms };
    for (&alternatives.fork.?.flow.joined.incoming, &arms, &allocated, drops, 0..) |*arm, *issued, *origin_site, drop, i| {
        arm.acquisition = origin_site;
        const actual = D.Owner.capture(drop.ref, drop.root);
        try issued.record(origin_site, .{ .acquire = actual }, &.{.{ .reg = actual.at, .before = 0, .after = active }});
        try exclusive.observe(steps[3 + 2 * i], actual, active, null);
    }
    const spent = regs.RegStateChange{ .reg = key.at, .before = active, .after = maskOf(.consumed) };
    try expectError(error.MissingTextDisposition, exclusive.confirmPaths(&sites[8], drops, spent));
    try expectError(error.WrongTextDisposition, exclusive.observePaths(steps[6], .{ drops[0], drops[0] }, active));
    try expect(exclusive.restored == null);
    try exclusive.observePaths(steps[6], drops, active);
    try expectError(error.MissingTextDisposition, alternatives.requireSharedTrace());
    try expectError(error.WrongTextDisposition, exclusive.confirmPaths(&sites[8], .{ drops[1], drops[1] }, spent));
    try expect(exclusive.restored.?.paths.release == null);
    try exclusive.confirmPaths(&sites[8], drops, spent);
    try expectError(error.WrongTextDisposition, exclusive.confirmPaths(&sites[8], drops, spent));
    try alternatives.requireSharedTrace();
    const exact = exclusive;
    for (0..2) |leg| {
        exclusive.incoming[leg] = null;
        try expectError(error.MissingTextDisposition, alternatives.requireSharedTrace());
        exclusive = exact;
        exclusive.restored.?.paths.owners[leg].generation = exact.restored.?.paths.owners[1 - leg].generation;
        try expectError(error.WrongTextDisposition, alternatives.requireSharedTrace());
        exclusive = exact;
        exclusive.restored.?.paths.release.?.owners[leg] = exact.restored.?.paths.owners[1 - leg];
        try expectError(error.WrongTextDisposition, alternatives.requireSharedTrace());
        exclusive = exact;
    }
    exclusive.restored.?.paths.owners = .{ arms[1].role.acquire, arms[0].role.acquire };
    try expectError(error.WrongTextDisposition, alternatives.requireSharedTrace());
    exclusive = exact;
    sites[8] = isa.makeInstruction(.release, 1, 1, null, "");
    var edits = [_]regs.RegStateChange{spent};
    var merged = regs.AnnotatedInstruction{ .base = sites[8], .delta = .{ .changes = &edits }, .gas_step_cost = 1 };
    merged.base.operands[0] = .{ .reg = key.at };
    var unpaired: []const D = &arms;
    try expectError(error.WrongTextDisposition, exclusive.consumePaths(&unpaired, &sites[8], &merged));
    unpaired = &.{};
    try exclusive.consumePaths(&unpaired, &sites[8], &merged);
    edits[0].before = 0;
    try expectError(error.WrongTextDisposition, exclusive.consumePaths(&unpaired, &sites[8], &merged));
}

test "text dispatch: both successor obligations require the header's actual closed trial" {
    const expect = std.testing.expect;
    const T = ExitCoverage;
    const allocator = std.testing.allocator;
    var session: ledger.Session = .{};
    var state = session.start(allocator);
    defer state.deinit();
    const owner = (try state.apply(.{ .acquire = .{ .at = 3, .origin = .heap } })).?;
    const decl = sig.FunctionSig{
        .name = "rounds",
        .id = 3,
        .kind = .exported,
        .params = &.{
            .{ .name = "again", .ty = .u8, .cap = .by_value },
            .{ .name = "next", .ty = .u8, .cap = .by_value },
            .{ .name = "weight", .ty = .u64, .cap = .by_value },
        },
        .return_cap = null,
        .return_ty = .u64,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
        .param_ids = &.{ 1, 2, 3 },
        .reg_ids = &.{ 1, 2, 3, 4, 5, 6 },
    };
    const origin = T.Origin{
        .signature = &decl,
        .control = IntegerBinding.formal(&state, &decl, 0).?,
        .duties = .{ .single = .{ .ref = owner, .root = state.localHeap(3).? } },
    };
    // Opaque positions, the trial's local actions and its two label ids.
    var sites: [12]isa.Instruction = undefined;
    const D = ExitPlan.DirectDisposition;
    const drop = origin.duties.single;
    const key = D.Owner.capture(drop.ref, drop.root);
    const masks = maskOf(.active);
    const spent = maskOf(.consumed);
    const locked = maskOf(.locked_read);
    const lent = LocalEvidence.viewMask(true);
    const expectError = std.testing.expectError;
    var changes = [_]regs.RegStateChange{
        .{ .reg = 3, .before = masks, .after = locked },
        .{ .reg = 4, .before = 0, .after = lent },
        .{ .reg = 3, .before = locked, .after = masks },
        .{ .reg = 4, .before = lent, .after = 0 },
        .{ .reg = 5, .before = 0, .after = masks },
        .{ .reg = 5, .before = masks, .after = spent },
    };
    var merged: [4]regs.AnnotatedInstruction = undefined;
    for ([_]isa.InstKind{ .borrow, .release, .alloc, .release }, [_][]regs.RegStateChange{
        changes[0..2], changes[2..4], changes[4..5], changes[5..6],
    }, 0..) |kind, delta, i| {
        sites[4 + i] = isa.makeInstruction(kind, 1, 1, null, "");
        sites[4 + i].operands[0] = .{ .reg = if (i < 2) 4 else 5 };
        if (i == 0) sites[4].operands[1] = .{ .reg = 3 };
        merged[i].base = sites[4 + i];
        merged[i].delta = .{ .changes = delta };
    }
    const scope = ExitPlan.Scope{ .issuer = &session, .decl = &decl, .input = &sites };
    const plan = ExitPlan{ .scope = scope, .loop = .{ .header = 2, .branch = 7, .head = 41, .done = 42, .temporary_pairs = 2 } };
    var last: ?ledger.ClosedTrial = null;
    var previous_pair: ?ExitPlan.LoopTrace.Temporary = null;
    var resource: ?ledger.ResourceId = null;
    for ([_]bool{ true, false }) |exit_first| {
        sites[8].operands[1] = .{ .label = if (exit_first) 42 else 41 };
        sites[8].operands[3] = .{ .label = if (exit_first) 41 else 42 };
        var header = ledger.Incoming{ .expected = 2 };
        defer header.deinit();
        try header.observe(&state);
        var round = (try header.beginTrial()).?;
        defer round.deinit();
        const opened = round.hypothesis().?;
        var credit = T{ .plan = &plan };
        try expect(credit.observe(scope, plan.obligation(0).?, origin));
        var missing = credit;
        try expect(!missing.observe(scope, plan.obligation(1).?, origin));
        try expect(credit.advance(scope, plan.obligation(1).?, origin, .{ .opened = opened }));
        try expect(credit.seal() == null);
        var temporary = [_]ExitPlan.LoopTrace.Temporary{ .{}, .{} };
        var trace = ExitPlan.LoopTrace{ .temporary = &temporary };
        try trace.observe(0, plan.obligation(0).?, drop, masks, .ordinary);
        try trace.observe(1, plan.obligation(1).?, drop, masks, .{ .opened = opened });
        const lend = ledger.Action{ .lend = .{ .from = owner, .to = 4, .access = .shared, .scope = decl.id } };
        const ticket = (try round.apply(lend)).?;
        try trace.local(opened, &round, decl.id, &sites[4], lend, changes[0..2]);
        try expectError(error.WrongTextDisposition, trace.local(opened, &round, decl.id, &sites[4], lend, changes[0..2]));
        _ = try round.apply(.{ .end = ticket });
        try trace.local(opened, &round, decl.id, &sites[5], .{ .end = ticket }, changes[2..4]);
        const acquire = ledger.Action{ .acquire = .{ .at = 5, .origin = .heap } };
        const page = (try round.apply(acquire)).?;
        try trace.local(opened, &round, decl.id, &sites[6], acquire, changes[4..5]);
        const id = round.localHeap(5).?;
        try expect(resource != id);
        resource = id;
        _ = try round.apply(.{ .release = page });
        try trace.local(opened, &round, decl.id, &sites[7], .{ .release = page }, changes[5..6]);
        const closed = header.confirmTrial(&round).?;
        try expect(round.hypothesis() == null);
        try expect(header.confirmTrial(&round) == null);
        const first = plan.obligation(2).?;
        const second = plan.obligation(3).?;
        missing = credit;
        try expect(!missing.observe(scope, first, origin));
        missing = credit;
        try expect(!missing.advance(scope, second, origin, .{ .closed = closed }));
        if (last) |previous| {
            missing = credit;
            try expect(!missing.advance(scope, first, origin, .{ .closed = previous }));
        }
        last = closed;
        try expect(credit.advance(scope, first, origin, .{ .closed = closed }));
        missing = credit;
        try expect(!missing.advance(scope, first, origin, .{ .closed = closed }));
        missing = credit;
        try expect(!missing.observe(scope, second, origin));
        missing = credit;
        var unrelated = origin;
        unrelated.duties.single.root = id;
        try expect(!missing.advance(scope, second, unrelated, .{ .closed = closed }));
        try expect(credit.advance(scope, second, origin, .{ .closed = closed }));
        try expect(credit.observe(scope, plan.obligation(4).?, origin));
        try expect(credit.seal() == null);
        const row = T.Receipt{
            .discharge = .{ .origin = origin, .label = 42, .release = &sites[10] },
            .terminal = &sites[11],
            .result = .{ .domain = &session, .scope = decl.id, .ty = .u64, .source = .{ .binding = .{ .at = 2, .name = "weight" } } },
        };
        var different = row;
        different.result.source.binding.at = 1;
        missing = credit;
        try expect(!missing.record(scope, different) and missing.seal() == null);
        try expect(credit.record(scope, row) and credit.seal() != null);

        // Temporary pairs cannot supply the stable boundary key.
        var tracked = plan;
        var actions = [_]D{ .{}, .{} };
        tracked.loop_trace = &trace;
        tracked.direct = .{ .count = actions.len, .slots = &actions };
        try actions[0].record(&sites[1], .{ .acquire = key }, &.{.{ .reg = key.at, .before = 0, .after = masks }});
        try actions[1].record(&sites[10], .{ .release = key }, &.{.{ .reg = key.at, .before = masks, .after = spent }});
        var unfinished = trace;
        unfinished.paired -= 1;
        try expectError(error.WrongTextSuccessor, unfinished.observe(2, first, drop, masks, .{ .closed = closed }));
        for ([_]T.Witness{ .ordinary, .{ .opened = opened }, .{ .closed = closed }, .{ .closed = closed }, .ordinary }, 0..) |witness, at| {
            const event = tracked.obligation(at).?;
            if (at >= 2) try trace.observe(at, event, drop, masks, witness);
            try expectError(error.WrongTextSuccessor, trace.observe(at, event, drop, masks, witness));
        }
        try expectError(error.MissingTextDisposition, tracked.requireLoopTrace());
        try trace.finish(opened, credit.receipts[0].?);
        try expectError(error.WrongTextTerminal, trace.finish(opened, row));
        try tracked.requireLoopTrace();
        try tracked.requireLoopDelta(8, &.{});
        const returned = [_]regs.RegStateChange{.{ .reg = 2, .before = masks, .after = spent }};
        try tracked.requireLoopDelta(11, &returned);
        try expectError(error.WrongTextTerminal, tracked.requireLoopDelta(11, &.{}));
        try expectError(error.WrongTextDisposition, tracked.requireLoopDelta(8, &returned));
        var joined = D.Joined.init(allocator);
        defer joined.deinit();
        try actions[0].role.pair(&joined);
        var cursor: usize = 0;
        if (previous_pair) |prior| {
            const current = temporary[0];
            temporary[0] = prior;
            try expectError(error.WrongTextDisposition, tracked.consumeLoop(4, &merged[0], &cursor, &joined));
            temporary[0] = current;
        }
        previous_pair = temporary[0];
        changes[0].after = spent;
        try expectError(error.WrongTextDisposition, tracked.consumeLoop(4, &merged[0], &cursor, &joined));
        changes[0].after = locked;
        for (&merged, 4..) |*item, at| {
            try tracked.consumeLoop(at, item, &cursor, &joined);
            if (cursor % 2 == 0) try expect(joined.count() == 1 and (try key.match(&joined)).views == 0);
        }
        try expect(cursor == 4);
        try actions[1].role.pair(&joined);
        try expect(joined.count() == 0);
        // Keep both ends of each abstract pair consistent. Neither a
        // pre-trial generation nor a generation from the previous pair
        // is fresh, even though the former slot has already been retired.
        const issued = temporary;
        const stale = @as(D.Generation, @fromBackingInt(@backingInt(opened.id)));
        temporary[0].steps[0].role.open_view.view_generation = stale;
        temporary[0].steps[1].role.end_view.view_generation = stale;
        try expectError(error.WrongTextDisposition, tracked.requireLoopTrace());
        temporary = issued;
        temporary[1].steps[0].role.acquire.generation = ticket.generation;
        temporary[1].steps[1].role.release.generation = ticket.generation;
        try expectError(error.WrongTextDisposition, tracked.requireLoopTrace());
        temporary = issued;
        try expect(@backingInt(page.generation) > @backingInt(ticket.generation) + 1);
        try tracked.requireLoopTrace();
        const exact = trace;
        for (0..trace.points.len) |at| {
            trace.points[at] = null;
            try expectError(error.MissingTextDisposition, tracked.requireLoopTrace());
            trace = exact;
            trace.points[at].?.key.root = id;
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
            trace.points[at].?.key.generation = page.generation;
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
            trace.points[at].?.mask = spent;
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
        }
        for ([_]usize{ 2, 3 }) |at| {
            trace.points[at].?.stamp = .{ .opened = opened.id };
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
            trace.points[at].?.stamp = .{ .closed = @fromBackingInt(0) };
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
            trace.points[at] = trace.points[5 - at];
            try expectError(error.WrongTextSuccessor, tracked.requireLoopTrace());
            trace = exact;
        }
        trace.end.?.release = &sites[5];
        try expectError(error.WrongTextDisposition, tracked.requireLoopTrace());
        trace = exact;
        actions[1].role.release.root = id;
        try expectError(error.WrongTextDisposition, tracked.requireLoopTrace());
    }
}

test "text dispatch: graph preflight preserves the compatibility directory only when selected" {
    const a = std.testing.allocator;
    for ([_]bool{ false, true }) |compat| {
        var table: Receivers = .{ .undecided = .empty };
        defer table.deinit(a);
        for (0..2) |_| {
            var parsed = try @import("../referee/call.zig").parseCall(a, "price = call @subtotal(cents)");
            defer parsed.deinit(a);
            try table.remember(a, &parsed);
        }
        try std.testing.expect(table.entries.count() == 0 and table.undecided.?.items.len == 2);
        if (compat) {
            try table.compatibility(a);
            try std.testing.expect(table.entries.count() == 1 and table.entries.get("subtotal").? == null);
        } else {
            table.discard(a);
            try std.testing.expect(table.entries.count() == 0);
        }
        try std.testing.expect(table.undecided == null);
    }
}

test "text dispatch: graph preflight checks one shared declaration, never the caller or a namesake" {
    const expect = std.testing.expect;
    const a = std.testing.allocator;
    // Abstract receipts only. The pass can observe which declaration and
    // slice it was asked to check, never actual instruction contents.
    const Pass = struct {
        metadata: *const regs.CollectResult,
        instructions: []const isa.Instruction,
        outcome: ?Receivers.Proof,
        visits: usize = 0,

        pub fn check(self: *@This(), id: usize, start: usize, end: usize) !?Receivers.Proof {
            try expect(id == 2 and start == 8 and end == 10);
            self.visits += 1;
            return self.outcome;
        }
    };
    const leaf = sig.FunctionSig{
        .id = 2,
        .kind = .normal,
        .name = "subtotal",
        .params = &.{.{ .name = "cents", .ty = .u64, .cap = .by_value }},
        .reg_ids = &.{31},
        .param_ids = &.{31},
        .is_ffi_wrapper = false,
        .entry_inst_idx = 8,
        .return_ty = .u64,
        .return_cap = null,
        .return_fallible = true,
    };
    const target = Receivers.scalar(&leaf).?;
    var decls = [_]sig.FunctionSig{ leaf, leaf, leaf };
    var sites: [10]isa.Instruction = undefined;
    var other: [10]isa.Instruction = undefined;
    var starts = [_]usize{ 0, 4, 8 };
    var owner: regs.CollectResult = undefined;
    owner.exit_plans = &.{};
    owner.checked_receivers = null;
    owner.sigs.items = &decls;
    owner.function_starts.items = &starts;
    const Outcome = enum { foreign, absent, different, checked };
    for ([_]Outcome{ .foreign, .absent, .different, .checked }) |outcome| {
        var plans: [3]ExitPlan = undefined;
        for (decls[0..2], [_][]const u8{ "charge", "quote" }, 0..) |*decl, name, i| {
            decl.id = @intCast(i);
            decl.name = name;
            decl.reg_ids = &.{ 31, 32, 33 };
            const pair = ScalarPair.contract(decl, 0, &leaf, 1, 2).?;
            plans[i] = .{
                .scope = .{ .issuer = &owner, .decl = decl, .input = sites[starts[i]..starts[i + 1]] },
                .adjacent = .{ .pair = pair, .at = 1 },
            };
        }
        plans[2] = .{ .scope = .{ .issuer = &owner, .decl = &decls[2], .input = sites[8..] }, .leaf = .{ .target = target } };
        try expect(ExitPlan.linkCalls(&plans));
        const batch = try ExitPlan.CallProof.Plan.prepare(a, &plans, 3);
        defer a.free(batch.slots);
        var table: Receivers = .{};
        defer table.deinit(a);
        var pass = Pass{
            .metadata = &owner,
            .instructions = if (outcome == .foreign) &other else &sites,
            .outcome = switch (outcome) {
                .absent => null,
                .different => .{ .owned = target },
                else => .{ .scalar = target },
            },
        };
        const result = batch.preflight(&plans, &pass, &table);
        switch (outcome) {
            .absent => try std.testing.expectError(error.MissingTextReceiver, result),
            .foreign, .different => try std.testing.expectError(error.WrongTextReceiver, result),
            .checked => {
                try result;
                try expect(std.meta.eql(table.find(&decls[2]).?.scalar, target));
                var namesake = decls[2];
                namesake.id = 0;
                try expect(table.find(&namesake) == null);
                try std.testing.expectError(error.WrongTextReceiver, batch.preflight(&plans, &pass, &table));
            },
        }
        try expect(pass.visits == @intFromBool(outcome != .foreign));
        try expect((table.strict != null) == (outcome == .checked) and table.entries.count() == 0);
        for (batch.slots) |slot| try expect(slot.finished == null and slot.final == .pending);
    }
}

test "text dispatch: scalar question evidence is bound to its phase and one verified receiver" {
    const expect = std.testing.expect;
    const T = ExitCoverage;
    const a = std.testing.allocator;
    var session: ledger.Session = .{};
    var other: ledger.Session = .{};
    const leaf = sig.FunctionSig{
        .id = 0,
        .name = "subtotal",
        .params = &.{.{ .name = "cents", .ty = .u64, .cap = .by_value }},
        .reg_ids = &.{31},
        .param_ids = &.{31},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u64,
        .return_cap = null,
        .return_fallible = true,
    };
    var caller = leaf;
    caller.id = 1;
    caller.name = "fee";
    caller.reg_ids = &.{ 31, 32, 33, 34, 35 };
    const target = Receivers.scalar(&leaf).?;
    var receivers = Receivers{};
    defer receivers.deinit(a);
    try receivers.request(a, leaf.name);
    receivers.entries.getPtr(leaf.name).?.* = .{ .scalar = target };
    const pair = ScalarPair.capture(&caller, 0, &receivers, &leaf, 2, 3).?;
    // Opaque source positions and pure ledger facts only.
    var sites: [10]isa.Instruction = undefined;
    // Only the batch identity, plan array and checked receiver table are
    // consulted here. There are no source instructions or emitted bodies.
    var batch_owner: regs.CollectResult = undefined;
    batch_owner.checked_receivers = null;
    const scope = ExitPlan.Scope{ .issuer = &batch_owner, .input = sites[2..], .decl = &caller };
    const D = ExitPlan.DirectDisposition;
    var records: [4]D = @splat(.{});
    var plans = [_]ExitPlan{
        .{ .scope = .{ .issuer = &batch_owner, .input = sites[0..2], .decl = &leaf }, .leaf = .{ .target = target } },
        .{ .scope = scope, .adjacent = .{ .pair = pair, .at = 3 }, .direct = .{ .count = records.len, .slots = &records } },
    };
    try expect(!ExitPlan.linkCalls(plans[0..1]));
    plans[1].adjacent.?.pair.target.symbol += 1;
    try expect(!ExitPlan.linkCalls(&plans));
    plans[1].adjacent.?.pair = pair;
    plans[0].scope.issuer = &other;
    try expect(!ExitPlan.linkCalls(&plans));
    plans[0].scope.issuer = &batch_owner;
    batch_owner.exit_plans = &plans;
    try expect(ExitPlan.linkCalls(&plans));
    const batch = try ExitPlan.CallProof.Plan.prepare(a, &plans, 2);
    defer a.free(batch.slots);
    const sender = plans[1].scalar_proof.?;
    const receiver = plans[0].scalar_proof.?;
    try expect(batch.first == receiver and receiver.node.state.next == sender and
        sender.node.recipient == receiver and sender.node.state.next == null);
    const plan = &plans[1];
    const row = T.Receipt{
        .discharge = null,
        .terminal = &sites[9],
        .result = .{ .domain = &session, .scope = caller.id, .ty = .u64, .source = .{ .binding = .{ .at = 3, .name = "amount" } } },
    };
    const cutoff = plan.scalarLocals(2).?;
    try expect(plan.scalarLocals(0) == null and plan.scalarLocals(4) == null);
    var gate = T{ .plan = plan, .recorded = 2 };
    for ([_]ExitPlan.Phase{ .call, .early, .success }, 0..) |phase, i| {
        const expected = plan.obligation(i).?;
        const evidence = T.Witness{ .checked = .{ .phase = phase, .proof = .{ .domain = &session, .pair = pair, .locals = cutoff } } };
        var missing = gate;
        try expect(!missing.record(scope, row) and missing.seal() == null);
        missing = gate;
        try expect(!missing.observe(scope, expected, null));
        var wrong = expected;
        wrong.question.source = &sites[4];
        missing = gate;
        try expect(!missing.advance(scope, wrong, null, evidence));
        var different = evidence;
        different.checked.proof.locals.before = cutoff.after;
        missing = gate;
        try expect(!missing.advance(scope, expected, null, different));
        missing = gate;
        missing.recorded = records.len;
        try expect(!missing.advance(scope, expected, null, evidence));
        different = evidence;
        different.checked.proof.pair.target.declaration += 1;
        missing = gate;
        try expect(!missing.advance(scope, expected, null, different));
        different = evidence;
        different.checked.phase = if (phase == .success) .early else .success;
        missing = gate;
        try expect(!missing.advance(scope, expected, null, different));
        if (phase != .call) {
            different = evidence;
            different.checked.proof.domain = &other;
            missing = gate;
            try expect(!missing.advance(scope, expected, null, different));
        }
        try expect(gate.advance(scope, expected, null, evidence));
        try expect(gate.seal() == null);
        missing = gate;
        try expect(!missing.advance(scope, expected, null, evidence));
    }
    var missed = gate;
    missed.early = null;
    try expect(!missed.record(scope, row));
    missed = gate;
    var other_result = row;
    other_result.result.source.binding.at = pair.input;
    try expect(!missed.record(scope, other_result));
    missed = gate;
    try expect(missed.record(scope, row) and missed.seal() == null);
    gate.recorded = records.len;
    try expect(gate.record(scope, row) and gate.seal() != null);
    // A sealed terminal by itself must never sign either successor.
    inline for (.{ "issued", "early", "success" }) |field| {
        var incomplete = gate;
        @field(incomplete, field) = null;
        try expect(!sender.recordScalar(&incomplete));
        var foreign = gate;
        @field(foreign, field).?.domain = &other;
        try expect(!sender.recordScalar(&foreign));
    }
    try expect(!receiver.recordScalar(&gate));
    try expect(sender.recordScalar(&gate) and !sender.recordScalar(&gate));
    try expect(sender.resource() == null and receiver.finished == null and sender.final == .pending);
    try expect(std.meta.eql(sender.finished.?.scalar.window.?, plans[1].adjacent.?));
    // The merged prefix and suffix are equal in length, not interchangeable.
    // Test only the boundary; the ordinary CLI supplies real typed records.
    var joined = D.Joined.init(a);
    defer joined.deinit();
    const at = &sites[6];
    const key = D.Owner{ .root = @fromBackingInt(2), .at = 1, .generation = @fromBackingInt(1) };
    try (D.Confirmed{ .acquire = key }).pair(&joined);
    try testing.expectError(error.WrongTextQuestion, plan.mergeQuestion(at, cutoff.after, &joined));
    try (D.Confirmed{ .release = key }).pair(&joined);
    try testing.expectError(error.WrongTextDisposition, plan.mergeQuestion(at, cutoff.before, &joined));
    try testing.expectError(error.WrongTextDisposition, plan.mergeQuestion(at, &.{}, &joined));
    try testing.expectError(error.WrongTextDisposition, plan.mergeQuestion(&sites[5], cutoff.after, &joined));
    try expect(sender.finished.?.scalar.crossed == null);
    try plan.mergeQuestion(at, cutoff.after, &joined);
    try expect(sender.finished.?.scalar.crossed == at);
    try testing.expectError(error.WrongTextQuestion, plan.mergeQuestion(at, cutoff.after, &joined));
    const leaf_row = T.Receipt{
        .discharge = null,
        .terminal = &sites[1],
        .result = .{ .domain = &other, .scope = leaf.id, .ty = .u64, .source = .{ .binding = .{ .at = 0, .name = "cents" } } },
    };
    var local = T{ .plan = &plans[0] };
    try expect(local.record(plans[0].scope, leaf_row) and receiver.recordScalar(&local));
    const checked = &receiver.finished.?.scalar;
    const absent = ExitPlan.CallProof.Bound{ .plan = &plans[0], .body = &.{} };
    try expect(!checked.resolve(receiver, &batch_owner, absent));
    batch_owner.checked_receivers = &receivers;
    try expect(!checked.resolve(receiver, &batch_owner, absent));
    try expect(!sender.finished.?.scalar.resolve(sender, &batch_owner, .{ .plan = &plans[1], .body = &.{} }));
    try expect(receiver.final == .pending and sender.final == .pending);

    // Isolate the edge predicate on abstract receipts. Leave both real
    // slots pending; the positive CLI control supplies the typed body.
    const request = &sender.finished.?.scalar;
    try expect(!request.accepts(receiver));
    var model = receiver.*;
    model.final = .{ .scalar_leaf = &model.finished.?.scalar };
    try expect(request.accepts(&model));
    const copied = model;
    try expect(!request.accepts(&copied));
    var changed = request.*;
    changed.issuer = &other;
    try expect(!changed.accepts(&model));
    // Keep local slots and declaration numbers identical while varying a
    // single binding. A scalar declaration number alone cannot attest it.
    for ([_]usize{ pair.input, pair.source, pair.payload }) |index| {
        var ids = caller.reg_ids[0..5].*;
        ids[index] += 100;
        changed = request.*;
        changed.signature.param_ids = ids[0..1];
        changed.signature.reg_ids = &ids;
        try expect(!changed.accepts(&model));
    }
    changed = request.*;
    changed.window.?.pair.ty = .i64;
    try expect(!changed.accepts(&model));
    try expect(receiver.final == .pending and sender.final == .pending);
}

// Explicitly supplied test positions. Production positions are resolved
// only by CallerCursor from a declaration in this compilation.
const TestSites = struct {
    const first = ExitPlan.Link.Point{ .root = 0, .result = 1, .begin = 1, .call = 2, .end = 3 };
    const second = ExitPlan.Link.Point{ .root = 2, .result = 3, .begin = 3, .call = 4, .end = 5 };
    const read = ExitPlan.Link.Point{ .root = 1, .result = 2, .begin = 1, .call = 3, .end = 5 };
};

test "text dispatch: receipt DAG orders actual dependencies once, independent of slot order" {
    const Proof = ExitPlan.CallProof;
    const expect = testing.expect;
    // Pure dependency state. One shared sink (L), a dependent node (M),
    // its caller (C), and two separately owned instances (A, B) which
    // share L but must be signed A before B. No language admission here.
    for ([_][5]usize{ .{ 0, 1, 2, 3, 4 }, .{ 4, 3, 2, 1, 0 }, .{ 2, 4, 1, 3, 0 } }) |ids| {
        const l, const m, const c, const a, const b = ids;
        var slots: [5]Proof = @splat(.{});
        slots[c].node.recipient = &slots[m];
        slots[m].node.recipient = &slots[l];
        slots[b].node.recipient = &slots[l];
        slots[b].node.earlier = &slots[a];
        slots[a].node.recipient = &slots[l];
        var cursor = try Proof.Plan.order(&slots);
        var seen: [5]bool = @splat(false);
        for (0..slots.len) |_| {
            const item = cursor orelse return error.TestUnexpectedResult;
            const id = item.node.index.?;
            try expect(!seen[id] and &slots[id] == item and item.final == .pending);
            if (id == c) try expect(seen[m]);
            if (id == b) try expect(seen[a]);
            if (id != l) try expect(seen[l]);
            seen[id] = true;
            cursor = item.node.state.next;
        }
        try expect(cursor == null);
        try testing.expectError(error.RepeatedTextReceipt, Proof.Plan.order(&slots));
    }
}

test "text dispatch: an ordered value cut needs a settled edge but a live earlier result" {
    // Dependency and integer states only. No instructions, worker, call
    // authority or language admission. Even *identical* scalar arguments
    // must have separate windows, result bindings and one-use receipts.
    const Proof = ExitPlan.CallProof;
    const Value = Proof.PlainValue;
    const expect = testing.expect;
    const Cut = struct {
        graph: Proof.Plan,
        windows: [2]ExitPlan.ValueEdge,
        outputs: [2]IntegerBinding,
        before: [2]regs.LabelStateChange,
        consumed: u32,

        fn matches(self: *const @This(), at: u32, required: IntegerFacts.Expected) bool {
            return IntegerFacts.accepts(.{
                .reg = at,
                .state = if (at == self.consumed) maskOf(.consumed) else maskOf(.active),
                .flags = regs.regFlagEphemeralScalar,
                .locks = 0,
            }, required);
        }

        // Immediately before the last receipt, with a single frozen
        // input. Represent the preceding receipt as an assumption only.
        fn consistent(self: *const @This(), facts: *const IntegerFacts, state: *const ledger.Ledger, decl: *const sig.FunctionSig) bool {
            const leaf = self.graph.first orelse return false;
            var prev: ?*Proof = null;
            var next = leaf.node.state.next;
            for (self.windows, self.outputs, 0..) |window, out, i| {
                const slot = next orelse return false;
                if (slot.node.recipient != leaf or slot.node.earlier != prev or window.target != leaf.node.definition or
                    out.at != decl.params.len + i or !std.meta.eql(out, facts.lookup(state, decl, out.at) orelse return false))
                    return false;
                if (self.before[i].reg != out.at or !IntegerFacts.accepts(self.before[i], .fresh)) return false;
                // The two fields used by ownsWindow, never a finished end.
                var view: Value = undefined;
                view.signature = decl.*;
                view.arguments = window.arguments;
                if (!self.graph.ownsWindow(slot, window, &view) or slot.node.window.?.start != i) return false;
                const input = facts.frozenInput(window.positions[0]) orelse return false;
                const arg = window.arguments[0];
                if (arg.position != 0 or arg.source.formal != input.at or arg.source.slot != input.at or
                    arg.source.symbol != input.symbol or arg.source.ty != input.ty) return false;
                if (i + 1 < self.windows.len) {
                    if (slot.final != .value or !std.meta.eql(slot.final.value, arg.source)) return false;
                } else if (slot.final != .pending) return false;
                next = slot.node.state.next;
                prev = slot;
            }
            const last = self.outputs[self.outputs.len - 1];
            return next == null and facts.partition(state, decl, .{ .returned = last.at, .named = last.symbol }, self);
        }
    };

    var session: ledger.Session = .{};
    var book = session.start(testing.allocator);
    defer book.deinit();
    const decl = sig.FunctionSig{
        .id = 0,
        .name = "amounts",
        .kind = .normal,
        .params = &.{.{ .name = "base", .ty = .i32, .cap = .by_value }},
        .param_ids = &.{8},
        .reg_ids = &.{ 8, 21, 30 },
        .return_ty = .i32,
        .return_cap = null,
        .entry_inst_idx = 0,
        .is_ffi_wrapper = false,
    };
    var facts = IntegerFacts{ .initial = IntegerBinding.formal(&book, &decl, 0).? };
    defer facts.deinit(testing.allocator);
    var slots: [3]Proof = @splat(.{});
    const last = &slots[0];
    const first = &slots[1];
    const leaf = &slots[2];
    leaf.node.definition = 1;
    last.node.earlier = first;
    var positions = [_]u32{ 0, 0 };
    var args: [2]Value.Argument = @splat(.{
        .position = 0,
        .formal_symbol = 41,
        .source = .{ .slot = 0, .formal = 0, .symbol = 8, .ty = .i32 },
    });
    var cut = Cut{
        .graph = .{ .slots = &slots, .first = null, .positions = &positions, .arguments = &args },
        .windows = undefined,
        .outputs = undefined,
        .before = undefined,
        .consumed = 2,
    };
    for ([_]*Proof{ first, last }, 0..) |slot, i| {
        slot.node.recipient = leaf;
        slot.node.window = .{ .caller = decl.id, .start = i, .ordinal = i };
        cut.windows[i] = .{ .target = 1, .ordinal = i, .proof = slot, .positions = positions[i..][0..1], .arguments = args[i..][0..1] };
        cut.outputs[i] = IntegerBinding.named(&book, &decl, @intCast(1 + i), .i32).?;
        cut.before[i] = .{ .reg = cut.outputs[i].at, .state = 0, .flags = 0, .locks = 0 };
        try facts.remember(testing.allocator, cut.outputs[i]);
    }
    cut.graph.first = try Proof.Plan.order(&slots);
    try testing.expectError(error.Occupied, facts.remember(testing.allocator, cut.outputs[0]));
    const terminal = IntegerFacts.Terminal{ .returned = 2, .named = 30 };
    try expect(facts.partition(&book, &decl, terminal, &cut));
    try expect(!cut.consistent(&facts, &book, &decl)); // predecessor pending
    first.final = .{ .value = args[0].source };
    try expect(cut.consistent(&facts, &book, &decl));
    // None of these changes affects the ordinary terminal partition.
    const local: ExitPlan.LocalDeclaration = .{};
    const Change = enum { predecessor, role, origin, slice, read_local, occupied, repeated, spent };
    for (std.enums.values(Change)) |change| {
        var altered = cut;
        defer {
            last.node.earlier = first;
            first.final = .{ .value = args[0].source };
            positions[1] = 0;
            last.final = .pending;
        }
        switch (change) {
            .predecessor => last.node.earlier = null,
            .role => first.final = .{ .local_leaf = &local },
            .origin => first.final.value.symbol = 21,
            .slice => altered.windows[1].arguments = cut.windows[0].arguments,
            .read_local => positions[1] = cut.outputs[0].at,
            .occupied => altered.before[1].state = maskOf(.active),
            .repeated => altered.outputs[1] = cut.outputs[0],
            .spent => last.final = .{ .value = args[1].source },
        }
        try expect(facts.partition(&book, &decl, terminal, &altered));
        try expect(!altered.consistent(&facts, &book, &decl));
    }
    cut.consumed = cut.outputs[0].at;
    try expect(facts.partition(&book, &decl, .{ .returned = 1, .named = 21 }, &cut));
    try expect(!cut.consistent(&facts, &book, &decl));
    try expect(first.finished == null and last.finished == null and book.bindings.count() == 0);
}

test "text dispatch: receipt DAG rejects cycles, repeated roles and foreign dependencies before signing" {
    const Proof = ExitPlan.CallProof;
    var slots: [3]Proof = @splat(.{});
    slots[0].node.recipient = &slots[1];
    slots[1].node.recipient = &slots[2];
    slots[2].node.recipient = &slots[0];
    try testing.expectError(error.CyclicTextReceipt, Proof.Plan.order(&slots));
    for (slots) |item| try testing.expect(item.final == .pending);

    @memset(&slots, .{});
    slots[0].node.recipient = &slots[1];
    slots[0].node.earlier = &slots[1];
    try testing.expectError(error.WrongTextReceiver, Proof.Plan.order(&slots));
    @memset(&slots, .{});
    slots[0].node.earlier = &slots[1];
    try testing.expectError(error.WrongTextReceiver, Proof.Plan.order(&slots));
    @memset(&slots, .{});
    var other = [_]Proof{.{}};
    _ = try Proof.Plan.order(&other);
    slots[0].node.recipient = &other[0];
    try testing.expectError(error.WrongTextReceiver, Proof.Plan.order(&slots));
}

test "text dispatch: successive calls require the exact ordered committed deltas" {
    const expect = testing.expect;
    const Trace = ExitPlan.CallProof.Trace;
    const link = ExitPlan.Link{ .caller = 1, .target = .{ .declaration = 3, .symbol = 44 }, .ty = .u64, .point = TestSites.read, .read_offset = 0 };
    var other = link;
    var input: [6]isa.Instruction = undefined;
    var foreign: [6]isa.Instruction = undefined;
    var body: [6]regs.AnnotatedInstruction = undefined;
    var edits = [_]regs.RegStateChange{
        .{ .reg = 1, .before = 0, .after = maskOf(.active) },
        .{ .reg = 2, .before = 0, .after = maskOf(.active) },
        .{ .reg = 1, .before = maskOf(.active), .after = maskOf(.consumed) },
        .{ .reg = 2, .before = maskOf(.active), .after = maskOf(.consumed) },
    };
    body[1].delta = .{ .changes = edits[0..1] };
    body[2].delta = regs.emptyRegStateDelta();
    for (3..6) |i| body[i].delta = .{ .changes = edits[i - 2 .. i - 1] };
    var trace: Trace = .{};
    for (1..6) |i| {
        const row = body[i].delta.changes;
        try expect(!trace.matches(&link, &body));
        try expect(!trace.append(&link, &input, &foreign[i], row));
        try expect(!trace.append(&link, &input, &input[i - 1], row));
        try expect(trace.append(&link, &input, &input[i], row));
    }
    try expect(trace.matches(&link, &body) and !trace.matches(&other, &body));
    try expect(!trace.append(&link, &input, &input[5], edits[3..]));
    // No references into a worker's mutable delta storage survive.
    std.mem.swap(regs.RegStateChange, &edits[0], &edits[1]);
    try expect(!trace.matches(&link, &body));
    std.mem.swap(regs.RegStateChange, &edits[0], &edits[1]);
    std.mem.swap(regs.RegStateDelta, &body[1].delta, &body[2].delta);
    try expect(!trace.matches(&link, &body));
}

test "text dispatch: leaf authority issues independent claims even for equal local serials" {
    const expect = testing.expect;
    const Pair = ExitPlan.CallProof;
    // Opaque sites, signatures and two separate verifier invocations.
    var sites: [11]isa.Instruction = undefined;
    var issuers = [_]u8{ 1, 1 };
    const leaf = sig.FunctionSig{
        .id = 0,
        .name = "credit",
        .params = &.{.{ .name = "voucher", .ty = .ptr, .cap = .move }},
        .param_ids = &.{31},
        .reg_ids = &.{31},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
    };
    var caller = leaf;
    caller.id = 1;
    caller.name = "deposit";
    caller.params = &.{};
    caller.param_ids = &.{};
    caller.reg_ids = &.{ 32, 33 };
    var another = caller;
    another.id = 2;
    another.name = "payment";
    var callee: Pair = .{};
    var first: Pair = .{};
    var second: Pair = .{};
    var formal = ExitPlan.Link{ .target = Receivers.formal(&leaf).?, .ty = .u32, .proof = &callee };
    formal.leaf = &formal;
    const edge = ExitPlan.Link{ .caller = caller.id, .point = TestSites.first, .target = formal.target, .ty = .u32, .leaf = &formal, .proof = &first };
    const sibling = ExitPlan.Link{ .caller = another.id, .point = TestSites.first, .target = formal.target, .ty = .u32, .leaf = &formal, .proof = &second };
    const receiver = ExitPlan.Scope{ .issuer = &issuers[0], .decl = &leaf, .input = sites[0..3] };
    const sender = ExitPlan.Scope{ .issuer = &issuers[0], .decl = &caller, .input = sites[3..7] };
    const peer = ExitPlan.Scope{ .issuer = &issuers[0], .decl = &another, .input = sites[7..] };
    var tokens: [2]Pair.Actual = undefined;
    for ([_]*const ExitPlan.Link{ &edge, &sibling }, &tokens) |endpoint, *token| {
        var session: ledger.Session = .{};
        var book = session.start(testing.allocator);
        defer book.deinit();
        const ref = (try book.apply(.{ .acquire = .{ .at = 0, .origin = .heap } })).?;
        const duty = ledger.Ledger.Single.capture(&book, .heap).?;
        _ = try book.apply(.{ .handoff = .{ .from = ref, .recipient = .{ .callee = formal.target } } });
        try expect(duty.ended(&book, formal.target));
        token.* = Pair.Actual.capture(endpoint, &book, ref, duty.root).?;
    }
    try expect(tokens[0].root == tokens[1].root and tokens[0].generation == tokens[1].generation);
    try expect(!first.record(sender, &edge, .disposed, &sites[6], null));
    try expect(!first.record(sender, &edge, .lent, &sites[6], tokens[0]));
    try expect(!first.record(sender, &edge, .delivered, &sites[6], null));
    try expect(first.record(sender, &edge, .delivered, &sites[6], tokens[0]));
    try expect(callee.finished == null and !first.record(sender, &edge, .delivered, &sites[6], tokens[0]));
    try expect(!callee.record(receiver, &formal, .disposed, &sites[1], null));
    try expect(callee.record(receiver, &formal, .disposed, &sites[2], null));
    try expect(!callee.record(receiver, &formal, .disposed, &sites[2], null));
    const receipt = callee.resource().?;
    const authority = Pair.Authority{ .verified = receipt, .effect = .consumes };
    try expect(receipt.matches(receiver, &formal) and authority.claim(receipt) == null);
    const a = authority.claim(first.resource().?).?;
    try expect(second.finished == null);
    try expect(!second.record(peer, &sibling, .delivered, &sites[10], tokens[0]));
    try expect(second.record(peer, &sibling, .delivered, &sites[10], tokens[1]));
    const b = authority.claim(second.resource().?).?;
    try expect(a.source == b.source and a.actual.edge != b.actual.edge);
    try expect(!b.follows(a) and !a.follows(a));
    var twin = edge;
    try expect(!first.resource().?.matches(sender, &twin));
    var from_other = first.resource().?.*;
    from_other.edge = &twin;
    try expect(authority.claim(&from_other) == null);
    from_other = first.resource().?.*;
    from_other.issuer = &issuers[1];
    try expect(authority.claim(&from_other) == null);
    var other = receiver;
    other.input = sites[7..10];
    try expect(!receipt.matches(other, &formal));
    var next = leaf;
    next.param_ids = &.{34};
    other = receiver;
    other.decl = &next;
    try expect(!receipt.matches(other, &formal));

    // Pure receipt state: both worker-local serials may coincide. The
    // upper call cannot invent the intermediate handoff or the release.
    var relay = leaf;
    relay.id = 1;
    relay.name = "book";
    relay.param_ids = &.{41};
    relay.reg_ids = &.{ 41, 42 };
    var inner_slot: Pair = .{};
    var inner = ExitPlan.Link{
        .caller = relay.id,
        .relay = .{ .formal = Receivers.formal(&relay).? },
        .point = .{ .root = 0, .result = 1, .begin = 1, .call = 1, .end = 2 },
        .target = formal.target,
        .ty = .u32,
        .proof = &inner_slot,
        .leaf = &formal,
    };
    var outer = sibling;
    outer.target = inner.relay.?.formal;
    outer.leaf = &inner;
    inner.relay.?.upstream = &outer;
    var upper = second.resource().?.*;
    upper.edge = &outer;
    upper.actual.?.edge = &outer;
    var lower = first.resource().?.*;
    lower.signature = relay;
    lower.edge = &inner;
    lower.input = sites[3..6];
    lower.terminal = &sites[5];
    var middle_session: ledger.Session = .{};
    var middle = middle_session.start(testing.allocator);
    defer middle.deinit();
    const local = (try middle.apply(.{ .acquire = .{ .at = 0, .origin = .owned_parameter } })).?;
    const duty = ledger.Ledger.Single.capture(&middle, .owned_parameter).?;
    const active = maskOf(.active);
    const sent = Handoff{ .edge = &inner, .token = duty, .before = active };
    inner_slot.projection = .{ .transfer = .{} };
    const projected = &inner_slot.projection.transfer;
    try projected.open(sent);
    _ = try middle.apply(.{ .handoff = .{ .from = local, .recipient = .{ .callee = formal.target } } });
    try expect(duty.handedTo(&middle, formal.target) and !duty.ended(&middle, formal.target));
    lower.actual = Pair.Actual.capture(&inner, &middle, local, duty.root).?;
    try expect(lower.actual.?.root == upper.actual.?.root and lower.actual.?.generation == upper.actual.?.generation);
    const row = ExitCoverage.Receipt{
        .discharge = null,
        .terminal = lower.terminal,
        .result = .{ .domain = &middle_session, .scope = relay.id, .ty = .u32, .source = .{ .binding = .{ .at = 1, .name = "amount" } } },
    };
    var deltas = [_]regs.RegStateChange{
        .{ .reg = 0, .before = active, .after = maskOf(.consumed) },
        .{ .reg = 1, .before = 0, .after = active },
        .{ .reg = 1, .before = active, .after = maskOf(.consumed) },
    };
    var merged: [3]regs.AnnotatedInstruction = undefined;
    merged[1].delta = .{ .changes = deltas[0..2] };
    merged[2].delta = .{ .changes = deltas[2..] };
    merged[2].base = isa.makeInstruction(.return_, 1, 1, null, "");
    try expect(!projected.matches(&lower, &merged));
    try projected.finish(sent, &middle, row);
    try expect(projected.matches(&lower, &merged));
    var misplaced = lower;
    misplaced.actual = upper.actual;
    try expect(!projected.matches(&misplaced, &merged));
    misplaced = lower;
    misplaced.signature.param_ids = leaf.param_ids;
    try expect(!projected.matches(&misplaced, &merged));
    misplaced = lower;
    misplaced.role = .disposed;
    try expect(!projected.matches(&misplaced, &merged));
    deltas[2].reg = 0;
    try expect(!projected.matches(&lower, &merged));
    deltas[2].reg = 1;
    inner_slot.finished = .{ .resource = lower };
    try expect(inner_slot.accept(&upper) == null and authority.claim(&upper) == null);
    callee.final = .{ .signed = authority };
    inner_slot.final = .{ .claimed = callee.accept(inner_slot.resource().?).? };
    const composed = inner_slot.accept(&upper).?;
    try expect(composed.source == &callee.final.signed and composed.via == &inner_slot.final.claimed);
    try expect(composed.actual.edge == &outer and composed.via.?.actual.edge == &inner);
    try expect(!composed.follows(a));
    // The dependency is the actual signed node, not a copy of its facts.
    inner_slot.node = .{ .edge = &inner, .recipient = &callee };
    second.node = .{ .edge = &outer, .recipient = &inner_slot };
    second.projection = .{ .transfer = .{} };
    try expect(composed.joins(&second, &inner_slot, false));
    try expect(!composed.joins(&second, &callee, false));
    const copy = inner_slot.final.claimed;
    var detached = composed;
    detached.via = &copy;
    try expect(!detached.joins(&second, &inner_slot, false));
    detached.via = null;
    try expect(!detached.joins(&second, &inner_slot, false));
    upper.issuer = &issuers[1];
    try expect(inner_slot.accept(&upper) == null);
    upper.issuer = &issuers[0];
    inner.relay.?.upstream = &sibling;
    try expect(inner_slot.accept(&upper) == null);
    inner.relay.?.upstream = &outer;
    inner_slot.final.claimed.actual = tokens[0];
    try expect(inner_slot.accept(&upper) == null);
    inner_slot.final.claimed.actual = lower.actual.?;
    callee.final = .pending;
    try expect(inner_slot.accept(&upper) == null);
}

test "text dispatch: a one-way handoff and a formal release need distinct bound receipts" {
    const expect = testing.expect;
    const T = ExitCoverage;
    var heap_domain: ledger.Session = .{};
    var leaf_domain: ledger.Session = .{};
    var sender = heap_domain.start(testing.allocator);
    defer sender.deinit();
    var receiver = leaf_domain.start(testing.allocator);
    defer receiver.deinit();
    const leaf = sig.FunctionSig{
        .id = 0,
        .name = "credit",
        .params = &.{.{ .name = "voucher", .ty = .ptr, .cap = .move }},
        .reg_ids = &.{31},
        .param_ids = &.{31},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
        .return_fallible = false,
    };
    var caller = leaf;
    caller.id = 1;
    caller.name = "deposit";
    caller.params = &.{};
    caller.param_ids = &.{};
    caller.reg_ids = &.{ 32, 33 };
    const target = Receivers.formal(&leaf).?;
    const other = ledger.Formal{ .declaration = leaf.id, .symbol = 34 };
    // Opaque positions only. Neither receipt is evidence for the other.
    var sites: [7]isa.Instruction = undefined;
    sites[2] = isa.makeInstruction(.return_, 1, 1, null, "");
    sites[2].operands[0] = .{ .text = "3" };
    sites[6] = isa.makeInstruction(.return_, 1, 1, null, "");
    sites[6].operands[0] = .{ .text = "balance" };
    var plans = [_]ExitPlan{
        .{ .scope = .{ .issuer = &sites, .input = sites[0..3], .decl = &leaf }, .receive = .{ .target = target, .ty = .u32 } },
        .{ .scope = .{ .issuer = &sites, .input = sites[3..], .decl = &caller }, .send = .{ .caller = caller.id, .point = TestSites.first, .target = other, .ty = .u32 } },
    };
    try expect(!ExitPlan.linkCalls(plans[0..1]));
    try expect(!ExitPlan.linkCalls(&plans));
    plans[1].send.?.target = target;
    try expect(ExitPlan.linkCalls(&plans));
    const Pair = ExitPlan.CallProof;
    const graph = try Pair.Plan.prepare(testing.allocator, &plans, 2);
    defer testing.allocator.free(graph.slots);
    const anchor = plans[0].endpoint(&plans, 0).?;
    const connection = plans[1].endpoint(&plans, 1).?;
    try expect(anchor != connection and connection.leaf == anchor);
    var other_plans = plans;
    try expect(other_plans[0].endpoint(&other_plans, 0) == null);
    try expect(connection.prechecked(null, &leaf) == null);

    const book = try sender.apply(.{ .acquire = .{ .at = 0, .origin = .heap } });
    const formal = try receiver.apply(.{ .acquire = .{ .at = 0, .origin = .owned_parameter } });
    const owned = ledger.Ledger.Single.capture(&sender, .heap).?;
    const received = ledger.Ledger.Single.capture(&receiver, .owned_parameter).?;
    try expect(ledger.Ledger.Single.capture(&receiver, .heap) == null);
    try expect(!owned.ended(&sender, target) and !received.ended(&receiver, target));
    _ = try sender.apply(.{ .handoff = .{ .from = book.?, .recipient = .{ .callee = target } } });
    try expect(owned.ended(&sender, target) and !owned.ended(&sender, other));
    try expect(!received.ended(&receiver, target));
    _ = try receiver.apply(.{ .release = formal.? });
    try expect(received.ended(&receiver, target) and !received.ended(&sender, target));
    const actual = Handoff{ .edge = connection, .token = owned, .before = maskOf(.active) };
    const param = Handoff{ .edge = anchor, .token = received, .before = maskOf(.active) };
    const changes = [_]regs.RegStateChange{
        .{ .reg = 0, .before = maskOf(.active), .after = maskOf(.consumed) },
        .{ .reg = 1, .before = 0, .after = maskOf(.active) },
    };
    const after = [_]u16{ maskOf(.consumed), maskOf(.active) };
    const evidence = LocalEvidence{ .scope = caller.id, .one_way = actual };
    try actual.confirm(evidence, &sender, &after, &changes);
    try testing.expectError(error.UnexpectedChange, actual.confirm(evidence, &sender, &after, changes[0..1]));
    // The two independent projections deliberately have equal numerical
    // serials. Only their bound receiver and the actual roles connect them.
    try expect(owned.root == received.root and owned.ref.generation == received.ref.generation);
    var edits = [_]regs.RegStateChange{
        .{ .reg = 0, .before = 0, .after = maskOf(.active) },
        changes[0],
        changes[1],
        .{ .reg = 1, .before = maskOf(.active), .after = maskOf(.consumed) },
    };
    for ([_]Handoff{ param, actual }, 0..) |proof, i| {
        const plan = &plans[i];
        const scope = plan.scope;
        const row = T.Receipt{
            .discharge = null,
            .terminal = plan.obligation(2).?.terminal,
            .result = .{
                .domain = proof.token.ref.domain,
                .scope = scope.decl.id,
                .ty = .u32,
                .source = if (i == 0) .{ .decimal = 3 } else .{ .binding = .{ .at = 1, .name = "balance" } },
            },
        };
        var gate = T{ .plan = plan };
        var duplicate = proof.edge.*;
        for (0..2) |step| {
            const event = plan.obligation(step).?;
            var missing = gate;
            try expect(!missing.record(scope, row) and missing.seal() == null);
            var swapped = gate;
            try expect(!swapped.advance(scope, event, null, .{ .endpoint = if (i == 0) actual else param }));
            var peer = proof;
            peer.edge = &duplicate;
            var other_edge = gate;
            try expect(!other_edge.advance(scope, event, null, .{ .endpoint = peer }));
            try expect(gate.advance(scope, event, null, .{ .endpoint = proof }));
            var repeated = gate;
            try expect(!repeated.advance(scope, event, null, .{ .endpoint = proof }));
            try expect(gate.seal() == null);
        }
        try expect(gate.record(scope, row) and gate.seal() != null);
        const slot = proof.edge.proof.?;
        const life = &slot.projection.transfer;
        const state = if (i == 0) &receiver else &sender;
        const hold = if (i == 0) null else Pair.Actual.capture(connection, state, owned.ref, owned.root);
        try expect(slot.record(scope, proof.edge, if (i == 0) .disposed else .delivered, row.terminal, hold));
        const end = slot.resource().?;
        var merged: [4]regs.AnnotatedInstruction = undefined;
        const body = merged[0..scope.input.len];
        body[1].delta = .{ .changes = if (i == 0) edits[1..2] else edits[0..1] };
        body[2].delta = if (i == 0) regs.emptyRegStateDelta() else .{ .changes = edits[1..3] };
        if (i == 1) body[3].delta = .{ .changes = edits[3..4] };
        body[body.len - 1].base = row.terminal.*;
        for (body[1..], 1..) |*item, index| {
            try expect(!slot.trace.matches(proof.edge, body));
            try expect(slot.trace.append(proof.edge, scope.input, &scope.input[index], item.delta.changes));
        }
        try expect(slot.trace.matches(proof.edge, body));
        try life.open(proof);
        try expect(!life.matches(end, body));
        try testing.expectError(error.WrongTextReceiver, life.finish(proof, if (i == 0) &sender else &receiver, row));
        try life.finish(proof, state, row);
        try expect(life.matches(end, body));
        var wrong = life.*;
        wrong.opened.generation = @fromBackingInt(0);
        try expect(!wrong.matches(end, body));
        wrong = life.*;
        wrong.opened.root = @fromBackingInt(0);
        try expect(!wrong.matches(end, body));
        wrong = life.*;
        if (i == 0) wrong.result.?.disposed.amount += 1 else wrong.result.?.delivered = 0;
        try expect(!wrong.matches(end, body));
        var swapped = end.*;
        swapped.role = if (i == 0) .delivered else .disposed;
        try expect(!life.matches(&swapped, body));
        swapped = end.*;
        if (i == 0) swapped.signature.param_ids = &.{34} else swapped.actual.?.generation = @fromBackingInt(0);
        try expect(!life.matches(&swapped, body));
        body[1].delta = regs.emptyRegStateDelta();
        try expect(!slot.trace.matches(proof.edge, body) and !life.matches(end, body));
    }
}

test "text dispatch: successive calls bind distinct resources to both typed positions" {
    const expect = testing.expect;
    const Proof = ExitPlan.CallProof;
    var session: ledger.Session = .{};
    var book = session.start(testing.allocator);
    defer book.deinit();
    const target = ledger.Formal{ .declaration = 9, .symbol = 44 };
    const first = ExitPlan.Link{ .target = target, .ty = .u32, .caller = 2, .point = TestSites.first };
    var second = first;
    second.ordinal = 1;
    second.point = TestSites.second;
    var claims: [2]Proof.Claim = undefined;
    var openings: [2]Proof.Ordered = @splat(.{});
    var settled: [2]ledger.Ledger.Single = undefined;
    // Opaque identities for two separately issued effect summaries.
    var summaries: [2]Proof.Authority = undefined;
    for ([_]*const ExitPlan.Link{ &first, &second }, 0..) |endpoint, i| {
        const point = endpoint.point.?;
        try expect(point.call == 2 + i * 2 and point.result == 1 + i * 2);
        const ref = (try book.apply(.{ .acquire = .{ .at = point.root, .origin = .heap } })).?;
        const duty = ledger.Ledger.Single.captureAt(&book, .heap, point.root).?;
        try expect(book.outstanding() == 1 and book.exit().owed.same(ref));
        if (i != 0) {
            try expect(settled[0].endedAt(&book, target) and !settled[0].ended(&book, target));
            try expect(Proof.Actual.capture(endpoint, &book, settled[0].ref, settled[0].root) == null);
        }
        const witness = Handoff{ .edge = endpoint, .token = duty, .before = maskOf(.active) };
        try openings[i].open(&book, witness);
        try testing.expectError(error.WrongTextSender, openings[i].open(&book, witness));
        _ = try book.apply(.{ .handoff = .{ .from = ref, .recipient = .{ .callee = target } } });
        var late: Proof.Ordered = .{};
        try testing.expectError(error.MissingTextSender, late.open(&book, witness));
        try expect(duty.endedAt(&book, target) and book.exit() == .settled);
        settled[i] = duty;
        claims[i] = .{ .source = &summaries[0], .actual = Proof.Actual.capture(endpoint, &book, ref, duty.root).? };
    }
    try expect(claims[1].follows(claims[0]) and !claims[0].follows(claims[1]));
    var other = claims[1];
    other.source = &summaries[1];
    try expect(!other.follows(claims[0]));
    other = claims[1];
    other.actual.root = claims[0].actual.root;
    try expect(!other.follows(claims[0]));
    other = claims[1];
    other.actual.generation = claims[0].actual.generation;
    try expect(!other.follows(claims[0]));

    // Keep both sites and the leaf unchanged. Pairwise inequality is not
    // enough: the two bindings must follow the sender's issuance order.
    var reversed = claims;
    reversed[0].actual = claims[1].actual;
    reversed[0].actual.edge = &first;
    reversed[1].actual = claims[0].actual;
    reversed[1].actual.edge = &second;
    try expect(!reversed[1].follows(reversed[0]));
    other = claims[1];
    other.actual.generation = @fromBackingInt(@backingInt(claims[0].actual.root));
    try expect(!other.follows(claims[0]));
    other = claims[1];
    other.actual.root = @fromBackingInt(@backingInt(other.actual.generation));
    try expect(!other.follows(claims[0]));
    other = claims[1];
    other.actual.generation = @fromBackingInt(@backingInt(other.actual.generation) + 3);
    other.actual.root = @fromBackingInt(@backingInt(other.actual.root) + 3);
    try expect(other.follows(claims[0]));

    // The effect claims alone cannot prove which integer survived or
    // which one was returned. Model only the three checked snapshots.
    const Ordered = Proof.Ordered;
    const live = maskOf(.active);
    const spent = maskOf(.consumed);
    const left = Ordered.Binding{ .owner = claims[0].actual, .role = .delivered, .at = 1, .symbol = 82 };
    const right = Ordered.Binding{ .owner = claims[1].actual, .role = .delivered, .at = 3, .symbol = 84 };
    var empty: Ordered = .{};
    try expect(!empty.observe(left, live, 1, false));
    var a = openings[0];
    var b = openings[1];
    try expect(!a.observe(left, live, 2, false) and !b.observe(right, live, 1, false));
    try expect(a.observe(left, live, 1, false) and !a.observe(left, live, 1, false));
    try expect(!a.observe(left, live, 2, true));
    var changed = left;
    changed.owner.generation = right.owner.generation;
    try expect(!a.observe(changed, live, 2, false));
    changed = left;
    changed.role = .lent;
    try expect(!a.observe(changed, live, 2, false));
    try expect(a.observe(left, live, 2, false) and b.observe(right, live, 2, false));
    try expect(!b.follows(&a) and !a.observe(left, spent, 2, true) and !b.observe(right, live, 2, true));
    changed = right;
    changed.symbol = left.symbol;
    try expect(!b.observe(changed, spent, 2, true));
    try expect(a.observe(left, live, 2, true) and !b.follows(&a));
    try expect(b.observe(right, spent, 2, true) and b.follows(&a) and !a.follows(&b));
    try expect(!a.observe(left, live, 2, true) and !b.observe(right, spent, 2, true));

    // An exact pair of merged deltas for the two windows. Neither
    // register edits nor the result name can be borrowed from its peer.
    const decl = sig.FunctionSig{
        .id = 2,
        .name = "deposit_pair",
        .params = &.{},
        .param_ids = &.{},
        .reg_ids = &.{ 81, 82, 83, 84 },
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u32,
        .return_cap = null,
    };
    var input: [6]isa.Instruction = undefined;
    var body: [6]regs.AnnotatedInstruction = undefined;
    body[5].base = isa.makeInstruction(.return_, 1, 1, null, "");
    var changes = [_]regs.RegStateChange{
        .{ .reg = 0, .before = 0, .after = live },
        .{ .reg = 0, .before = live, .after = spent },
        .{ .reg = 1, .before = 0, .after = live },
        .{ .reg = 2, .before = 0, .after = live },
        .{ .reg = 2, .before = live, .after = spent },
        .{ .reg = 3, .before = 0, .after = live },
        .{ .reg = 3, .before = live, .after = spent },
    };
    body[1].delta = .{ .changes = changes[0..1] };
    body[2].delta = .{ .changes = changes[1..3] };
    body[3].delta = .{ .changes = changes[3..4] };
    body[4].delta = .{ .changes = changes[4..6] };
    body[5].delta = .{ .changes = changes[6..7] };
    var end = Proof.End{ .issuer = &input, .edge = &first, .role = .delivered, .actual = left.owner, .signature = decl, .input = &input, .terminal = &input[5] };
    try expect(a.matches(&end, &body) and !b.matches(&end, &body));
    // Keep all terminal edits, claims and observations identical. Each
    // earlier opening must still be present and belong to its actual edge.
    for (0..5) |i| {
        var unrelated = a;
        switch (i) {
            0 => unrelated.opened = null,
            1 => unrelated.opened.?.owner.edge = &second,
            2 => unrelated.opened.?.owner.root = right.owner.root,
            3 => unrelated.opened.?.owner.generation = right.owner.generation,
            else => unrelated.opened.?.role = .lent,
        }
        try expect(!unrelated.matches(&end, &body));
    }
    changes[6].reg = 1;
    try expect(!a.matches(&end, &body));
    end.edge = &second;
    end.actual = right.owner;
    try expect(!b.matches(&end, &body));
    changes[6].reg = 3;
    try expect(b.matches(&end, &body) and !a.matches(&end, &body));
    end.role = .lent;
    try expect(!b.matches(&end, &body));
}

test "text dispatch: ordered observations bind the live owner before its local release" {
    const expect = testing.expect;
    const Proof = ExitPlan.CallProof;
    var session: ledger.Session = .{};
    var book = session.start(testing.allocator);
    defer book.deinit();
    const first = ExitPlan.Link{ .caller = 1, .target = .{ .declaration = 3, .symbol = 44 }, .ty = .u64, .point = TestSites.read, .read_offset = 0 };
    var second = first;
    second.ordinal = 1;
    second.point = .{ .begin = 5, .root = 3, .result = 4, .call = 7, .end = 9 };
    var rows: [2]Proof.Ordered = @splat(.{});
    var entries: [2]Proof.Ordered.Binding = undefined;
    const live = maskOf(.active);
    for ([_]*const ExitPlan.Link{ &first, &second }, 0..) |edge, i| {
        const point = edge.point.?;
        const ref = (try book.apply(.{ .acquire = .{ .at = point.root, .origin = .heap } })).?;
        const token = ledger.Ledger.Single.captureAt(&book, .heap, point.root).?;
        const seen = ReadVisit{
            .edge = edge,
            .field = .{ .owner = ref, .token = token.root, .scope = 1, .extent = 8, .offset = 0, .ty = .u64 },
            .result = .{ .domain = &session, .scope = 1, .at = point.result, .symbol = 80 + point.result, .ty = .u64 },
        };
        try testing.expectError(error.WrongTextSender, rows[i].open(&book, Handoff{ .edge = edge, .token = token, .before = live }));
        var stale = seen;
        stale.field.?.owner.generation = @fromBackingInt(0);
        try testing.expectError(error.WrongTextSender, rows[i].open(&book, stale));
        try rows[i].open(&book, seen);
        try expect(rows[i].opened.?.role == .lent and book.exit().owed.same(ref));
        _ = try book.apply(.{ .release = ref });
        try expect(token.releasedHere(&book) and !token.handedTo(&book, edge.target));
        var late: Proof.Ordered = .{};
        try testing.expectError(error.MissingTextSender, late.open(&book, seen));
        entries[i] = .{
            .owner = Proof.Actual.capture(edge, &book, ref, token.root).?,
            .role = .lent,
            .at = point.result,
            .symbol = seen.result.symbol,
        };
        for (0..i + 1) |n| try expect(rows[n].observe(entries[n], live, i + 1, false));
    }
    var swapped = rows[0];
    swapped.opened = rows[1].opened;
    try expect(!swapped.observe(entries[0], live, 2, true));
    try expect(rows[0].observe(entries[0], live, 2, true));
    try expect(rows[1].observe(entries[1], maskOf(.consumed), 2, true));
    try expect(rows[1].follows(&rows[0]));
}

test "text dispatch: a single read keeps the actual generation owed until its own release" {
    const expect = testing.expect;
    const T = ExitCoverage;
    const leaf = sig.FunctionSig{
        .id = 0,
        .name = "inspect_fee",
        .params = &.{.{ .name = "tag", .ty = .ptr, .cap = .borrow }},
        .reg_ids = &.{ 81, 82 },
        .param_ids = &.{81},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .u64,
        .return_cap = null,
        .return_fallible = false,
    };
    var caller = leaf;
    caller.id = 1;
    caller.name = "price_fee";
    caller.params = &.{.{ .name = "value", .ty = .u64, .cap = .by_value }};
    caller.param_ids = &.{83};
    caller.reg_ids = &.{ 83, 84, 85 };
    const target = Receivers.pointerFormal(&leaf, .borrow).?;
    try expect(Receivers.formal(&leaf) == null);
    // Opaque positions, not a program. A transfer receipt, another
    // field or a different issuer cannot authorize this read.
    var sites: [9]isa.Instruction = undefined;
    var plans = [_]ExitPlan{
        .{ .scope = .{ .issuer = &sites, .input = sites[0..3], .decl = &leaf }, .receive = .{ .target = target, .ty = .u64, .read_offset = 0 } },
        .{ .scope = .{ .issuer = &sites, .input = sites[3..], .decl = &caller }, .send = .{ .caller = caller.id, .point = TestSites.read, .target = target, .ty = .u64 } },
    };
    try expect(!ExitPlan.linkCalls(&plans));
    plans[1].send.?.read_offset = 8;
    try expect(!ExitPlan.linkCalls(&plans));
    plans[1].send.?.read_offset = 0;
    try expect(ExitPlan.linkCalls(&plans));
    const Pair = ExitPlan.CallProof;
    const graph = try Pair.Plan.prepare(testing.allocator, &plans, 2);
    defer testing.allocator.free(graph.slots);
    const leaf_link = plans[0].endpoint(&plans, leaf.id).?;
    const edge = plans[1].endpoint(&plans, caller.id).?;
    try expect(edge != leaf_link and edge.leaf == leaf_link);
    try expect(leaf_link.proof.?.projection == .visit and edge.proof.?.projection == .visit);
    var checked: Receivers = .{};
    defer checked.deinit(testing.allocator);
    try checked.request(testing.allocator, leaf.name);
    try expect(edge.prechecked(&checked, &leaf) == null);
    checked.entries.getPtr(leaf.name).?.* = .{ .owned = target };
    try expect(edge.prechecked(&checked, &leaf) == null);
    checked.entries.getPtr(leaf.name).?.* = .{ .read = edge.reader().? };
    try expect(edge.prechecked(&checked, &leaf) != null);

    var domain: ledger.Session = .{};
    var sender = domain.start(testing.allocator);
    defer sender.deinit();
    const actual = (try sender.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    const field = IntegerField{ .scope = caller.id, .owner = actual, .token = sender.localHeap(1).?, .extent = 8, .offset = 0, .ty = .u64 };
    const visit = ReadVisit{ .edge = edge, .field = field, .result = IntegerBinding.named(&sender, &caller, 2, .u64).? };
    const after = [_]u16{ maskOf(.active), maskOf(.active), maskOf(.active) };
    const delta = [_]regs.RegStateChange{.{ .reg = 2, .before = 0, .after = maskOf(.active) }};
    var evidence = LocalEvidence{ .scope = caller.id, .visit = visit };
    try testing.expectError(error.MissingProof, visit.confirm(evidence, &sender, &after, &delta));
    evidence.previous_field = field;
    try testing.expectError(error.UnexpectedChange, visit.confirm(evidence, &sender, &after, &.{}));
    try visit.confirm(evidence, &sender, &after, &delta);
    try expect(sender.exit().owed.same(actual) and sender.outstanding() == 1);
    var elsewhere: ledger.Session = .{};
    var stale = visit;
    stale.field.?.owner.domain = &elsewhere;
    try expect(!stale.live(&sender, caller.id));

    const scope = plans[1].scope;
    var gate = T{ .plan = &plans[1] };
    const seen = T.Witness{ .observed = visit };
    const read = gate.plan.obligation(0).?;
    const release = gate.plan.obligation(1).?;
    const receipt = T.Receipt{
        .discharge = null,
        .terminal = gate.plan.obligation(2).?.terminal,
        .result = .{ .scope = caller.id, .domain = &domain, .ty = .u64, .source = .{ .binding = .{ .at = 2, .name = "quoted" } } },
    };
    try expect(gate.advance(scope, read, null, seen));
    const visit_slot = &edge.proof.?.projection.visit;
    try visit_slot.observe(visit, &sender);
    try testing.expectError(error.MissingLocalDischarge, visit_slot.finish(visit, &sender, receipt));
    var missing = gate;
    try expect(!missing.record(scope, receipt) and missing.seal() == null);
    missing = gate;
    try expect(!missing.advance(scope, release, null, .{ .observed = stale }));
    _ = try sender.apply(.{ .release = actual });
    try expect(T.releasedDrop(&sender, .{ .ref = field.owner, .root = field.token }, 1));
    try expect(gate.advance(scope, release, null, seen));
    try expect(gate.record(scope, receipt) and gate.seal() != null);
    try expect(!visit.live(&sender, caller.id));
    try visit_slot.finish(visit, &sender, receipt);
    try testing.expectError(error.WrongTextReceiver, visit_slot.finish(visit, &sender, receipt));

    // Abstract merged edits only. The field never changes owners.
    const holder = Pair.Actual.capture(edge, &sender, actual, field.token).?;
    const slot = edge.proof.?;
    try expect(slot.record(scope, edge, .lent, receipt.terminal, holder));
    const bound = slot.resource().?;
    var edits = [_]regs.RegStateChange{
        .{ .reg = 1, .before = 0, .after = maskOf(.active) },
        delta[0],
        .{ .reg = 1, .before = maskOf(.active), .after = maskOf(.consumed) },
        .{ .reg = 2, .before = maskOf(.active), .after = maskOf(.consumed) },
    };
    var body: [6]regs.AnnotatedInstruction = undefined;
    body[1].base = isa.makeInstruction(.alloc, 1, 1, null, "");
    body[1].base.operands[1] = .{ .imm_u64 = field.extent };
    body[1].delta = .{ .changes = edits[0..1] };
    body[2].base = isa.makeInstruction(.store, 1, 1, null, "");
    body[2].base.operands = .{ .{ .reg = actual.place }, .{ .imm_u64 = field.offset }, .none, .{ .ty = @backingInt(field.ty) } };
    body[2].delta = regs.emptyRegStateDelta();
    for (3..6) |i| body[i].delta = .{ .changes = edits[i - 2 .. i - 1] };
    body[5].base = isa.makeInstruction(.return_, 1, 1, null, "");
    try expect(visit_slot.matches(bound, &body));
    var different = visit_slot.*;
    different.entry.?.field.?.holder.generation = @fromBackingInt(0);
    try expect(!different.matches(bound, &body));
    different = visit_slot.*;
    different.entry.?.field.?.extent += 8;
    try expect(!different.matches(bound, &body));
    different = visit_slot.*;
    different.entry.?.contract.offset += 8;
    try expect(!different.matches(bound, &body));
    different = visit_slot.*;
    different.terminal = .observer;
    try expect(!different.matches(bound, &body));
    var changed = bound.*;
    changed.role = .delivered;
    try expect(!visit_slot.matches(&changed, &body));
    std.mem.swap(regs.RegStateDelta, &body[3].delta, &body[4].delta);
    try expect(!visit_slot.matches(bound, &body));

    // A read-only formal's own receipt never imports the heap token.
    var observer = elsewhere.start(testing.allocator);
    defer observer.deinit();
    const use = ReadVisit{ .edge = leaf_link, .field = null, .result = IntegerBinding.named(&observer, &leaf, 1, .u64).? };
    const leaf_receipt = T.Receipt{
        .discharge = null,
        .terminal = &sites[2],
        .result = .{ .scope = leaf.id, .domain = &elsewhere, .ty = .u64, .source = .{ .binding = .{ .at = 1, .name = "fee" } } },
    };
    const recipient = leaf_link.proof.?;
    const witness = &recipient.projection.visit;
    try witness.observe(use, &observer);
    try testing.expectError(error.WrongTextReceiver, witness.finish(use, &sender, receipt));
    try witness.finish(use, &observer, leaf_receipt);
    try expect(recipient.record(plans[0].scope, leaf_link, .read, &sites[2], null));
    var result: [3]regs.AnnotatedInstruction = undefined;
    result[1].delta = .{ .changes = edits[0..1] };
    result[2].base = body[5].base;
    result[2].delta = .{ .changes = edits[2..3] };
    try expect(witness.matches(recipient.resource().?, &result));
    try expect(!visit_slot.matches(recipient.resource().?, &result));
    different = witness.*;
    different.entry.?.symbol += 1;
    try expect(!different.matches(recipient.resource().?, &result));
    different = witness.*;
    different.terminal = visit_slot.terminal;
    try expect(!different.matches(recipient.resource().?, &result));
}

test "text dispatch: terminal computation needs the same committed producer and result" {
    const expect = testing.expect;
    const T = ExitCoverage;
    var domain: ledger.Session = .{};
    var other: ledger.Session = .{};
    const decl = sig.FunctionSig{
        .id = 3,
        .name = "charge",
        .params = &.{},
        .reg_ids = &.{31},
        .kind = .normal,
        .is_ffi_wrapper = false,
        .entry_inst_idx = 0,
        .return_ty = .i64,
        .return_cap = null,
    };
    // Abstract normal producer and a separate, equally valued fact.
    // A total alone cannot distinguish them.
    var sites: [3]isa.Instruction = undefined;
    sites[1] = isa.makeInstruction(.op, 1, 1, null, "");
    sites[1].op_kind = .add;
    sites[1].operands = .{ .{ .reg = 31 }, .{ .imm_i64 = 7 }, .{ .imm_i64 = 3 }, .none };
    const scope = ExitPlan.Scope{ .issuer = &sites, .input = &sites, .decl = &decl };
    const plan = ExitPlan{ .scope = scope, .calculation = Calculation.capture(&sites[1]).? };
    const issued = Calculated{
        .dest = .{ .scope = decl.id, .at = 0, .symbol = 31, .domain = &domain, .ty = .i64 },
        .expression = plan.calculation.?,
    };
    const row = T.Receipt{
        .terminal = &sites[2],
        .result = .{
            .scope = decl.id,
            .domain = &domain,
            .ty = .i64,
            .source = .{ .binding = .{ .name = "total", .at = 0, .calculated = issued } },
        },
        .discharge = null,
    };
    const step = plan.obligation(0).?;
    var gate = T{ .plan = &plan };
    var missing = gate;
    try expect(!missing.record(scope, row) and missing.seal() == null);
    var alternate = issued;
    alternate.expression = Calculation.exact(.mul, 5, 2).?;
    try expect(alternate.expression.value == issued.expression.value);
    missing = gate;
    try expect(!missing.advance(scope, step, null, .{ .number = alternate }));
    missing = gate;
    var same_site = sites[1];
    try expect(!missing.advance(scope, .{ .computed = &same_site }, null, .{ .number = issued }));
    try expect(gate.advance(scope, step, null, .{ .number = issued }));
    try expect(gate.seal() == null);
    missing = gate;
    try expect(!missing.advance(scope, step, null, .{ .number = issued }));
    var foreign = issued;
    foreign.dest.domain = &other;
    const computed = IntegerFacts.Terminal{ .returned = issued.dest.at, .number = issued };
    try expect(computed.expected(issued.dest) == .computed);
    try expect(computed.expected(foreign.dest) == null);
    for ([_]?Calculated{ null, alternate, foreign }) |value| {
        var copy = row;
        copy.result.source.binding.calculated = value;
        missing = gate;
        try expect(!missing.record(scope, copy) and missing.seal() == null);
    }
    try expect(gate.record(scope, row) and gate.seal() != null);
}
