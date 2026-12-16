//! Private ordinary-text scheduling evidence. Only a successful typed arm,
//! ledger commit and its actual continuations can advance the walk. This
//! tracks coverage of that projection, not a replacement for VerifyOk,
//! proof of generated code, or a certificate that may be serialized.
const std = @import("std");
const isa = @import("../common/instruction.zig");
const effects = @import("text_effects.zig");
const Rules = std.enums.EnumSet(effects.Rule);
const regs = @import("reg_state_change.zig");
const sig = @import("../common/signature.zig");
const ConstDecl = @import("../common/const_decl.zig").ConstDecl;
const ScalarContext = @import("verify_body_ctx.zig").VerifyBodyCtx;

pub const ScalarUse = enum { value, condition, fallible, vacant };

// None of these scalar slots may carry a resource duty or address
// provenance. A vacant success slot must already satisfy this before
// the typed assignment can clear any of its metadata.
pub fn independentScalar(vb: *const ScalarContext, at: u32, use: ScalarUse) bool {
    if (at >= vb.state.len) return false;
    const binding = @import("clear_borrow_ctx.zig").liveBinding(vb, at);
    const state: u16 = switch (use) {
        .value, .condition => regs.maskOf(.active),
        .fallible => regs.maskOf(.fallible),
        .vacant => 0,
    };
    const flags: u8 = switch (use) {
        .value, .fallible => regs.regFlagEphemeralScalar,
        .condition => regs.regFlagEphemeralScalar | regs.regFlagBranchCondition,
        .vacant => 0,
    };
    return binding.state == state and binding.flags == flags and
        binding.origins == null and binding.locks == 0 and binding.interior_parent == null and
        binding.interior_root == null and binding.interior_first_child == null and
        vb.interior_next_sibling[at] == null and !vb.interior_offset_known[at] and !vb.alloc_size_known[at] and
        vb.local_owners.current(at) == null;
}

/// Selected *after* commit. A request for more evidence is not an empty
/// step. Only the ordinary branch machinery may promote an edge; only
/// the typed return and the current exit ledger may promote an exit.
pub const Route = enum { local, integer, forget_integers, successors, finish, needs, boundary };

pub fn route(kind: isa.InstKind, plan: effects.LocalPlan) Route {
    // Match the actual plan to the rule, not just to a success flag.
    const rule = effects.rule(kind);
    return switch (rule) {
        .function, .foreign_declaration, .other_declaration, .join => .boundary,
        .acquire => if (plan == .action and plan.action == .acquire) .local else .needs,
        .lend => if (plan == .action and plan.action == .lend) .local else .needs,
        .end_or_release => if (plan == .conditional_release or
            (plan == .action and (plan.action == .end or plan.action == .release))) .local else .needs,
        .copy_or_move => if (plan == .scalar_access and plan.scalar_access.op == .copy) .integer else if (plan == .no_resource or
            (plan == .action and plan.action == .move)) .local else .needs,
        .operation => if (plan == .scalar_access and plan.scalar_access.op == .calculation) .integer else .needs,
        .read => if (kind == .load and plan == .inspect and plan.inspect.field == null) .local else if (kind == .load and
            plan == .scalar_access and plan.scalar_access.op == .read) .integer else .needs,
        .write => if (kind == .store and plan == .scalar_access and plan.scalar_access.op == .write) .integer else .needs,
        .no_resource => if (plan == .no_resource) .local else .needs,
        .jump, .branch => if (plan == .needs and plan.needs == rule) .successors else .needs,
        .call => switch (plan) {
            .plain_call => .local,
            .inspect => |visit| if (visit.field != null) .local else .needs,
            .delivered => .local,
            .scalar_call, .returned_input => .forget_integers,
            .boundary => .boundary,
            // An argument handoff alone says nothing about the result.
            .action, .scalar_unwrap, .scalar_result, .conditional_release, .scalar_access, .no_resource, .needs => .needs,
        },
        .success_or_early_exit => if (plan == .scalar_unwrap) .forget_integers else .needs,
        .normal_exit => if (plan == .scalar_result or
            (plan == .action and plan.action == .handoff and plan.action.handoff.recipient != null and
                plan.action.handoff.recipient.? == .caller)) .finish else .needs,
        // A checked field handoff does not prove all container cleanup.
        .frame, .take, .read_write, .projection, .handoff, .into_container => .needs,
        .indirect_call, .abnormal_exit, .unsupported_boundary => .boundary,
    };
}

pub const Event = enum { enter, label, step, edge, settled, needs, boundary };
pub const Status = enum { complete, pending, boundary };

/// Borrowed for exactly one verifier invocation. The collector is unique
/// to that invocation and lives through both the worker and serial joins.
/// An absent, foreign or reordered worker cannot contribute a proof.
pub const Span = struct {
    issuer: *const anyopaque,
    input: []const isa.Instruction,
    pending: Rules = .empty,
    outside: Rules = .empty,
    gap: bool = false,
    sealed: bool = false,
    // Internal only; never exported in VerifyOk or Handoff.
    read_exits: ReadWindows = .none,
    read_unknown: PendingReadExits.Unknown = .{},
    // All terminal paths in each worker must have this stronger evidence.
    // A complete ordinary walk may include handoffs, calls or other
    // legitimate exits and is not interchangeable with a local discharge.
    locals: enum { absent, discharged, incomplete } = .absent,

    fn terminal(self: *Span, discharged: bool) void {
        if (!discharged) self.locals = .incomplete else if (self.locals == .absent) self.locals = .discharged;
    }

    fn matches(self: Span, issuer: *const anyopaque, input: []const isa.Instruction) bool {
        return self.sealed and self.issuer == issuer and self.input.ptr == input.ptr and self.input.len == input.len and input.len != 0;
    }

    fn require(sealed: ?Span, issuer: *const anyopaque, input: []const isa.Instruction) !void {
        const receipt = sealed orelse return error.MissingTextSchedule;
        if (!receipt.matches(issuer, input)) return error.WrongTextSchedule;
        if (receipt.status(issuer, input) != .complete) return error.IncompleteTextSchedule;
    }

    fn requireLocal(sealed: ?Span, issuer: *const anyopaque, input: []const isa.Instruction) !void {
        try require(sealed, issuer, input);
        if (sealed.?.locals != .discharged) return error.MissingLocalDischarge;
    }

    pub fn status(self: Span, issuer: *const anyopaque, input: []const isa.Instruction) Status {
        if (!self.matches(issuer, input)) return .pending;
        if (self.outside.count() != 0) return .boundary;
        return if (self.gap or self.pending.count() != 0) .pending else .complete;
    }
};

/// Immutable module constants as strict evidence. A byte literal (utf8,
/// hex, repeat), a struct of such fields, or a vtable whose slots name
/// declared functions is read-only data with no ownership duty. Such a
/// table is admitted only while *no* instruction of the module names any
/// constant: then nothing can borrow, write, move or release it, and the
/// permit's handoff binds the table itself. A named use is a gap at its
/// site (constant_use) until a plan proves it. The reference test is
/// deliberately conservative: an identifier token in the raw line or any
/// text operand, or a register/symbol operand whose name is a constant.
const InertConstants = struct {
    fn classify(constants: []const ConstDecl, signatures: []const sig.FunctionSig) bool {
        for (constants) |*decl| if (!inertValue(&decl.value, signatures)) return false;
        return true;
    }

    fn inertValue(value: *const @import("../common/const_decl.zig").ConstValue, signatures: []const sig.FunctionSig) bool {
        return switch (value.*) {
            .hex, .utf8, .repeat => true,
            .struct_ => |literal| {
                for (literal.fields) |*field| if (!inertValue(&field.value, signatures)) return false;
                return true;
            },
            .vtable => |literal| {
                for (literal.slots) |slot| {
                    const known = for (signatures) |*decl| {
                        if (std.mem.eql(u8, decl.name, slot.func_name)) break true;
                    } else false;
                    if (!known) return false;
                }
                return true;
            },
        };
    }

    fn token(text: []const u8, name: []const u8) bool {
        if (name.len == 0) return false;
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, text, from, name)) |at| {
            const end = at + name.len;
            const before_ok = at == 0 or !isIdent(text[at - 1]);
            const after_ok = end == text.len or !isIdent(text[end]);
            if (before_ok and after_ok) return true;
            from = at + 1;
        }
        return false;
    }

    fn isIdent(c: u8) bool {
        return std.ascii.isAlphanumeric(c) or c == '_';
    }

    fn names(item: isa.Instruction, constants: []const ConstDecl, symbols: []const []const u8) bool {
        for (constants) |*decl| {
            if (token(item.raw_text, decl.name)) return true;
            for (item.operands) |op| switch (op) {
                .text, .native_text => |text| if (token(text, decl.name)) return true,
                .reg, .symbol => |id| if (id < symbols.len and std.mem.eql(u8, symbols[id], decl.name)) return true,
                else => {},
            };
        }
        return false;
    }

    /// Recomputed at every admission check, never cached.
    fn unused(input: []const isa.Instruction, result: *const regs.VerifyOk) bool {
        if (result.const_decls.len == 0) return true;
        if (!classify(result.const_decls, result.function_sigs)) return false;
        for (input) |item| if (names(item, result.const_decls, result.symbols.names.items)) return false;
        return true;
    }
};

/// First unmet pre-body requirement. Locations are absolute offsets
/// into this invocation's flattened instructions, not source line IDs.
const Gap = union(enum) {
    empty,
    constants,
    /// An instruction names an immutable module constant. Constant data
    /// carries no ownership, but no plan proves a use of it yet.
    constant_use: usize,
    declaration: usize,
    exit_plan: struct { site: Site, end: usize, requirement: effects.ExitPlan.Requirement },
    call_link: Site,
    label_owner: struct { first: usize, again: usize },

    const Site = struct {
        ordinal: usize,
        start: usize,

        fn anchored(self: Site, input: []const isa.Instruction, result: *const regs.VerifyOk) bool {
            return self.start < input.len and effects.rule(input[self.start].kind) == .function and
                self.ordinal < result.function_sigs.len and result.function_sigs[self.ordinal].id == self.ordinal;
        }

        fn matches(self: Site, issuer: *const regs.CollectResult, result: *const regs.VerifyOk) bool {
            const starts = issuer.function_starts.items;
            return self.ordinal < starts.len and starts[self.ordinal] == self.start and
                issuer.sig_index_by_name.get(result.function_sigs[self.ordinal].name) == self.ordinal;
        }
    };

    fn anchored(self: Gap, input: []const isa.Instruction, result: *const regs.VerifyOk) bool {
        if (input.len == 0) return self == .empty and result.annotated.len == 0 and result.function_sigs.len == 0;
        // Constants that are not inert data keep the module-wide gap;
        // inert constants leave the ordinary per-site reasons in force.
        if (result.const_decls.len != 0 and !InertConstants.classify(result.const_decls, result.function_sigs)) return self == .constants;
        return switch (self) {
            .empty, .constants => false,
            .constant_use => |at| at < input.len and result.const_decls.len != 0 and
                InertConstants.names(input[at], result.const_decls, result.symbols.names.items),
            .declaration => |at| at < input.len and effects.rule(input[at].kind) != .function,
            .call_link => |site| site.anchored(input, result),
            .exit_plan => |gap| gap.site.anchored(input, result) and gap.site.start < gap.end and gap.end <= input.len and
                gap.requirement.belongs(input[gap.site.start..gap.end]),
            .label_owner => |pair| pair.first < pair.again and pair.again < input.len and
                input[pair.first].kind == .label and input[pair.again].kind == .label and
                input[pair.first].operands[1] == .label and input[pair.again].operands[1] == .label and
                input[pair.first].operands[1].label == input[pair.again].operands[1].label,
        };
    }

    fn report(self: Gap, reporter: regs.VerifyStageReporter, len: usize) void {
        switch (self) {
            .empty => reporter.report("text_compat_empty", 0, len),
            .constants => reporter.report("text_compat_constants", 0, len),
            .constant_use => |at| reporter.report("text_compat_constant_use", at, len),
            .declaration => |at| reporter.report("text_compat_declaration", at, len),
            .exit_plan => |gap| {
                // Keep the declaration event and locate the obligation
                // recorded by that same plan constructor, without a scan.
                const base = gap.site.start;
                reporter.report("text_compat_exit_plan", base, len);
                if (gap.requirement.predecessor) |head| reporter.report("text_plan_from", base + head, len);
                switch (gap.requirement.kind) {
                    inline else => |kind| reporter.report("text_plan_" ++ @tagName(kind), base + gap.requirement.at, len),
                }
            },
            .call_link => |site| reporter.report("text_compat_call_link", site.start, len),
            .label_owner => |pair| reporter.report("text_compat_label_owner", pair.again, len),
        }
    }
};

/// An explicit strict request outlives one synchronous check or build. A
/// negative diagnosis owns no input slices and can never serve as a permit.
pub const StrictRequest = struct {
    pub const Missing = struct {
        reason: []const u8, // static tag name
        instruction: ?usize, // zero-based flattened instruction, not a source line
    };
    missing: ?Missing = null,

    fn describe(gap: Gap) Missing {
        const at: ?usize = switch (gap) {
            .empty, .constants => null,
            .declaration, .constant_use => |i| i,
            .call_link => |site| site.start,
            .label_owner => |pair| pair.again,
            .exit_plan => |plan| return .{
                .reason = @tagName(plan.requirement.kind),
                .instruction = plan.site.start + plan.requirement.at,
            },
        };
        return .{ .reason = @tagName(gap), .instruction = at };
    }
};

/// Additional value check after every path and call has been verified.
/// The partition tag describes the module; neither variant is unchecked.
/// Identity of the three live slices is still required: equal bytes from
/// another verification are not admission.
/// The value does not borrow an ExitPlan, authorize a cache product or
/// travel into codegen. In particular the executable can release the flat
/// storage immediately after take(), just as before.
const Handoff = union(enum) {
    other_plans: [32]u8,
    straight: [32]u8,

    const Hash = std.crypto.hash.sha2.Sha256;

    // In-process only. Include lengths, option presence, active payloads
    // and ordered record fields; never hash pointers, padding or inactive
    // union storage. A new pointer-bearing type needs explicit review.
    fn feed(h: *Hash, value: anytype) void {
        switch (@typeInfo(@TypeOf(value))) {
            .void => {},
            .bool => h.update(&.{@intFromBool(value)}),
            .int => |int| {
                // Inferred union tags need not occupy a whole byte.
                const bits: @Int(.unsigned, int.bits) = @bitCast(value);
                const whole: @Int(.unsigned, 8 * @sizeOf(@TypeOf(bits))) = bits;
                h.update(std.mem.asBytes(&whole));
            },
            .float => h.update(std.mem.asBytes(&value)),
            .@"enum" => feed(h, @backingInt(value)),
            .optional => {
                feed(h, value != null);
                if (value) |item| feed(h, item);
            },
            .pointer => |p| {
                if (p.size != .slice) @compileError("expected a borrowed slice");
                feed(h, value.len);
                if (p.child == u8) h.update(value) else for (value) |item| feed(h, item);
            },
            .array => for (value) |item| feed(h, item),
            .@"struct" => |info| inline for (info.field_names) |name| feed(h, @field(value, name)),
            .@"union" => {
                feed(h, std.meta.activeTag(value));
                switch (value) {
                    inline else => |item| feed(h, item),
                }
            },
            else => @compileError("unsupported verification field"),
        }
    }

    fn bind(input: []const isa.Instruction, result: *const regs.VerifyOk, all_straight: bool) Handoff {
        var h = Hash.init(.{});
        h.update(if (all_straight) "SA/verified-straight-handoff" else "SA/verified-other-plans-handoff");
        feed(&h, input);
        feed(&h, result.function_sigs);
        feed(&h, result.symbols.names.items);
        feed(&h, result.annotated);
        feed(&h, @as([]const ConstDecl, result.const_decls));
        const value = h.finalResult();
        return if (all_straight) .{ .straight = value } else .{ .other_plans = value };
    }

    fn require(self: Handoff, input: []const isa.Instruction, result: *const regs.VerifyOk) !void {
        if (!std.meta.eql(self, bind(input, result, self == .straight))) return error.WrongTextHandoff;
    }
};

/// Private, borrowed only through check or the native job's take().
/// The compatibility record identifies a batch, not a permit. In
/// particular there is no path from its reason to a strict proof.
pub const Admission = union(enum) {
    compatibility: Compatibility,
    strict: Permit,

    // One consumption rule, whether the caller needs only a diagnostic
    // verdict or is about to use this exact module for native emission.
    pub fn require(self: Admission, input: []const isa.Instruction, checked: *const regs.VerifyOk) !void {
        switch (self) {
            .strict => try self.requireStrict(input, checked),
            .compatibility => |record| try record.checkOrigin(input, checked),
        }
    }

    pub fn requireFor(self: Admission, input: []const isa.Instruction, checked: *const regs.VerifyOk, request: ?*StrictRequest) !void {
        const strict = request orelse return self.require(input, checked);
        // Never retry compatibility after asking for strict admission.
        // A matching origin permits explaining a refusal, nothing more.
        self.requireStrict(input, checked) catch |err| {
            if (err == error.MissingStrictTextPermit and self == .compatibility) {
                try self.compatibility.checkOrigin(input, checked);
                strict.missing = StrictRequest.describe(self.compatibility.reason);
            }
            return err;
        };
    }

    pub fn requireStrict(self: Admission, input: []const isa.Instruction, checked: *const regs.VerifyOk) !void {
        const permit = switch (self) {
            .strict => |proof| proof,
            .compatibility => return error.MissingStrictTextPermit,
        };
        try permit.require(input, checked);
    }

    pub fn empty(input: []const isa.Instruction, result: *const regs.VerifyOk) !Admission {
        if (!Gap.anchored(.empty, input, result)) return error.WrongTextCompatibility;
        return .{ .compatibility = Compatibility.bind(.empty, input, result) };
    }

    pub fn reportGap(self: Admission, reporter: regs.VerifyStageReporter) void {
        if (self == .compatibility) self.compatibility.reason.report(reporter, self.compatibility.input.len);
    }

    const Compatibility = struct {
        reason: Gap,
        input: []const isa.Instruction,
        annotated: []const regs.AnnotatedInstruction,
        signatures: []const sig.FunctionSig,
        constants: []const ConstDecl,

        fn checkOrigin(self: Compatibility, input: []const isa.Instruction, checked: *const regs.VerifyOk) !void {
            if (!std.meta.eql(self.input, input) or
                !std.meta.eql(self.annotated, @as([]const regs.AnnotatedInstruction, checked.annotated)) or
                !std.meta.eql(self.signatures, @as([]const sig.FunctionSig, checked.function_sigs)) or
                !std.meta.eql(self.constants, checked.const_decls) or
                !self.reason.anchored(input, checked)) return error.WrongTextCompatibility;
        }

        fn bind(reason: Gap, input: []const isa.Instruction, checked: *const regs.VerifyOk) Compatibility {
            return .{
                .reason = reason,
                .input = input,
                .annotated = checked.annotated,
                .signatures = checked.function_sigs,
                .constants = checked.const_decls,
            };
        }
    };

    const Permit = struct {
        input: []const isa.Instruction,
        annotated: []const regs.AnnotatedInstruction,
        signatures: []const sig.FunctionSig,
        handoff: Handoff,

        pub fn require(self: Permit, input: []const isa.Instruction, result: *const regs.VerifyOk) !void {
            if (!std.meta.eql(self.input, input) or
                !std.meta.eql(self.annotated, @as([]const regs.AnnotatedInstruction, result.annotated)) or
                !std.meta.eql(self.signatures, @as([]const sig.FunctionSig, result.function_sigs)) or
                !InertConstants.unused(input, result))
                return error.WrongTextAdmission;
            try self.handoff.require(input, result);
        }
    };
};

/// First-emission credential. Native lowering takes one of these next to
/// the VerifyOk it lowers, never a bare result: there is no `anytype`
/// path into emission. A compilation that requested --strict-text can
/// only mint `.strict`, and only from a permit that requireFor() accepted
/// for this exact module at the job's take(). `.default_mode` is the
/// explicit token for a compilation that never asked for strict text.
/// Both variants are bound to the identity of the three live slices of
/// the result they were minted for; the strict seal also carries a value
/// digest that emission recomputes. Neither may outlive that result or
/// be serialized.
pub const EmitCredential = union(enum) {
    default_mode: Identity,
    strict: Seal,

    pub const Identity = struct {
        annotated: usize,
        annotated_len: usize,
        signatures: usize,
        signatures_len: usize,
        constants: usize,
        constants_len: usize,

        pub fn of(checked: *const regs.VerifyOk) Identity {
            return .{
                .annotated = @intFromPtr(checked.annotated.ptr),
                .annotated_len = checked.annotated.len,
                .signatures = @intFromPtr(checked.function_sigs.ptr),
                .signatures_len = checked.function_sigs.len,
                .constants = @intFromPtr(checked.const_decls.ptr),
                .constants_len = checked.const_decls.len,
            };
        }
    };

    pub const Seal = struct {
        identity: Identity,
        digest: [32]u8,
    };

    fn digest(checked: *const regs.VerifyOk) [32]u8 {
        var h = Handoff.Hash.init(.{});
        h.update("SA/strict-first-emission-seal");
        Handoff.feed(&h, checked.function_sigs);
        Handoff.feed(&h, checked.symbols.names.items);
        Handoff.feed(&h, checked.annotated);
        Handoff.feed(&h, @as([]const ConstDecl, checked.const_decls));
        return h.finalResult();
    }

    /// The only way to obtain a strict seal. Call before the flat
    /// instruction storage is released: the permit is checked against it.
    pub fn mint(admission: Admission, input: []const isa.Instruction, checked: *const regs.VerifyOk, request: ?*StrictRequest) !EmitCredential {
        const strict = request orelse {
            try admission.require(input, checked);
            return .{ .default_mode = Identity.of(checked) };
        };
        try admission.requireFor(input, checked, strict);
        return .{ .strict = .{ .identity = Identity.of(checked), .digest = digest(checked) } };
    }

    /// Routes that refuse --strict-text before compiling (binary .sab,
    /// C, wasm, js, an existing test product) carry only this token.
    pub fn defaultMode(checked: *const regs.VerifyOk) EmitCredential {
        return .{ .default_mode = Identity.of(checked) };
    }

    /// First thing every native emission entry does. `strict_requested`
    /// comes from the caller's compile options, independently of how the
    /// credential was obtained.
    pub fn open(self: EmitCredential, checked: *const regs.VerifyOk, strict_requested: bool) !void {
        const live = Identity.of(checked);
        switch (self) {
            .default_mode => |bound| {
                if (strict_requested) return error.MissingStrictTextPermit;
                if (!std.meta.eql(bound, live)) return error.WrongEmitCredential;
            },
            .strict => |seal| {
                if (!std.meta.eql(seal.identity, live)) return error.WrongTextAdmission;
                if (!std.mem.eql(u8, &seal.digest, &digest(checked))) return error.WrongTextAdmission;
            },
        }
    }
};

// verify_body seeds parameters and restores label snapshots outside the
// executable delta stream. Check that contract once at the merge, before
// using any plan-specific receipt. A zero-edit executable is still a step;
// neither this role nor its cost can establish an ownership transition.
fn requireMergedSite(site: effects.Site, header: bool, edits: usize, cost: u32) !void {
    if ((site == .declaration) != header) return error.WrongTextDeclaration;
    switch (site) {
        .declaration, .label => if (edits != 0 or cost != 0) return error.WrongTextStructure,
        .execute => if (cost != 1) return error.WrongTextStructure,
    }
}

/// Ephemeral evidence for the existing synchronous read leaf only.
/// A receiver preflight, a compatible body, and a local owner loan never
/// get a row. Each declaration has exactly one writer, even when several
/// callers share its resolved leaf. No row outlives Selection.finish.
pub const ReadTrail = struct {
    declaration: usize,
    history: union(enum) {
        leaf: [2]?Transition,
        caller: [2]?Invocation,
    },

    const borrow = @import("clear_borrow_ctx.zig");
    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
    const View = struct {
        symbol: u32,
        slot: u32,
        origin: u32,
        state: u16,
        readers: u16,
        child: ?u32,

        fn snapshot(vb: *const Context) !View {
            return snapshotFor(vb, false);
        }

        fn snapshotFor(vb: *const Context, fallible: bool) !View {
            const decl = if (vb.current_sig) |*d| d else return error.MissingTextReadView;
            const scope = if (vb.current_scope) |*s| s else return error.MissingTextReadView;
            if (decl.return_fallible != fallible or decl.param_ids.len != 1) return error.WrongTextReadView;
            const symbol = decl.param_ids[0];
            const slot = scope.slotOf(symbol) orelse return error.MissingTextReadView;
            if (!borrow.originalReadView(vb, slot)) return error.WrongTextReadView;
            // Copy values, never slices into the worker's mutable register buffers.
            const live = borrow.liveBinding(vb, slot);
            return .{
                .symbol = symbol,
                .slot = live.reg,
                .origin = live.origins orelse return error.MissingTextReadView,
                .state = live.state orelse return error.MissingTextReadView,
                .readers = live.locks orelse return error.MissingTextReadView,
                .child = live.interior_first_child,
            };
        }
    };

    // The read formal and the scalar result are different obligations.
    // No edit on the formal cannot stand in for a present result edit.
    const ValueSite = union(enum) {
        loaded: Binding,
        returned: Binding,
        literal,

        const Binding = struct {
            symbol: u32,
            edit: regs.RegStateChange,
        };

        fn record(vb: *const Context, view: View, item: *const isa.Instruction, returned: ?u32, edits: []const regs.RegStateChange) !ValueSite {
            const decl = if (vb.current_sig) |*d| d else return error.MissingTextReadView;
            const slot = switch (item.kind) {
                .load => blk: {
                    if (item.operands[1] != .reg or item.operands[1].reg != view.slot or
                        item.operands[0] != .reg) return error.WrongTextReadView;
                    break :blk item.operands[0].reg;
                },
                // Use the actual return resolution, including named locals.
                // A checked immediate is never evidence of a consumed slot.
                .return_ => returned orelse {
                    if (item.operands[0] == .reg or edits.len != 0) return error.WrongTextReadView;
                    return .literal;
                },
                else => return error.WrongTextReadView,
            };
            if (slot == view.slot or slot >= decl.reg_ids.len or slot >= vb.state.len or
                edits.len != 1 or edits[0].reg != slot or edits[0].after != vb.state[slot])
                return error.WrongTextReadView;
            if (item.kind == .load and !independentScalar(vb, slot, .value)) return error.WrongTextReadView;
            const fact = Binding{ .symbol = decl.reg_ids[slot], .edit = edits[0] };
            return if (item.kind == .load) .{ .loaded = fact } else .{ .returned = fact };
        }

        fn require(self: ValueSite, decl: *const sig.FunctionSig, row: *const regs.AnnotatedInstruction, prior: ?Binding) !void {
            const edits = row.delta.changes;
            const value = switch (self) {
                .literal => {
                    if (prior == null or row.base.kind != .return_ or row.base.operands[0] == .reg or edits.len != 0)
                        return error.WrongTextReadView;
                    return;
                },
                .loaded => |bound| blk: {
                    if (prior != null or row.base.kind != .load or row.base.operands[0] != .reg or
                        row.base.operands[0].reg != bound.edit.reg or bound.edit.before != 0 or
                        bound.edit.after != regs.maskOf(.active)) return error.WrongTextReadView;
                    break :blk bound;
                },
                .returned => |bound| blk: {
                    const input = prior orelse return error.MissingTextReadView;
                    if (row.base.kind != .return_ or bound.symbol != input.symbol or
                        bound.edit.reg != input.edit.reg or bound.edit.before != input.edit.after or
                        bound.edit.after != regs.maskOf(.consumed) or
                        (row.base.operands[0] == .reg and row.base.operands[0].reg != bound.edit.reg))
                        return error.WrongTextReadView;
                    break :blk bound;
                },
            };
            if (value.edit.reg >= decl.reg_ids.len or decl.reg_ids[value.edit.reg] != value.symbol or
                edits.len != 1 or !std.meta.eql(edits[0], value.edit)) return error.WrongTextReadView;
        }
    };

    const Transition = struct {
        issuer: *const regs.CollectResult,
        header: *const isa.Instruction,
        instruction: *const isa.Instruction,
        before: View,
        after: View,
        value: ValueSite,
    };

    const ledger = @import("ownership_ledger.zig");
    const Generation = @TypeOf(@as(ledger.Ref, undefined).generation);

    // A selected direct read borrows one owner and produces one fresh
    // scalar. Seeing the expected result among unrelated edits is not
    // sufficient evidence at either the worker or the final join.
    fn requireCallWrite(item: *const isa.Instruction, owner: u32, result: u32, edits: []const regs.RegStateChange) !void {
        if (item.kind != .call or item.operands[0] != .reg or item.operands[0].reg != result or owner == result)
            return error.WrongTextReadArgument;
        if (edits.len == 0) return error.MissingTextReadArgument;
        if (edits.len != 1 or edits[0].reg != result or edits[0].before != 0 or edits[0].after != regs.maskOf(.active))
            return error.WrongTextReadArgument;
    }

    /// Pending only within this typed arm. Its Session pointer must not be
    /// retained by the declaration or compared with a callee Session.
    pub const Argument = struct {
        owner: ledger.Ledger.Single,
        formal: ledger.Formal,
        destination: u32,

        pub fn resolved(vb: *const Context, target: ?*const sig.FunctionSig, argument: ?u32, destination: ?u32) !Argument {
            const callee = target orelse return error.MissingTextReadArgument;
            const at = argument orelse return error.MissingTextReadArgument;
            const dest = destination orelse return error.MissingTextReadArgument;
            if (callee.return_fallible or callee.params.len != 1 or callee.param_ids.len != 1 or
                callee.params[0].cap != .borrow or at == dest) return error.WrongTextReadArgument;
            const owner = ledger.Ledger.Single.captureAt(&vb.local_owners, .heap, at) orelse
                return error.MissingTextReadArgument;
            if (try vb.local_owners.directCount(owner.ref) != 0) return error.WrongTextReadArgument;
            return .{
                .owner = owner,
                .formal = .{ .declaration = callee.id, .symbol = callee.param_ids[0] },
                .destination = dest,
            };
        }

        pub fn committed(
            self: Argument,
            vb: *const Context,
            index: usize,
            action: effects.LocalPlan,
            event: Event,
            item: *const isa.Instruction,
            edits: []const regs.RegStateChange,
        ) !void {
            if (event != .step or action != .inspect or action.inspect.field == null) return error.WrongTextReadArgument;
            const decl = if (vb.current_sig) |*d| d else return error.MissingTextReadArgument;
            const row = find(vb.metadata.read_trails, decl.id) orelse return error.MissingTextReadArgument;
            if (row.history != .caller or index <= vb.current_function_start or vb.instructions[index].kind != .call)
                return error.WrongTextReadArgument;
            const at = self.owner.ref.place;
            const live = ledger.Ledger.Single.captureAt(&vb.local_owners, .heap, at) orelse return error.MissingTextReadArgument;
            if (!live.ref.same(self.owner.ref) or live.root != self.owner.root or try vb.local_owners.directCount(live.ref) != 0)
                return error.WrongTextReadArgument;
            if (at >= decl.reg_ids.len or self.destination >= decl.reg_ids.len)
                return error.WrongTextReadArgument;
            try requireCallWrite(item, at, self.destination, edits);
            if (!independentScalar(vb, self.destination, .value)) return error.WrongTextReadArgument;
            const slots = &row.history.caller;
            const ordinal: usize = if (slots[0] == null) 0 else 1;
            if (slots[ordinal] != null) return error.WrongTextReadArgument;
            slots[ordinal] = .{
                .issuer = vb.metadata,
                .header = &vb.instructions[vb.current_function_start],
                .instruction = &vb.instructions[index],
                .offset = index - vb.current_function_start,
                .formal = self.formal,
                .place = at,
                .symbol = decl.reg_ids[at],
                .root = live.root,
                .generation = live.ref.generation,
                .destination = self.destination,
                .result_symbol = decl.reg_ids[self.destination],
            };
        }
    };

    const Invocation = struct {
        issuer: *const regs.CollectResult,
        header: *const isa.Instruction,
        instruction: *const isa.Instruction,
        offset: usize,
        formal: ledger.Formal,
        place: u32,
        symbol: u32,
        root: ledger.ResourceId,
        generation: Generation,
        destination: u32,
        result_symbol: u32,

        // The existing DAG has resolved the independent body first. Only
        // this edge can link its actual owner to that leaf's original view.
        fn require(self: Invocation, issuer: *const regs.CollectResult, result: *const regs.VerifyOk, id: usize, edge: anytype, ordinal: usize) !void {
            const input = issuer.exit_plans[id].scope.input;
            const decl = &result.function_sigs[id];
            if (self.issuer != issuer or self.header != &input[0] or self.offset >= input.len or
                self.instruction != &input[self.offset] or self.instruction.kind != .call or
                self.place >= decl.reg_ids.len or decl.reg_ids[self.place] != self.symbol or
                self.destination >= decl.reg_ids.len or decl.reg_ids[self.destination] != self.result_symbol or
                (edge.caller orelse return error.WrongTextReadArgument) != id or
                edge.ordinal != ordinal or edge.relay != null or !std.meta.eql(edge.target, self.formal))
                return error.WrongTextReadArgument;
            const point = edge.point orelse return error.MissingTextReadArgument;
            if (point.call != self.offset or point.root != self.place) return error.WrongTextReadArgument;
            const proof = edge.proof orelse return error.MissingTextReadArgument;
            if (proof.final != .claimed) return error.MissingTextReadArgument;
            const claim = &proof.final.claimed;
            if (claim.via != null or claim.source.effect != .observes or claim.actual.edge != edge or
                claim.actual.root != self.root or claim.actual.generation != self.generation) return error.WrongTextReadArgument;
            const callee = find(issuer.read_trails, self.formal.declaration) orelse return error.MissingTextReadView;
            if (callee.history != .leaf) return error.WrongTextReadView;
            const read = callee.history.leaf[0] orelse return error.MissingTextReadView;
            const end = callee.history.leaf[1] orelse return error.MissingTextReadView;
            if (read.issuer != issuer or read.before.symbol != self.formal.symbol or end.after.symbol != self.formal.symbol)
                return error.WrongTextReadView;
            const index = issuer.function_starts.items[id] + self.offset;
            const annotation = &result.annotated[index];
            try requireCallWrite(&annotation.base, self.place, self.destination, annotation.delta.changes);
        }
    };

    fn requireLinks(issuer: *const regs.CollectResult, result: *const regs.VerifyOk) !void {
        for (issuer.read_trails) |*row| {
            if (row.history != .caller) continue;
            const goal = &issuer.exit_plans[row.declaration];
            const edge = if (goal.send) |*e| e else return error.MissingTextReadArgument;
            const first = row.history.caller[0] orelse return error.MissingTextReadArgument;
            try first.require(issuer, result, row.declaration, edge, 0);
            if (goal.following) |*next| {
                const second = row.history.caller[1] orelse return error.MissingTextReadArgument;
                if (second.offset <= first.offset) return error.WrongTextReadArgument;
                try second.require(issuer, result, row.declaration, next, 1);
            } else if (row.history.caller[1] != null) return error.WrongTextReadArgument;
        }
    }

    fn find(rows: []ReadTrail, id: usize) ?*ReadTrail {
        var range = rows;
        while (range.len != 0) {
            const mid = range.len / 2;
            const row = &range[mid];
            if (row.declaration == id) return row;
            range = if (row.declaration < id) range[mid + 1 ..] else range[0..mid];
        }
        return null;
    }

    fn applies(goal: *const effects.ExitPlan) bool {
        return goal.receivesParameter() and goal.readOnly();
    }

    pub fn sends(goal: *const effects.ExitPlan) bool {
        return goal.send != null and !goal.receivesParameter() and goal.readOnly();
    }

    pub fn allocate(allocator: std.mem.Allocator, plans: []const effects.ExitPlan) ![]ReadTrail {
        var count: usize = 0;
        for (plans) |*goal| {
            if (applies(goal) or sends(goal)) count += 1;
        }
        if (count == 0) return &.{};
        const rows = try allocator.alloc(ReadTrail, count);
        var next: usize = 0;
        for (plans, 0..) |*goal, i| {
            if (!applies(goal) and !sends(goal)) continue;
            rows[next] = .{
                .declaration = i,
                .history = if (applies(goal)) .{ .leaf = .{ null, null } } else .{ .caller = .{ null, null } },
            };
            next += 1;
        }
        return rows;
    }

    const Pending = struct {
        row: *ReadTrail,
        raw: *const isa.Instruction,
        before: View,

        // Publish only after the typed action, ledger commit and real
        // endpoint check all succeeded. A read is not a transfer.
        pub fn committed(
            self: Pending,
            vb: *const Context,
            action: effects.LocalPlan,
            event: Event,
            item: *const isa.Instruction,
            returned: ?u32,
            edits: []const regs.RegStateChange,
        ) !void {
            const index: usize = switch (self.raw.kind) {
                .load => if (event == .step and action == .inspect and action.inspect.field == null) 0 else return error.WrongTextReadView,
                .return_ => if (event == .settled and action == .scalar_result) 1 else return error.WrongTextReadView,
                else => return error.WrongTextReadView,
            };
            if (self.row.history.leaf[index] != null or (index == 1 and self.row.history.leaf[0] == null))
                return error.WrongTextReadView;
            self.row.history.leaf[index] = .{
                .issuer = vb.metadata,
                .header = &vb.instructions[vb.current_function_start],
                .instruction = self.raw,
                .before = self.before,
                .after = try View.snapshot(vb),
                .value = try ValueSite.record(vb, self.before, item, returned, edits),
            };
        }
    };

    pub fn begin(vb: *const Context, goal: *const effects.ExitPlan, raw: *const isa.Instruction) !?Pending {
        if (!applies(goal)) return null;
        const id = if (vb.current_sig) |*decl| decl.id else return error.MissingTextReadView;
        if (id >= vb.metadata.exit_plans.len or goal != &vb.metadata.exit_plans[id]) return error.WrongTextReadView;
        // Only immutable declaration indices are shared across workers.
        const row = find(vb.metadata.read_trails, id) orelse return error.MissingTextReadView;
        if (row.history != .leaf) return error.WrongTextReadView;
        return .{ .row = row, .raw = raw, .before = try View.snapshot(vb) };
    }

    /// The outer merge checks every localized operand against its original
    /// instruction. Match both real sites and their unchanged formal here;
    /// an empty edit list by itself cannot establish the lock or its origin.
    fn requireMerged(self: *const ReadTrail, issuer: *const regs.CollectResult, decl: *const sig.FunctionSig, input: []const isa.Instruction, annotated: []const regs.AnnotatedInstruction) !void {
        if (self.declaration != decl.id or decl.return_fallible or decl.params.len != 1 or decl.param_ids.len != 1 or
            decl.params[0].cap != .borrow or input.len != 3 or annotated.len != input.len) return error.WrongTextReadView;
        var previous: ?View = null;
        var result: ?ValueSite.Binding = null;
        for (&self.history.leaf, 1..) |entry, j| {
            const row = entry orelse return error.MissingTextReadView;
            if (row.issuer != issuer or row.header != &input[0] or row.instruction != &input[j] or
                annotated[j].base.kind != row.instruction.kind) return error.WrongTextReadView;
            const view = row.before;
            if (view.symbol != decl.param_ids[0] or view.slot >= decl.reg_ids.len or decl.reg_ids[view.slot] != view.symbol or
                view.origin != view.slot or view.readers != 1 or view.child != null or !std.meta.eql(view, row.after))
                return error.WrongTextReadView;
            if (previous) |prior| if (!std.meta.eql(prior, view)) return error.WrongTextReadView;
            for (annotated[j].delta.changes) |edit| if (edit.reg == view.slot) return error.WrongTextReadView;
            try row.value.require(decl, &annotated[j], result);
            if (row.value == .loaded) result = row.value.loaded;
            previous = row.after;
        }
    }
};

/// Only observations from an actual, checked local '?'. These are not
/// callee-effect or non-retention proofs. Even a complete pair has no
/// authority to satisfy a call, an exit plan or a strict admission.
pub const PendingReadExits = union(enum) {
    none,
    incomplete,
    awaiting: Prefix,
    observed: Pair,

    const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
    const View = ReadTrail.View;
    const Site = struct {
        instruction: *const isa.Instruction,
        view: View,
    };
    // A resolved call can be a valid ordinary action without having a
    // provable original read view. Do not collapse that case into "no call".
    pub const Attempt = union(enum) {
        none,
        unbound: ?u32, // a resolved register alone does not establish its source
        bound: Input,
    };

    pub fn eligible(vb: *const Context) bool {
        if (!vb.isOrdinaryTextBody()) return false;
        const decl = if (vb.current_sig) |*s| s else return false;
        return decl.return_fallible and decl.params.len == 1 and decl.params[0].cap == .borrow and
            decl.params[0].ty == .ptr and decl.params[0].nominal == null and
            (decl.return_cap orelse .by_value) == .by_value and decl.return_nominal == null and
            sig.isScalarPrimType(decl.return_ty);
    }

    /// Record the first real site of each outstanding effect in this span.
    /// Completion of a local return and loss of a partial window are both
    /// independent of these facts. A missing link can never erase them.
    const Unknown = struct {
        const Where = struct {
            header: *const isa.Instruction,
            instruction: *const isa.Instruction,
            local_argument: ?u32,
        };

        forwarded: ?Where = null,
        origin: ?Where = null,

        fn any(self: Unknown) bool {
            return self.forwarded != null or self.origin != null;
        }

        fn merge(self: *Unknown, child: Unknown) void {
            if (self.forwarded == null) self.forwarded = child.forwarded;
            if (self.origin == null) self.origin = child.origin;
        }

        fn observe(self: *Unknown, vb: *const Context, index: usize, attempt: Attempt) void {
            const site = Where{
                .header = &vb.instructions[vb.current_function_start],
                .instruction = &vb.instructions[index],
                .local_argument = switch (attempt) {
                    .none => return,
                    .unbound => |slot| slot,
                    .bound => |input| input.view.slot,
                },
            };
            switch (attempt) {
                .none => return,
                .unbound => self.merge(.{ .origin = site }),
                .bound => self.merge(.{ .forwarded = site }),
            }
        }
    };

    // Captured before any typed write. A mask of zero alone does not
    // establish a fresh destination: assignValue can clear its ancestry
    // or extent metadata on the success path.
    const Vacant = struct {
        slot: u32,
        symbol: u32,

        fn take(vb: *const Context, at: u32) ?Vacant {
            const decl = if (vb.current_sig) |*d| d else return null;
            if (at >= vb.state.len or at >= decl.reg_ids.len) return null;
            const binding = ReadTrail.borrow.liveBinding(vb, at);
            if (binding.state != 0 or binding.flags != 0 or binding.origins != null or binding.locks != 0 or
                binding.interior_parent != null or binding.interior_root != null or binding.interior_first_child != null or
                vb.interior_next_sibling[at] != null or vb.interior_offset_known[at] or vb.alloc_size_known[at] or
                vb.local_owners.current(at) != null) return null;
            return .{ .slot = at, .symbol = decl.reg_ids[at] };
        }

        fn names(self: Vacant, value: Operand) bool {
            return self.slot == value.slot and self.symbol == value.symbol;
        }
    };

    // This is a local observation, not a receipt from the target. Only
    // the resolved operand accepted by the typed call may open a prefix.
    pub const Input = struct {
        issuer: *const regs.CollectResult,
        declaration: usize,
        formal: @import("ownership_ledger.zig").Formal,
        view: View,
        dest: u32,
        symbol: u32,

        argument_use: enum { checked_loan, unknown },

        pub fn capture(vb: *const Context, resolved: ?*const sig.FunctionSig, argument: ?u32, destination: ?u32, prefix: anytype) ?Input {
            if (!vb.isOrdinaryTextBody() or !vb.check_exit_leaks) return null;
            const caller = if (vb.current_sig) |*s| s else return null;
            const target = resolved orelse return null;
            if (!caller.return_fallible or caller.params.len != 1 or caller.params[0].cap != .borrow or
                caller.params[0].ty != .ptr or caller.params[0].nominal != null or
                target.id == caller.id or target.id >= vb.metadata.sigs.items.len or
                target != &vb.metadata.sigs.items[target.id] or target.kind != .normal or
                target.is_ffi_wrapper or target.is_variadic or target.ignored or !target.return_fallible or
                target.params.len != 1 or target.param_ids.len != 1 or target.params[0].cap != .borrow or
                target.params[0].ty != .ptr or target.params[0].nominal != null or
                (target.return_cap orelse .by_value) != .by_value or target.return_nominal != null or
                target.return_ty != caller.return_ty or !sig.isScalarPrimType(target.return_ty)) return null;
            const view = View.snapshotFor(vb, true) catch return null;
            const dest = Vacant.take(vb, destination orelse return null) orelse return null;
            if (argument != view.slot or dest.slot == view.slot) return null;
            return .{
                .issuer = vb.metadata,
                .declaration = caller.id,
                .formal = .{ .declaration = target.id, .symbol = target.param_ids[0] },
                .argument_use = if (prefix == .borrow) .checked_loan else .unknown,
                .view = view,
                .dest = dest.slot,
                .symbol = dest.symbol,
            };
        }
    };

    const Prefix = struct {
        input: Input,
        header: *const isa.Instruction,
        call: Site,
        result: regs.RegStateChange,
        question: *const isa.Instruction,
    };

    // No prior executable action can be silently skipped in this window.
    // Capture the actual fresh result, not a register name or a callee's
    // declaration promise. Do not retain any worker-owned delta slices.
    pub fn afterCall(self: *PendingReadExits, vb: *const Context, index: usize, input: Input, edits: []const regs.RegStateChange) void {
        const empty = self.* == .none;
        self.* = .incomplete;
        const caller = if (vb.current_sig) |*s| s else return;
        if (!empty or input.issuer != vb.metadata or input.declaration != caller.id or
            index != vb.current_function_start + 1 or index + 1 >= vb.instructions.len or
            vb.instructions[index].kind != .call or effects.rule(vb.instructions[index + 1].kind) != .success_or_early_exit or
            edits.len != 1 or edits[0].reg != input.dest or edits[0].before != 0 or
            edits[0].after != vb.state[input.dest] or (edits[0].after & regs.maskOf(.fallible)) == 0 or
            vb.flags[input.dest] != regs.regFlagEphemeralScalar) return;
        const view = View.snapshotFor(vb, true) catch return;
        if (!std.meta.eql(input.view, view)) return;
        self.* = .{ .awaiting = .{
            .input = input,
            .header = &vb.instructions[vb.current_function_start],
            .call = .{ .instruction = &vb.instructions[index], .view = view },
            .result = edits[0],
            .question = &vb.instructions[index + 1],
        } };
    }

    const Pair = struct {
        prefix: Prefix,
        issuer: *const regs.CollectResult,
        declaration: usize,
        header: *const isa.Instruction,
        source: u32,
        payload: Vacant,
        early: ExitFacts,
        success: ?PayloadWrite = null,
        return_input: ?Operand = null,
        returned: ?ExitFacts = null,
    };

    // Operand evidence is copied before the particular terminal action,
    // independently of whether the other successor ever has a value.
    const Operand = struct {
        slot: u32,
        symbol: u32,
        state: u16,
        flags: u8,

        fn take(vb: *const Context, id: u32, state: u16) ?Operand {
            const decl = if (vb.current_sig) |*s| s else return null;
            if (id >= decl.reg_ids.len or id >= vb.state.len or vb.state[id] != state or
                vb.flags[id] != regs.regFlagEphemeralScalar or vb.origins[id] != null or vb.locks[id] != 0 or
                vb.interior_parent[id] != null or vb.interior_root[id] != null or vb.interior_first_child[id] != null or
                vb.local_owners.current(id) != null) return null;
            return .{ .slot = id, .symbol = decl.reg_ids[id], .state = vb.state[id], .flags = vb.flags[id] };
        }
    };

    // A success write is a real typed action, not part of the earlier
    // failure edge. Keep the worker's edit by value, never a mutable slice.
    const PayloadWrite = struct {
        site: Site,
        value: Operand,
        edit: regs.RegStateChange,
    };

    const ExitFacts = struct {
        site: Site,
        operand: Operand,
        // These name only the local typed actions. The prior borrow was
        // actually passed out, so neither exit may assert global absence
        // of retention, transfer or an alias inside the next function.
        use: union(enum) {
            propagate_before_payload,
            return_separate_scalar: regs.RegStateChange,
        },
    };

    // Called before the ordinary typed return consumes its own operand.
    // It is not recorded as an exit until armReturn and commit succeed.
    pub fn returning(self: *PendingReadExits, vb: *const Context, id: ?u32) void {
        if (self.* != .observed) return;
        const p = &self.observed;
        if (p.issuer != vb.metadata or p.header != &vb.instructions[vb.current_function_start]) return;
        if (p.success == null or p.return_input != null or id != p.payload.slot) {
            self.* = .incomplete;
            return;
        }
        p.return_input = Operand.take(vb, p.payload.slot, regs.maskOf(.active));
    }

    // A worker supplies only its own complete, contiguous body. The
    // immutable input must be exactly header, call, question, return.
    fn body(self: *const PendingReadExits, issuer: *const anyopaque, input: []const isa.Instruction) ?Pair {
        if (self.* != .observed or input.len != 4) return null;
        const p = &self.observed;
        const expanded = p.success orelse return null;
        const terminal = p.returned orelse return null;
        if (@as(*const anyopaque, p.issuer) != issuer or p.header != &input[0] or
            p.prefix.call.instruction != &input[1] or p.early.site.instruction != &input[2] or
            expanded.site.instruction != &input[2] or terminal.site.instruction != &input[3] or
            p.early.use != .propagate_before_payload or terminal.use != .return_separate_scalar or
            p.early.operand.slot != p.source or !p.payload.names(terminal.operand) or
            p.prefix.result.after != p.early.operand.state or
            !std.meta.eql(expanded.value, terminal.operand) or
            expanded.edit.reg != p.payload.slot or expanded.edit.after != terminal.use.return_separate_scalar.before or
            terminal.use.return_separate_scalar.reg != p.payload.slot or
            !std.meta.eql(p.early.site.view, expanded.site.view) or !std.meta.eql(expanded.site.view, terminal.site.view))
            return null;
        return p.*;
    }

    pub fn beforePayload(self: *PendingReadExits, vb: *const Context, raw: *const isa.Instruction, src: u32, dst: u32) void {
        if (!eligible(vb)) return;
        if (vb.metadata.check_read_bodies.len != 0) CheckReadBody.earlyExit(vb, raw, src, dst);
        const decl = &vb.current_sig.?;
        const candidate = self.*;
        self.* = .incomplete;
        if (candidate != .awaiting or !vb.check_exit_leaks or src == dst or src >= vb.flags.len or
            vb.flags[src] != regs.regFlagEphemeralScalar) return;
        const payload = Vacant.take(vb, dst) orelse return;
        const prefix = candidate.awaiting;
        if (prefix.input.issuer != vb.metadata or prefix.input.declaration != decl.id or
            prefix.header != &vb.instructions[vb.current_function_start] or raw != prefix.question or
            prefix.input.dest != src or prefix.result.reg != src or prefix.result.after != vb.state[src] or
            src >= decl.reg_ids.len or decl.reg_ids[src] != prefix.input.symbol) return;
        const view = View.snapshotFor(vb, true) catch return;
        if (src == view.slot or dst == view.slot or !std.meta.eql(prefix.call.view, view)) return;
        self.* = .{ .observed = .{
            .prefix = prefix,
            .issuer = vb.metadata,
            .declaration = decl.id,
            .header = &vb.instructions[vb.current_function_start],
            .source = src,
            .payload = payload,
            .early = .{
                .site = .{ .instruction = raw, .view = view },
                .operand = Operand.take(vb, src, vb.state[src]) orelse return,
                .use = .propagate_before_payload,
            },
        } };
    }

    pub fn afterAction(
        self: *PendingReadExits,
        vb: *const Context,
        index: usize,
        returned: ?u32,
        edits: []const regs.RegStateChange,
    ) void {
        if (self.* != .observed) return;
        const pair = &self.observed;
        if (pair.header != &vb.instructions[vb.current_function_start]) return;
        const raw = &vb.instructions[index];
        const sig_matches = if (vb.current_sig) |*decl| decl.id == pair.declaration else false;
        // In this bounded prefix each action has one scalar edit. Any
        // other edit, including one on the read formal, is unaccounted.
        if (pair.issuer != vb.metadata or !sig_matches or pair.returned != null or
            edits.len != 1 or edits[0].reg != pair.payload.slot or edits[0].after != vb.state[pair.payload.slot])
        {
            self.* = .incomplete;
            return;
        }
        const current = View.snapshotFor(vb, true) catch {
            self.* = .incomplete;
            return;
        };
        if (!std.meta.eql(current, pair.early.site.view)) {
            self.* = .incomplete;
            return;
        }
        if (pair.success == null) {
            // The success payload is checked only AFTER its typed write;
            // never read it to manufacture evidence for the other edge.
            if (raw != pair.early.site.instruction or raw != pair.prefix.question or index == 0 or
                &vb.instructions[index - 1] != pair.prefix.call.instruction or pair.source != pair.prefix.result.reg or
                edits[0].before != 0 or edits[0].after != regs.maskOf(.active)) {
                self.* = .incomplete;
                return;
            }
            const payload = Operand.take(vb, pair.payload.slot, edits[0].after) orelse {
                self.* = .incomplete;
                return;
            };
            if (!pair.payload.names(payload)) {
                self.* = .incomplete;
                return;
            }
            pair.success = .{
                .site = .{ .instruction = raw, .view = current },
                .value = payload,
                .edit = edits[0],
            };
            return;
        }
        // A return is another real endpoint, not implied by a write.
        if (raw.kind != .return_ or index == 0 or &vb.instructions[index - 1] != pair.success.?.site.instruction or
            !vb.terminated or vb.fatal_terminated or returned != pair.payload.slot or
            edits[0].before != pair.success.?.edit.after or edits[0].after != regs.maskOf(.consumed)) {
            self.* = .incomplete;
            return;
        }
        const value = pair.return_input orelse {
            self.* = .incomplete;
            return;
        };
        if (!std.meta.eql(value, pair.success.?.value)) {
            self.* = .incomplete;
            return;
        }
        pair.returned = .{
            .site = .{ .instruction = raw, .view = current },
            .operand = value,
            .use = .{ .return_separate_scalar = edits[0] },
        };
    }
};

/// Non-authoritative body correlation, not another receiver pass. A
/// synchronous signed leaf without its own question cannot supply either
/// of the target's exits. Never combine two partial declarations.
const ReadWindows = union(enum) {
    none,
    incomplete,
    one: PendingReadExits.Pair,
    linked: struct {
        caller: PendingReadExits.Pair,
        target: PendingReadExits.Pair,
        early: Effect,
        normal: Effect,
    },

    const Effect = struct {
        actual: PendingReadExits.ExitFacts,
        borrowed_out_to: @import("ownership_ledger.zig").Formal,
        // Passing a borrow is not a local ownership handoff. The action
        // stream says nothing about retention by the nested target.
        retention: enum { loan_forwarded_unverified, unknown },
        transfer: enum { no_local_move, unknown },
        return_alias: enum { no_success_payload, distinct_scalar, unknown },

        fn local(p: *const PendingReadExits.Pair, exit: PendingReadExits.ExitFacts) Effect {
            const loan = p.prefix.input.argument_use == .checked_loan;
            const same_formal = std.meta.eql(p.prefix.input.view, exit.site.view);
            const separate = exit.operand.slot != exit.site.view.slot and exit.operand.symbol != exit.site.view.symbol;
            return .{
                .actual = exit,
                .borrowed_out_to = p.prefix.input.formal,
                .retention = if (loan) .loan_forwarded_unverified else .unknown,
                .transfer = if (loan and same_formal and separate) .no_local_move else .unknown,
                .return_alias = if (!separate) .unknown else switch (exit.use) {
                    .propagate_before_payload => .no_success_payload,
                    .return_separate_scalar => .distinct_scalar,
                },
            };
        }
    };

    fn across(caller: *const PendingReadExits.Pair, target: *const PendingReadExits.Pair) bool {
        const actual = caller.prefix.input.formal;
        return caller.issuer == target.issuer and caller.header != target.header and
            caller.declaration != target.declaration and actual.declaration == target.declaration and
            target.prefix.input.formal.declaration != caller.declaration and
            actual.symbol == target.prefix.input.view.symbol and actual.symbol == target.early.site.view.symbol and
            actual.symbol == target.returned.?.site.view.symbol;
    }

    fn merge(self: *ReadWindows, other: ReadWindows) void {
        if (other == .none) return;
        if (self.* == .none) {
            self.* = other;
            return;
        }
        if (self.* != .one or other != .one) {
            self.* = .incomplete;
            return;
        }
        // Worker completion order is not a call graph.
        const a = self.one;
        const b = other.one;
        const forward = across(&a, &b);
        const backward = across(&b, &a);
        if (forward == backward) {
            self.* = .incomplete;
            return;
        }
        const target = if (forward) &b else &a;
        self.* = .{ .linked = .{
            .caller = if (forward) a else b,
            .target = target.*,
            .early = Effect.local(target, target.early),
            .normal = Effect.local(target, target.returned.?),
        } };
    }
};

/// Check-only, bounded evidence for a fallible borrowed declaration. Rows
/// are owned by the actual worker visiting the declaration, not by callers
/// requesting a property of it. Nothing here can discharge a path or issue a
/// permit. An unsupported operation is a position with unknown effect.
pub const CheckReadBody = struct {
    const Context = PendingReadExits.Context;
    const View = ReadTrail.View;
    const Operand = PendingReadExits.Operand;
    const Vacant = PendingReadExits.Vacant;
    const Formal = @import("ownership_ledger.zig").Formal;
    const max_bodies = 4;
    const max_steps = 6;
    const ScalarRead = struct {
        original: View,
        value: Operand,
        ty: sig.PrimType,
    };
    // Captured only by the typed by-value arm. A scalar argument is not
    // a loan, nor is its callee's signature a statement about retention.
    const ScalarInput = struct {
        site: *const isa.Instruction,
        load_site: *const isa.Instruction,
        actual: Operand,
        target_header: *const isa.Instruction,
        formal: Formal,
        dest: u32,
        symbol: u32,
    };
    const ScalarCall = struct {
        source: ScalarInput,
        result: Operand,
    };

    // A checked borrow argument records what crossed this site, not
    // a guarantee about what the target did with it.
    const ForwardLoan = struct {
        target_header: *const isa.Instruction,
        formal: Formal,
        original: View,
        result: Operand,
    };

    const Effect = union(enum) {
        unknown,
        scalar_read: ScalarRead,
        scalar_argument: ScalarCall,
        forward: ForwardLoan,
        local_handoff,
        payload_write: Operand,
        scalar_return: Operand,
    };
    const Step = struct {
        instruction: *const isa.Instruction,
        effect: Effect,
        edit: ?regs.RegStateChange,
    };
    const Early = struct {
        instruction: *const isa.Instruction,
        source: Operand,
        destination: Vacant,
        original: View,
        // Half-open prefix of actions complete before any payload write.
        through: usize,
    };

    issuer: *const regs.CollectResult,
    declaration: usize,
    first: usize,
    input: []const isa.Instruction,
    formal: u32,
    steps: [max_steps]Step = undefined,
    pending_scalar: ?ScalarInput = null,
    used: usize = 0,
    early: ?Early = null,
    terminal: ?usize = null,
    gap: bool = false,
    // A positional link only. This is never a non-retention claim.
    incoming: ?*const isa.Instruction = null,
    multiple_senders: bool = false,

    // A compatibility receiver can expose one real scalar return before
    // its typed body is freed. Keep coordinates and numeric facts only.
    // The temporary body, text, metadata and signatures are not retained.
    // This table belongs to one synchronous explicit check invocation.
    pub const ScalarReturns = struct {
        const Location = struct {
            formal: Formal,
            header: usize,
            ordinary_return: usize,
            param_ty: sig.PrimType,
            result_ty: sig.PrimType,
            edit: ?regs.RegStateChange,
        };
        sites: [max_bodies]Location = undefined,
        count: usize = 0,
        truncated: bool = false,

        pub fn capture(self: *ScalarReturns, decl: *const sig.FunctionSig, start: usize, body: []const isa.Instruction, typed: []const regs.AnnotatedInstruction) void {
            if (self.truncated or body.len != 2 or typed.len != 2 or body[1].kind != .return_ or
                decl.params.len != 1 or !valueTarget(decl, decl.params[0].ty, decl.return_ty)) return;
            requireTypedSite(decl, &body[0], &typed[0], true) catch return;
            requireTypedSite(decl, &body[1], &typed[1], false) catch return;
            const changes = typed[1].delta.changes;
            if (changes.len > 1) return;
            if (self.count == self.sites.len) {
                // Never resolve just the prefix of an oversized table.
                self.truncated = true;
                return;
            }
            self.sites[self.count] = .{
                .formal = .{ .declaration = decl.id, .symbol = decl.param_ids[0] },
                .header = start,
                .ordinary_return = start + 1,
                .param_ty = decl.params[0].ty,
                .result_ty = decl.return_ty,
                .edit = if (changes.len == 1) changes[0] else null,
            };
            self.count += 1;
        }

        fn locate(self: *const ScalarReturns, row: *const CheckReadBody, call: ScalarCall, input: []const isa.Instruction, checked: *const regs.VerifyOk) ?Location {
            if (self.truncated or checked.annotated.len != input.len) return null;
            const id = call.source.formal.declaration;
            const starts = row.issuer.function_starts.items;
            if (id >= checked.function_sigs.len or id >= starts.len or id == row.declaration) return null;
            const d = &checked.function_sigs[id];
            const end = if (id + 1 < starts.len) starts[id + 1] else input.len;
            var found: ?Location = null;
            for (self.sites[0..self.count]) |site| {
                if (site.formal.declaration != id) continue;
                if (found != null or d.id != id or !std.meta.eql(site.formal, call.source.formal) or
                    !valueTarget(d, site.param_ty, site.result_ty) or d.param_ids[0] != site.formal.symbol or
                    site.header != starts[id] or site.header >= input.len or &input[site.header] != call.source.target_header or
                    site.ordinary_return >= input.len or site.ordinary_return + 1 != end or
                    input[site.ordinary_return].kind != .return_) return null;
                const actual = &checked.annotated[site.ordinary_return];
                requireTypedSite(d, &input[site.ordinary_return], actual, false) catch return null;
                const edits = actual.delta.changes;
                if (site.edit) |saved| {
                    if (edits.len != 1 or !std.meta.eql(edits[0], saved)) return null;
                } else if (edits.len != 0) return null;
                found = site;
            }
            return found;
        }

        // A checked return is an independently located action, not evidence
        // for the caller's early edge. There is no second callee exit in
        // this two-instruction receiver, even if its type is fallible.
        pub fn report(self: *const ScalarReturns, rows: []const CheckReadBody, reporter: regs.VerifyStageReporter, input: []const isa.Instruction, checked: *const regs.VerifyOk) void {
            for (rows) |*row| {
                if (row.gap or row.unknownAction() or row.multiple_senders) continue;
                for (row.steps[0..row.used], 1..) |*step, offset| {
                    if (step.effect != .scalar_argument) continue;
                    const at = row.first + offset;
                    const site = self.locate(row, step.effect.scalar_argument, input, checked) orelse {
                        reporter.report(if (self.truncated) "text_read_unproved_scalar_limit" else "text_read_unproved_scalar_unknown", at, input.len);
                        continue;
                    };
                    reporter.report("text_read_unproved_scalar_call", at, input.len);
                    reporter.report("text_read_unproved_scalar_declaration", site.header, input.len);
                    reporter.report("text_read_unproved_scalar_return_only", site.ordinary_return, input.len);
                }
            }
        }
    };

    // Kept only during this check. There is no "complete" state: a
    // positionally complete row still says nothing about remote effects.
    pub const Observation = struct {
        rows: []CheckReadBody = &.{},
        omitted: ?Unproved = null,

        const Unproved = enum {
            declaration_limit,
            action_limit,
            unavailable,
            missing_position,
            unknown_action,
            ambiguous_sender,
            unlinked_loan,
            local_only,
        };

        fn reason(self: Observation) ?Unproved {
            if (self.omitted) |why| return why;
            if (self.rows.len == 0) return null;
            for (self.rows) |*row| if (row.gap) return .missing_position;
            for (self.rows) |*row| if (row.unknownAction()) return .unknown_action;
            for (self.rows) |*row| if (row.multiple_senders) return .ambiguous_sender;
            for (self.rows) |*row| {
                for (row.steps[0..row.used]) |*step| {
                    if (step.effect != .forward) continue;
                    for (self.rows) |*receiver| {
                        if (receiver.incoming == step.instruction) break;
                    } else return .unlinked_loan;
                }
            }
            return .local_only;
        }

        pub fn report(self: Observation, reporter: regs.VerifyStageReporter, length: usize) void {
            const why = self.reason() orelse return;
            switch (why) {
                inline else => |kind| reporter.report("text_read_unproved_" ++ @tagName(kind), 0, length),
            }
        }
    };

    fn unknownAction(row: *const CheckReadBody) bool {
        for (row.steps[0..row.used]) |*step| if (step.effect == .unknown) return true;
        return false;
    }

    fn candidate(d: *const sig.FunctionSig) bool {
        return d.kind == .normal and !d.is_ffi_wrapper and !d.ignored and !d.is_variadic and
            d.return_fallible and d.params.len == 1 and d.param_ids.len == 1 and
            d.params[0].cap == .borrow and d.params[0].ty == .ptr and d.params[0].nominal == null and
            (d.return_cap orelse .by_value) == .by_value and d.return_nominal == null and sig.isScalarPrimType(d.return_ty);
    }

    pub fn reserve(a: std.mem.Allocator, issuer: *const regs.CollectResult, input: []const isa.Instruction) Observation {
        const starts = issuer.function_starts.items;
        const sigs = issuer.sigs.items;
        if (issuer.exit_plans.len != 0 or starts.len != sigs.len) return .{ .omitted = .unavailable };
        var rows: [max_bodies]CheckReadBody = undefined;
        var count: usize = 0;
        for (sigs, starts, 0..) |*d, first, i| {
            if (!candidate(d)) continue;
            const end = if (i + 1 < starts.len) starts[i + 1] else input.len;
            // Do not return a successful prefix if a later declaration
            // cannot be represented within this invocation's fixed bound.
            if (count == max_bodies) return .{ .omitted = .declaration_limit };
            if (d.id != i or first >= end or end > input.len) return .{ .omitted = .unavailable };
            if (end - first > max_steps + 1) return .{ .omitted = .action_limit };
            rows[count] = .{ .issuer = issuer, .declaration = i, .first = first, .input = input[first..end], .formal = d.param_ids[0] };
            count += 1;
        }
        if (count == 0) return .{};
        // Recording is optional; even lack of space cannot replace or
        // mask the ordinary MissingStrictTextPermit result.
        const held = a.dupe(CheckReadBody, rows[0..count]) catch return .{ .omitted = .unavailable };
        return .{ .rows = held };
    }

    fn current(vb: *const Context) ?*CheckReadBody {
        if (!PendingReadExits.eligible(vb) or !vb.check_exit_leaks) return null;
        const id = vb.current_sig.?.id;
        for (vb.metadata.check_read_bodies) |*row| {
            // Other workers may be updating their own mutable fields.
            // Search immutable coordinates only.
            if (row.declaration != id) continue;
            if (row.issuer != vb.metadata or &row.input[0] != &vb.instructions[vb.current_function_start]) return null;
            return row;
        }
        return null;
    }

    pub fn begin(vb: *const Context, index: usize, returned: ?u32) ?Cursor {
        const row = current(vb) orelse return null;
        if (row.gap) return null;
        if (row.used == max_steps or row.terminal != null or row.used + 1 >= row.input.len or
            &vb.instructions[index] != &row.input[row.used + 1])
        {
            row.gap = true;
            return null;
        }
        return .{
            .row = row,
            .before = View.snapshotFor(vb, true) catch null,
            .returned = if (returned) |id| Operand.take(vb, id, regs.maskOf(.active)) else null,
        };
    }

    fn valueTarget(d: *const sig.FunctionSig, ty: sig.PrimType, result_ty: sig.PrimType) bool {
        return d.kind == .normal and !d.is_ffi_wrapper and !d.ignored and !d.is_variadic and
            d.params.len == 1 and d.param_ids.len == 1 and d.params[0].cap == .by_value and
            d.params[0].nominal == null and d.params[0].ty == ty and sig.isScalarPrimType(ty) and
            d.return_fallible and d.return_nominal == null and (d.return_cap orelse .by_value) == .by_value and
            d.return_ty == result_ty and sig.isScalarPrimType(result_ty);
    }

    // Only the immediately preceding checked load can supply this input.
    // Observe it after readCheck, before the call writes its result slot.
    pub fn scalarArgument(vb: *const Context, raw: ?*const isa.Instruction, resolved: ?*const sig.FunctionSig, arg: u32, destination: ?u32) void {
        const row = current(vb) orelse return;
        const site = raw orelse return;
        const target = resolved orelse return;
        const caller = if (vb.current_sig) |*d| d else return;
        const dest = Vacant.take(vb, destination orelse return) orelse return;
        if (row.gap or row.used == 0 or row.used + 2 >= row.input.len or row.pending_scalar != null or
            site != &row.input[row.used + 1] or site.kind != .call or
            effects.rule(row.input[row.used + 2].kind) != .success_or_early_exit) return;
        const load = &row.steps[row.used - 1];
        if (load.effect != .scalar_read) return;
        const read = load.effect.scalar_read;
        const actual = Operand.take(vb, arg, regs.maskOf(.active)) orelse return;
        const starts = row.issuer.function_starts.items;
        if (!std.meta.eql(actual, read.value) or target.id == row.declaration or
            target.id >= row.issuer.sigs.items.len or target != &row.issuer.sigs.items[target.id] or
            target.id >= starts.len or starts[target.id] >= vb.instructions.len or
            !valueTarget(target, read.ty, caller.return_ty) or dest.slot == arg or dest.slot == read.original.slot) return;
        row.pending_scalar = .{
            .site = site,
            .load_site = load.instruction,
            .actual = actual,
            .target_header = &vb.instructions[starts[target.id]],
            .formal = .{ .declaration = target.id, .symbol = target.param_ids[0] },
            .dest = dest.slot,
            .symbol = dest.symbol,
        };
    }

    // Called at the original checked early exit, before assignValue.
    fn earlyExit(vb: *const Context, raw: *const isa.Instruction, src: u32, dst: u32) void {
        const row = current(vb) orelse return;
        if (row.gap) return;
        row.gap = true;
        if (row.early != null or row.used + 1 >= row.input.len or &row.input[row.used + 1] != raw or
            src == dst or src >= vb.state.len or vb.state[src] & regs.maskOf(.fallible) == 0) return;
        const payload = Vacant.take(vb, dst) orelse return;
        const view = View.snapshotFor(vb, true) catch return;
        if (view.symbol != row.formal or view.slot == src or view.slot == dst) return;
        row.early = .{
            .instruction = raw,
            .source = Operand.take(vb, src, vb.state[src]) orelse return,
            .destination = payload,
            .original = view,
            .through = row.used,
        };
        row.gap = false;
    }

    pub const Cursor = struct {
        row: *CheckReadBody,
        before: ?View,
        returned: ?Operand,

        pub fn committed(self: Cursor, vb: *const Context, item: *const isa.Instruction, plan: ?effects.LocalPlan, attempt: PendingReadExits.Attempt, edits: []const regs.RegStateChange) void {
            const row = self.row;
            if (row.gap) return;
            const raw = &row.input[row.used + 1];
            const scalar = row.pending_scalar;
            row.pending_scalar = null;
            const one = if (edits.len == 1) edits[0] else null;
            const effect: Effect = known: {
                // An actual ledger handoff is not an inspection, irrespective
                // of what the surviving formal looks like afterwards.
                if (plan) |step| if (step == .action and step.action == .handoff)
                    break :known .local_handoff;
                const before = self.before orelse break :known .unknown;
                const after = View.snapshotFor(vb, true) catch break :known .unknown;
                if (before.symbol != row.formal or !std.meta.eql(before, after)) break :known .unknown;
                const edit = one orelse break :known .unknown;
                if (edit.reg == before.slot or edit.reg >= vb.state.len or edit.after != vb.state[edit.reg])
                    break :known .unknown;
                if (item.kind == .return_) {
                    const value = self.returned orelse break :known .unknown;
                    const cut = row.early orelse break :known .unknown;
                    if (!vb.terminated or vb.fatal_terminated or edit.reg != value.slot or
                        !std.meta.eql(cut.original, before) or value.symbol == before.symbol or
                        edit.before != value.state or edit.after != regs.maskOf(.consumed))
                        break :known .unknown;
                    row.terminal = row.used;
                    // Keep the actual pre-consume binding, not the state of
                    // whichever local happens to be live at the end.
                    break :known .{ .scalar_return = value };
                }
                if (edit.before != 0 or vb.flags[edit.reg] != regs.regFlagEphemeralScalar) break :known .unknown;
                if (item.kind == .call and attempt == .bound) {
                    const call = attempt.bound;
                    const target = call.formal.declaration;
                    const starts = row.issuer.function_starts.items;
                    if (call.issuer != row.issuer or call.declaration != row.declaration or
                        call.argument_use != .checked_loan or !std.meta.eql(call.view, before) or call.dest != edit.reg or
                        target >= starts.len or starts[target] >= vb.instructions.len)
                        break :known .unknown;
                    const target_header = &vb.instructions[starts[target]];
                    if (target_header.kind != .func_decl) break :known .unknown;
                    const value = Operand.take(vb, edit.reg, regs.maskOf(.fallible)) orelse break :known .unknown;
                    if (value.symbol != call.symbol) break :known .unknown;
                    break :known .{ .forward = .{
                        .target_header = target_header,
                        .formal = call.formal,
                        .original = before,
                        .result = value,
                    } };
                }
                if (scalar) |source| {
                    if (source.site != raw or source.dest != edit.reg or item.kind != .call or row.used == 0)
                        break :known .unknown;
                    const previous = &row.steps[row.used - 1];
                    if (previous.instruction != source.load_site or previous.effect != .scalar_read or
                        !std.meta.eql(previous.effect.scalar_read.original, before)) break :known .unknown;
                    const still_live = Operand.take(vb, source.actual.slot, regs.maskOf(.active)) orelse break :known .unknown;
                    const result = Operand.take(vb, edit.reg, regs.maskOf(.fallible)) orelse break :known .unknown;
                    if (!std.meta.eql(still_live, source.actual) or result.symbol != source.symbol)
                        break :known .unknown;
                    break :known .{ .scalar_argument = .{ .source = source, .result = result } };
                }
                if (edit.after != regs.maskOf(.active)) break :known .unknown;
                if (item.kind == .load and item.operands[1] == .reg and item.operands[1].reg == before.slot and
                    item.operands[0] == .reg and item.operands[0].reg == edit.reg and item.operands[3] == .ty)
                {
                    const ty = sig.primTypeFromTag(item.operands[3].ty) orelse break :known .unknown;
                    if (!sig.isScalarPrimType(ty)) break :known .unknown;
                    const value = Operand.take(vb, edit.reg, regs.maskOf(.active)) orelse break :known .unknown;
                    break :known .{ .scalar_read = .{ .original = before, .value = value, .ty = ty } };
                }
                if (row.early) |cut| {
                    if (cut.instruction == raw and cut.through == row.used and cut.destination.slot == edit.reg and
                        std.meta.eql(cut.original, before))
                    {
                        const payload = Operand.take(vb, edit.reg, regs.maskOf(.active)) orelse break :known .unknown;
                        if (!cut.destination.names(payload)) break :known .unknown;
                        break :known .{ .payload_write = payload };
                    }
                }
                break :known .unknown;
            };
            row.steps[row.used] = .{ .instruction = raw, .effect = effect, .edit = one };
            row.used += 1;
        }
    };

    fn positions(row: *const CheckReadBody, issuer: *const regs.CollectResult, input: []const isa.Instruction, result: *const regs.VerifyOk) bool {
        const early = row.early orelse return false;
        const end = row.terminal orelse return false;
        if (row.gap or row.issuer != issuer or row.declaration >= result.function_sigs.len or
            row.first >= input.len or &input[row.first] != &row.input[0] or result.annotated.len != input.len or
            row.input.len > input.len - row.first or row.used + 1 != row.input.len or end + 1 != row.used or
            early.through >= end or row.steps[early.through].instruction != early.instruction or
            row.steps[early.through].effect != .payload_write or row.steps[end].effect != .scalar_return) return false;
        const d = &result.function_sigs[row.declaration];
        if (d.id != row.declaration or !candidate(d) or d.param_ids[0] != row.formal) return false;

        // The short forwarded-loan Pair is not available for a scalar
        // argument derived from a load. Bind this row's success write to
        // the next checked return without extending the earlier prefix.
        // A subsequent redefinition of a slot is never the same value.
        if (end != early.through + 1) return false;
        const produced = &row.steps[early.through];
        const final = &row.steps[end];
        const value = produced.effect.payload_write;
        const write = produced.edit orelse return false;
        const consume = final.edit orelse return false;
        if (!early.destination.names(value) or value.slot >= d.reg_ids.len or
            d.reg_ids[value.slot] != value.symbol or value.symbol == early.source.symbol or
            value.symbol == row.formal or !std.meta.eql(value, final.effect.scalar_return) or
            write.reg != value.slot or write.before != 0 or write.after != value.state or
            consume.reg != write.reg or consume.before != write.after or consume.after != regs.maskOf(.consumed))
            return false;
        for (row.steps[0..row.used], 1..) |*step, i| {
            const annotation = &result.annotated[row.first + i];
            if (step.instruction != &row.input[i]) return false;
            requireTypedSite(d, step.instruction, annotation, false) catch return false;
            const pending_result: ?Operand = switch (step.effect) {
                .scalar_argument => |call| call.result,
                .forward => |loan| loan.result,
                else => null,
            };
            if (pending_result) |pending| {
                const call_write = step.edit orelse return false;
                // i is one-based. The propagated exit needs this real call
                // result before the success-only destination is written.
                if (i != early.through or step.instruction.kind != .call or !std.meta.eql(pending, early.source) or
                    pending.slot >= d.reg_ids.len or d.reg_ids[pending.slot] != pending.symbol or
                    call_write.reg != pending.slot or call_write.before != 0 or
                    call_write.after != regs.maskOf(.fallible) or call_write.after != pending.state) return false;
            }
            if (step.effect == .forward) {
                const loan = step.effect.forward;
                const target_id = loan.formal.declaration;
                const starts = issuer.function_starts.items;
                if (!std.meta.eql(loan.original, early.original) or loan.original.symbol != row.formal or
                    loan.original.slot >= d.reg_ids.len or d.reg_ids[loan.original.slot] != row.formal or
                    target_id == row.declaration or target_id >= starts.len or target_id >= result.function_sigs.len or
                    starts[target_id] >= input.len or loan.target_header != &input[starts[target_id]]) return false;
                const callee = &result.function_sigs[target_id];
                if (callee.id != target_id or !candidate(callee) or callee.return_ty != d.return_ty or
                    callee.param_ids[0] != loan.formal.symbol) return false;
                requireTypedSite(callee, loan.target_header, &result.annotated[starts[target_id]], true) catch return false;
            }
            if (step.effect == .scalar_argument) {
                const link = step.effect.scalar_argument;
                const source = link.source;
                const target_id = source.formal.declaration;
                const starts = issuer.function_starts.items;
                if (i < 2 or step.instruction != source.site or target_id == row.declaration or
                    target_id >= starts.len or target_id >= result.function_sigs.len or starts[target_id] >= input.len or
                    source.target_header != &input[starts[target_id]]) return false;
                const prior = &row.steps[i - 2];
                if (prior.instruction != source.load_site or prior.effect != .scalar_read) return false;
                const read = prior.effect.scalar_read;
                const callee = &result.function_sigs[target_id];
                if (callee.id != target_id or !valueTarget(callee, read.ty, d.return_ty) or
                    callee.param_ids[0] != source.formal.symbol or !std.meta.eql(read.value, source.actual) or
                    !std.meta.eql(early.original, read.original) or source.actual.slot >= d.reg_ids.len or
                    d.reg_ids[source.actual.slot] != source.actual.symbol or source.dest >= d.reg_ids.len or
                    d.reg_ids[source.dest] != source.symbol) return false;
                requireTypedSite(callee, source.target_header, &result.annotated[starts[target_id]], true) catch return false;
            }
            if (step.edit) |edit| {
                if (annotation.delta.changes.len != 1 or !std.meta.eql(annotation.delta.changes[0], edit)) return false;
            }
        }
        return true;
    }

    fn join(issuer: *const regs.CollectResult, input: []const isa.Instruction, result: *const regs.VerifyOk) void {
        const rows = issuer.check_read_bodies;
        for (rows) |*row| if (!row.positions(issuer, input, result)) {
            row.gap = true;
        };
        for (rows) |*target| {
            if (target.gap or target.unknownAction()) continue;
            for (rows) |*sender| {
                if (sender == target or sender.gap or sender.used == 0 or sender.unknownAction()) continue;
                const call = &sender.steps[0];
                if (call.effect != .forward) continue;
                const loan = call.effect.forward;
                if (loan.formal.declaration != target.declaration or loan.formal.symbol != target.formal or
                    loan.target_header != &target.input[0]) continue;
                if (target.incoming != null) {
                    target.incoming = null;
                    target.multiple_senders = true;
                    break;
                }
                target.incoming = call.instruction;
            }
        }
    }
};

/// Shared by the strict receiving preflight and the final worker join.
/// Local slot numbers are meaningful only in the original declaration.
/// Map a copy; never modify the annotation to make it match the input.
pub fn requireTypedSite(decl: *const sig.FunctionSig, item: *const isa.Instruction, annotation: *const regs.AnnotatedInstruction, header: bool) !void {
    var raw = annotation.base;
    if (!header) {
        for (&raw.operands) |*op| {
            if (op.* != .reg) continue;
            if (op.reg >= decl.reg_ids.len) return error.WrongTextAnnotation;
            op.* = .{ .reg = decl.reg_ids[op.reg] };
        }
    }
    if (!std.meta.eql(item.*, raw)) return error.WrongTextAnnotation;
    try requireMergedSite(effects.site(item.kind), header, annotation.delta.changes.len, annotation.gas_step_cost);
}

/// Fixed after the declaration pass, before any body is checked. Admit
/// only entire modules of local fixed-integer leaves with every
/// scheduled exit individually discharged. Other
/// modules still undergo normal verification, but even a fully observed
/// walk cannot upgrade them to strict. No plan is chosen from statistics.
pub const Selection = union(enum) {
    compatibility: struct { origin: Origin, reason: Gap },
    strict: struct {
        issuer: *const regs.CollectResult,
        input: []const isa.Instruction,
        plans: []const effects.ExitPlan,
        calls: effects.ExitPlan.CallProof.Plan,
        local_declarations: []effects.ExitPlan.LocalDeclaration,
        dispositions: []effects.ExitPlan.DirectDisposition,
        values: []effects.ExitPlan.ValueDelta,
        traces: []effects.ExitPlan.SharedTrace,
        loops: []effects.ExitPlan.LoopTrace,
        temporary: []effects.ExitPlan.LoopTrace.Temporary,
    },

    pub fn deinit(self: Selection, allocator: std.mem.Allocator) void {
        if (self == .strict) {
            self.strict.calls.deinit(allocator);
            allocator.free(self.strict.local_declarations);
            allocator.free(self.strict.dispositions);
            allocator.free(self.strict.values);
            allocator.free(self.strict.traces);
            allocator.free(self.strict.temporary);
            allocator.free(self.strict.loops);
            allocator.free(self.strict.plans);
        }
    }

    const Origin = struct {
        issuer: *const regs.CollectResult,
        input: []const isa.Instruction,
        constants: []const ConstDecl,

        fn outside(self: Origin, reason: Gap) Selection {
            return .{ .compatibility = .{ .origin = self, .reason = reason } };
        }
    };

    pub fn choose(metadata: *const regs.CollectResult, input: []const isa.Instruction, constants: []const ConstDecl, default_immutable: bool) !Selection {
        const origin = Origin{ .issuer = metadata, .input = input, .constants = constants };
        if (input.len == 0) return origin.outside(.empty);
        if (constants.len != 0 and !InertConstants.classify(constants, metadata.sigs.items)) return origin.outside(.constants);
        // A header-only extern may lead; a module of nothing else is never strict.
        const leading_extern = input[0].kind == .extern_decl and input.len > 1;
        if (effects.rule(input[0].kind) != .function and !leading_extern) return origin.outside(.{ .declaration = 0 });
        const decls = metadata.sigs.items;
        const starts = metadata.function_starts.items;
        if (leading_extern and (starts.len != decls.len or starts.len == 0 or starts[0] != 0)) return origin.outside(.{ .declaration = 0 });
        if (starts.len != decls.len or starts.len == 0 or starts[0] != 0) return error.WrongTextDeclaration;
        const allocator = metadata.sigs.allocator;
        var plans: []effects.ExitPlan = &.{};
        var moved = false;
        var loop_count: usize = 0;
        var pairs: usize = 0;
        var receipts: usize = 0;
        var locals: usize = 0;
        var changes: usize = 0;
        var value_count: usize = 0;
        var joins: usize = 0;
        var bodies: usize = 0;
        defer if (!moved) allocator.free(plans);
        for (decls, starts, 0..) |*decl, start, i| {
            const end = if (i + 1 < starts.len) starts[i + 1] else input.len;
            if (start >= end or end > input.len) return error.WrongTextDeclaration;
            if (effects.rule(input[start].kind) != .function and input[start].kind != .extern_decl)
                return origin.outside(.{ .declaration = start });
            const kind = @import("sax_trap_report.zig").parseDeclKind(input[start].kind) orelse
                return error.WrongTextDeclaration;
            // A repeated extern header (the same .sai imported twice) shares
            // one name: refuse it as a declaration, as before item 2a.
            if (input[start].kind == .extern_decl and (decl.id != i or decl.kind != kind or
                metadata.sig_index_by_name.get(decl.name) != i)) return origin.outside(.{ .declaration = start });
            if (decl.id != i or decl.kind != kind or metadata.sig_index_by_name.get(decl.name) != i)
                return error.WrongTextDeclaration;
            // A body that names a constant never reaches a plan: no plan
            // was built for constant operands, so none may accept one.
            if (constants.len != 0) for (input[start..end], start..) |*item, at| {
                if (InertConstants.names(item.*, constants, metadata.symbols.names.items)) return origin.outside(.{ .constant_use = at });
            };
            const goal = switch (try effects.ExitPlan.choose(metadata, decl, input[start..end], default_immutable)) {
                .selected => |plan| plan,
                // An extern header outside the bodiless plan is a refused
                // declaration, anchored on the header itself.
                .missing => |requirement| if (input[start].kind == .extern_decl)
                    return origin.outside(.{ .declaration = start })
                else return origin.outside(.{ .exit_plan = .{
                    .site = .{ .ordinal = i, .start = start },
                    .end = end,
                    .requirement = requirement,
                } }),
            };
            if (i == 0) plans = try allocator.alloc(effects.ExitPlan, decls.len);
            plans[i] = goal;
            if (goal.loop) |shape| {
                loop_count += 1;
                pairs += shape.temporary_pairs;
            }
            if (goal.bodiless) {
                if (goal.receiptCount() != 0 or goal.direct != null) return error.WrongTextDeclaration;
                continue;
            }
            bodies += 1;
            receipts += goal.receiptCount();
            if (goal.receiptCount() == 0) locals += 1;
            if (goal.direct) |direct| {
                changes += direct.count;
                if (direct.values) |values| value_count += values.count;
            }
            if (goal.joinedExit()) joins += 1;
        }
        // Declarations alone are not a module whose bodies were proved.
        if (bodies == 0) return origin.outside(.{ .declaration = 0 });
        if (receipts != 0) if (effects.ExitPlan.linkCallsOrGap(plans)) |i| {
            return origin.outside(.{ .call_link = .{ .ordinal = i, .start = starts[i] } });
        };
        if (loop_count != 0 and starts.len > 1) if (try labelGap(allocator, input)) |gap| return origin.outside(gap);
        // One writer per local declaration. Call endpoints already bind
        // their own signature during resolution, including scalar leaves.
        const local_declarations = try allocator.alloc(effects.ExitPlan.LocalDeclaration, locals);
        errdefer allocator.free(local_declarations);
        @memset(local_declarations, .{});
        var next_local: usize = 0;
        for (plans) |*plan| {
            if (plan.receiptCount() != 0 or plan.bodiless) continue;
            plan.local_declaration = &local_declarations[next_local];
            next_local += 1;
        }
        const dispositions = try allocator.alloc(effects.ExitPlan.DirectDisposition, changes);
        errdefer allocator.free(dispositions);
        @memset(dispositions, .{});
        const value_edits = try allocator.alloc(effects.ExitPlan.ValueDelta, value_count);
        errdefer allocator.free(value_edits);
        @memset(value_edits, .{});
        var remaining_values = value_edits;
        const traces = try allocator.alloc(effects.ExitPlan.SharedTrace, joins);
        errdefer allocator.free(traces);
        @memset(traces, .{});
        const loops = try allocator.alloc(effects.ExitPlan.LoopTrace, loop_count);
        errdefer allocator.free(loops);
        @memset(loops, .{});
        const temporary = try allocator.alloc(effects.ExitPlan.LoopTrace.Temporary, pairs);
        errdefer allocator.free(temporary);
        @memset(temporary, .{});
        var remaining_pairs = temporary;
        var rest = dispositions;
        var next_trace: usize = 0;
        var next_loop: usize = 0;
        for (plans) |*plan| if (plan.direct) |*direct| {
            direct.slots = rest[0..direct.count];
            rest = rest[direct.count..];
            if (direct.values) |*values| {
                values.slots = remaining_values[0..values.count];
                remaining_values = remaining_values[values.count..];
            }
            if (plan.joinedExit()) {
                plan.shared_trace = &traces[next_trace];
                next_trace += 1;
            }
            if (plan.loop) |shape| {
                plan.loop_trace = &loops[next_loop];
                loops[next_loop].temporary = remaining_pairs[0..shape.temporary_pairs];
                remaining_pairs = remaining_pairs[shape.temporary_pairs..];
                next_loop += 1;
            }
        };
        // A leaf and every occurrence in each independent caller have
        // distinct slots, each written by that declaration's worker.
        const calls = try effects.ExitPlan.CallProof.Plan.prepare(allocator, plans, receipts);
        moved = true;
        return .{ .strict = .{
            .issuer = metadata,
            .input = input,
            .plans = plans,
            .calls = calls,
            .local_declarations = local_declarations,
            .dispositions = dispositions,
            .values = value_edits,
            .traces = traces,
            .loops = loops,
            .temporary = temporary,
        } };
    }

    // The typed backedge inventory is worker-wide. Report both
    // occurrences rather than guessing the label's declaration.
    fn labelGap(allocator: std.mem.Allocator, input: []const isa.Instruction) !?Gap {
        var labels: std.AutoHashMapUnmanaged(u32, usize) = .empty;
        defer labels.deinit(allocator);
        for (input, 0..) |item, at| {
            if (item.kind != .label) continue;
            const place = try labels.getOrPut(allocator, item.operands[1].label);
            if (place.found_existing) return .{ .label_owner = .{ .first = place.value_ptr.*, .again = at } };
            place.value_ptr.* = at;
        }
        return null;
    }

    // Only after finish has resolved the actual scalar dependency. Keep
    // the callee's ordinary return distinct from the caller's two cuts.
    // No compatibility observer, candidate or retained worker pointer is
    // consulted here. Locations are flattened instruction indices.
    pub fn reportScalarExits(self: *const Selection, admission: *const Admission, reporter: regs.VerifyStageReporter) void {
        if (self.* != .strict or admission.* != .strict) return;
        const batch = &self.strict;
        const permit = &admission.strict;
        const starts = batch.issuer.function_starts.items;
        const issuer: *const anyopaque = batch.issuer;
        if (!std.meta.eql(batch.input, permit.input) or batch.input.len != permit.annotated.len or
            starts.len != batch.plans.len or starts.len != permit.signatures.len) return;
        for (batch.plans, starts, permit.signatures, 0..) |*goal, first, *decl, i| {
            const proof = goal.scalar_proof orelse continue;
            const finished = if (proof.finished) |*row| row else continue;
            if (finished.* != .scalar or goal.scope.issuer != issuer or decl.id != i) continue;
            const end = &finished.scalar;
            const limit = if (i + 1 < starts.len) starts[i + 1] else batch.input.len;
            if (limit > batch.input.len or first >= limit or limit - first < 2 or
                !std.meta.eql(goal.scope.input, batch.input[first..limit]) or
                !std.meta.eql(end.input, goal.scope.input) or end.terminal != &batch.input[limit - 1] or
                end.terminal.kind != .return_ or permit.annotated[limit - 1].base.kind != .return_) continue;

            if (goal.adjacent) |edge| {
                if (proof.final != .question or proof.final.question.final != .scalar_leaf) continue;
                const window = end.window orelse continue;
                if (edge.at != window.at or window.at >= end.input.len - 1) continue;
                const cut = first + window.at + 1;
                if (cut >= limit - 1 or end.crossed != &batch.input[cut] or
                    effects.rule(permit.annotated[cut].base.kind) != .success_or_early_exit) continue;
                reporter.report("text_value_question_early", cut, batch.input.len);
                reporter.report("text_value_question_return", limit - 1, batch.input.len);
            } else if (proof.final == .scalar_leaf and end.window == null and end.input.len == 2 and
                decl.return_fallible and decl.params.len == 1 and decl.params[0].cap == .by_value and
                decl.params[0].nominal == null and sig.isScalarPrimType(decl.params[0].ty) and
                (decl.return_cap orelse .by_value) == .by_value and decl.return_nominal == null and
                sig.isScalarPrimType(decl.return_ty))
            {
                reporter.report("text_value_leaf_return", limit - 1, batch.input.len);
            }
        }
    }

    /// Called while the original collector and the sealed body still
    /// coexist. Bind the *transferred* signature slice, not the temporary
    /// pre-transfer ArrayList address, nor a pointer to the collector.
    pub fn finish(self: Selection, sealed: ?Span, result: *const regs.VerifyOk) !Admission {
        switch (self) {
            .compatibility => |chosen| {
                // Only bind a diagnostic to the actual text walk. Its
                // status (even complete) cannot upgrade this route.
                const origin = chosen.origin;
                const span = sealed orelse return error.MissingTextSchedule;
                if (!span.matches(origin.issuer, origin.input) or origin.issuer.exit_plans.len != 0 or
                    !std.meta.eql(origin.constants, result.const_decls) or
                    !chosen.reason.anchored(origin.input, result)) return error.WrongTextCompatibility;
                // The header's expanded line isn't an instruction
                // index. Use the original collector's exact offsets.
                switch (chosen.reason) {
                    .call_link => |site| if (!site.matches(origin.issuer, result)) return error.WrongTextCompatibility,
                    .exit_plan => |gap| {
                        if (!gap.site.matches(origin.issuer, result)) return error.WrongTextCompatibility;
                        const starts = origin.issuer.function_starts.items;
                        const next = gap.site.ordinal + 1;
                        if (gap.end != (if (next < starts.len) starts[next] else origin.input.len)) return error.WrongTextCompatibility;
                    },
                    .declaration, .constants, .constant_use, .label_owner => {},
                    .empty => return error.WrongTextCompatibility, // No walk exists for an empty module.
                }
                // Account for actual local sites after every worker has
                // finished. No observation can change this refusal.
                if (origin.issuer.check_read_bodies.len != 0)
                    CheckReadBody.join(origin.issuer, origin.input, result);
                return .{ .compatibility = Admission.Compatibility.bind(chosen.reason, origin.input, result) };
            },
            .strict => |plan| {
                try Span.requireLocal(sealed, plan.issuer, plan.input);
                // Even matching local snapshots do not prove the original
                // borrow crossed a verified call, or what the callee retained.
                if (sealed.?.read_exits != .none or sealed.?.read_unknown.any()) return error.UnconfirmedTextReadExits;
                // The collector may have moved its signature array. Only
                // compare the plan slice here, never its old declarations.
                if (!std.meta.eql(plan.plans, plan.issuer.exit_plans)) return error.WrongTextSchedule;
                const starts = plan.issuer.function_starts.items;
                if (result.annotated.len != plan.input.len or starts.len == 0 or plan.plans.len != starts.len or
                    result.function_sigs.len != starts.len or !InertConstants.unused(plan.input, result)) return error.WrongTextAdmission;
                var all_straight = true;
                var remaining_locals = plan.local_declarations;
                var remaining_reads: []const ReadTrail = plan.issuer.read_trails;
                for (result.function_sigs, starts, 0..) |*decl, start, i| {
                    if (decl.id != i or plan.issuer.sig_index_by_name.get(decl.name) != i)
                        return error.WrongTextDeclaration;
                    const end = if (i + 1 < starts.len) starts[i + 1] else plan.input.len;
                    if (start >= end or end > plan.input.len or (i == 0 and start != 0)) return error.WrongTextDeclaration;
                    // Never follow the old header pointer after toOwnedSlice.
                    // The live signature must match the worker's final one.
                    const goal = &plan.plans[i];
                    if (goal.bodiless) {
                        // Exactly the typed header, with no change and no
                        // local terminal, receipt or disposition.
                        if (end != start + 1 or goal.local_declaration != null or goal.direct != null or
                            goal.receiptCount() != 0 or decl.kind != .external or
                            plan.input[start].kind != .extern_decl or result.annotated[start].delta.changes.len != 0)
                            return error.WrongTextDeclaration;
                        try requireTypedSite(decl, &plan.input[start], &result.annotated[start], true);
                        continue;
                    }
                    if (goal.receiptCount() == 0) {
                        if (remaining_locals.len == 0 or goal.local_declaration != &remaining_locals[0])
                            return error.MissingTextDeclaration;
                        try remaining_locals[0].requireMerged(
                            .{ .issuer = plan.issuer, .input = plan.input[start..end], .decl = decl },
                            goal,
                            result.annotated[start..end],
                        );
                        remaining_locals = remaining_locals[1..];
                    } else if (goal.local_declaration != null) return error.WrongTextDeclaration;
                    const direct = plan.plans[i].direct;
                    var pending: []const effects.ExitPlan.DirectDisposition = if (direct) |d| d.slots else &.{};
                    const values = if (direct) |d| d.values else null;
                    if (values == null) all_straight = false;
                    var edits = effects.ExitPlan.ValueDelta.Cursor{
                        .declaration = decl.id,
                        .remaining = if (values) |v| v.slots else &.{},
                    };
                    var trial_cursor: usize = 0;
                    var joined = effects.ExitPlan.DirectDisposition.Joined.init(plan.issuer.sigs.allocator);
                    defer joined.deinit();
                    for (plan.input[start..end], result.annotated[start..end], 0..) |*item, *annotation, j| {
                        try requireTypedSite(decl, item, annotation, j == 0);
                        if (j == 0) continue;
                        if (values != null) {
                            try effects.ExitPlan.ValueDelta.consume(&edits, &pending, item, annotation, &joined);
                            continue;
                        }
                        if (!plan.plans[i].stableDispositionSite(item)) {
                            try plan.plans[i].consumeLoop(j, annotation, &trial_cursor, &joined);
                            continue;
                        }
                        if (plan.plans[i].separateExits()) {
                            try plan.plans[i].consumeSeparate(&pending, item, annotation);
                            continue;
                        }
                        if (plan.plans[i].shared_trace) |trace| {
                            if (plan.plans[i].alternativeJoin() != null) {
                                try trace.consumePaths(&pending, item, annotation);
                                continue;
                            }
                            try trace.requireDelta(item.kind, annotation.delta.changes);
                        }
                        if (direct != null) try effects.ExitPlan.DirectDisposition.consume(&pending, item, annotation, &joined);
                        if (plan.plans[i].adjacent) |call| {
                            if (j == call.at + 1) try plan.plans[i].mergeQuestion(item, pending, &joined);
                        }
                    }
                    if (pending.len != 0 or joined.count() != 0) return error.WrongTextDisposition;
                    if (!edits.complete()) return error.WrongTextValueDelta;
                    try plan.plans[i].requireSharedTrace();
                    try plan.plans[i].requireLoopTrace();
                    if (ReadTrail.applies(goal) or ReadTrail.sends(goal)) {
                        if (remaining_reads.len == 0) return error.MissingTextReadView;
                        const row = &remaining_reads[0];
                        if (row.declaration != i) return error.WrongTextReadView;
                        if (ReadTrail.applies(goal)) {
                            if (row.history != .leaf) return error.WrongTextReadView;
                            try row.requireMerged(plan.issuer, decl, plan.input[start..end], result.annotated[start..end]);
                        } else if (row.history != .caller) return error.WrongTextReadArgument;
                        remaining_reads = remaining_reads[1..];
                    }
                }
                if (remaining_locals.len != 0) return error.WrongTextDeclaration;
                if (remaining_reads.len != 0) return error.WrongTextReadView;
                // Only after the complete source and all typed bodies
                // match. Follow the pre-bound dependencies, not declaration
                // order or worker completion order.
                if (!plan.calls.resolve(plan.issuer, plan.input, result)) return error.MissingTextReceiver;
                try ReadTrail.requireLinks(plan.issuer, result);
                return .{ .strict = .{
                    .input = plan.input,
                    .annotated = result.annotated,
                    .signatures = result.function_sigs,
                    .handoff = Handoff.bind(plan.input, result, all_straight),
                } };
            },
        }
    }
};

/// Receipts follow source order. The cursor asserts *which* instruction
/// was visited; counts of successful arms or diagnostics cannot advance it.
pub const Walk = struct {
    span: Span,
    rest: []const isa.Instruction,
    state: enum { idle, body, edge, settled } = .idle,
    entry: ?[]const isa.Instruction = null,
    // Unlike the strict entry token, this cursor also applies to a
    // compatible declaration. It never contributes to terminal credit.
    read_start: ?[]const isa.Instruction = null,
    read_window: PendingReadExits = .none,

    pub fn start(issuer: *const anyopaque, input: []const isa.Instruction) Walk {
        return .{ .span = .{ .issuer = issuer, .input = input }, .rest = input };
    }

    // Called only after the typed call has succeeded. The prefix may
    // subsequently fail to link, or be superseded by another declaration.
    pub fn readCall(self: *Walk, vb: *const PendingReadExits.Context, index: usize, attempt: PendingReadExits.Attempt, edits: []const regs.RegStateChange) void {
        self.span.read_unknown.observe(vb, index, attempt);
        switch (attempt) {
            .none => {},
            .unbound => self.read_window = .incomplete,
            .bound => |input| self.read_window.afterCall(vb, index, input, edits),
        }
    }

    pub fn accept(self: *Walk, item: *const isa.Instruction, event: Event) void {
        if (self.rest.len == 0 or &self.rest[0] != item) {
            self.span.gap = true;
            return;
        }
        if (effects.site(item.kind) == .declaration) self.read_start = self.rest;
        if (event == .enter) self.entry = self.rest;
        self.rest = self.rest[1..];
        const reason = effects.rule(item.kind);
        // A header-only extern has nothing to walk: no body follows it
        // before the next declaration. It contributes no terminal credit
        // and leaves the walk idle; its strict plan is checked separately.
        if (event == .boundary and item.kind == .extern_decl and self.state == .idle and
            (self.rest.len == 0 or effects.site(self.rest[0].kind) == .declaration)) return;
        const ok = switch (event) {
            .enter => reason == .function and self.state == .idle,
            .label => reason == .join and (self.state == .edge or self.state == .settled),
            .step => self.state == .body and effects.site(item.kind) == .execute,
            .edge => (reason == .jump or reason == .branch) and self.state == .body,
            .settled => reason == .normal_exit and self.state == .body,
            .needs, .boundary => false,
        };
        if (!ok) {
            if (event == .boundary) self.span.outside.insert(reason) else self.span.pending.insert(reason);
        }
        self.state = switch (event) {
            .edge => .edge,
            .settled => .settled,
            .enter, .label, .step, .needs, .boundary => .body,
        };
    }

    pub fn endBody(self: *Walk, closed: bool, evidence: ?effects.ExitPlan.Scope) void {
        if (self.read_window != .none) {
            const observed = if (self.read_start) |body| blk: {
                if (body.len <= self.rest.len) break :blk null;
                break :blk self.read_window.body(self.span.issuer, body[0 .. body.len - self.rest.len]);
            } else null;
            self.span.read_exits.merge(if (observed) |pair| .{ .one = pair } else .incomplete);
        }
        self.read_window = .none;
        self.read_start = null;
        if (self.state == .idle) return;
        if (!closed) self.span.pending.insert(.join);
        if (self.state != .settled) self.span.pending.insert(.normal_exit);
        // Strict credit belongs to the entire verified declaration, not
        // to a last positive event or to a total of visited arms.
        const covered = if (self.entry) |body| blk: {
            const scope = evidence orelse break :blk false;
            break :blk scope.issuer == self.span.issuer and self.rest.len < body.len and
                std.meta.eql(scope.input, body[0 .. body.len - self.rest.len]);
        } else false;
        self.span.terminal(closed and self.state == .settled and covered);
        self.entry = null;
        self.state = .idle;
    }

    pub fn merge(self: *Walk, portion: []const isa.Instruction, proof: ?Span) void {
        if (self.state != .idle or portion.len == 0 or self.rest.len < portion.len or self.rest.ptr != portion.ptr) {
            self.span.gap = true;
            return;
        }
        self.rest = self.rest[portion.len..];
        if (proof) |child| {
            if (child.matches(self.span.issuer, portion)) {
                self.span.outside.setUnion(child.outside);
                self.span.pending.setUnion(child.pending);
                self.span.read_exits.merge(child.read_exits);
                self.span.read_unknown.merge(child.read_unknown);
                self.span.gap = self.span.gap or child.gap;
                // A portion that walked no body (only header-only externs)
                // has no terminal to credit or to refuse.
                if (child.locals != .absent) self.span.terminal(child.locals == .discharged);
                return;
            }
        }
        self.span.gap = true;
    }

    pub fn finish(self: Walk) Span {
        var result = self.span;
        if (self.rest.len != 0 or self.state != .idle or result.input.len == 0) result.gap = true;
        result.sealed = true;
        return result;
    }
};

test "text dispatch: only committed routes classify as local work" {
    const testing = std.testing;
    try testing.expectEqual(Route.local, route(.fence, .no_resource));
    try testing.expectEqual(Route.needs, route(.alloc, .no_resource));
    try testing.expectEqual(Route.needs, route(.br, .{ .needs = .read }));
    try testing.expectEqual(Route.successors, route(.br, .{ .needs = .branch }));
    try testing.expectEqual(Route.boundary, route(.call, .{ .boundary = .call }));
    try testing.expectEqual(Route.needs, route(.return_, .{ .needs = .normal_exit }));
}

test "text dispatch: missing or foreign evidence never completes a schedule" {
    const expect = std.testing.expectEqual;
    var stamps = [_]u8{ 1, 1 };
    const pair = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.fence, 2, 2, null, ""),
        isa.makeInstruction(.return_, 3, 3, null, ""),
    };
    const stream = pair ++ pair;
    const first = stream[0..3];
    const last = stream[3..];
    var initial = Walk.start(&stamps[0], first);
    try expect(Status.pending, initial.span.status(&stamps[0], first));
    initial.accept(&first[0], .enter);
    initial.accept(&first[1], .step);
    initial.accept(&first[2], .settled);
    try expect(Status.pending, initial.finish().status(&stamps[0], first));
    var open = initial;
    open.endBody(false, null);
    try expect(Status.pending, open.finish().status(&stamps[0], first));
    initial.endBody(true, null);
    const checked = initial.finish();
    try expect(Status.complete, checked.status(&stamps[0], first));
    try expect(Status.pending, checked.status(&stamps[1], first));
    try expect(Status.pending, checked.status(&stamps[0], last));
    try Span.require(checked, &stamps[0], first);
    try std.testing.expectError(error.MissingLocalDischarge, Span.requireLocal(checked, &stamps[0], first));
    try std.testing.expectError(error.MissingTextSchedule, Span.require(null, &stamps[0], first));
    try std.testing.expectError(error.WrongTextSchedule, Span.require(checked, &stamps[1], first));
    try std.testing.expectError(error.WrongTextSchedule, Span.require(checked, &stamps[0], last));
    try std.testing.expectError(error.IncompleteTextSchedule, Span.require(open.finish(), &stamps[0], first));

    var second = Walk.start(&stamps[0], last);
    second.accept(&last[0], .enter);
    for ([_]Event{ .step, .needs, .boundary }, [_]Status{ .complete, .pending, .boundary }) |event, status| {
        var path = second;
        path.accept(&last[1], event);
        path.accept(&last[2], .settled);
        path.endBody(true, null);
        var joined = Walk.start(&stamps[0], &stream);
        joined.merge(first, checked);
        joined.merge(last, path.finish());
        try expect(status, joined.finish().status(&stamps[0], &stream));
    }
    var nominal: sig.FunctionSig = undefined;
    // A genuine, equally sized sibling slice or another issuer cannot
    // discharge the body that was just walked.
    for ([_]effects.ExitPlan.Scope{
        .{ .issuer = &stamps[1], .input = first, .decl = &nominal },
        .{ .issuer = &stamps[0], .input = last, .decl = &nominal },
    }) |foreign| {
        var witness = Walk.start(&stamps[0], first);
        witness.accept(&first[0], .enter);
        witness.accept(&first[1], .step);
        witness.accept(&first[2], .settled);
        witness.endBody(true, foreign);
        try Span.require(witness.finish(), &stamps[0], first);
        try std.testing.expectError(error.MissingLocalDischarge, Span.requireLocal(witness.finish(), &stamps[0], first));
    }
    // The same complete walk with one merely settled exit cannot
    // obtain strict local admission, regardless of the worker order.
    for ([_]bool{ false, true }) |left| {
        for ([_]bool{ false, true }) |right| {
            var merged = Walk.start(&stamps[0], &stream);
            for ([_][]const isa.Instruction{ first, last }, [_]bool{ left, right }) |part, discharged| {
                var leaf = Walk.start(&stamps[0], part);
                leaf.accept(&part[0], .enter);
                leaf.accept(&part[1], .step);
                leaf.accept(&part[2], .settled);
                leaf.endBody(true, if (discharged) .{ .input = part, .issuer = &stamps[0], .decl = &nominal } else null);
                merged.merge(part, leaf.finish());
            }
            try Span.require(merged.finish(), &stamps[0], &stream);
            const proof = Span.requireLocal(merged.finish(), &stamps[0], &stream);
            if (left and right) try proof else try std.testing.expectError(error.MissingLocalDischarge, proof);
        }
    }
    var swapped = Walk.start(&stamps[0], &stream);
    swapped.merge(last, checked);
    swapped.merge(first, checked);
    try expect(Status.pending, swapped.finish().status(&stamps[0], &stream));
    var missing = Walk.start(&stamps[0], &stream);
    missing.merge(first, checked);
    missing.merge(last, null);
    try expect(Status.pending, missing.finish().status(&stamps[0], &stream));
}

test "text dispatch: the actual scalar exit receipt is required across all chunks" {
    const Seen = struct {
        only: ?Status = null,
        fn report(context: *anyopaque, stage: []const u8, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (!std.mem.startsWith(u8, stage, "text_schedule_")) return;
            std.debug.assert(self.only == null);
            self.only = if (std.mem.eql(u8, stage, "text_schedule_complete")) .complete else if (std.mem.eql(u8, stage, "text_schedule_pending")) .pending else .boundary;
        }
    };
    const a = std.testing.allocator;
    const basic =
        \\@export route_by_basic(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    ticket = &parcel
        \\    !ticket
        \\    !parcel
        \\    return weight
        \\
    ;
    const posted =
        \\@export route_by_copy(weight: u64) -> u64:
        \\    copy = weight
        \\    parcel = alloc 8
        \\    store parcel+0, copy as u64
        \\    quote = load parcel+0 as u64
        \\    total = quote
        \\    !parcel
        \\    return total
        \\
    ;
    // Bare, named and exported integer literals share the same rule.
    // A checked sibling must not turn an unprojected operation into proof.
    const literal = "@main() -> i32:\n    return 0\n";
    const value = "@export route_by_flat() -> u64:\n    return 7\n";
    const fee = "@export route_by_fee() -> i64:\n    total = add 7, 3\n    return total\n";
    const other = "@export preview(weight: u64) -> u64:\n    total = add weight, weight\n    return total\n";
    for ([_][]const u8{
        basic ++ posted, basic ++ literal, value ++ basic, fee ++ value, other ++ literal, literal ++ other,
    }, [_]Status{ .complete, .complete, .complete, .complete, .pending, .pending }) |source, expected| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var seen: Seen = .{};
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{
                .jobs = jobs,
                .stage_reporter = .{ .context = &seen, .report_fn = Seen.report },
            }, true);
            var ok = switch (result) {
                .ok => |out| out,
                .trap => return error.TestUnexpectedResult,
            };
            defer ok.deinit(a);
            try std.testing.expectEqual(expected, seen.only orelse return error.TestUnexpectedResult);
        }
    }
}

// A direct result has a named producer even when there are no copies.
// Returning an unrelated literal with a parameter stays out of domain;
// a module never earns admission from just its other bodies.
const plainSibling = "@export quote(value: i64) -> i64:\n    return value\n\n";
const constantRead = "@const HELLO = utf8:\"hello\"\n@export charge() -> u8:\n    b = load HELLO+0 as u8\n    return b\n\n";
const detachedSibling = "@export flat_fee(value: i64) -> i64:\n    return 7\n\n";
const sumSibling = "@export charge() -> i64:\n    total = add 7, 3\n    return total\n\n";

test "text dispatch: direct integer terminals consume exactly their own checked definition" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    for ([_][]const u8{ "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64" }) |width| {
        const source = try std.fmt.allocPrint(a, "@export quote(value: {s}) -> {s}:\n    return value\n\n" ++
            "@export receipt(fee: {s}) -> {s}:\n    billed = fee\n    return billed\n", .{ width, width, width, width });
        defer a.free(source);
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |result| result,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            try std.testing.expectEqual(@as(usize, 5), out.checked.annotated.len);
            for ([_]usize{ 1, 4 }, [_]u32{ 0, 1 }) |position, slot| {
                const terminal = out.checked.annotated[position];
                try std.testing.expect(terminal.base.kind == .return_ and terminal.delta.changes.len == 1);
                const delta = terminal.delta.changes[0];
                try std.testing.expect(delta.reg == slot and delta.before == regs.maskOf(.active) and delta.after == regs.maskOf(.consumed));
            }
        }
    }
}

test "text dispatch: same-type integer projections preserve the selected slot and copy source" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    for ([_][]const u8{ "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64" }) |width| {
        const source = try std.fmt.allocPrint(a,
            \\@export base_price(base: {0s}, tax: {0s}) -> {0s}:
            \\    return base
            \\@export final_fee(cost: {0s}, fee: {0s}) -> {0s}:
            \\    return fee
            \\@export pick_quantity(packed: {0s}, shipped: {0s}, due: {0s}) -> {0s}:
            \\    amount = shipped
            \\    return amount
            \\
        , .{width});
        defer a.free(source);
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |result| result,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            const rows = out.checked.annotated;
            try std.testing.expectEqual(@as(usize, 7), rows.len);
            const copy = rows[5].base;
            try std.testing.expect(copy.kind == .assign and copy.operands[0].reg == 3 and copy.operands[1].reg == 1);
            for ([_]usize{ 1, 3, 6 }, [_]u32{ 0, 1, 3 }) |position, slot| {
                const row = rows[position];
                try std.testing.expect(row.base.kind == .return_ and row.delta.changes.len == 1);
                const change = row.delta.changes[0];
                try std.testing.expect(change.reg == slot and change.before == regs.maskOf(.active) and change.after == regs.maskOf(.consumed));
            }
        }
    }
}

test "text dispatch: check consumes the same plan without issuing a native unit" {
    const Seen = struct {
        strict: usize = 0,
        compatible: usize = 0,
        complete: usize = 0,
        finished: usize = 0,
        fn report(context: *anyopaque, stage: []const u8, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (std.mem.eql(u8, stage, "text_route_strict")) self.strict += 1;
            if (std.mem.eql(u8, stage, "text_route_compatibility")) self.compatible += 1;
            if (std.mem.eql(u8, stage, "text_schedule_complete")) self.complete += 1;
            if (std.mem.eql(u8, stage, "after_finalize")) self.finished += 1;
        }
    };
    const a = std.testing.allocator;
    const api = @import("free_annotated_slice.zig");
    const entry = "@main() -> i32:\n    return 0\n";
    for ([_][]const u8{ sumSibling ++ entry, plainSibling ++ entry, detachedSibling ++ entry }, [_]bool{ true, true, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var seen = Seen{};
            const result = try api.verifyForCheck(a, flat.instructions, flat.const_decls, .{
                .jobs = jobs,
                .stage_reporter = .{ .context = &seen, .report_fn = Seen.report },
            });
            if (@TypeOf(result) != regs.VerifyResult) @compileError("check must not return a native product");
            var checked = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer checked.deinit(a);
            try std.testing.expectEqual(Seen{
                .strict = @intFromBool(strict),
                .compatible = @intFromBool(!strict),
                .complete = 1,
                .finished = 1,
            }, seen);
            var native = switch (try api.verifyForEmission(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |out| out,
                .trap => return error.TestUnexpectedResult,
            };
            defer native.checked.deinit(a);
            try std.testing.expect((native.admission == .strict) == strict);
            try native.admission.require(flat.instructions, &native.checked);
            var request = StrictRequest{};
            if (strict) {
                try native.admission.requireFor(flat.instructions, &native.checked, &request);
                try std.testing.expect(request.missing == null);
                try std.testing.expectError(error.WrongTextAdmission, native.admission.requireFor(flat.instructions, &checked, &request));
                try native.admission.requireStrict(flat.instructions, &native.checked);
                try std.testing.expectError(error.WrongTextAdmission, native.admission.require(flat.instructions, &checked));
            } else {
                try std.testing.expectError(error.WrongTextCompatibility, native.admission.requireFor(flat.instructions, &checked, &request));
                try std.testing.expect(request.missing == null);
                try std.testing.expectError(error.MissingStrictTextPermit, native.admission.requireFor(flat.instructions, &native.checked, &request));
                try std.testing.expectEqualStrings("result_binding", request.missing.?.reason);
                try std.testing.expectEqual(@as(?usize, 1), request.missing.?.instruction);
                try std.testing.expectError(error.MissingStrictTextPermit, native.admission.requireStrict(flat.instructions, &native.checked));
                try std.testing.expectError(error.WrongTextCompatibility, native.admission.require(flat.instructions, &checked));
            }
            try std.testing.expectEqual(native.checked.annotated.len, checked.annotated.len);
            try std.testing.expectEqual(native.checked.function_sigs.len, checked.function_sigs.len);
        }
    }
}

test "text dispatch: strict requests require a separate permit for each module" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const flattener = @import("../flattener.zig");
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const modules = [_]flattener.FlattenResult{
        try flattener.flatten(a, plainSibling),
        try flattener.flatten(a, detachedSibling),
    };
    const Unit = struct { admission: Admission, checked: regs.VerifyOk };
    var units: [modules.len]Unit = undefined;
    for (&units, modules) |*unit, module| {
        unit.* = switch (try verify(a, module.instructions, module.const_decls, .{})) {
            .ok => |out| .{ .admission = out.admission, .checked = out.checked },
            .trap => return error.TestUnexpectedResult,
        };
        try unit.admission.requireFor(module.instructions, &unit.checked, null);
    }
    // Same-sized ordinary units. A shared request carries diagnostics, not
    // permission to use a previous module's result or its default verdict.
    const good = units[0];
    const other = units[1];
    try std.testing.expectEqual(modules[0].instructions.len, modules[1].instructions.len);
    for ([_]bool{ false, true }) |after_good| {
        var request = StrictRequest{};
        if (after_good) try good.admission.requireFor(modules[0].instructions, &good.checked, &request);
        try std.testing.expectError(error.WrongTextAdmission, good.admission.requireFor(modules[1].instructions, &other.checked, &request));
        try std.testing.expectError(error.WrongTextCompatibility, other.admission.requireFor(modules[0].instructions, &good.checked, &request));
        try std.testing.expect(request.missing == null);
        try std.testing.expectError(error.MissingStrictTextPermit, other.admission.requireFor(modules[1].instructions, &other.checked, &request));
        try std.testing.expectEqualStrings("result_binding", request.missing.?.reason);
        try std.testing.expectEqual(@as(?usize, 1), request.missing.?.instruction);
    }
}

test "text dispatch: compatibility keeps the actual gap and only the original result" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const Seen = struct {
        name: []const u8 = "",
        index: usize = 0,
        count: usize = 0,
        obligation: []const u8 = "",
        at: usize = 0,
        obligations: usize = 0,
        fn report(context: *anyopaque, stage: []const u8, index: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (std.mem.startsWith(u8, stage, "text_plan_")) {
                self.obligation = stage;
                self.at = index;
                self.obligations += 1;
                return;
            }
            if (!std.mem.startsWith(u8, stage, "text_compat_")) return;
            self.name = stage;
            self.index = index;
            self.count += 1;
        }
    };
    const Case = struct { source: []const u8, reason: Gap, event: []const u8, at: usize };
    const second = Gap.Site{ .ordinal = 1, .start = 3 };
    const variable = "@export preview(weight: u64) -> u64:\n    total = add weight, weight\n    return total\n\n";
    for ([_]Case{
        .{ .source = "", .reason = .empty, .event = "text_compat_empty", .at = 0 },
        .{ .source = constantRead, .reason = .{ .constant_use = 1 }, .event = "text_compat_constant_use", .at = 1 },
        // Both siblings are legal. Their order determines the first
        // unmet obligation; neither can result in a strict permit.
        .{ .source = sumSibling ++ detachedSibling ++ variable, .reason = .{ .exit_plan = .{
            .site = second,
            .end = 5,
            .requirement = .{ .kind = .result_binding, .at = 1 },
        } }, .event = "text_compat_exit_plan", .at = 3 },
        .{ .source = sumSibling ++ variable ++ detachedSibling, .reason = .{ .exit_plan = .{
            .site = second,
            .end = 6,
            .requirement = .{ .kind = .calculation_contract, .at = 0 },
        } }, .event = "text_compat_exit_plan", .at = 3 },
        .{ .source = sumSibling ++ DirectExamples.receive, .reason = .{ .call_link = second }, .event = "text_compat_call_link", .at = 3 },
    }) |case| {
        var flat = try @import("../flattener.zig").flatten(a, case.source);
        defer flat.deinit(a);
        var other = try @import("../flattener.zig").flatten(a, case.source);
        defer other.deinit(a);
        var seen = Seen{};
        var out = switch (try verify(a, flat.instructions, flat.const_decls, .{
            .jobs = 2,
            .stage_reporter = .{ .context = &seen, .report_fn = Seen.report },
        })) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer out.checked.deinit(a);
        try std.testing.expect(out.admission == .compatibility and std.meta.eql(case.reason, out.admission.compatibility.reason));
        try std.testing.expect(seen.count == 1 and seen.index == case.at and std.mem.eql(u8, seen.name, case.event));
        if (case.reason == .exit_plan) {
            const terminal = case.reason.exit_plan.requirement.kind == .result_binding;
            try std.testing.expect(seen.obligations == 1 and seen.at == (if (terminal) @as(usize, 4) else 3));
            try std.testing.expectEqualStrings(if (terminal) "text_plan_result_binding" else "text_plan_calculation_contract", seen.obligation);
        } else try std.testing.expectEqual(@as(usize, 0), seen.obligations);
        try out.admission.require(flat.instructions, &out.checked);
        try std.testing.expectError(error.MissingStrictTextPermit, out.admission.requireStrict(flat.instructions, &out.checked));
        if (flat.instructions.len == 0) continue;
        try std.testing.expectError(error.WrongTextCompatibility, out.admission.require(other.instructions, &out.checked));
        var other_result = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = 1 })) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer other_result.checked.deinit(a);
        var mixed = out.checked;
        mixed.function_sigs = other_result.checked.function_sigs;
        try std.testing.expectError(error.WrongTextCompatibility, out.admission.require(flat.instructions, &mixed));
        mixed = out.checked;
        mixed.annotated = other_result.checked.annotated;
        try std.testing.expectError(error.WrongTextCompatibility, out.admission.require(flat.instructions, &mixed));
        if (case.reason == .constant_use) {
            mixed = out.checked;
            mixed.const_decls = other.const_decls;
            try std.testing.expectError(error.WrongTextCompatibility, out.admission.require(flat.instructions, &mixed));
        }
    }
}

test "text dispatch: compatibility classifies abstract labels and requires the selected collector" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const flat = try @import("../flattener.zig").flatten(a, detachedSibling);
    const input = flat.instructions;
    const lines = try regs.classifyInstructions(a, input, &.{});
    const metadata = try @import("collect_metadata.zig").collectMetadata(a, input, lines, flat.const_decls, null);
    const selected = try Selection.choose(&metadata, input, flat.const_decls, false);
    try std.testing.expect(selected == .compatibility and selected.compatibility.reason == .exit_plan);
    const ok = switch (try @import("free_annotated_slice.zig").verifyForEmission(a, input, flat.const_decls, .{})) {
        .ok => |out| out,
        .trap => return error.TestUnexpectedResult,
    };
    try std.testing.expectError(error.MissingTextSchedule, selected.finish(null, &ok.checked));
    const another = Span{ .issuer = &ok, .input = input, .sealed = true };
    try std.testing.expectError(error.WrongTextCompatibility, selected.finish(another, &ok.checked));

    // Tags only: no second body or foreign call is assembled or run.
    const outside = [_]isa.Instruction{isa.makeInstruction(.extern_decl, 1, 1, null, "")};
    const decl = try Selection.choose(&metadata, &outside, &.{}, false);
    try std.testing.expect(decl == .compatibility and decl.compatibility.reason.declaration == 0);
    var label = isa.makeInstruction(.label, 1, 1, null, "");
    label.operands[1] = .{ .label = 37 };
    const locations = [_]isa.Instruction{ input[0], label, input[0], label };
    try std.testing.expect(try Selection.labelGap(a, locations[0..2]) == null);
    const gap = (try Selection.labelGap(a, &locations)).?;
    try std.testing.expect(gap.label_owner.first == 1 and gap.label_owner.again == 3);
}

test "text dispatch: compatibility confines offsets and predecessor evidence to one plan" {
    const Require = effects.ExitPlan.Requirement;
    // Only positions and tags, never submitted to a parser or a backend.
    const tags = [_]isa.Instruction{
        isa.makeInstruction(.func_decl, 1, 1, null, ""),
        isa.makeInstruction(.label, 2, 1, null, ""),
        isa.makeInstruction(.jmp, 3, 1, null, ""),
    };
    var need = Require{ .kind = .predecessor, .predecessor = 1, .at = 2 };
    try std.testing.expect(need.belongs(&tags));
    try std.testing.expect(!need.belongs(tags[0..2]));
    need.predecessor = 0;
    try std.testing.expect(!need.belongs(&tags));
    need.predecessor = 2;
    try std.testing.expect(!need.belongs(&tags));
    need.predecessor = null;
    try std.testing.expect(!need.belongs(&tags));
    need.kind = .loop_invariant;
    try std.testing.expect(need.belongs(&tags));
    need.predecessor = 1;
    try std.testing.expect(!need.belongs(&tags));
}

test "text dispatch: merged headers and labels remain separate from zero-edit execution" {
    // Abstract annotation roles only. Equal step totals and an equal
    // number of edits do not license exchanging their source positions.
    try requireMergedSite(.declaration, true, 0, 0);
    try requireMergedSite(.label, false, 0, 0);
    try requireMergedSite(.execute, false, 0, 1);
    try requireMergedSite(.execute, false, 2, 1);
    for ([_]effects.Site{ .declaration, .label }) |site| {
        const header = site == .declaration;
        try std.testing.expectError(error.WrongTextDeclaration, requireMergedSite(site, !header, 0, 0));
        try std.testing.expectError(error.WrongTextStructure, requireMergedSite(site, header, 1, 0));
        try std.testing.expectError(error.WrongTextStructure, requireMergedSite(site, header, 0, 1));
    }
    try std.testing.expectError(error.WrongTextDeclaration, requireMergedSite(.execute, true, 0, 1));
    try std.testing.expectError(error.WrongTextStructure, requireMergedSite(.execute, false, 0, 0));
}

test "text dispatch: a straight handoff checks ordered values in addition to live slice identity" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    var flat = try @import("../flattener.zig").flatten(a, plainSibling ++ sumSibling);
    defer flat.deinit(a);
    var unit = switch (try verify(a, flat.instructions, flat.const_decls, .{})) {
        .ok => |out| out,
        .trap => return error.TestUnexpectedResult,
    };
    defer unit.checked.deinit(a);
    const input = flat.instructions;
    const actual = &unit.checked;
    const admission = unit.admission;
    try std.testing.expect(admission == .strict and admission.strict.handoff == .straight);
    try admission.requireStrict(input, actual);

    // Compare independent read-only projections, never change a verified
    // input or feed such views to the compiler. Same register transitions
    // grouped at different sites are not the same stream.
    const Delta = []const regs.RegStateChange;
    const edits = [_]regs.RegStateChange{
        .{ .reg = 0, .before = 0, .after = regs.maskOf(.active) },
        .{ .reg = 1, .before = 0, .after = regs.maskOf(.active) },
    };
    var one = Handoff.Hash.init(.{});
    var two = Handoff.Hash.init(.{});
    Handoff.feed(&one, [_]Delta{ &edits, &.{} });
    Handoff.feed(&two, [_]Delta{ edits[0..1], edits[1..] });
    try std.testing.expect(!std.mem.eql(u8, &one.finalResult(), &two.finalResult()));

    // Supply a different valid declaration order's value stamp to the
    // abstract pairing check. The three live slices still match exactly.
    var reversed = try @import("../flattener.zig").flatten(a, sumSibling ++ plainSibling);
    defer reversed.deinit(a);
    var other = switch (try verify(a, reversed.instructions, reversed.const_decls, .{})) {
        .ok => |out| out,
        .trap => return error.TestUnexpectedResult,
    };
    defer other.checked.deinit(a);
    try other.admission.requireStrict(reversed.instructions, &other.checked);
    try std.testing.expect(other.admission.strict.handoff == .straight);
    var different = admission;
    different.strict.handoff = other.admission.strict.handoff;
    var request = StrictRequest{};
    try std.testing.expectError(error.WrongTextHandoff, different.requireFor(input, actual, &request));
    try std.testing.expect(request.missing == null);
    try std.testing.expectError(error.WrongTextHandoff, different.require(input, actual));
    try admission.requireFor(input, actual, &request);
}

test "text dispatch: a native strict permit belongs to three live slices of one verification" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const source = "@export tariff() -> u16:\n    return 7\n\n@main() -> i32:\n    return 0\n";
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    var other = try @import("../flattener.zig").flatten(a, source);
    defer other.deinit(a);

    // Equal source and no reporter. Different invocations own different
    // results. Swap only borrowed views in the abstract pairing checks.
    var first = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = 1 })) {
        .ok => |out| out,
        .trap => return error.TestUnexpectedResult,
    };
    defer first.checked.deinit(a);
    var second = switch (try verify(a, other.instructions, other.const_decls, .{ .jobs = 2 })) {
        .ok => |out| out,
        .trap => return error.TestUnexpectedResult,
    };
    defer second.checked.deinit(a);
    try std.testing.expect(first.admission == .strict and second.admission == .strict);
    const proof = first.admission.strict;
    try proof.require(flat.instructions, &first.checked);
    try second.admission.strict.require(other.instructions, &second.checked);
    try std.testing.expectError(error.WrongTextAdmission, proof.require(other.instructions, &first.checked));
    var view = first.checked;
    view.annotated = second.checked.annotated;
    try std.testing.expectError(error.WrongTextAdmission, proof.require(flat.instructions, &view));
    view = first.checked;
    view.function_sigs = second.checked.function_sigs;
    try std.testing.expectError(error.WrongTextAdmission, proof.require(flat.instructions, &view));

    // A second, otherwise fully scheduled body keeps the entire module
    // on compatibility if that body is outside the initial strict domain.
    const sibling = plainSibling;
    for ([_][]const u8{
        sibling ++ source,         source ++ "\n" ++ sibling,         sumSibling ++ source, source ++ "\n" ++ sumSibling,
        detachedSibling ++ source, source ++ "\n" ++ detachedSibling,
    }, [_]bool{ true, true, true, true, false, false }) |text, strict| {
        var mixed = try @import("../flattener.zig").flatten(a, text);
        defer mixed.deinit(a);
        var result = switch (try verify(a, mixed.instructions, mixed.const_decls, .{ .jobs = 2 })) {
            .ok => |out| out,
            .trap => return error.TestUnexpectedResult,
        };
        defer result.checked.deinit(a);
        try std.testing.expectEqual(strict, result.admission == .strict);
        if (strict) try result.admission.strict.require(mixed.instructions, &result.checked);
    }
}

test "text dispatch: direct heap leaves use one real discharge per function" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const basic =
        \\@export route_by_basic(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    ticket = &parcel
        \\    !ticket
        \\    !parcel
        \\    return weight
        \\
    ;
    const rate = "@export rate() -> i32:\n    parcel = alloc 8\n    !parcel\n    return 3\n";
    const shared =
        \\@export receipt_count() -> i32:
        \\    parcel = alloc 8
        \\    receipt = &parcel
        \\    copy = &parcel
        \\    !receipt
        \\    !copy
        \\    !parcel
        \\    return 2
        \\
    ;
    const exclusive =
        \\@export postage() -> i32:
        \\    parcel = alloc 8
        \\    ticket = &mut parcel
        \\    !ticket
        \\    !parcel
        \\    return 7
        \\
    ;
    const literal = "@main() -> i32:\n    return 0\n";
    const fee = plainSibling;
    for ([_][]const u8{
        basic ++ rate ++ literal, rate ++ basic,           basic ++ sumSibling, sumSibling ++ rate, basic ++ fee, fee ++ rate, shared ++ exclusive,
        basic ++ detachedSibling, detachedSibling ++ rate,
    }, [_]bool{ true, true, true, true, true, true, true, false, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        // Local owners can be immutable. Ending a view is still a
        // separate typed action, not a release of its owner.
        for ([_]bool{ false, true }) |immutable| for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs, .default_immutable = immutable })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        };
    }
}

test "text dispatch: strict assignment selects movable direct owners before checking the body" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const parcel =
        \\@export pack() -> u32:
        \\    carton = alloc 8
        \\    parcel = carton
        \\    !parcel
        \\    return 3
        \\
    ;
    const scale =
        \\@export weigh(weight: u64) -> u64:
        \\    grams = weight
        \\    small = alloc 8
        \\    large = alloc 8
        \\    envelope = small
        \\    package = large
        \\    !package
        \\    !envelope
        \\    return grams
        \\
    ;
    // Classify the same input for both binding policies. The immutable
    // mode is an admission decision only, never a synthetic move.
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    const source = try @import("../flattener.zig").flatten(scratch, parcel);
    const lines = try regs.classifyInstructions(scratch, source.instructions, &.{});
    var metadata = try @import("collect_metadata.zig").collectMetadata(scratch, source.instructions, lines, source.const_decls, null);
    for ([_]bool{ false, true }) |immutable| {
        const selected = try Selection.choose(&metadata, source.instructions, source.const_decls, immutable);
        defer selected.deinit(scratch);
        try std.testing.expect((selected == .strict) == !immutable);
        // A movable direct assignment sits between acquire and release;
        // each has a receipt. Immutable copy keeps its existing route.
        if (selected == .strict) try std.testing.expectEqual(@as(usize, 3), selected.strict.plans[0].direct.?.count);
    }

    for ([_][]const u8{ parcel, scale, parcel ++ scale, scale ++ parcel, plainSibling ++ parcel, detachedSibling ++ parcel }, 0..) |input, i| {
        var flat = try @import("../flattener.zig").flatten(a, input);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(i != 5, out.admission == .strict);
            try out.admission.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: direct integer locals and a released heap share a strict leaf" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const shipment =
        \\@export route_by_copy(weight: u64) -> u64:
        \\    copy = weight
        \\    parcel = alloc 8
        \\    store parcel+0, copy as u64
        \\    quote = load parcel+0 as u64
        \\    total = quote
        \\    !parcel
        \\    return total
        \\
    ;
    const quantity = "@export quantity(value: i32) -> i32:\n    count = value\n    return count\n";
    const fee = plainSibling;
    for ([_][]const u8{
        shipment ++ quantity,        quantity ++ shipment,        shipment ++ sumSibling, sumSibling ++ shipment, shipment ++ fee, fee ++ shipment,
        shipment ++ detachedSibling, detachedSibling ++ shipment,
    }, [_]bool{ true, true, true, true, true, true, false, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: independently released forward exits in either source order" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const head =
        \\@export service_fee(priority: u8) -> u16:
        \\    parcel = alloc 8
        \\    br priority -> L_EXPRESS, L_BASIC
        \\
    ;
    const basic =
        \\L_BASIC:
        \\    !parcel
        \\    return 3
        \\
    ;
    const express =
        \\L_EXPRESS:
        \\    !parcel
        \\    return 7
        \\
    ;
    const literal = "@main() -> i32:\n    return 0\n\n";
    const sibling = plainSibling;
    // A value can outlive its verification here, but not grant admission.
    // Both mixed modules use the same declarations and different arm order.
    var first: ?Handoff = null;
    const Case = enum { signed, original, reordered, compatible };
    for ([_][]const u8{
        head ++ basic ++ express,                    literal ++ head ++ express ++ basic,
        head ++ express ++ basic ++ "\n" ++ literal, sibling ++ head ++ basic ++ express,
        sibling ++ head ++ express ++ basic,         sumSibling ++ head ++ basic ++ express,
        detachedSibling ++ head ++ basic ++ express,
    }, [_]Case{ .signed, .signed, .signed, .original, .reordered, .signed, .compatible }) |source, case| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            const input = flat.instructions;
            const checked = &out.checked;
            if (case == .compatible) {
                try out.admission.require(input, checked);
                try std.testing.expectError(error.MissingStrictTextPermit, out.admission.requireStrict(input, checked));
                continue;
            }
            try out.admission.requireStrict(input, checked);
            const stamp = out.admission.strict.handoff;
            try std.testing.expect(stamp == .other_plans);
            if (case == .original) {
                if (first) |prior| try std.testing.expect(std.meta.eql(prior, stamp)); // j1 and j2
                first = stamp;
            } else if (case == .reordered) {
                // Abstract pairing only. Neither verified module is edited
                // or emitted. Slice identity still matches this invocation.
                var other = out.admission;
                other.strict.handoff = first orelse return error.TestUnexpectedResult;
                var request = StrictRequest{};
                try std.testing.expectError(error.WrongTextHandoff, other.requireFor(input, checked, &request));
                try std.testing.expect(request.missing == null);
                try std.testing.expectError(error.WrongTextHandoff, other.require(input, checked));
                try out.admission.requireFor(input, checked, &request);
            }
        }
    }
}

test "text dispatch: one verified shared exit in both lexical orders" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const head =
        \\@export delivery_fee(priority: u8) -> u16:
        \\    parcel = alloc 8
        \\    br priority -> L_EXPRESS, L_BASIC
        \\
    ;
    const basic =
        \\L_BASIC:
        \\    jmp L_READY
        \\
    ;
    const express =
        \\L_EXPRESS:
        \\    fence seq_cst
        \\    jmp L_READY
        \\
    ;
    const common =
        \\L_READY:
        \\    !parcel
        \\    return 5
        \\
    ;
    const normal = head ++ basic ++ express ++ common;
    const reverse = head ++ express ++ basic ++ common;
    const literal = "@main() -> i32:\n    return 0\n\n";
    const sibling = plainSibling;
    for ([_][]const u8{
        normal, reverse, literal ++ normal, reverse ++ "\n" ++ literal, sibling ++ normal, sumSibling ++ normal, detachedSibling ++ normal,
    }, [_]bool{ true, true, true, true, true, true, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: opposite orders preserve both separately acquired alternatives" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const head =
        \\@export packing_fee(priority: u8) -> u16:
        \\    br priority -> L_EXPRESS, L_BASIC
        \\
    ;
    const basic =
        \\L_BASIC:
        \\    parcel = alloc 8
        \\    jmp L_READY
        \\
    ;
    const express =
        \\L_EXPRESS:
        \\    fence seq_cst
        \\    parcel = alloc 8
        \\    jmp L_READY
        \\
    ;
    const common =
        \\L_READY:
        \\    !parcel
        \\    return 5
        \\
    ;
    const normal = head ++ basic ++ express ++ common;
    const reverse = head ++ express ++ basic ++ common;
    const literal = "@main() -> i32:\n    return 0\n\n";
    const sibling = plainSibling;
    for ([_][]const u8{
        normal, reverse, literal ++ normal, reverse ++ "\n" ++ literal, sibling ++ normal, sumSibling ++ normal, detachedSibling ++ normal,
    }, [_]bool{ true, true, true, true, true, true, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: strict loop permit requires one confirmed invariant in both branch orders" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const prefix =
        \\@export route_by_rounds(again: u8, next_flag: u8, weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    jmp L_ROUND
        \\L_ROUND:
        \\    ticket = &parcel
        \\    !ticket
        \\    page = alloc 8
        \\    !page
        \\    again = next_flag
        \\
    ;
    const tail =
        \\L_DONE:
        \\    !parcel
        \\    return weight
    ;
    for ([_][]const u8{
        prefix ++ "    next_flag = 0\n    br again -> L_ROUND, L_DONE\n" ++ tail,
        prefix ++ "    next_flag = 1\n    br again -> L_DONE, L_ROUND\n" ++ tail,
    }) |source| {
        const literal = "@main() -> i32:\n    return 0\n\n";
        const sibling = plainSibling;
        for ([_][]const u8{ "", literal, sibling, sumSibling, detachedSibling }, [_]bool{ true, true, true, true, false }) |extra, strict| {
            const combined = try std.mem.concat(a, u8, &.{ extra, source });
            defer a.free(combined);
            var flat = try @import("../flattener.zig").flatten(a, combined);
            defer flat.deinit(a);
            for ([_]usize{ 1, 2 }) |jobs| {
                var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                    .ok => |ok| ok,
                    .trap => return error.TestUnexpectedResult,
                };
                defer out.checked.deinit(a);
                try std.testing.expectEqual(strict, out.admission == .strict);
                if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
            }
        }
    }
}

test "text dispatch: strict scalar question requires a checked leaf and both real successors" {
    const alloc = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const leaf =
        \\@subtotal(cents: u64) -> u64!:
        \\    return cents
    ;
    const caller =
        \\@export route_by_due(cents: u64) -> u64!:
        \\    parcel = alloc 8
        \\    !parcel
        \\    price = call @subtotal(cents)
        \\    amount = ?price
        \\    stamp = alloc 8
        \\    !stamp
        \\    return amount
    ;
    const extra = plainSibling;
    const interleaved = caller ++ "\n\n" ++ DirectExamples.receive ++ "\n\n" ++
        DirectExamples.sender ++ "\n\n" ++ leaf ++ "\n\n" ++ DirectExamples.leaf ++ "\n\n" ++ DirectExamples.send;
    for ([_][]const u8{
        leaf ++ "\n\n" ++ caller,                    caller ++ "\n\n" ++ leaf, leaf, extra ++ leaf ++ "\n\n" ++ caller, sumSibling ++ leaf ++ "\n\n" ++ caller, interleaved,
        detachedSibling ++ leaf ++ "\n\n" ++ caller,
    }, [_]bool{ true, true, false, true, true, true, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(alloc, source);
        defer flat.deinit(alloc);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(alloc, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(alloc);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

const DirectExamples = struct {
    const receive =
        \\@credit(^voucher: ptr) -> u32:
        \\    !voucher
        \\    return 3
    ;
    const send =
        \\@export deposit() -> u32:
        \\    parcel = alloc 8
        \\    balance = call @credit(^parcel)
        \\    return balance
    ;
    const leaf =
        \\@inspect_fee(&tag: ptr) -> u64:
        \\    fee = load tag+0 as u64
        \\    return fee
    ;
    const sender =
        \\@export price_fee(value: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, value as u64
        \\    quoted = call @inspect_fee(&parcel)
        \\    !parcel
        \\    return quoted
    ;
};

test "text dispatch: forwarding a single owned parameter depends on both actual calls and the releasing leaf" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const leaf = DirectExamples.receive ++ "\n\n";
    const relay =
        \\@book(^invoice: ptr) -> u32:
        \\    amount = call @credit(^invoice)
        \\    return amount
        \\
        \\
    ;
    const entry =
        \\@export post() -> u32:
        \\    receipt = alloc 8
        \\    balance = call @book(^receipt)
        \\    return balance
        \\
        \\
    ;
    for ([_][]const u8{
        leaf ++ relay ++ entry, relay ++ leaf ++ entry, entry ++ relay ++ leaf,
        entry ++ leaf ++ relay, leaf ++ entry ++ relay, relay ++ entry ++ leaf,
    }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expect(out.admission == .strict);
            try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: successive calls claim separate receipts against one checked leaf" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const d = DirectExamples;
    const receipts =
        \\@export deposit_pair() -> u32:
        \\    parcel = alloc 8
        \\    balance = call @credit(^parcel)
        \\    payment_slip = alloc 8
        \\    charged = call @credit(^payment_slip)
        \\    return charged
    ;
    const quotes =
        \\@export price_pair(value: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, value as u64
        \\    quoted = call @inspect_fee(&parcel)
        \\    !parcel
        \\    invoice = alloc 8
        \\    store invoice+0, value as u64
        \\    charge = call @inspect_fee(&invoice)
        \\    !invoice
        \\    return charge
    ;
    for ([_][]const u8{
        d.receive ++ "\n\n" ++ receipts,                     receipts ++ "\n\n" ++ d.receive,
        d.leaf ++ "\n\n" ++ quotes,                          quotes ++ "\n\n" ++ d.leaf,
        receipts ++ "\n\n" ++ d.receive ++ "\n\n" ++ d.send, d.sender ++ "\n\n" ++ d.leaf ++ "\n\n" ++ quotes,
    }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expect(out.admission == .strict);
            try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: single-call summaries remain independent in either declaration order" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const d = DirectExamples;
    for ([_][]const u8{
        d.leaf ++ "\n\n" ++ d.send ++ "\n\n" ++ d.receive ++ "\n\n" ++ d.sender,
        d.sender ++ "\n\n" ++ d.receive ++ "\n\n" ++ d.send ++ "\n\n" ++ d.leaf,
    }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expect(out.admission == .strict);
            try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: one actual handoff to one releasing receiver forms a strict pair" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const receive = DirectExamples.receive;
    const send = DirectExamples.send;
    const extra =
        \\@export payment() -> u32:
        \\    payment_slip = alloc 8
        \\    charged = call @credit(^payment_slip)
        \\    return charged
    ;
    for ([_][]const u8{
        receive ++ "\n\n" ++ send,                    send ++ "\n\n" ++ receive,
        receive,                                      receive ++ "\n\n" ++ send ++ "\n\n" ++ extra,
        extra ++ "\n\n" ++ receive ++ "\n\n" ++ send, send ++ "\n\n" ++ extra ++ "\n\n" ++ receive,
    }, [_]bool{ true, true, false, true, true, true }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: a single read borrows one initialized field and returns a number" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const leaf = DirectExamples.leaf;
    const sender = DirectExamples.sender;
    const another =
        \\@export price_tax(tax: u64) -> u64:
        \\    invoice = alloc 8
        \\    store invoice+0, tax as u64
        \\    charge = call @inspect_fee(&invoice)
        \\    !invoice
        \\    return charge
    ;
    for ([_][]const u8{
        leaf ++ "\n\n" ++ sender,                      sender ++ "\n\n" ++ leaf,
        leaf,                                          leaf ++ "\n\n" ++ sender ++ "\n\n" ++ another,
        another ++ "\n\n" ++ leaf ++ "\n\n" ++ sender, sender ++ "\n\n" ++ another ++ "\n\n" ++ leaf,
    }, [_]bool{ true, true, false, true, true, true }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expectEqual(strict, out.admission == .strict);
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "first emission: strict emission needs a current permit for this compilation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const flattener = @import("../flattener.zig");
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    // good: strict permit; again: same source, separate verification;
    // compat: legal module that strict cannot prove (flat_fee -> 7).
    const sources = [_][]const u8{ plainSibling, plainSibling, detachedSibling };
    const Unit = struct { flat: flattener.FlattenResult, admission: Admission, checked: regs.VerifyOk };
    var units: [sources.len]Unit = undefined;
    for (&units, sources) |*unit, source| {
        const flat = try flattener.flatten(a, source);
        unit.* = switch (try verify(a, flat.instructions, flat.const_decls, .{})) {
            .ok => |out| .{ .flat = flat, .admission = out.admission, .checked = out.checked },
            .trap => return error.TestUnexpectedResult,
        };
    }
    const good = &units[0];
    const again = &units[1];
    const compat = &units[2];
    try std.testing.expect(good.admission == .strict and compat.admission == .compatibility);

    // Proven module: the seal opens on its own result, strict or not.
    var request = StrictRequest{};
    const seal = try EmitCredential.mint(good.admission, good.flat.instructions, &good.checked, &request);
    try std.testing.expect(seal == .strict);
    try seal.open(&good.checked, true);
    try seal.open(&good.checked, false);

    // Missing: an unproven module cannot mint a strict credential, and an
    // explicit default token is refused once strict text was requested.
    var missing = StrictRequest{};
    try std.testing.expectError(error.MissingStrictTextPermit, EmitCredential.mint(compat.admission, compat.flat.instructions, &compat.checked, &missing));
    try std.testing.expectEqualStrings("result_binding", missing.missing.?.reason);
    try std.testing.expectError(error.MissingStrictTextPermit, EmitCredential.defaultMode(&compat.checked).open(&compat.checked, true));
    try std.testing.expectError(error.MissingStrictTextPermit, EmitCredential.defaultMode(&good.checked).open(&good.checked, true));

    // Stale: a seal from another verification, even of the same bytes, or
    // from another module, never opens a different result.
    try std.testing.expectError(error.WrongTextAdmission, seal.open(&again.checked, true));
    try std.testing.expectError(error.WrongTextAdmission, seal.open(&compat.checked, true));
    var other = StrictRequest{};
    const other_seal = try EmitCredential.mint(again.admission, again.flat.instructions, &again.checked, &other);
    try std.testing.expectError(error.WrongTextAdmission, other_seal.open(&good.checked, true));
    // A permit cannot be minted against a foreign result either.
    try std.testing.expectError(error.WrongTextAdmission, EmitCredential.mint(good.admission, again.flat.instructions, &again.checked, &other));

    // Forged: right identity with a made-up digest, or a real digest on
    // another result's identity.
    var forged = seal;
    forged.strict.digest = @splat(0);
    try std.testing.expectError(error.WrongTextAdmission, forged.open(&good.checked, true));
    var moved = seal;
    moved.strict.identity = EmitCredential.Identity.of(&compat.checked);
    try std.testing.expectError(error.WrongTextAdmission, moved.open(&compat.checked, true));
    var swapped = other_seal;
    swapped.strict.identity = seal.strict.identity;
    try std.testing.expectError(error.WrongTextAdmission, swapped.open(&again.checked, true));
}

test "first emission: default mode is unchanged and bound to its own result" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const flattener = @import("../flattener.zig");
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    var checked: [2]regs.VerifyOk = undefined;
    for (&checked, [_][]const u8{ plainSibling, detachedSibling }) |*slot, source| {
        const flat = try flattener.flatten(a, source);
        const out = switch (try verify(a, flat.instructions, flat.const_decls, .{})) {
            .ok => |o| o,
            .trap => return error.TestUnexpectedResult,
        };
        // Default mode: strict and compatibility admissions alike mint
        // the explicit default token and open without a permit.
        const token = try EmitCredential.mint(out.admission, flat.instructions, &out.checked, null);
        try std.testing.expect(token == .default_mode);
        slot.* = out.checked;
        try token.open(&slot.*, false);
        try EmitCredential.defaultMode(&slot.*).open(&slot.*, false);
    }
    try std.testing.expectError(error.WrongEmitCredential, EmitCredential.defaultMode(&checked[0]).open(&checked[1], false));
}

test "first emission: every native emission entry takes the credential, never anytype" {
    const emit = @import("../emit_llvm_llvmc/emit_llvmc_internal.zig");
    const VerifyOk = regs.VerifyOk;
    inline for (.{ emit.emitLlvmcInternal, emit.emitLlvmc, emit.emitLlvmcToObject, emit.emitLlvmcToFile, emit.emitLlvmcToArtifacts }) |entry| {
        const info = @typeInfo(@TypeOf(entry)).@"fn";
        try std.testing.expect(!info.is_generic and info.param_types.len > 2);
        try std.testing.expect(info.param_types[1] != null and info.param_types[1].? == EmitCredential);
        try std.testing.expect(info.param_types[2] != null and info.param_types[2].? == VerifyOk);
    }
}

test "strict constants: unused inert constants are admitted, every named use stays a gap" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const flattener = @import("../flattener.zig");
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const Out = struct { flat: flattener.FlattenResult, admission: Admission, checked: regs.VerifyOk };
    const run = struct {
        fn f(al: std.mem.Allocator, source: []const u8) !Out {
            const flat = try flattener.flatten(al, source);
            return switch (try verify(al, flat.instructions, flat.const_decls, .{})) {
                .ok => |out| .{ .flat = flat, .admission = out.admission, .checked = out.checked },
                .trap => error.TestUnexpectedResult,
            };
        }
    }.f;
    const hello = "@const HELLO = utf8:\"hello\"\n";
    const table = "@const T = vtable { call = @charge }\n";

    // Inert and unnamed: utf8, a vtable over a declared function, and the
    // sibling body itself already proven without constants.
    for ([_][]const u8{ hello ++ sumSibling, table ++ sumSibling, hello ++ table ++ sumSibling }) |source| {
        const out = try run(a, source);
        try std.testing.expect(out.checked.const_decls.len != 0);
        try std.testing.expect(out.admission == .strict);
        var request = StrictRequest{};
        try out.admission.requireFor(out.flat.instructions, &out.checked, &request);
        const seal = try EmitCredential.mint(out.admission, out.flat.instructions, &out.checked, &request);
        try seal.open(&out.checked, true);

        // The permit binds this constant table by value: different bytes
        // under the same names are not the admitted module.
        const changed = try run(a, "@const HELLO = utf8:\"world\"\n@const T = vtable { call = @charge }\n" ++ sumSibling);
        var mixed = out.checked;
        mixed.const_decls = changed.checked.const_decls;
        try std.testing.expect(std.meta.isError(out.admission.requireStrict(out.flat.instructions, &mixed)));
        try std.testing.expectError(error.WrongTextAdmission, seal.open(&mixed, true));
    }

    // Any named use (read, borrow argument, address) is a site gap, in
    // strict and in the explanation; default verification is unchanged.
    const uses = [_]struct { source: []const u8, at: usize }{
        .{ .source = constantRead, .at = 1 },
        .{ .source = plainSibling ++ constantRead, .at = 3 },
        .{ .source = hello ++ "@peek(&tag: ptr) -> u8:\n    b = load tag+0 as u8\n    return b\n\n@export charge() -> u8:\n    v = call @peek(&HELLO)\n    return v\n\n", .at = 4 },
    };
    for (uses) |case| {
        const out = try run(a, case.source);
        try std.testing.expect(out.admission == .compatibility);
        try std.testing.expect(out.admission.compatibility.reason == .constant_use);
        try std.testing.expectEqual(case.at, out.admission.compatibility.reason.constant_use);
        try out.admission.require(out.flat.instructions, &out.checked);
        var request = StrictRequest{};
        try std.testing.expectError(error.MissingStrictTextPermit, out.admission.requireFor(out.flat.instructions, &out.checked, &request));
        try std.testing.expectEqualStrings("constant_use", request.missing.?.reason);
        try std.testing.expectEqual(@as(?usize, case.at), request.missing.?.instruction);
        try std.testing.expectError(error.MissingStrictTextPermit, EmitCredential.mint(out.admission, out.flat.instructions, &out.checked, &request));
    }

    // Writing, releasing or moving constant data stays a default trap.
    for ([_][]const u8{
        hello ++ "@export charge() -> i64:\n    !HELLO\n    return 0\n\n",
        hello ++ "@export charge() -> i64:\n    store HELLO+0, 7 as u8\n    return 0\n\n",
    }) |source| try std.testing.expectError(error.TestUnexpectedResult, run(a, source));

    // The reference test is conservative: a token anywhere in the line.
    try std.testing.expect(InertConstants.token("call @f(&HELLO, 5)", "HELLO"));
    try std.testing.expect(!InertConstants.token("call @f(&HELLO_2, 5)", "HELLO"));
    try std.testing.expect(!InertConstants.token("xHELLO", "HELLO"));
}

test "text dispatch: a leading entry label without predecessor keeps the strict plan" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    for ([_][]const u8{
        "@export quote(value: i64) -> i64:\nL_ENTRY:\n    return value\n\n",
        "@export charge() -> i64:\nL_ENTRY:\n    total = add 7, 3\n    return total\n\n",
        plainSibling ++ "@export charge() -> i64:\nL_ENTRY:\n    total = add 7, 3\n    return total\n\n",
        "@export quote(value: i64) -> i64:\nL_ENTRY:\n    return value\n\n" ++ sumSibling,
        // The first marker mints the label id; the second function's
        // parameter must still resolve to its own id (a drop after
        // interning shifted it: UnknownRegister).
        "@export quote(value: i64) -> i64:\nL_ENTRY:\n    return value\n\n@export echo(item: i64) -> i64:\nL_ENTRY:\n    return item\n\n",
        "@export quote(value: i64) -> i64:\n#loc \"up.rs\":3:1\nL_ENTRY:\n    return value\n\n",
        // A label some edge targets is a join, not an entry marker.
        "@export spin(value: i64) -> i64:\nL_ENTRY:\n    br value -> L_ENTRY, L_DONE\nL_DONE:\n    return value\n\n",
        // Only one leading label is an entry marker.
        "@export quote(value: i64) -> i64:\nL_ENTRY:\nL_AGAIN:\n    return value\n\n",
    }, [_]bool{ true, true, true, true, true, true, false, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => {
                    std.debug.print("entry label case trapped jobs={} source=\n{s}\n", .{ jobs, source });
                    return error.TestUnexpectedResult;
                },
            };
            defer out.checked.deinit(a);
            std.testing.expectEqual(strict, out.admission == .strict) catch |e| {
                std.debug.print("entry label case strict={} jobs={} source=\n{s}\n", .{ strict, jobs, source });
                if (out.admission == .compatibility) std.debug.print("reason={any}\n", .{out.admission.compatibility.reason});
                return e;
            };
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: strict bodiless extern declaration makes no claim and is never a proved callee" {
    const a = std.testing.allocator;
    const verify = @import("free_annotated_slice.zig").verifyForEmission;
    const ext = "@extern ext_fee(cents: u64) -> u64\n\n";
    const ext_ptr = "@extern ext_print(&msg: ptr, len: u64) -> void\n\n";
    const calls_ext =
        \\@export relay_fee(cents: u64) -> u64:
        \\    fee = call @ext_fee(cents)
        \\    return fee
        \\
        \\
    ;
    const lends_ext =
        \\@export show(value: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, value as u64
        \\    call @ext_print(&parcel, 8)
        \\    !parcel
        \\    return value
        \\
        \\
    ;
    for ([_][]const u8{
        ext ++ plainSibling,
        plainSibling ++ ext,
        ext ++ ext_ptr ++ sumSibling,
        ext ++ plainSibling ++ calls_ext,
        calls_ext ++ ext,
        ext_ptr ++ lends_ext,
        ext,
        // A fallible extern header is header-only too (item 2b).
        "@extern ext_try(cents: u64) -> u64!\n\n" ++ plainSibling,
        plainSibling ++ "@extern ext_try(cents: u64) -> u64!\n\n" ++ ext_ptr,
        "@extern sa_std_println(&msg: ptr, len: u64) -> i32!\n\n" ++ sumSibling,
        // ... but a call to it, unwrapped by `?`, is still no proved callee.
        "@extern ext_try(cents: u64) -> u64!\n\n@export relay(cents: u64) -> u64!:\n    fee = call @ext_try(cents)\n    q = ?fee\n    return q\n\n",
        "@extern ext_try(cents: u64) -> u64!\n\n",
        "@extern ext_try(cents: u64) -> u64!\n\n@extern ext_try(cents: u64) -> u64!\n\n" ++ plainSibling,
        ext ++ ext ++ plainSibling,
        plainSibling ++ ext ++ ext,
    }, [_]bool{ true, true, true, false, false, false, false, true, true, true, false, false, false, false, false }) |source, strict| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var out = switch (try verify(a, flat.instructions, flat.const_decls, .{ .jobs = jobs })) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            std.testing.expectEqual(strict, out.admission == .strict) catch |e| {
                std.debug.print("bodiless case strict={} jobs={} source=\n{s}\n", .{ strict, jobs, source });
                if (out.admission == .compatibility) std.debug.print("reason={any}\n", .{out.admission.compatibility.reason});
                return e;
            };
            if (strict) try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}
