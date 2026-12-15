//! Explicit forward regions and single-block loops in ordinary text. The sparse
//! register snapshot remains responsible for type compatibility; its
//! choice of a first predecessor is never a proof of object identity.
const std = @import("std");
const isa = @import("../common/instruction.zig");
const schedule = @import("text_schedule.zig");
const effects = @import("text_effects.zig");
const ledger = @import("ownership_ledger.zig");
const regs = @import("reg_state_change.zig");
const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
const is_test = @import("builtin").is_test;
var direct_arms: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};
var joined_places: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};

pub fn destinations(item: *const isa.Instruction) [2]?u32 {
    return switch (effects.rule(item.kind)) {
        .jump => .{ item.operands[1].label, null },
        .branch => .{ item.operands[1].label, item.operands[3].label },
        .function, .foreign_declaration, .other_declaration, .join => .{ null, null },
        .acquire, .frame, .read, .write, .take, .read_write, .no_resource => .{ null, null },
        .lend, .handoff, .into_container, .end_or_release, .copy_or_move => .{ null, null },
        .operation, .projection, .call, .indirect_call, .success_or_early_exit => .{ null, null },
        .normal_exit, .abnormal_exit, .unsupported_boundary => .{ null, null },
    };
}

const straight = effects.straight;
const Linear = effects.Linear;

const Diamond = struct { join: u32, common_release: bool };

/// Both straight arms start directly at the initial scalar split and
/// explicitly jump to the same forward label. Only the narrower exit
/// containing one release can also discharge alternative identities.
fn diamond(body: []const isa.Instruction) ?Diamond {
    if (body.len < 2 or body[0].kind != .br or body[1].kind != .label) return null;
    const first = body[1].operands[1].label;
    const a = body[0].operands[1].label;
    const b = body[0].operands[3].label;
    if (a == b or (first != a and first != b)) return null;
    const next = straight(body[2..]);
    if (next.len < 2 or next[0].kind != .jmp or next[1].kind != .label) return null;
    if (next[1].operands[1].label != (if (first == a) b else a)) return null;
    const join = next[0].operands[1].label;
    if (join == a or join == b) return null;
    const suffix = straight(next[2..]);
    if (suffix.len < 3 or suffix[0].kind != .jmp or suffix[0].operands[1].label != join or
        suffix[1].kind != .label or suffix[1].operands[1].label != join) return null;
    const end = straight(suffix[2..]);
    if (end.len != 1 or end[0].kind != .return_) return null;
    return .{ .join = join, .common_release = suffix.len == 4 and suffix[2].kind == .release };
}

pub const Blocks = struct {
    direct_join: ?u32 = null,
    first_arm: ?ledger.DirectArm = null,
    release_join: ?u32 = null,
    alternatives: ?ledger.Alternatives = null,
    ready: bool = false,
    linear: ?Linear = null,
    closed_head: ?u32 = null,
    targets: std.AutoHashMapUnmanaged(u32, ledger.Incoming) = .empty,
    exits: ?effects.ExitCoverage = null,
    integers: effects.IntegerFacts = .{},
    next_number: ?effects.Calculated = null,
    next_field: ?effects.IntegerField = null,
    next_question: ?effects.ScalarPair = null,

    pub fn forRelease(self: *Blocks) ?*ledger.Alternatives {
        if (!self.ready) return null;
        return &self.alternatives.?;
    }

    pub fn deinit(self: *Blocks, allocator: std.mem.Allocator) void {
        self.integers.deinit(allocator);
        if (self.alternatives) |*paths| paths.deinit();
        var it = self.targets.valueIterator();
        while (it.next()) |pending| pending.deinit();
        self.targets.deinit(allocator);
        self.* = .{};
    }

    /// Count *all* lexical operands before the walk, including any that
    /// cannot later supply a validated edge. Never seed from an unknown
    /// incoming capability or carry an edge into another declaration.
    pub fn begin(self: *Blocks, vb: *Context, body: []const isa.Instruction) !void {
        self.deinit(vb.allocator);
        if (!vb.isOrdinaryTextBody() or !vb.check_exit_leaks) return;
        const decl = &vb.current_sig.?;
        if (decl.is_variadic or decl.ignored) return;
        if (decl.return_fallible and ((decl.return_cap orelse .by_value) != .by_value or decl.return_nominal != null or
            !@import("../common/signature.zig").isScalarPrimType(decl.return_ty))) return;
        const plans = vb.metadata.exit_plans;
        const receiving = decl.id < plans.len and plans[decl.id].receivesParameter();
        if (!receiving) {
            for (decl.params) |p| if (effects.parameter(p) != .scalar) return;
        }
        var count: usize = 0;
        for (body) |*item| {
            if (effects.site(item.kind) == .declaration) break;
            count += 1;
            // Only a straight-line fallible declaration is in scope.
            if (decl.return_fallible) switch (effects.rule(item.kind)) {
                .join, .branch, .jump => return,
                else => {},
            };
            for (destinations(item)) |slot| {
                const target = slot orelse continue;
                const entry = try self.targets.getOrPut(vb.allocator, target);
                if (!entry.found_existing) entry.value_ptr.* = .{};
                entry.value_ptr.expected += 1;
            }
        }
        if (plans.len != 0) {
            if (decl.id >= plans.len) return error.WrongTextDeclaration;
            const plan = &plans[decl.id];
            if (!std.meta.eql(plan.scope.input, vb.instructions[vb.current_function_start..][0 .. count + 1]))
                return error.WrongTextDeclaration;
            self.exits = .{ .plan = plan };
        }
        if (self.targets.count() == 2 and vb.backedge_labels.count() != 0) {
            const candidate = if (self.exits) |*exits| exits.plan.loop else Linear.identify(body[0..count]);
            if (candidate) |loop| {
                if (vb.backedge_labels.contains(loop.head) and !vb.backedge_labels.contains(loop.done) and
                    self.targets.getPtr(loop.head).?.expected == 2 and self.targets.getPtr(loop.done).?.expected == 1)
                    self.linear = loop;
            }
        }
        if (self.exits) |*exits| {
            // The strict route already has a frozen plan. Do not rescan
            // its syntax using the compatibility projection below.
            self.direct_join = exits.plan.alternativeJoin();
            self.release_join = self.direct_join;
        } else if (self.targets.count() == 3 and !decl.return_fallible and decl.return_nominal == null and
            (decl.return_cap orelse .by_value) == .by_value and @import("../common/signature.zig").isScalarPrimType(decl.return_ty))
        {
            if (diamond(body[0..count])) |pair| {
                if (!vb.backedge_labels.contains(pair.join)) self.direct_join = pair.join;
                if (pair.common_release) self.release_join = pair.join;
            }
        }
        // Only a linked private sink or forwarder imports one owner. Other
        // admitted bodies still begin with no incoming duties.
        vb.local_owners.incomplete = false;
        if (self.exits) |*exits| {
            if (exits.plan.named_result != null) try self.integers.beginNamed(vb);
        }
        if (receiving and !self.exits.?.plan.readOnly()) try self.exits.?.openOwner(vb, &vb.instructions[vb.current_function_start]);
    }

    /// Inspect the second arm while it still has its own state. The
    /// sparse label belongs to the first predecessor and cannot prove
    /// whether the other arm initialized the same place.
    pub fn partialOwner(self: *const Blocks, vb: *const Context, target: u32) ?ledger.Ref {
        if (self.direct_join != target or vb.defined_labels.contains(target)) return null;
        const pending = self.targets.getPtr(target) orelse return null;
        if (pending.seen != 1 or !vb.labels.contains(target)) return null;
        return pending.partialOwner(self.first_arm, &vb.local_owners, directArm(vb));
    }

    /// A branch is discharged only after every target supplied its own
    /// continuation. Trial headers stay in targets until the next body;
    /// only confirmTrial can discharge their unique outstanding backedge.
    pub fn closed(self: *const Blocks) bool {
        if (self.ready or self.next_question != null) return false;
        if (self.targets.count() == 0) return true;
        const head = self.closed_head orelse return false;
        return self.targets.count() == 1 and self.targets.contains(head);
    }

    pub fn seal(self: *const Blocks) ?effects.ExitPlan.Scope {
        const exits = if (self.exits) |*value| value else return null;
        return exits.seal();
    }

    /// Run the selected schedule only after the typed and local commits.
    /// Keep the ordinary fallback projection conservative when a rule is
    /// pending; never turn that compatibility decision into a receipt.
    pub fn step(self: *Blocks, vb: *Context, raw: *const isa.Instruction, item: *const isa.Instruction, plan: effects.LocalPlan, previous_field: ?effects.IntegerField) !schedule.Event {
        self.ready = false;
        const route = schedule.route(item.kind, plan);
        if (route == .boundary) {
            invalidate(vb);
            return .boundary;
        }
        if (vb.local_owners.incomplete) return .needs;
        switch (route) {
            .local => {
                if (plan == .plain_call) {
                    if (self.exits == null or self.exits.?.plan.plain == null) return error.MissingTextSender;
                    try self.integers.remember(vb.allocator, plan.plain_call.result);
                }
                if (self.exits) |*exits| {
                    if (exits.plan.readOnly()) {
                        try exits.readStep(vb, raw, plan);
                    } else if (exits.plan.send != null and item.kind == .alloc) {
                        try exits.openOwner(vb, raw);
                    } else if (exits.plan.send != null or exits.plan.receive != null) {
                        try exits.closeOwner(vb, raw, plan);
                    } else if (item.kind == .release) exits.release(vb, raw, plan, if (self.alternatives) |*paths| paths else null);
                }
                return .step;
            },
            .integer => {
                const access = plan.scalar_access;
                // Publish a new scalar only after the typed delta and
                // the source's single-definition proof both matched.
                switch (access.op) {
                    .calculation => |calc| {
                        const receipt = effects.Calculated{ .dest = access.scalar, .expression = calc };
                        if (self.exits) |*exits| {
                            try exits.computed(vb, raw, receipt);
                            try self.integers.remember(vb.allocator, receipt.dest);
                        }
                        self.next_number = receipt;
                    },
                    .write => {},
                    .read, .copy => try self.integers.remember(vb.allocator, access.scalar),
                }
                self.next_field = access.nextField(item, &vb.local_owners, previous_field);
                return .step;
            },
            .forget_integers => {
                if (self.exits) |*exits| switch (plan) {
                    .scalar_call => |pair| try exits.question(vb, raw, pair, .call),
                    .scalar_unwrap => |pair| {
                        // The typed unwrap is committed. Its new value is
                        // independent of the fallible propagation source.
                        if (!schedule.independentScalar(vb, pair.source, .fallible) or
                            !schedule.independentScalar(vb, pair.payload, .value)) return error.WrongTextQuestionScalar;
                        try exits.question(vb, raw, pair, .success);
                    },
                    else => return error.MissingTextQuestion,
                };
                self.integers.deinit(vb.allocator);
                return .step;
            },
            .finish => {
                const settled = vb.terminated and vb.local_owners.exit() == .settled;
                // A settled event is telemetry only. The shared plan
                // requires each actual terminal proof before sealing.
                if (self.exits) |*exits| {
                    if (!settled or plan != .scalar_result) return error.MissingLocalDischarge;
                    try exits.finish(vb, raw, plan.scalar_result, &self.integers);
                }
                invalidate(vb);
                return if (settled) .settled else .needs;
            },
            .needs, .boundary => return pendingStep(vb),
            .successors => if (item.kind != .jmp) {
                if (item.kind != .br) return pendingStep(vb);
                const condition = item.operands[0];
                if (condition != .reg or condition.reg >= vb.flags.len) return pendingStep(vb);
                if (self.exits != null) {
                    // A scalar bit alone says nothing about associated
                    // address metadata or ownership. Require the actual
                    // branch value before submitting either successor.
                    if (!schedule.independentScalar(vb, condition.reg, .condition)) return error.WrongTextSuccessor;
                } else if (vb.flags[condition.reg] & regs.regFlagEphemeralScalar == 0) {
                    return pendingStep(vb);
                }
            },
        }
        // Validate the entire backedge before either arm can be forwarded,
        // even when the exit is the first successor.
        var backedge: ?u32 = null;
        var proof: ?ledger.ClosedTrial = null;
        if (vb.local_owners.trial != null) {
            const loop = self.linear orelse return pendingStep(vb);
            if (item.kind != .br or !vb.defined_labels.contains(loop.head)) return pendingStep(vb);
            const pending = self.targets.getPtr(loop.head) orelse return pendingStep(vb);
            const typed = vb.labels.getPtr(loop.head) orelse return pendingStep(vb);
            if (!agrees(vb, &vb.local_owners, typed)) return pendingStep(vb);
            proof = pending.confirmTrial(&vb.local_owners) orelse return pendingStep(vb);
            backedge = loop.head;
            self.closed_head = loop.head;
        }
        var result: schedule.Event = .edge;
        for (destinations(item), 0..) |slot, operand| {
            const target = slot orelse continue;
            if (backedge != target) {
                const pending = self.targets.getPtr(target);
                const typed = vb.labels.getPtr(target);
                if (pending == null or typed == null or vb.defined_labels.contains(target) or
                    (vb.backedge_labels.contains(target) and
                        (self.linear == null or self.linear.?.head != target or item.kind != .jmp)) or
                    !agrees(vb, &vb.local_owners, typed.?))
                {
                    // Still process a sibling with a valid projection.
                    result = .needs;
                    continue;
                }
                if (target == self.direct_join and item.kind == .jmp and pending.?.seen == 0)
                    self.first_arm = directArm(vb);
                var paired = false;
                if (target == self.release_join and item.kind == .jmp and self.alternatives == null) {
                    self.alternatives = try pending.?.takeAlternatives(&vb.local_owners);
                    paired = self.alternatives != null;
                }
                // takeAlternatives has already committed this edge, but it
                // still owes the same source-bound successor observation.
                if (!paired) try pending.?.observe(&vb.local_owners);
                if (self.exits != null and !paired and pending.?.common == null) return error.WrongTextSuccessor;
            }
            if (self.exits) |*exits| {
                // A backedge was checked above instead of being forwarded.
                // It still owes an event in the actual operand order.
                if (!vb.terminated) return error.WrongTextSuccessor;
                try exits.edge(vb, .{ .edge = .{
                    .from = raw,
                    .operand = operand,
                    .target = target,
                    .predecessor = vb.last_seen_label,
                } }, null, proof);
            }
        }
        return result;
    }

    fn pendingStep(vb: *Context) schedule.Event {
        invalidate(vb);
        return .needs;
    }

    fn invalidate(vb: *Context) void {
        vb.local_owners.incomplete = true;
    }

    /// Called only after the regular label check and register restoration.
    /// Missing, mismatched or incomplete facts leave restartProjection's
    /// explicit unknown state, never a fabricated release or handoff.
    pub fn enter(self: *Blocks, vb: *Context, raw: *const isa.Instruction, target: u32, terminated: bool) !void {
        const typed = vb.labels.getPtr(target) orelse return;
        if (self.linear != null and self.linear.?.head == target) {
            if (!terminated or !vb.backedge_labels.contains(target)) return;
            const header = self.targets.getPtr(target) orelse return;
            var trial = (try header.beginTrial()) orelse return;
            if (!agrees(vb, &trial, typed)) {
                trial.deinit();
                return;
            }
            vb.local_owners.deinit();
            vb.local_owners = trial;
            if (self.exits) |*exits| {
                try exits.edge(vb, .{ .restored = .{
                    .head = raw,
                    .label = target,
                    .predecessors = header.seen,
                } }, null, null);
            }
            return;
        }
        const removed = self.targets.fetchRemove(target) orelse return;
        var pending = removed.value;
        defer pending.deinit();
        var pair: ?*const ledger.Alternatives = null;
        if (target == self.release_join) {
            if (self.alternatives) |*paths| {
                if (!terminated or vb.backedge_labels.contains(target) or pending.seen != 2 or pending.expected != 2) return;
                for (&paths.sides) |*edge| if (!agrees(vb, edge, typed)) return;
                // The local projection stays empty and incomplete until
                // the next typed release has discharged both alternatives.
                pair = paths;
                self.ready = true;
            }
        }
        if (pair == null) {
            var common = pending.take(terminated, vb.backedge_labels.contains(target)) orelse return;
            if (!agrees(vb, &common, typed)) {
                common.deinit();
                return;
            }
            if (is_test and pending.expected > 1) _ = joined_places.fetchAdd(common.bindings.count(), .monotonic);
            vb.local_owners.deinit();
            vb.local_owners = common;
        }
        if (self.exits) |*exits| {
            try exits.edge(vb, .{ .restored = .{ .head = raw, .label = target, .predecessors = pending.seen } }, pair, null);
        }
    }
};

/// Require affirmative agreement between the untouched or single-owner
/// ledger and the unprojected local registers. An absent sparse entry
/// or unmodelled action alone is never enough.
fn directArm(vb: *const Context) ?ledger.DirectArm {
    const arm = ledger.DirectArm.inspect(&vb.local_owners) orelse return null;
    const decl = &vb.current_sig.?;
    if (decl.params.len != decl.param_ids.len or decl.params.len > vb.state.len or
        decl.reg_ids.len != vb.state.len) return null;
    for (decl.param_ids, 0..) |id, i| if (id != decl.reg_ids[i]) return null;
    if (arm.held) |ref| {
        if (ref.place >= vb.state.len) return null;
        const binding = @import("clear_borrow_ctx.zig").liveBinding(vb, ref.place);
        const current = effects.localOwner(&vb.local_owners, decl, binding) orelse return null;
        if (!current.same(ref)) return null;
    }
    for (decl.params.len..vb.state.len) |i| {
        if (arm.held != null and arm.held.?.place == i) continue;
        if (vb.state[i] != 0 or vb.flags[i] != 0 or vb.origins[i] != null or vb.locks[i] != 0 or
            vb.interior_parent[i] != null or vb.interior_first_child[i] != null or vb.interior_root[i] != null or
            vb.interior_next_sibling[i] != null or vb.interior_offset_known[i] or vb.alloc_size_known[i]) return null;
    }
    if (is_test) _ = direct_arms.fetchAdd(1, .monotonic);
    return arm;
}

/// Cross-check every live binding with both the typed edge and the
/// original sparse label. A register mask, name or allocation size alone
/// cannot produce a token. Only the already-modelled direct views qualify.
fn agrees(vb: *const Context, state: *const ledger.Ledger, typed: *const regs.LabelSnapshot) bool {
    const decl = &vb.current_sig.?;
    const evidence = effects.LocalEvidence{ .scope = decl.id, .origins = vb.origins, .locks = vb.locks };
    var matched: usize = 0;
    for (typed.changes) |saved| {
        const at = saved.reg;
        const current = state.current(at) orelse continue;
        if (at >= vb.state.len or at < decl.params.len or vb.flags[at] != 0 or (saved.flags orelse 0) != 0) return false;
        if (vb.state[at] != saved.state or vb.locks[at] != (saved.locks orelse 0) or vb.origins[at] != saved.origins) return false;
        if (vb.interior_parent[at] != null or vb.interior_root[at] != null or vb.interior_first_child[at] != null) return false;
        if (current.is_loan) {
            _ = evidence.viewParent(state, vb.state, current.ref) catch return false;
        } else {
            const count = state.directCount(current.ref) catch return false;
            evidence.checkRoot(vb.state, at, count, null) catch return false;
        }
        matched += 1;
    }
    return matched == state.liveCount();
}

test "text dispatch: a verified explicit diamond carries the same owner and direct view" {
    const a = std.testing.allocator;
    const header =
        \\@export route_by_pick(fast: u8) -> u8:
        \\    parcel = alloc 8
        \\    ticket = &parcel
        \\    br fast -> L_EXPRESS, L_BASIC
        \\
    ;
    const first =
        \\L_BASIC:
        \\    jmp L_READY
        \\
    ;
    const second =
        \\L_EXPRESS:
        \\    fence seq_cst
        \\    jmp L_READY
        \\
    ;
    const tail =
        \\L_READY:
        \\    !ticket
        \\    !parcel
        \\    return fast
    ;
    for ([_][]const u8{ first ++ second, second ++ first }) |arms| {
        const source = try std.mem.concat(a, u8, &.{ header, arms, tail });
        defer a.free(source);
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            joined_places.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            try std.testing.expectEqual(2, joined_places.load(.monotonic));
            var releases: usize = 0;
            for (owned.annotated) |step| {
                if (step.base.kind != .release) continue;
                const changes = step.delta.changes;
                try std.testing.expectEqual(@as(usize, if (releases == 0) 2 else 1), changes.len);
                if (releases == 0) {
                    try std.testing.expectEqual(regs.maskOf(.active), changes[0].after);
                    try std.testing.expectEqual(0, changes[1].after);
                } else try std.testing.expectEqual(regs.maskOf(.consumed), changes[0].after);
                releases += 1;
            }
            try std.testing.expectEqual(2, releases);
            // The same two binding identities and the actual ordered
            // pair of actions must also reach the strict native admission.
            const checked = try @import("free_annotated_slice.zig").verifyForEmission(a, flat.instructions, flat.const_decls, .{ .jobs = jobs });
            var out = switch (checked) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try std.testing.expect(out.admission == .strict);
            try out.admission.strict.require(flat.instructions, &out.checked);
        }
    }
}

test "text dispatch: explicit arms distinguish no bindings, prior cleanup and two live alternatives" {
    const a = std.testing.allocator;
    const first =
        \\@export route_by_balance(express: u8, weight: u64) -> u64:
        \\    br express -> L_EXPRESS, L_REGULAR
        \\L_EXPRESS:
        \\
    ;
    const second =
        \\    jmp L_READY
        \\L_REGULAR:
        \\
    ;
    const join =
        \\    jmp L_READY
        \\L_READY:
        \\
    ;
    const acquire = "    parcel = alloc 8\n";
    const release = "    !parcel\n";
    const settled = acquire ++ release;
    const untouched = "    fence seq_cst\n";
    const finish = "    return weight\n";
    const Case = struct { text: []const u8, direct: usize };
    for ([_]Case{
        .{ .text = first ++ settled ++ second ++ settled ++ join ++ finish, .direct = 0 },
        .{ .text = first ++ settled ++ second ++ untouched ++ join ++ finish, .direct = 1 },
        .{ .text = first ++ untouched ++ second ++ settled ++ join ++ finish, .direct = 1 },
        .{ .text = first ++ untouched ++ second ++ untouched ++ join ++ finish, .direct = 2 },
        .{ .text = first ++ acquire ++ second ++ acquire ++ join ++ release ++ finish, .direct = 2 },
    }) |case| {
        var flat = try @import("../flattener.zig").flatten(a, case.text);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            direct_arms.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            try std.testing.expectEqual(case.direct, direct_arms.load(.monotonic));
        }
    }
}
