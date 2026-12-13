//! Private ordinary-text scheduling evidence. Only a successful typed arm,
//! ledger commit and its actual continuations can advance the walk. This
//! tracks coverage of that projection, not a replacement for VerifyOk,
//! proof of generated code, or a certificate that may be serialized.
const std = @import("std");
const isa = @import("../common/instruction.zig");
const effects = @import("text_effects.zig");
const Rules = std.enums.EnumSet(effects.Rule);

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
        .read => if (kind == .load and plan == .scalar_access and plan.scalar_access.op == .read) .integer else .needs,
        .write => if (kind == .store and plan == .scalar_access and plan.scalar_access.op == .write) .integer else .needs,
        .no_resource => if (plan == .no_resource) .local else .needs,
        .jump, .branch => if (plan == .needs and plan.needs == rule) .successors else .needs,
        .call => switch (plan) {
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

    fn matches(self: Span, issuer: *const anyopaque, input: []const isa.Instruction) bool {
        return self.sealed and self.issuer == issuer and self.input.ptr == input.ptr and self.input.len == input.len and input.len != 0;
    }

    pub fn status(self: Span, issuer: *const anyopaque, input: []const isa.Instruction) Status {
        if (!self.matches(issuer, input)) return .pending;
        if (self.outside.count() != 0) return .boundary;
        return if (self.gap or self.pending.count() != 0) .pending else .complete;
    }
};

/// Receipts follow source order. The cursor asserts *which* instruction
/// was visited; counts of successful arms or diagnostics cannot advance it.
pub const Walk = struct {
    span: Span,
    rest: []const isa.Instruction,
    state: enum { idle, body, edge, settled } = .idle,

    pub fn start(issuer: *const anyopaque, input: []const isa.Instruction) Walk {
        return .{ .span = .{ .issuer = issuer, .input = input }, .rest = input };
    }

    pub fn accept(self: *Walk, item: *const isa.Instruction, event: Event) void {
        if (self.rest.len == 0 or &self.rest[0] != item) {
            self.span.gap = true;
            return;
        }
        self.rest = self.rest[1..];
        const reason = effects.rule(item.kind);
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

    pub fn endBody(self: *Walk, closed: bool) void {
        if (self.state == .idle) return;
        if (!closed) self.span.pending.insert(.join);
        if (self.state != .settled) self.span.pending.insert(.normal_exit);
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
                self.span.gap = self.span.gap or child.gap;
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
    open.endBody(false);
    try expect(Status.pending, open.finish().status(&stamps[0], first));
    initial.endBody(true);
    const checked = initial.finish();
    try expect(Status.complete, checked.status(&stamps[0], first));
    try expect(Status.pending, checked.status(&stamps[1], first));
    try expect(Status.pending, checked.status(&stamps[0], last));

    var second = Walk.start(&stamps[0], last);
    second.accept(&last[0], .enter);
    for ([_]Event{ .step, .needs, .boundary }, [_]Status{ .complete, .pending, .boundary }) |event, status| {
        var path = second;
        path.accept(&last[1], event);
        path.accept(&last[2], .settled);
        path.endBody(true);
        var joined = Walk.start(&stamps[0], &stream);
        joined.merge(first, checked);
        joined.merge(last, path.finish());
        try expect(status, joined.finish().status(&stamps[0], &stream));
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
