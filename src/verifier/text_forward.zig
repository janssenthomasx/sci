//! Only closed, explicit forward regions of ordinary text. The sparse
//! register snapshot remains responsible for type compatibility; its
//! choice of a first predecessor is never a proof of object identity.
const std = @import("std");
const isa = @import("../common/instruction.zig");
const effects = @import("text_effects.zig");
const ledger = @import("ownership_ledger.zig");
const regs = @import("reg_state_change.zig");
const Context = @import("verify_body_ctx.zig").VerifyBodyCtx;
const is_test = @import("builtin").is_test;
var joined_places: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};

pub fn destinations(item: *const isa.Instruction) [2]?u32 {
    return switch (effects.rule(item.kind)) {
        .jump => .{ item.operands[1].label, null },
        .branch => .{ item.operands[1].label, item.operands[3].label },
        else => .{ null, null },
    };
}

pub const Blocks = struct {
    targets: std.AutoHashMapUnmanaged(u32, ledger.Incoming) = .empty,
    next_question: ?effects.ScalarPair = null,

    pub fn deinit(self: *Blocks, allocator: std.mem.Allocator) void {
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
        for (decl.params) |p| if (effects.parameter(p) != .scalar) return;
        for (body) |*item| {
            if (effects.site(item.kind) == .declaration) break;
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
        // A fresh scalar-input body starts with no incoming duties, even
        // on a straight-line path with no label between entry and return.
        vb.local_owners.incomplete = false;
    }

    /// Typed checks and the local transition have already succeeded.
    /// Preserve straight-line checking even when another proof is needed;
    /// the projection can then prove neither a join nor a complete exit.
    pub fn step(self: *Blocks, vb: *Context, item: *const isa.Instruction, plan: effects.LocalPlan) !void {
        if (vb.local_owners.incomplete) return;
        switch (plan) {
            .action => |a| switch (a) {
                .acquire, .move, .release, .lend, .end => return,
                .handoff => return invalidate(vb),
            },
            .no_resource, .returned_input, .scalar_call, .scalar_unwrap => return,
            .boundary => return invalidate(vb),
            .needs => |why| switch (why) {
                .jump => {},
                .branch => {
                    const cond = item.operands[0].reg;
                    if (item.kind != .br or vb.flags[cond] & regs.regFlagEphemeralScalar == 0)
                        return invalidate(vb);
                },
                else => return invalidate(vb),
            },
        }
        for (destinations(item)) |slot| {
            const target = slot orelse continue;
            const pending = self.targets.getPtr(target) orelse continue;
            if (vb.backedge_labels.contains(target) or vb.defined_labels.contains(target)) continue;
            const typed = vb.labels.getPtr(target) orelse continue;
            if (agrees(vb, &vb.local_owners, typed)) try pending.observe(&vb.local_owners);
        }
    }

    fn invalidate(vb: *Context) void {
        vb.local_owners.incomplete = true;
    }

    /// Called only after the regular label check and register restoration.
    /// Missing, mismatched or incomplete facts leave restartProjection's
    /// explicit unknown state, never a fabricated release or handoff.
    pub fn enter(self: *Blocks, vb: *Context, target: u32, terminated: bool) void {
        const removed = self.targets.fetchRemove(target) orelse return;
        var pending = removed.value;
        defer pending.deinit();
        const typed = vb.labels.getPtr(target) orelse return;
        var common = pending.take(terminated, vb.backedge_labels.contains(target)) orelse return;
        if (!agrees(vb, &common, typed)) {
            common.deinit();
            return;
        }
        if (is_test and pending.expected > 1) _ = joined_places.fetchAdd(common.bindings.count(), .monotonic);
        vb.local_owners.deinit();
        vb.local_owners = common;
    }
};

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
            const parent = state.directParent(current.ref, decl.id) catch return false;
            evidence.checkView(vb.state, at, parent.place) catch return false;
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
        }
    }
}
