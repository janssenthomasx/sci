// Split from verifier.zig: thin re-export shim.
// Implementation lives in verifier/ (one module per chunk).

pub const RegStateChange = @import("verifier/reg_state_change.zig").RegStateChange;
pub const AnnotatedInstruction = @import("verifier/reg_state_change.zig").AnnotatedInstruction;
pub const VerifyOk = @import("verifier/reg_state_change.zig").VerifyOk;
pub const VerifyResult = @import("verifier/reg_state_change.zig").VerifyResult;
pub const VerifyOptions = @import("verifier/reg_state_change.zig").VerifyOptions;
pub const VerifyStageReporter = @import("verifier/reg_state_change.zig").VerifyStageReporter;
pub const SaxValidationContext = @import("verifier/reg_state_change.zig").SaxValidationContext;
pub const populateTrustedRegScopes = @import("verifier/sax_trap_report.zig").populateTrustedRegScopes;
pub const verifyWithOptions = @import("verifier/free_annotated_slice.zig").verifyWithOptions;
pub const verify = @import("verifier/free_annotated_slice.zig").verify;
const _mod_const_trap = @import("verifier/const_trap.zig");
const _mod_snapshot_merge_state_in_scope = @import("verifier/snapshot_merge_state_in_scope.zig");
const _mod_collect_metadata = @import("verifier/collect_metadata.zig");
const _mod_clear_borrow_ctx = @import("verifier/clear_borrow_ctx.zig");
const _mod_verify_body = @import("verifier/verify_body.zig");
const _mod_tests_verifier_preclassifies_each_instru = @import("verifier/tests_verifier_preclassifies_each_instru.zig");
const _mod_tests_interior_pointers_are_consumed_whe = @import("verifier/tests_interior_pointers_are_consumed_whe.zig");
const _mod_tests_ffi_borrow_views_can_be_moved_or_r = @import("verifier/tests_ffi_borrow_views_can_be_moved_or_r.zig");
const _mod_tests_native_escape_conservatively_consu = @import("verifier/tests_native_escape_conservatively_consu.zig");
const _mod_tests_cfg_integrity_pbt_keeps_matching_b = @import("verifier/tests_cfg_integrity_pbt_keeps_matching_b.zig");
const _mod_tests_assume_safe_of_owned_alloc_still_t = @import("verifier/tests_assume_safe_of_owned_alloc_still_t.zig");
const _mod_tests_bfull_scalar_ownership = @import("verifier/tests_bfull_scalar_ownership.zig");
const _mod_tests_phi_provenance = @import("verifier/tests_phi_provenance.zig");

fn expectEarlyLeakVerdict(source: []const u8, want_leak: bool) !void {
    const std = @import("std");
    const a = std.testing.allocator;
    var flat = try @import("flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    const result = try verify(a, flat.instructions, flat.const_decls);
    switch (result) {
        .trap => |report| {
            if (!want_leak) return error.TestUnexpectedResult;
            try std.testing.expectEqual(@import("common/trap.zig").Trap.early_return_leak, report.trap);
        },
        .ok => |ok| {
            var owned = ok;
            owned.deinit(a);
            if (want_leak) return error.TestUnexpectedResult;
        },
    }
}

// ERR-PATH CLEANUP (hark stage2 item 4). Before the fix the whole-function
// consumed pre-scan saw the later `!buf` and settled buf at the `?`; the
// failure edge returned with the allocation live. Measured on a native
// object with a failing extern: 1000 calls, 1000 malloc, 0 free.
test "err-path cleanup: an owner released only after ? still leaks on the failure edge" {
    try expectEarlyLeakVerdict(
        \\@fail() -> i32!:
        \\    return 1
        \\
        \\@main() -> i32!:
        \\    buf = alloc 8
        \\    res = call @fail()
        \\    ok = ?res
        \\    !buf
        \\    return ok
    , true);
    // Same with the owner lent to the fallible callee (the extern shape).
    try expectEarlyLeakVerdict(
        \\@peek(&p: ptr) -> i32!:
        \\    return 1
        \\
        \\@main() -> i32!:
        \\    buf = alloc 8
        \\    res = call @peek(&buf)
        \\    ok = ?res
        \\    !buf
        \\    return ok
    , true);
    // Control: the owner released before the `?` is admitted.
    try expectEarlyLeakVerdict(
        \\@peek(&p: ptr) -> i32!:
        \\    return 1
        \\
        \\@main() -> i32!:
        \\    buf = alloc 8
        \\    res = call @peek(&buf)
        \\    !buf
        \\    ok = ?res
        \\    return ok
    , false);
}

test "text try: a caller-borrowed catalog survives the quote's fallible subtotal" {
    const std = @import("std");
    const a = std.testing.allocator;
    const source =
        \\@subtotal(&catalog: Catalog(i32), cents: i64) -> i64!:
        \\    whole = add cents, cents
        \\    return whole
        \\
        \\@quote(cents: i64, &catalog: Catalog(i32)) -> i64:
        \\    value = call @subtotal(&catalog, cents)
        \\    amount = ?value
        \\    !value
        \\    return amount
    ;
    for ([_]usize{ 1, 2 }) |jobs| {
        var flat = try @import("flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        const result = try @import("verifier/free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        switch (result) {
            .ok => |ok| {
                var owned = ok;
                owned.deinit(a);
            },
            .trap => return error.TestUnexpectedResult,
        }
    }
}

test "text return: a name and its localized slot have the same legal ownership result" {
    const std = @import("std");
    const a = std.testing.allocator;
    const source =
        \\@keep(^book: ptr) -> ^ptr:
        \\    return book
        \\
        \\@export view(&catalog: ptr) -> &ptr:
        \\    return catalog
        \\
        \\@export quote(cents: u64) -> u64:
        \\    total = add cents, cents
        \\    return total
        \\
        \\@export deliver() -> ^ptr:
        \\    parcel = alloc 8
        \\    return parcel
    ;
    const maskOf = @import("verifier/reg_state_change.zig").maskOf;
    const active = maskOf(.active);
    const expected = [_]?RegStateChange{
        .{ .reg = 0, .before = active, .after = maskOf(.consumed) },
        .{ .reg = 0, .before = active | maskOf(.borrow_view) | maskOf(.locked_read), .after = 0 },
        null, // The numeric addition is already untracked.
        .{ .reg = 0, .before = active, .after = maskOf(.consumed) },
    };
    for ([_]usize{ 1, 2 }) |jobs| {
        var flat = try @import("flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        // Preserve the exact declared identifiers. Only the encoding of
        // these return operands changes between verification passes.
        for ([_]bool{ false, true }) |named| {
            var count: usize = 0;
            for (flat.instructions) |*item| {
                if (item.kind != .return_) continue;
                const name = switch (item.operands[0]) {
                    .text => |text| text,
                    .reg => |id| flat.symbols.lookupName(id).?,
                    else => return error.TestUnexpectedResult,
                };
                item.operands[0] = if (named) .{ .text = name } else .{ .reg = flat.symbols.findId(name).? };
                count += 1;
            }
            try std.testing.expectEqual(expected.len, count);
            const result = try @import("verifier/free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            switch (result) {
                .ok => |ok| {
                    var owned = ok;
                    defer owned.deinit(a);
                    var seen: usize = 0;
                    for (owned.annotated) |item| {
                        if (item.base.kind != .return_) continue;
                        if (expected[seen]) |change| {
                            try std.testing.expectEqual(@as(usize, 1), item.delta.changes.len);
                            try std.testing.expectEqualDeep(change, item.delta.changes[0]);
                        } else try std.testing.expectEqual(@as(usize, 0), item.delta.changes.len);
                        seen += 1;
                    }
                    try std.testing.expectEqual(expected.len, seen);
                },
                .trap => return error.TestUnexpectedResult,
            }
        }
    }
}

test "text release: ending local views, retiring owners and leaving scalars alone" {
    const std = @import("std");
    const a = std.testing.allocator;
    const source =
        \\@export read_parcel(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, weight as u64
        \\    label = &parcel
        \\    measured = load label+0 as u64
        \\    !label
        \\    !measured
        \\    !parcel
        \\    return weight
        \\
        \\@export read_catalog(&catalog: ptr) -> u64:
        \\    ticket = &catalog
        \\    amount = load ticket+0 as u64
        \\    !ticket
        \\    return amount
    ;
    const maskOf = @import("verifier/reg_state_change.zig").maskOf;
    const active = maskOf(.active);
    const view = active | maskOf(.borrow_view);
    const expected = [_][]const RegStateChange{
        &.{
            .{ .reg = 1, .before = maskOf(.locked_read), .after = active },
            .{ .reg = 2, .before = view, .after = 0 },
        },
        &.{},
        &.{.{ .reg = 1, .before = active, .after = maskOf(.consumed) }},
        // The catalog is a caller's borrow. Only its local view ends.
        &.{.{ .reg = 1, .before = view, .after = 0 }},
    };
    for ([_]usize{ 1, 2 }) |jobs| {
        var flat = try @import("flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        const result = try @import("verifier/free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        var owned = switch (result) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer owned.deinit(a);
        var seen: usize = 0;
        for (owned.annotated) |item| {
            if (item.base.kind != .release) continue;
            try std.testing.expect(seen < expected.len);
            const changes: []const RegStateChange = item.delta.changes;
            try std.testing.expectEqualDeep(expected[seen], changes);
            seen += 1;
        }
        try std.testing.expectEqual(expected.len, seen);
    }
}

test {
    _ = @import("verifier/ownership_ledger.zig");
    _ = @import("verifier/text_effects.zig");
}

test "text dispatch: ordinary block reads and writes reach checked executable steps" {
    const std = @import("std");
    const a = std.testing.allocator;
    const source =
        \\@export route_by_blocks(fill: u8) -> u64:
        \\    first = alloc 8
        \\    second = alloc 8
        \\    count = 8
        \\    memset first, fill, count
        \\    memcpy second, first, 8
        \\    memmove first, second, count
        \\    amount = load first+0 as u64
        \\    !second
        \\    !first
        \\    return amount
    ;
    const expected = [_]@import("common/instruction.zig").InstKind{ .memset, .memcpy, .memmove };
    for ([_]usize{ 1, 2 }) |jobs| {
        var flat = try @import("flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        const result = try @import("verifier/free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        var owned = switch (result) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer owned.deinit(a);
        var count: usize = 0;
        for (owned.annotated) |item| {
            switch (item.base.kind) {
                .memcpy, .memmove, .memset => {
                    try std.testing.expect(count < expected.len);
                    try std.testing.expectEqual(expected[count], item.base.kind);
                    try std.testing.expectEqual(1, item.gas_step_cost);
                    try std.testing.expectEqual(0, item.delta.changes.len);
                    count += 1;
                },
                else => {},
            }
        }
        try std.testing.expectEqual(expected.len, count);
    }
}

test {
    _ = @import("verifier/slot_double_move.zig");
    _ = @import("verifier/tests_phi_provenance.zig");
}
