const std = @import("std");
const trap = @import("../common/trap.zig");
const verify = @import("free_annotated_slice.zig").verify;

fn expectOk(source: []const u8) !void {
    var flat = try @import("../flattener.zig").flatten(std.testing.allocator, source);
    defer flat.deinit(std.testing.allocator);
    const verified = try verify(std.testing.allocator, flat.instructions, flat.const_decls);
    switch (verified) {
        .ok => |ok| {
            var owned = ok;
            defer owned.deinit(std.testing.allocator);
        },
        .trap => |report| {
            std.debug.print("unexpected trap {s}: {s}\n", .{ @tagName(report.trap), report.message });
            return error.TestUnexpectedResult;
        },
    }
}

fn expectTrap(source: []const u8, expected: ?trap.Trap) !void {
    var flat = try @import("../flattener.zig").flatten(std.testing.allocator, source);
    defer flat.deinit(std.testing.allocator);
    const verified = try verify(std.testing.allocator, flat.instructions, flat.const_decls);
    switch (verified) {
        .trap => |report| if (expected) |want| try std.testing.expectEqual(want, report.trap),
        .ok => |ok| {
            var owned = ok;
            owned.deinit(std.testing.allocator);
            return error.TestUnexpectedResult;
        },
    }
}

// R8 (reg2_net_sys SIGABRT "double free or corruption"): a register that
// is a non-owning view on one incoming path (a call that hands back its
// stack argument) and a fresh heap owner on the other must not join as an
// owner. The old join took `left & right`, i.e. Active, so the release
// after the join was accepted and the native backend freed the stack
// address on the path that never allocated.
test "phi provenance: view on one path, heap owner on the other is a conflict" {
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@phi_mix(take: u8) -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    !a
        \\    a = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !a
        \\    !take
        \\    return 0
    , .phi_state_conflict);
}

test "phi provenance: controls stay accepted" {
    // Straight line: the view is ended, never freed.
    try expectOk(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@straight() -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    !a
        \\    return 0
    );
    // Heap owner on both paths.
    try expectOk(
        \\@both(take: u8) -> u64:
        \\L_ENTRY:
        \\    a = alloc 24
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    !a
        \\    a = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !a
        \\    !take
        \\    return 0
    );
}

// R9: the same laundering without a join. Before, `a` was a second
// owner of `h` (double free accepted) and a pass-through view of a
// stack slot could be returned by move (stack address escapes).
test "phi provenance: a pass-through result is a view, never a second owner" {
    // Ending the view and freeing the owner once is accepted.
    try expectOk(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@once() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    !a
        \\    !h
        \\    return 0
    );
    // A view of the caller's stack slot cannot leave the frame.
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@leak() -> ptr:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    return a
    , .stack_escape);
    // Moving the view into a callee that frees it is refused.
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@sink(x: ptr) -> u64:
        \\L_ENTRY:
        \\    !x
        \\    return 0
        \\
        \\@dbl() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    r = call @sink(^a)
        \\    !r
        \\    !h
        \\    return 0
    , null);
}

test "phi provenance: summaries follow copies and nested pass-through calls" {
    // `outer` returns `inner`'s pass-through of its own parameter.
    try expectTrap(
        \\@inner(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@outer(o: ptr, n: u64) -> ptr:
        \\L_ENTRY:
        \\    t = o
        \\    r = call @inner(t)
        \\    !n
        \\    return r
        \\
        \\@leak() -> ptr:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    k = 3
        \\    a = call @outer(s, k)
        \\    !k
        \\    return a
    , .stack_escape);
    // A callee that returns fresh memory still yields an owner.
    try expectOk(
        \\@fresh(seed: ptr) -> ptr:
        \\L_ENTRY:
        \\    m = alloc 24
        \\    !seed
        \\    return m
        \\
        \\@use() -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @fresh(s)
        \\    !a
        \\    return 0
    );
}

// R9: `b = a` used to end view `a` and leave `b` a plain owner, which
// laundered the view again (the shape SLA emitted for the reassigned
// sret binding: `broadcast = tmp; ... !broadcast; broadcast = alloc`).
test "phi provenance: copying a view moves the view, it never mints an owner" {
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@phi_copy(take: u8) -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    b = a
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    !b
        \\    b = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !b
        \\    !take
        \\    return 0
    , .phi_state_conflict);
    try expectOk(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@copy_once() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    b = a
        \\    !b
        \\    !h
        \\    return 0
    );
}

// R9: the Active <-> Untracked join patch (meant for scalars) also let
// a heap owner on one path join an untracked `-> *ptr` result on the
// other; with the untracked block first, native code freed the stack
// slot on that path (free(): invalid pointer).
test "phi provenance: an owner never joins an untracked pointer" {
    try expectTrap(
        \\@ext_raw(x: ptr) -> *ptr:
        \\L_ENTRY:
        \\    return x
        \\
        \\@phi_un(take: u8) -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_TWO:
        \\    a = call @ext_raw(s)
        \\    jmp L_JOIN
        \\
        \\L_ONE:
        \\    a = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !a
        \\    !take
        \\    return 0
    , .phi_state_conflict);
    try expectTrap(
        \\@ext_raw(x: ptr) -> *ptr:
        \\L_ENTRY:
        \\    return x
        \\
        \\@phi_un(take: u8) -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    a = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    a = call @ext_raw(s)
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !a
        \\    !take
        \\    return 0
    , .phi_state_conflict);
    // Scalars still join: an immediate on one path, an op result on the other.
    try expectOk(
        \\@sc(take: u8) -> u64:
        \\L_ENTRY:
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    x = 1
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    y = 2
        \\    x = add y, 3
        \\    !y
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !x
        \\    !take
        \\    return 0
    );
}

// R10: a pass-through view borrows the argument it may alias, so the
// argument cannot be released while the view is still live (dang.sa:
// `!h` then a read through `a` was accepted, a read after free). The
// lock must not turn a local copy of a stack view into a StackEscape.
test "phi provenance: a pass-through view keeps its argument borrowed" {
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@dang() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    !h
        \\    v = load a+0 as u64
        \\    !a
        \\    return v
    , null);
    // Through a copy of the view the argument stays borrowed too.
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@dang_copy() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    b = a
        \\    !h
        \\    v = load b+0 as u64
        \\    !b
        \\    return v
    , null);
    try expectOk(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@ordered() -> u64:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    a = call @mk(h)
        \\    v = load a+0 as u64
        \\    !a
        \\    !h
        \\    return v
    );
}

test "phi provenance: a local copy of a stack view is a view move, not an escape" {
    try expectOk(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@cp() -> u64:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    b = a
        \\    !b
        \\    return 0
    );
    // Returning the copy is still an escape of the stack slot.
    try expectTrap(
        \\@mk(out: ptr) -> ptr:
        \\L_ENTRY:
        \\    return out
        \\
        \\@leak() -> ptr:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    a = call @mk(s)
        \\    b = a
        \\    return b
    , .stack_escape);
}

// R10: a fallible `-> ptr!` callee may hand back its argument as well.
// The `?` payload was a fresh owner: a double free (`!a; !h`) and a
// stack escape (`return a` of a stack slot) were accepted.
test "phi provenance: a fallible pass-through payload is a view of its argument" {
    try expectTrap(
        \\@mk(out: ptr) -> ptr!:
        \\L_ENTRY:
        \\    return out
        \\
        \\@esc() -> ptr!:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    r = call @mk(s)
        \\    a = ? r
        \\    return a
    , .stack_escape);
    try expectTrap(
        \\@mk(out: ptr) -> ptr!:
        \\L_ENTRY:
        \\    return out
        \\
        \\@join(take: u8) -> u64!:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    r = call @mk(s)
        \\    a = ? r
        \\    br take -> L_ONE, L_TWO
        \\
        \\L_ONE:
        \\    !a
        \\    a = alloc 24
        \\    jmp L_JOIN
        \\
        \\L_TWO:
        \\    jmp L_JOIN
        \\
        \\L_JOIN:
        \\    !a
        \\    !take
        \\    return 0
    , .phi_state_conflict);
    try expectOk(
        \\@mk(out: ptr) -> ptr!:
        \\L_ENTRY:
        \\    return out
        \\
        \\@ok() -> u64!:
        \\L_ENTRY:
        \\    s = stack_alloc 24
        \\    r = call @mk(s)
        \\    a = ? r
        \\    !a
        \\    return 0
    );
}

// The ordinary text body path (`sa check`): text_borrow_params is on,
// so pass-through views and their locks are live, unlike `verify()`.
fn expectText(source: []const u8, ok: bool) !void {
    var flat = try @import("../flattener.zig").flatten(std.testing.allocator, source);
    defer flat.deinit(std.testing.allocator);
    const verified = try @import("free_annotated_slice.zig").verifyInput(std.testing.allocator, flat.instructions, flat.const_decls, .{}, true);
    switch (verified) {
        .ok => |v| {
            var owned = v;
            owned.deinit(std.testing.allocator);
            if (!ok) return error.TestUnexpectedResult;
        },
        .trap => |report| if (ok) {
            std.debug.print("unexpected trap {s}: {s}\n", .{ @tagName(report.trap), report.message });
            return error.TestUnexpectedResult;
        },
    }
}

// R11: `r = call @f(x); ^x` is the SLA by-value hand-off (the callee
// returns the buffer it was given and the caller gives `x` up). The
// result is the one owner; the R10 view lock must not reject the `^x`
// (corpus w/217 `tmp_74 = call @sla__sort_insert(tmp_68); ^tmp_68`,
// w/247 `tmp_109 = call @sla__sort_insert(tmp_103); ^tmp_103`).
// Text body mode: in `verify()` the lock never applies, so a test there
// passes with or without the fix.
test "phi provenance: text body: a pass-through call followed by ^arg hands the owner over" {
    try expectText(
        \\@mk(a: ptr) -> ptr:
        \\L_ENTRY:
        \\    s = a
        \\    t = 7
        \\    store s+0, t as i64
        \\    !t
        \\    return s
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    ^h
        \\    v = load r+0 as i64
        \\    !v
        \\    !r
        \\    z = 0
        \\    return z
    , true);
    // The result really is the owner: dropping it is a leak.
    try expectText(
        \\@mk(a: ptr) -> ptr:
        \\L_ENTRY:
        \\    return a
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    ^h
        \\    z = 0
        \\    return z
    , false);
    // Only an immediate `^arg` hands off: releasing the argument while
    // the view lives is still the R10 read-after-free reject.
    try expectText(
        \\@mk(a: ptr) -> ptr:
        \\L_ENTRY:
        \\    return a
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    !h
        \\    v = load r+0 as i64
        \\    !v
        \\    z = 0
        \\    return z
    , false);
}

// R12 (R10.7-1): a callee that may return either of two pointer
// arguments. The result is a view, but with one origin per view it
// borrowed neither argument, so releasing one while the view lived was a
// read after free that `sa check` accepted. A view of two distinct
// lockable owners is now rejected; when only one of the aliased
// arguments has a lifetime (the same owner twice, or a raw pointer next
// to it) that one is borrowed.
test "phi provenance: text body: a view of several aliased arguments locks or rejects" {
    const pick =
        \\@pick(a: ptr, b: ptr, c: u8) -> ptr:
        \\L_ENTRY:
        \\    br c -> L_A, L_B
        \\L_A:
        \\    !c
        \\    !b
        \\    return a
        \\L_B:
        \\    !c
        \\    !a
        \\    return b
        \\
    ;
    // Release one owner, then read through the view: rejected.
    try expectText(pick ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h1 = alloc 24
        \\    h2 = alloc 24
        \\    c = 1 as u8
        \\    r = call @pick(h1, h2, c)
        \\    !h1
        \\    v = load r+0 as u64
        \\    !v
        \\    !r
        \\    !h2
        \\    z = 0
        \\    return z
    , false);
    // Two distinct owners are ambiguous even in the safe order.
    try expectText(pick ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h1 = alloc 24
        \\    h2 = alloc 24
        \\    c = 1 as u8
        \\    r = call @pick(h1, h2, c)
        \\    v = load r+0 as u64
        \\    !v
        \\    !r
        \\    !h1
        \\    !h2
        \\    z = 0
        \\    return z
    , false);
    // The same owner twice: one origin, borrowed.
    try expectText(pick ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    c = 1 as u8
        \\    r = call @pick(h, h, c)
        \\    !h
        \\    v = load r+0 as u64
        \\    !v
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    try expectText(pick ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 24
        \\    c = 1 as u8
        \\    r = call @pick(h, h, c)
        \\    v = load r+0 as u64
        \\    !v
        \\    !r
        \\    !h
        \\    z = 0
        \\    return z
    , true);
}

// R13 (spsla def_lxxii_cast_return): `got = call @ret_direct(target)`, a
// compare, then `!target; !got` with `got` never read again. Releasing
// the owner while only its pass-through view holds it ends the view
// instead of rejecting the release; reading the view afterwards is
// still rejected (dang.sa), and its own `!got` is a no-op once.
test "phi provenance: text body: releasing the owner ends its pass-through view" {
    const mk =
        \\@mk(a: ptr) -> ptr:
        \\L_ENTRY:
        \\    return a
        \\
        \\
    ;
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    c = ne r, h
        \\    !c
        \\    !h
        \\    !r
        \\    z = 0
        \\    return z
    , true);
    // A read through the view after the owner's release (dang.sa).
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    !h
        \\    v = load r+0 as i64
        \\    !v
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    // The dead view is released once; a second release is rejected.
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    !h
        \\    !r
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    // Passing the dead view on is a use after move too.
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    !h
        \\    q = call @mk(r)
        \\    !q
        \\    z = 0
        \\    return z
    , false);
    // Another borrow of the owner keeps the release a BorrowConflict.
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    r = call @mk(h)
        \\    b = & h
        \\    !h
        \\    !b
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    // A moved pass-through view is still ended by the owner's release
    // (spsla lxxii: `tmp = call @ret_direct(target); got = tmp`).
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    t = call @mk(h)
        \\    r = t
        \\    !h
        \\    !r
        \\    z = 0
        \\    return z
    , true);
    try expectText(mk ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = alloc 40
        \\    t = call @mk(h)
        \\    r = t
        \\    !h
        \\    v = load r+0 as i64
        \\    !v
        \\    !r
        \\    z = 0
        \\    return z
    , false);
}

// R13 (spsla decl_sse_http): `o = call @f__sret(slot, ..)` is a view of
// the caller's own stack slot. A pointer loaded through it is the value
// stored in that slot, exactly what `load slot+8 as ptr` reads, so it may
// cross an FFI boundary (sa_http_client_sse_free); it was rejected as an
// InteriorPtrEscape once the sret result became a view. A pointer loaded
// through a borrow of a heap owner stays an interior pointer.
test "phi provenance: text body: a load through a view of the own stack slot is not interior" {
    const decls =
        \\@extern release_handle(handle: ptr) -> u32
        \\
        \\@fill__sret(out: ptr, n: u64) -> ptr:
        \\L_ENTRY:
        \\    store out+8, n as u64
        \\    !n
        \\    return out
        \\
        \\
    ;
    try expectText(decls ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    slot = stack_alloc 16
        \\    n = 0
        \\    o = call @fill__sret(slot, n)
        \\    !n
        \\    opened = o
        \\    x = load opened+8 as ptr
        \\    r = call @release_handle(x)
        \\    !x
        \\    !r
        \\    !opened
        \\    z = 0
        \\    return z
    , true);
    try expectText(decls ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    base = alloc 16
        \\    v = & base
        \\    x = load v+8 as ptr
        \\    r = call @release_handle(x)
        \\    !x
        \\    !r
        \\    !v
        \\    !base
        \\    z = 0
        \\    return z
    , false);
}

// R14: a by-value pointer parameter (`addr: ptr`) stays with the caller,
// which may `!` it after the call. A callee that launders the address
// (`a = add addr, 0`) and moves it into a releasing call frees the block
// the caller still owns; the caller's `!t` then freed it a second time
// (`E/wip/r13/m2.sa`, accepted since r7b, `free(): double free` at run
// time). Same shape inside one function: `u = add t, 0; free(^u); !t`.
// Now the release through the call consumes the root: the one `!t` that
// follows in the same block records no state change (the backend's
// per-release evidence is false, no second free); a second release, a
// read, or a release in another block is rejected.
const r14_drop =
    \\@drop_block(^p: ptr) -> u8:
    \\L_ENTRY:
    \\    !p
    \\    r = 0
    \\    return r
    \\
    \\
;

const r14_release_callee = r14_drop ++
    \\@sla__is4(addr: ptr) -> u8:
    \\L_ENTRY:
    \\    v = load addr+0 as u64
    \\    k = 4
    \\    r = eq v, k
    \\    !v
    \\    tmp = add addr, 0
    \\    fr = call @drop_block(^tmp)
    \\    !fr
    \\    !addr
    \\    return r
    \\
    \\@wrap(p: ptr) -> u8:
    \\L_ENTRY:
    \\    r = call @sla__is4(p)
    \\    !p
    \\    return r
    \\
    \\
;

/// The predicate the llvmc backend applies to a release's verifier delta
/// (emit_llvm_llvmc/assign_operand.zig releaseFreesOwner): it frees only
/// when the release changed a live, non-view, non-interior owner.
fn r14ReleaseFrees(source: []const u8, func: []const u8, release_text: []const u8) !bool {
    const a = std.testing.allocator;
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    const verified = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{}, true);
    var ok = switch (verified) {
        .ok => |v| v,
        .trap => |report| {
            std.debug.print("unexpected trap {s}: {s}\n", .{ @tagName(report.trap), report.message });
            return error.TestUnexpectedResult;
        },
    };
    defer ok.deinit(a);
    const fsig = for (ok.function_sigs) |f| {
        if (std.mem.eql(u8, f.name, func)) break f;
    } else return error.TestUnexpectedResult;
    var idx: usize = fsig.entry_inst_idx + 1;
    while (idx < ok.annotated.len and ok.annotated[idx].base.kind != .func_decl and ok.annotated[idx].base.kind != .test_decl) : (idx += 1) {
        const row = ok.annotated[idx];
        if (row.base.kind != .release) continue;
        if (!std.mem.eql(u8, std.mem.trim(u8, row.base.raw_text, " \t"), release_text)) continue;
        const reg = row.base.operands[0].reg;
        for (row.delta.changes) |change| {
            if (change.reg != reg) continue;
            const live = change.before & (0x01 | 0x02 | 0x04) != 0;
            return live and (change.before & (0x10 | 0x20 | 0x40 | 0x0200)) == 0;
        }
        return false;
    }
    return error.TestUnexpectedResult;
}

const r14_caller_release = r14_release_callee ++
    \\@main() -> i32:
    \\L_ENTRY:
    \\    t = alloc 24
    \\    r = call @sla__is4(t)
    \\    !t
    \\    !r
    \\    z = 0
    \\    return z
;

test "phi provenance: text body: a plain argument a callee may release is moved into the call" {
    // Caller gives the binding up: accepted (the SLA by-value hand-off).
    try expectText(r14_release_callee ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @sla__is4(t)
        \\    ^t
        \\    !r
        \\    z = 0
        \\    return z
    , true);
    // Caller releases it too (m2): accepted, but that `!t` is no free.
    try std.testing.expect(!try r14ReleaseFrees(r14_caller_release, "main", "!t"));
    // A second release is a double release.
    try expectText(r14_release_callee ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @sla__is4(t)
        \\    !t
        \\    !t
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    // Through a wrapper that passes its own parameter on.
    try std.testing.expect(!try r14ReleaseFrees(r14_release_callee ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @wrap(t)
        \\    !t
        \\    !r
        \\    z = 0
        \\    return z
    , "main", "!t"));
    // Reading the argument after the call reads freed memory.
    try expectText(r14_release_callee ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @sla__is4(t)
        \\    x = load t+0 as u64
        \\    !x
        \\    ^t
        \\    !r
        \\    z = 0
        \\    return z
    , false);
    // A direct `^addr` of the by-value parameter is the same release.
    try std.testing.expect(!try r14ReleaseFrees(r14_drop ++
        \\@rel(addr: ptr) -> u8:
        \\L_ENTRY:
        \\    fr = call @drop_block(^addr)
        \\    !fr
        \\    r = 1
        \\    return r
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @rel(t)
        \\    !t
        \\    !r
        \\    z = 0
        \\    return z
    , "main", "!t"));
    // A callee that never releases its parameter leaves the owner alone.
    try std.testing.expect(try r14ReleaseFrees(
        \\@peek(addr: ptr) -> u64:
        \\L_ENTRY:
        \\    v = load addr+0 as u64
        \\    !addr
        \\    return v
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @peek(t)
        \\    !r
        \\    !t
        \\    z = 0
        \\    return z
    , "main", "!t"));
}

test "phi provenance: text body: a laundered release in another block is the smart-pointer drop idiom" {
    // R15: SLA's Arc/Rc drop launders the handle (`u = add s, 0`), then
    // frees the box through a second copy only on the last-reference
    // path, and gives the binding up with `^s` after the join. Tracking
    // the laundered root across the branch made the two incoming paths
    // disagree (21 default-corpus files, PhiStateConflict on `s`).
    try expectText(r14_drop ++
        \\@rd(^s: ptr) -> i32:
        \\L_ENTRY:
        \\    u = add s, 0
        \\    c = 1
        \\    br c -> L_FREE, L_AFTER
        \\L_FREE:
        \\    !c
        \\    w = add u, 0
        \\    fr = call @drop_block(^w)
        \\    !fr
        \\    jmp L_END
        \\L_AFTER:
        \\    !c
        \\    jmp L_END
        \\L_END:
        \\    !u
        \\    ^s
        \\    v = 0
        \\    return v
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @rd(^t)
        \\    !r
        \\    z = 0
        \\    return z
    , true);
    // Inside one block the laundered release still consumes the root.
    try expectText(r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 0
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    x = load t+0 as u64
        \\    !x
        \\    ^t
        \\    z = 0
        \\    return z
    , false);
}

test "phi provenance: text body: a laundered address releases its root once" {
    const src = r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 0
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    !t
        \\    z = 0
        \\    return z
    ;
    // `free(^u)` freed t's block: the following `!t` is no second free.
    try std.testing.expect(!try r14ReleaseFrees(src, "main", "!t"));
    // Giving the binding up instead is accepted.
    try expectText(r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 0
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    ^t
        \\    z = 0
        \\    return z
    , true);
    // A copy of the laundered address releases the same root; reading
    // the root afterwards is a use after free.
    try expectText(r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 0
        \\    w = u
        \\    fr = call @drop_block(^w)
        \\    !fr
        \\    x = load t+0 as u64
        \\    !x
        \\    ^t
        \\    z = 0
        \\    return z
    , false);
    // Releasing it a second time through another copy.
    try expectText(r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 0
        \\    w = add t, 0
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    fq = call @drop_block(^w)
        \\    !fq
        \\    ^t
        \\    z = 0
        \\    return z
    , false);
    // A non-zero offset is not the start of the block.
    try expectText(r14_drop ++
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    u = add t, 8
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    ^t
        \\    z = 0
        \\    return z
    , false);
    // A borrowed pointer cannot be released through a laundered copy.
    try expectText(r14_drop ++
        \\@f(&b: ptr) -> u8:
        \\L_ENTRY:
        \\    u = add b, 0
        \\    fr = call @drop_block(^u)
        \\    !fr
        \\    !b
        \\    r = 1
        \\    return r
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    t = alloc 24
        \\    r = call @f(&t)
        \\    !t
        \\    !r
        \\    z = 0
        \\    return z
    , false);
}
