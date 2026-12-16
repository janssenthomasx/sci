const std = @import("std");
const inst = @import("../common/instruction.zig");
const classifier = @import("../flattener/line_classifier.zig");
const pkg_manifest = @import("../pkg/manifest.zig");
const sig = @import("../common/signature.zig");
const trap = @import("../common/trap.zig");
const AnnotatedInstruction = @import("reg_state_change.zig").AnnotatedInstruction;
const CollectResult = @import("reg_state_change.zig").CollectResult;
const FunctionRegScope = @import("reg_state_change.zig").FunctionRegScope;
const InteriorContext = @import("reg_state_change.zig").InteriorContext;
const LabelSnapshot = @import("reg_state_change.zig").LabelSnapshot;
const SaxValidationContext = @import("reg_state_change.zig").SaxValidationContext;
const VerifierBufferPool = @import("clear_borrow_ctx.zig").VerifierBufferPool;

pub const FallibleAlias = struct { origin: ?u32, frame: bool };

/// R14: `root` is the tracked register whose address an untracked one holds;
/// `zero` when the address is unchanged (copy, cast, `add root, 0`).
pub const Laundered = struct { root: u32, zero: bool };

pub const VerifyBodyCtx = struct {
    // Only the currently verified region, never a whole-body approval.
    local_owners: @import("ownership_ledger.zig").Ledger,
    checked_store: ?@import("text_effects.zig").CheckedStore = null,
    snapshot_scratch: []u16,
    sig_index: usize,
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
    consumed_in_function: []bool,
    interior_parent: []?u32,
    interior_first_child: []?u32,
    interior_next_sibling: []?u32,
    interior_root: []?u32,
    interior_offset: []u64,
    interior_offset_known: []bool,
    alloc_size: []u64,
    alloc_size_known: []bool,
    buffers: VerifierBufferPool,
    current_scope: ?FunctionRegScope,
    interior: InteriorContext,
    atomic_history: std.AutoHashMap(u64, u8),
    /// R10: a fallible call result whose callee may hand back one of its
    /// pointer arguments; `? r` then yields a view, not a fresh owner.
    fallible_alias: std.AutoHashMap(u32, FallibleAlias),
    /// R13: pass-through call results (view -> the owner it borrows).
    /// Releasing that owner while only such views hold it invalidates
    /// them instead of rejecting the release.
    pass_views: std.AutoHashMap(u32, u32),
    /// R13: views invalidated by their owner's release. A later read is
    /// a use after move; `!view` on one is a no-op.
    dead_views: std.AutoHashMap(u32, void),
    /// R14: untracked registers holding a plain copy / arithmetic result
    /// of a tracked pointer (`a = add p, 0`). Moving one into a call
    /// releases the root's block, so it consumes the root.
    laundered: std.AutoHashMap(u32, Laundered),
    /// R14: roots released through a laundered copy or by a callee that
    /// may release its plain argument. One later `^root` or `!root` in the
    /// same block is a no-op (no state change, so the backend emits no
    /// second free); every read, and any other release, is rejected.
    released_roots: std.AutoHashMap(u32, void),
    labels: std.AutoHashMap(u32, LabelSnapshot),
    defined_labels: std.AutoHashMap(u32, void),
    /// MEM-EXT: labels that are the target of a backwards branch. Their
    /// snapshots must stay live after the label is reached (loop-carried
    /// state); forward-only labels can have their snapshot released as soon
    /// as the label is reached in the linear scan.
    backedge_labels: std.AutoHashMap(u32, void),
    annotated: std.array_list.Managed(AnnotatedInstruction),
    current_function_text: ?[]const u8,
    current_is_ffi_wrapper: bool,
    current_sig: ?sig.FunctionSig,
    body_seen: bool,
    terminated: bool,
    fatal_terminated: bool,
    gas_alloc_bytes: u64,
    gas_steps: u64,
    has_unbounded_loop: bool,
    last_seen_label: ?u32,
    /// ROUTE-B (S4 trap 1014): index of the `.func_decl` (or equivalent)
    /// that started the function currently being verified. Used only by
    /// trailingLoopExitUnreachable to bound its analysis to the current
    /// function; 0 until the first declaration is seen.
    current_function_start: usize,
    deferred_exit_leak: ?trap.TrapReport,
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    classified_lines: []const classifier.ClassifiedLine,
    metadata: *const CollectResult,
    check_exit_leaks: bool,
    package_grants: []const pkg_manifest.RequireEntry,
    sax_context: ?SaxValidationContext,
    default_immutable: bool,
    observed_frame: if (@import("builtin").is_test) ?@import("text_effects.zig").TestValueEdge.Frame else void = if (@import("builtin").is_test) null else {},

    pub fn isOrdinaryTextBody(self: *const VerifyBodyCtx) bool {
        const decl = if (self.current_sig) |*d| d else return false;
        return textOwnershipBody(self.metadata.text_borrow_params, decl.kind, self.current_is_ffi_wrapper or decl.is_ffi_wrapper);
    }

    /// Only address-preserving operations call this. Loading or taking a
    /// field reads its contents, which have independent ownership.
    pub fn derivedAddress(self: *const VerifyBodyCtx, src: u32) u8 {
        if (!self.isOrdinaryTextBody()) return 0;
        return @import("reg_state_change.zig").derivedFrameFlag(self.flags[src]);
    }
};

/// Use the source declaration, not backend linkage. A normal @export
/// defines the same local frame as a private body. An FFI wrapper may
/// also be externally visible but is governed by its own contract.
fn textOwnershipBody(text: bool, kind: sig.FunctionKind, wrapper: bool) bool {
    return text and !wrapper and (kind == .normal or kind == .exported);
}

test "text frame: local lifetime depends on the source body, not C linkage" {
    const expect = std.testing.expect;
    try expect(textOwnershipBody(true, .normal, false));
    try expect(textOwnershipBody(true, .exported, false));
    try expect(!textOwnershipBody(false, .exported, false));
    try expect(!textOwnershipBody(true, .exported, true));
    try expect(!textOwnershipBody(true, .ffi_wrapper, false));
    try expect(!textOwnershipBody(true, .external, false));
    try expect(!textOwnershipBody(true, .test_func, false));
    try expect(!textOwnershipBody(true, .gpu, false));
}
