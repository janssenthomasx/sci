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

// Only a positive proof for the current straight-line region. Indices
// are local to this verifier invocation, never persisted or handed to a
// backend. A slot locates the fact; the successful alloc step names it.
// A label starts a new region: even the same alloc in a loop is NOT
// evidence that the previous iteration's value is the current one.
const LocalHeapSites = struct {
    by_slot: std.ArrayList(usize) = .empty,
    boundary: usize = 0,

    pub fn get(self: *const LocalHeapSites, slot: usize) ?usize {
        if (slot >= self.by_slot.items.len) return null;
        const site = self.by_slot.items[slot];
        return if (site > self.boundary) site else null;
    }

    pub fn record(self: *LocalHeapSites, allocator: std.mem.Allocator, count: usize, dst: u32, site: usize) !void {
        const old = self.by_slot.items.len;
        if (old < count) {
            try self.by_slot.resize(allocator, count);
            @memset(self.by_slot.items[old..], 0);
        }
        self.by_slot.items[dst] = site;
    }

    // Follow a verified local move, never a copy. The source retirement
    // below cannot erase the destination's copy of the definition point.
    pub fn transfer(self: *LocalHeapSites, dst: u32, src: u32) void {
        if (dst == src) return;
        const site = self.get(src) orelse return;
        self.by_slot.items[dst] = site;
        self.by_slot.items[src] = 0;
    }

    pub fn retire(self: *LocalHeapSites, slot: u32) void {
        if (slot < self.by_slot.items.len) self.by_slot.items[slot] = 0;
    }
};

test "text exit: allocation identities follow a local handoff, not a reused slot" {
    const expect = std.testing.expect;
    var sites = LocalHeapSites{};
    defer sites.by_slot.deinit(std.testing.allocator);
    try sites.record(std.testing.allocator, 4, 1, 2);
    sites.transfer(2, 1);
    try expect(sites.get(2) == 2 and sites.get(1) == null);
    try sites.record(std.testing.allocator, 4, 1, 6);
    try expect(sites.get(1) == 6 and sites.get(2) == 2);
    sites.retire(2);
    try expect(sites.get(2) == null and sites.get(1) == 6);
    sites.boundary = 8;
    try expect(sites.get(1) == null);
    try sites.record(std.testing.allocator, 5, 3, 9);
    try expect(sites.get(3) == 9 and sites.get(1) == null and sites.get(4) == null);
}

pub const VerifyBodyCtx = struct {
    heap_sites: LocalHeapSites = .{},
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
