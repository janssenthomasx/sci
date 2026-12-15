const std = @import("std");
const encoder = @import("encoder.zig");
const peephole = @import("peephole.zig");
const rotate_idiom = @import("rotate_idiom.zig");
const fresh_zero = @import("fresh_zero.zig");
const mir = @import("mir.zig");
const lsra = @import("lsra.zig");
const unsigned_div = @import("unsigned_div.zig");

pub const Buffer = encoder.Buffer;

/// CB 57 / asm-opt-basic. The asm backend emits one function at a time on a
/// single thread (build-asm has no parallel emission), so the active pass set
/// lives here for the emitter helpers. `emitSourceWithOpts` resets it on every
/// entry; the legacy wrappers always pass `.{}` (all passes off).
threadlocal var opt_config: peephole.Options = .{};

/// SEG105 Phase 3: indirect-reachable function names collected from the
/// source's `vtable { ... }` declarations and `@export`s. Reset on every
/// `emitSourceWithOpts` entry, like `opt_config`.
threadlocal var cet_targets: ?*const std.StringHashMap(void) = null;

/// clxxi A-case: last emitted asm function/instruction, mirroring the C
/// (emit_c.last_c_*) and JS (emit_js_types.last_js_*) context threadlocals
/// so an asm backend emit failure can name the failing call.
pub threadlocal var last_asm_func: []const u8 = "";
pub threadlocal var last_asm_inst: []const u8 = "";

/// SEG91 step 2 master switch. Step 1's byte-identical assignment is
/// preserved in commit a65c67f5; setting this to false re-enables it here.
pub var use_precise_slot_assignment: bool = true;

/// SEG94: number of functions that fell back from precise MIR slot sharing
/// to the sound legacy frame. Pre-existing seg-92 liveness is unsound on
/// CFGs with back edges (canonical JSON checksums become 0 on the asm
/// route), so those functions stay on the legacy assignment.
pub var precise_fallback_count: usize = 0;
/// SEG94 step (b): number of functions that fell back from linear-scan RA
/// to the step-(a) slot path.
pub var lsra_fallback_count: usize = 0;
/// SEG94 step (b) master switch. A function that cannot be allocated
/// soundly keeps the step-(a) slot path; this flag only gates eligibility.
pub var use_linear_scan_ra: bool = true;
/// Set from `emit_start`: unit-test fixtures are library-mode emissions and
/// stay on the step-(a) slot path so their slot-reuse assertions remain valid.
var ra_emission_allowed: bool = true;
/// Only the marker-emission pass sets this; the step-(a) text stays clean.
var ra_emit_markers: bool = false;

const Operand = union(enum) {
    imm: i64,
    float: f64,
    variable: []const u8,
    slot: struct { name: []const u8, off: i64 },
    addr: []const u8,
};

const Func = struct {
    name: []const u8,
    /// `@export <name>` — this label must be visible to other link units.
    exported: bool = false,
    fallible: bool = false,
    rmw_seq: usize = 0,
    ui_seq: usize = 0,
    mmv_seq: usize = 0,
    /// SEG105: distinct label stem per non-elidable secure-wipe loop.
    wipe_seq: usize = 0,
    /// SEG105 Phase 3: distinct label stem per retpoline thunk site.
    retpoline_seq: usize = 0,
    /// SEG-78: distinct label stem per lowered PTR_SCAN_U8 call site.
    scan_seq: usize = 0,
    /// SEG-79: distinct label stem per lowered PTR_SKIP_WS call site.
    skip_seq: usize = 0,
    /// Distinct label stem per lowered PTR_SCAN_JSON_STR call site.
    json_str_seq: usize = 0,
    /// Distinct label stem per lowered PTR_JSON_INDEX call site.
    json_idx_seq: usize = 0,
    returns_ptr: bool = false,
    params: std.array_list.Managed([]const u8),
    /// Raw declarations retain the input width for exact word-only selection.
    param_decls: []const []const u8 = &.{},
    body: std.array_list.Managed([]const u8),
    var_offsets: std.StringHashMap(i64),
    heap_vars: std.StringHashMap(void),
    /// Fixed-size `tmp = stack_alloc <size>` slots: the variable IS the frame
    /// address, so a bare use must lea the slot, not load its contents.
    stack_vars: std.StringHashMap(void),
    /// `tmp = stack_alloc <runtime expr>` variables whose frame size is not
    /// known until run time (e.g. sa_std/core/slice/sort.sa:7 `elem_size`).
    dyn_stack: std.StringHashMap([]const u8),
    var_width: std.StringHashMap([]const u8),
    /// SEG70: reservation size of each var, needed to keep slot reuse
    /// size-compatible (stack_alloc arrays are never shared with scalars).
    var_sizes: std.StringHashMap(i64),
    /// SEG70: true when a var is written but never read; only then can the
    /// buffered pass have a dead frame slot to drop.
    has_write_only: bool = false,
    next_offset: i64,
    /// SEG91: per-function machine IR + CFG-aware liveness. Built under the
    /// current emitter; in the identity step it is a shadow analysis only.
    mir: ?mir.Mir = null,
    /// SEG91: original (pre-reuse) offsets, so the precise assignment starts
    /// from distinct slots instead of the legacy pass's collapsed offsets.
    orig_offsets: std.StringHashMap(i64),
    /// SEG94 step (b): slot index -> callee-saved register index.
    ra_regs: ?[]?u8 = null,
    ra_owner: [lsra.REG_COUNT]?usize = std.mem.zeroes([lsra.REG_COUNT]?usize),
    ra_dirty: [lsra.REG_COUNT]bool = std.mem.zeroes([lsra.REG_COUNT]bool),
    ra_active: bool = false,
    /// Pinned variables (address-taken, stack_alloc, or non-heap slot+off).
    pinned_vars: std.StringHashMap(void),
    /// Callee-saved permanent/colored home register per variable (`rbx`, `r12`-`r15`).
    reg_homes: std.StringHashMap([]const u8),
    used_callee_regs: [lsra.REG_COUNT]bool = std.mem.zeroes([lsra.REG_COUNT]bool),
    /// Block-local constant propagation map during emitFunctionBody.
    const_vals: std.StringHashMap(i64),
    /// Block-local write-through scratch cache in %r11 during emitFunctionBody.
    r11_var: ?[]const u8 = null,
    /// Optional label-forwarding map for dead_jmp folding.
    forwarding: ?*const std.StringHashMap([]const u8) = null,

    fn slotOffset(self: *Func, name: []const u8) i64 {
        return self.var_offsets.get(name) orelse 0;
    }

    fn reserve(self: *Func, name: []const u8, size: i64) !i64 {
        if (self.var_offsets.get(name)) |off| return off;
        // Return the low address of the allocation: positive slot+off offsets
        // (stack arrays) must stay inside the frame, below %rbp.
        self.next_offset -= std.mem.alignForward(i64, size, 8);
        try self.var_offsets.put(name, self.next_offset);
        try self.var_sizes.put(name, size);
        return self.next_offset;
    }
};

fn firstWord(text: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, text, ' ')) |i| return text[0..i];
    return text;
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '%' or c == '$';
}

// Recognize an assignment only when the left side is a comma-separated
// list of identifiers. An '=' in a statement operand is not a definition.
fn assignmentEquals(line: []const u8) ?usize {
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
    var dests = std.mem.splitScalar(u8, line[0..eq], ',');
    while (dests.next()) |part| {
        const dest = std.mem.trim(u8, part, " \t");
        if (dest.len == 0 or std.ascii.isDigit(dest[0])) return null;
        for (dest) |c| if (!isIdentChar(c)) return null;
    }
    return eq;
}

fn hasHeadWord(line: []const u8, word: []const u8) bool {
    if (!std.mem.startsWith(u8, line, word)) return false;
    return line.len == word.len or line[word.len] == ' ' or line[word.len] == '\t';
}

test "text line classification recognizes identifier lists, not arbitrary equals" {
    try std.testing.expectEqual(@as(?usize, 9), assignmentEquals("value, b = item"));
    try std.testing.expectEqual(@as(?usize, null), assignmentEquals("op value, utf8:\"a=b\""));
    try std.testing.expectEqual(@as(?usize, null), assignmentEquals("value, = item"));
    try std.testing.expect(!hasHeadWord("return_value", "return"));
}

fn stripComment(raw: []const u8) []const u8 {
    const line = std.mem.trim(u8, raw, " \t\r");
    // `//` inside a string literal is data, not a comment: real corpora use
    // utf8:"http://host/path" and utf8:"foo//./bar" (rosetta 301, std_path).
    var i: usize = 0;
    var quoted = false;
    while (i < line.len) {
        const c = line[i];
        if (quoted) {
            if (c == '\\' and i + 1 < line.len) {
                i += 2;
                continue;
            }
            if (c == '"') quoted = false;
        } else if (c == '"') {
            quoted = true;
        } else if (c == '/' and i + 1 < line.len and line[i + 1] == '/') {
            return std.mem.trimEnd(u8, line[0..i], " \t");
        }
        i += 1;
    }
    return line;
}

test "stripComment keeps // inside string literals and strips real comments" {
    try std.testing.expectEqualStrings(
        "@const URL = utf8:\"http://host/path\"",
        stripComment("  @const URL = utf8:\"http://host/path\"  "),
    );
    try std.testing.expectEqualStrings(
        "@const P = utf8:\"foo//./bar\"",
        stripComment("@const P = utf8:\"foo//./bar\" // trailing"),
    );
    try std.testing.expectEqualStrings("a = add 1, 2", stripComment("  a = add 1, 2 // note"));
    try std.testing.expectEqualStrings(
        "@const E = utf8:\"a\\\"//b\"",
        stripComment("@const E = utf8:\"a\\\"//b\" // note"),
    );
}

/// InstKind.br is the bare token `br`; a word boundary is required so names
/// like `bravo`, `brk`, `break_*`, `branch_*`, `broadcast_*` stay plain assigns.
/// `br_null` is matched earlier and has '_' at position 2, so it is excluded.
fn isBranch(line: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "br")) return false;
    return line.len == 2 or line[2] == ' ' or line[2] == '\t';
}

/// `@const NAME = ...` is a declaration; `@const_foo(...)` is a plain function
/// name (rosetta 250/475, sa_std/tree_sitter). Require a word boundary.
fn isConstDecl(line: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "@const")) return false;
    return line.len == 6 or line[6] == ' ' or line[6] == '\t';
}

fn isOwnershipMarker(line: []const u8) bool {
    return line.len > 1 and (line[0] == '!' or line[0] == '^');
}

fn expandDest(line: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, "EXPAND")) return null;
    const rest = std.mem.trimStart(u8, line["EXPAND".len..], " \t");
    if (rest.len == 0) return null;
    const end = std.mem.indexOfScalar(u8, rest, ',') orelse rest.len;
    const dest = std.mem.trim(u8, rest[0..end], " \t");
    return if (dest.len > 0) dest else null;
}

const SliceMacro = enum { init, get_ptr, get_len };

const SliceMacroCall = struct { kind: SliceMacro, args: []const u8 };

fn sliceMacroCall(line: []const u8) ?SliceMacroCall {
    if (!hasHeadWord(line, "EXPAND")) return null;
    const rest = std.mem.trimStart(u8, line["EXPAND".len..], " \t");
    const end = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
    const token = rest[0..end];
    const kind: SliceMacro = if (std.mem.eql(u8, token, "SLICE_NEW"))
        .init
    else if (std.mem.eql(u8, token, "SLICE_GET_PTR") or std.mem.eql(u8, token, "STR_PTR"))
        .get_ptr
    else if (std.mem.eql(u8, token, "SLICE_GET_LEN") or std.mem.eql(u8, token, "STR_LEN"))
        .get_len
    else
        return null;
    return .{ .kind = kind, .args = std.mem.trimStart(u8, rest[end..], " \t") };
}

const CheckedU64Call = struct { multiply: bool, args: []const u8 };

fn checkedU64Call(line: []const u8) ?CheckedU64Call {
    if (!hasHeadWord(line, "EXPAND")) return null;
    const rest = std.mem.trimStart(u8, line["EXPAND".len..], " \t");
    inline for (.{ "NUM_U64_CHECKED_ADD", "NUM_U64_CHECKED_MUL" }) |name| {
        if (hasHeadWord(rest, name)) return .{
            .multiply = std.mem.endsWith(u8, name, "MUL"),
            .args = std.mem.trimStart(u8, rest[name.len..], " \t"),
        };
    }
    return null;
}

fn isMacroDecl(line: []const u8) bool {
    return std.mem.startsWith(u8, line, "[MACRO]") or std.mem.startsWith(u8, line, "[END_MACRO]");
}

fn plainName(name: []const u8) []const u8 {
    if (name.len > 1 and (name[0] == '%' or name[0] == '@')) return name[1..];
    return name;
}

fn splitOperandList(text: []const u8, allocator: std.mem.Allocator) !std.array_list.Managed([]const u8) {
    var list = std.array_list.Managed([]const u8).init(allocator);
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len != 0) try list.append(trimmed);
    }
    return list;
}

/// Symbolic struct-field offsets from the sa_std `.sal` `#def`s
/// (e.g. `Vec_ptr = +0`, `Vec_cap = +8`, `Vec_len = +16`). The `.sa`
/// text keeps these names (`load v+Vec_len`); the numeric form is
/// only used by record literals (`r+8`). Without this table every
/// field resolved to offset 0 (the old `catch 0`), so `v+Vec_len`
/// and `v+Vec_ptr` collided on the same frame slot and a Vec push
/// overwrote its own data pointer with the length (t100k vec_0_2).
/// Generated from sa_std `*.sal`; keep in sync when a layout changes.
const field_offsets = [_]struct { name: []const u8, off: i64 }{
    .{ .name = "AddrParseError_kind", .off = 0 },
    .{ .name = "AllocLayout_align", .off = 8 },
    .{ .name = "AllocLayout_size", .off = 0 },
    .{ .name = "AnyRef_ptr", .off = 16 },
    .{ .name = "AnyRef_type_hi", .off = 8 },
    .{ .name = "AnyRef_type_lo", .off = 0 },
    .{ .name = "ArcBox_data", .off = 16 },
    .{ .name = "ArcBox_strong", .off = 0 },
    .{ .name = "ArcBox_weak", .off = 8 },
    .{ .name = "AsciiChar_value", .off = 0 },
    .{ .name = "AssertUnwindSafeU64_value", .off = 0 },
    .{ .name = "AtomicBool_value", .off = 0 },
    .{ .name = "AtomicI16_value", .off = 0 },
    .{ .name = "AtomicI32_value", .off = 0 },
    .{ .name = "AtomicI64_value", .off = 0 },
    .{ .name = "AtomicI8_value", .off = 0 },
    .{ .name = "AtomicIsize_value", .off = 0 },
    .{ .name = "AtomicOrdering_value", .off = 0 },
    .{ .name = "AtomicPtr_value", .off = 0 },
    .{ .name = "AtomicU16_value", .off = 0 },
    .{ .name = "AtomicU32_value", .off = 0 },
    .{ .name = "AtomicU64_value", .off = 0 },
    .{ .name = "AtomicU8_value", .off = 0 },
    .{ .name = "AtomicUsize_value", .off = 0 },
    .{ .name = "BTreeMapEntry_key_len", .off = 8 },
    .{ .name = "BTreeMapEntry_key_ptr", .off = 0 },
    .{ .name = "BTreeMapEntry_value", .off = 16 },
    .{ .name = "BTreeMap_cap", .off = 8 },
    .{ .name = "BTreeMap_entries", .off = 0 },
    .{ .name = "BTreeMap_len", .off = 16 },
    .{ .name = "BTreeSet_cap", .off = 8 },
    .{ .name = "BTreeSet_entries", .off = 0 },
    .{ .name = "BTreeSet_len", .off = 16 },
    .{ .name = "BarrierWaitResult_is_leader", .off = 0 },
    .{ .name = "Barrier_count", .off = 8 },
    .{ .name = "Barrier_n", .off = 0 },
    .{ .name = "BinaryHeap_buf", .off = 0 },
    .{ .name = "BinaryHeap_cap", .off = 8 },
    .{ .name = "BinaryHeap_len", .off = 16 },
    .{ .name = "BorrowMut_ptr", .off = 0 },
    .{ .name = "BorrowRef_ptr", .off = 0 },
    .{ .name = "BoundU64Ref_ptr", .off = 8 },
    .{ .name = "BoundU64Ref_tag", .off = 0 },
    .{ .name = "BoundU64_tag", .off = 0 },
    .{ .name = "BoundU64_value", .off = 8 },
    .{ .name = "BoundUsize_tag", .off = 0 },
    .{ .name = "BoundUsize_value", .off = 8 },
    .{ .name = "Box_value", .off = 0 },
    .{ .name = "CellU64_value", .off = 0 },
    .{ .name = "Cell_value", .off = 0 },
    .{ .name = "CmpReverseI64_value", .off = 0 },
    .{ .name = "CmpReverseU64_value", .off = 0 },
    .{ .name = "Condvar_notify", .off = 8 },
    .{ .name = "Condvar_waiters", .off = 0 },
    .{ .name = "ContextBuilder_data", .off = 24 },
    .{ .name = "ContextBuilder_ext", .off = 16 },
    .{ .name = "ContextBuilder_local_waker", .off = 8 },
    .{ .name = "ContextBuilder_waker", .off = 0 },
    .{ .name = "Context_data", .off = 24 },
    .{ .name = "Context_ext", .off = 16 },
    .{ .name = "Context_local_waker", .off = 8 },
    .{ .name = "Context_waker", .off = 0 },
    .{ .name = "ControlFlowU64_tag", .off = 0 },
    .{ .name = "ControlFlowU64_value", .off = 8 },
    .{ .name = "CowSlice_len", .off = 16 },
    .{ .name = "CowSlice_ptr", .off = 8 },
    .{ .name = "CowSlice_tag", .off = 0 },
    .{ .name = "DecodeUtf16Error_unpaired_surrogate", .off = 0 },
    .{ .name = "DefaultHasher_state", .off = 0 },
    .{ .name = "Derive_RESULT", .off = 0 },
    .{ .name = "Dispatch_payload", .off = 8 },
    .{ .name = "Dispatch_tag", .off = 0 },
    .{ .name = "Duration_nanos", .off = 0 },
    .{ .name = "Dyn_data", .off = 0 },
    .{ .name = "Dyn_vtable", .off = 8 },
    .{ .name = "ErrorRef_code", .off = 16 },
    .{ .name = "ErrorRef_msg_len", .off = 32 },
    .{ .name = "ErrorRef_msg_ptr", .off = 24 },
    .{ .name = "ErrorRef_source", .off = 40 },
    .{ .name = "ErrorRef_type_hi", .off = 8 },
    .{ .name = "ErrorRef_type_lo", .off = 0 },
    .{ .name = "Executor_len", .off = 8 },
    .{ .name = "Executor_tasks", .off = 0 },
    .{ .name = "FromBytesWithNulError_kind", .off = 0 },
    .{ .name = "FromBytesWithNulError_position", .off = 8 },
    .{ .name = "FromUtf16Error_kind", .off = 0 },
    .{ .name = "FromUtf8Error_bytes", .off = 0 },
    .{ .name = "FromUtf8Error_error", .off = 24 },
    .{ .name = "FutureEither_left", .off = 8 },
    .{ .name = "FutureEither_right", .off = 16 },
    .{ .name = "FutureEither_side", .off = 0 },
    .{ .name = "FutureJoin2State_left", .off = 0 },
    .{ .name = "FutureJoin2State_left_done", .off = 32 },
    .{ .name = "FutureJoin2State_left_value", .off = 16 },
    .{ .name = "FutureJoin2State_right", .off = 8 },
    .{ .name = "FutureJoin2State_right_done", .off = 40 },
    .{ .name = "FutureJoin2State_right_value", .off = 24 },
    .{ .name = "FuturePair_left", .off = 0 },
    .{ .name = "FuturePair_right", .off = 8 },
    .{ .name = "FuturePollSlot", .off = 0 },
    .{ .name = "FutureSelect2State_left", .off = 0 },
    .{ .name = "FutureSelect2State_right", .off = 8 },
    .{ .name = "FutureSelect2State_winner", .off = 16 },
    .{ .name = "Future_data", .off = 0 },
    .{ .name = "Future_vtable", .off = 8 },
    .{ .name = "GrowVec_len", .off = 8 },
    .{ .name = "GrowVec_max", .off = 16 },
    .{ .name = "GrowVec_ptr", .off = 0 },
    .{ .name = "GrowVec_rsv", .off = 24 },
    .{ .name = "HashMapSlot_hash", .off = 0 },
    .{ .name = "HashMapSlot_key", .off = 8 },
    .{ .name = "HashMapSlot_state", .off = 24 },
    .{ .name = "HashMapSlot_value", .off = 16 },
    .{ .name = "HashMap_cap", .off = 8 },
    .{ .name = "HashMap_len", .off = 16 },
    .{ .name = "HashMap_seed", .off = 32 },
    .{ .name = "HashMap_slots", .off = 0 },
    .{ .name = "HashMap_tombs", .off = 24 },
    .{ .name = "HashSetSlot_hash", .off = 0 },
    .{ .name = "HashSetSlot_key", .off = 8 },
    .{ .name = "HashSetSlot_state", .off = 24 },
    .{ .name = "HashSetSlot_value", .off = 16 },
    .{ .name = "HashSet_cap", .off = 8 },
    .{ .name = "HashSet_len", .off = 16 },
    .{ .name = "HashSet_slots", .off = 0 },
    .{ .name = "HashSet_tombs", .off = 24 },
    .{ .name = "Instant_nanos", .off = 0 },
    .{ .name = "IntoStringError_cstring", .off = 0 },
    .{ .name = "IntoStringError_utf8_error", .off = 16 },
    .{ .name = "IoCursor_len", .off = 8 },
    .{ .name = "IoCursor_pos", .off = 16 },
    .{ .name = "IoCursor_ptr", .off = 0 },
    .{ .name = "IoRepeat_byte", .off = 0 },
    .{ .name = "IoSliceMut_len", .off = 8 },
    .{ .name = "IoSliceMut_ptr", .off = 0 },
    .{ .name = "IoSlice_len", .off = 8 },
    .{ .name = "IoSlice_ptr", .off = 0 },
    .{ .name = "IoTake_cursor", .off = 0 },
    .{ .name = "IoTake_limit", .off = 8 },
    .{ .name = "Iter_index", .off = 16 },
    .{ .name = "Iter_len", .off = 8 },
    .{ .name = "Iter_ptr", .off = 0 },
    .{ .name = "JoinHandle_handle", .off = 0 },
    .{ .name = "JoinHandle_result", .off = 8 },
    .{ .name = "LazyLock_state", .off = 0 },
    .{ .name = "LazyLock_value", .off = 8 },
    .{ .name = "LinkedListNode_next", .off = 8 },
    .{ .name = "LinkedListNode_prev", .off = 0 },
    .{ .name = "LinkedListNode_value", .off = 16 },
    .{ .name = "LinkedList_head", .off = 0 },
    .{ .name = "LinkedList_len", .off = 16 },
    .{ .name = "LinkedList_tail", .off = 8 },
    .{ .name = "LocalWaker_data", .off = 0 },
    .{ .name = "LocalWaker_raw_data", .off = 0 },
    .{ .name = "LocalWaker_raw_vtable", .off = 8 },
    .{ .name = "LocalWaker_vtable", .off = 8 },
    .{ .name = "MAsyncCancelToken_cancelled", .off = 0 },
    .{ .name = "MAsyncGroup_cancel", .off = 0 },
    .{ .name = "MAsyncGroup_children", .off = 8 },
    .{ .name = "MAsyncGroup_completed", .off = 16 },
    .{ .name = "MAsyncGroup_error", .off = 32 },
    .{ .name = "MAsyncGroup_failed", .off = 24 },
    .{ .name = "MAsyncGroup_state", .off = 40 },
    .{ .name = "MAsyncTask_cancel", .off = 16 },
    .{ .name = "MAsyncTask_context", .off = 8 },
    .{ .name = "MAsyncTask_error", .off = 40 },
    .{ .name = "MAsyncTask_future", .off = 0 },
    .{ .name = "MAsyncTask_result", .off = 32 },
    .{ .name = "MAsyncTask_state", .off = 24 },
    .{ .name = "ManuallyDropU64_value", .off = 0 },
    .{ .name = "MaybeUninitU64_value", .off = 0 },
    .{ .name = "MockIo_buf", .off = 0 },
    .{ .name = "MockIo_cap", .off = 8 },
    .{ .name = "MockIo_len", .off = 16 },
    .{ .name = "MockIo_pos", .off = 24 },
    .{ .name = "MpscList_list", .off = 8 },
    .{ .name = "MpscList_mutex", .off = 0 },
    .{ .name = "MpscReceiver_chan", .off = 0 },
    .{ .name = "MpscSender_chan", .off = 0 },
    .{ .name = "Mpsc_SLOT_ready", .off = 8 },
    .{ .name = "Mpsc_SLOT_value", .off = 0 },
    .{ .name = "Mpsc_cap", .off = 0 },
    .{ .name = "Mpsc_data", .off = 32 },
    .{ .name = "Mpsc_head", .off = 8 },
    .{ .name = "Mpsc_tail", .off = 16 },
    .{ .name = "MutexGuard_data", .off = 8 },
    .{ .name = "MutexGuard_mutex", .off = 0 },
    .{ .name = "Mutex_data", .off = 8 },
    .{ .name = "Mutex_lock", .off = 0 },
    .{ .name = "NetIpAddr_payload", .off = 8 },
    .{ .name = "NetIpAddr_tag", .off = 0 },
    .{ .name = "NetIpv4Addr_a", .off = 0 },
    .{ .name = "NetIpv4Addr_b", .off = 1 },
    .{ .name = "NetIpv4Addr_c", .off = 2 },
    .{ .name = "NetIpv4Addr_d", .off = 3 },
    .{ .name = "NetIpv6Addr_s0", .off = 0 },
    .{ .name = "NetIpv6Addr_s1", .off = 2 },
    .{ .name = "NetIpv6Addr_s2", .off = 4 },
    .{ .name = "NetIpv6Addr_s3", .off = 6 },
    .{ .name = "NetIpv6Addr_s4", .off = 8 },
    .{ .name = "NetIpv6Addr_s5", .off = 10 },
    .{ .name = "NetIpv6Addr_s6", .off = 12 },
    .{ .name = "NetIpv6Addr_s7", .off = 14 },
    .{ .name = "NetSocketAddrV4_ip", .off = 0 },
    .{ .name = "NetSocketAddrV4_port", .off = 4 },
    .{ .name = "NetSocketAddrV6_flowinfo", .off = 20 },
    .{ .name = "NetSocketAddrV6_ip", .off = 0 },
    .{ .name = "NetSocketAddrV6_port", .off = 16 },
    .{ .name = "NetSocketAddrV6_scope_id", .off = 24 },
    .{ .name = "NetSocketAddr_payload", .off = 8 },
    .{ .name = "NetSocketAddr_tag", .off = 0 },
    .{ .name = "NetTcpIncoming_listener", .off = 0 },
    .{ .name = "NonNull_ptr", .off = 0 },
    .{ .name = "NonZeroI16_value", .off = 0 },
    .{ .name = "NonZeroI32_value", .off = 0 },
    .{ .name = "NonZeroI64_value", .off = 0 },
    .{ .name = "NonZeroI8_value", .off = 0 },
    .{ .name = "NonZeroIsize_value", .off = 0 },
    .{ .name = "NonZeroU16_value", .off = 0 },
    .{ .name = "NonZeroU32_value", .off = 0 },
    .{ .name = "NonZeroU64_value", .off = 0 },
    .{ .name = "NonZeroU8_value", .off = 0 },
    .{ .name = "NonZeroUsize_value", .off = 0 },
    .{ .name = "NulError_bytes", .off = 0 },
    .{ .name = "NulError_position", .off = 24 },
    .{ .name = "Obj_VTABLE", .off = 0 },
    .{ .name = "OnceLock_state", .off = 0 },
    .{ .name = "OnceLock_value", .off = 8 },
    .{ .name = "OnceState_poisoned", .off = 0 },
    .{ .name = "OnceState_set_state_to", .off = 4 },
    .{ .name = "Once_state", .off = 0 },
    .{ .name = "Once_value", .off = 8 },
    .{ .name = "OptionPairU64_tag", .off = 0 },
    .{ .name = "OptionPairU64_value1", .off = 8 },
    .{ .name = "OptionPairU64_value2", .off = 16 },
    .{ .name = "Option_tag", .off = 0 },
    .{ .name = "Option_value", .off = 8 },
    .{ .name = "PanicLocation_column", .off = 20 },
    .{ .name = "PanicLocation_file", .off = 0 },
    .{ .name = "PanicLocation_file_len", .off = 8 },
    .{ .name = "PanicLocation_file_ptr", .off = 0 },
    .{ .name = "PanicLocation_line", .off = 16 },
    .{ .name = "ParseCharError_kind", .off = 0 },
    .{ .name = "ParseFloatError_kind", .off = 0 },
    .{ .name = "ParseIntError_code", .off = 0 },
    .{ .name = "ParseIntError_msg", .off = 8 },
    .{ .name = "PendingFuture_marker", .off = 0 },
    .{ .name = "PinMut_ptr", .off = 0 },
    .{ .name = "Pin_ptr", .off = 0 },
    .{ .name = "PluginAsyncOp_cancelled", .off = 48 },
    .{ .name = "PluginAsyncOp_deadline_ms", .off = 40 },
    .{ .name = "PluginAsyncOp_error", .off = 32 },
    .{ .name = "PluginAsyncOp_handle", .off = 0 },
    .{ .name = "PluginAsyncOp_owned", .off = 56 },
    .{ .name = "PluginAsyncOp_state", .off = 8 },
    .{ .name = "PluginAsyncOp_status", .off = 16 },
    .{ .name = "PluginAsyncOp_value", .off = 24 },
    .{ .name = "PoisonErrorU64_data", .off = 0 },
    .{ .name = "PollFnFuture_data", .off = 0 },
    .{ .name = "PollFnFuture_poll_fn", .off = 8 },
    .{ .name = "PollFnFuture_vtable", .off = 8 },
    .{ .name = "PollOptionResult_err", .off = 32 },
    .{ .name = "PollOptionResult_ok", .off = 24 },
    .{ .name = "PollOptionResult_option_tag", .off = 8 },
    .{ .name = "PollOptionResult_poll_tag", .off = 0 },
    .{ .name = "PollOptionResult_result_tag", .off = 16 },
    .{ .name = "PollResult_err", .off = 24 },
    .{ .name = "PollResult_ok", .off = 16 },
    .{ .name = "PollResult_poll_tag", .off = 0 },
    .{ .name = "PollResult_result_tag", .off = 8 },
    .{ .name = "Poll_tag", .off = 0 },
    .{ .name = "Poll_value", .off = 8 },
    .{ .name = "ProcessExitStatus_code", .off = 0 },
    .{ .name = "ProcessExitStatus_raw", .off = 4 },
    .{ .name = "ProcessOutput_status", .off = 0 },
    .{ .name = "ProcessOutput_stderr", .off = 16 },
    .{ .name = "ProcessOutput_stdout", .off = 8 },
    .{ .name = "ProcessStdio_kind", .off = 0 },
    .{ .name = "RandomState_k0", .off = 0 },
    .{ .name = "RandomState_k1", .off = 8 },
    .{ .name = "RangeFromU64_start", .off = 0 },
    .{ .name = "RangeFromUsize_start", .off = 0 },
    .{ .name = "RangeInclusiveU64_end", .off = 8 },
    .{ .name = "RangeInclusiveU64_exhausted", .off = 16 },
    .{ .name = "RangeInclusiveU64_start", .off = 0 },
    .{ .name = "RangeInclusiveUsize_end", .off = 8 },
    .{ .name = "RangeInclusiveUsize_exhausted", .off = 16 },
    .{ .name = "RangeInclusiveUsize_start", .off = 0 },
    .{ .name = "RangeToInclusiveU64_end", .off = 0 },
    .{ .name = "RangeToInclusiveUsize_end", .off = 0 },
    .{ .name = "RangeToU64_end", .off = 0 },
    .{ .name = "RangeToUsize_end", .off = 0 },
    .{ .name = "RangeU64_end", .off = 8 },
    .{ .name = "RangeU64_start", .off = 0 },
    .{ .name = "RangeUsize_end", .off = 8 },
    .{ .name = "RangeUsize_start", .off = 0 },
    .{ .name = "RawWakerVTable_clone", .off = 0 },
    .{ .name = "RawWakerVTable_drop", .off = 24 },
    .{ .name = "RawWakerVTable_wake", .off = 8 },
    .{ .name = "RawWakerVTable_wake_by_ref", .off = 16 },
    .{ .name = "RawWaker_data", .off = 0 },
    .{ .name = "RawWaker_vtable", .off = 8 },
    .{ .name = "RcBox_data", .off = 16 },
    .{ .name = "RcBox_strong", .off = 0 },
    .{ .name = "RcBox_weak", .off = 8 },
    .{ .name = "ReadyFuture_state", .off = 0 },
    .{ .name = "ReadyFuture_value", .off = 8 },
    .{ .name = "RecvTimeoutError_kind", .off = 0 },
    .{ .name = "RefCellU64_borrows", .off = 8 },
    .{ .name = "RefCellU64_value", .off = 0 },
    .{ .name = "RefCell_borrows", .off = 4 },
    .{ .name = "RefCell_value", .off = 0 },
    .{ .name = "Result_err", .off = 16 },
    .{ .name = "Result_ok", .off = 8 },
    .{ .name = "Result_tag", .off = 0 },
    .{ .name = "RwLockReadGuard_data", .off = 8 },
    .{ .name = "RwLockReadGuard_rwlock", .off = 0 },
    .{ .name = "RwLockWriteGuard_data", .off = 8 },
    .{ .name = "RwLockWriteGuard_rwlock", .off = 0 },
    .{ .name = "RwLock_data", .off = 8 },
    .{ .name = "RwLock_readers", .off = 0 },
    .{ .name = "RwLock_writing", .off = 4 },
    .{ .name = "SaFmtBuffer_cap", .off = 16 },
    .{ .name = "SaFmtBuffer_len", .off = 8 },
    .{ .name = "SaFmtBuffer_ptr", .off = 0 },
    .{ .name = "SaFmtOptions_base", .off = 0 },
    .{ .name = "SaFmtOptions_fill_byte", .off = 16 },
    .{ .name = "SaFmtOptions_flags", .off = 12 },
    .{ .name = "SaFmtOptions_min_width", .off = 4 },
    .{ .name = "SaFmtOptions_precision", .off = 8 },
    .{ .name = "SaFsMetadata_created_unix_sec", .off = 24 },
    .{ .name = "SaFsMetadata_kind", .off = 0 },
    .{ .name = "SaFsMetadata_len", .off = 8 },
    .{ .name = "SaFsMetadata_modified_unix_sec", .off = 16 },
    .{ .name = "SaFsMetadata_permissions", .off = 4 },
    .{ .name = "SaFsPermissions_mode", .off = 0 },
    .{ .name = "SaFsReadBuffer_cap", .off = 16 },
    .{ .name = "SaFsReadBuffer_len", .off = 8 },
    .{ .name = "SaFsReadBuffer_ptr", .off = 0 },
    .{ .name = "SaIoBuffer_cap", .off = 16 },
    .{ .name = "SaIoBuffer_len", .off = 8 },
    .{ .name = "SaIoBuffer_ptr", .off = 0 },
    .{ .name = "SaNetAddr_family", .off = 0 },
    .{ .name = "SaNetAddr_host_len", .off = 16 },
    .{ .name = "SaNetAddr_host_ptr", .off = 8 },
    .{ .name = "SaNetAddr_port", .off = 4 },
    .{ .name = "SaNetAddr_scope_id", .off = 24 },
    .{ .name = "SaNetError_code", .off = 0 },
    .{ .name = "SaNetError_platform", .off = 4 },
    .{ .name = "SaNetError_raw", .off = 8 },
    .{ .name = "SaNetError_status", .off = 12 },
    .{ .name = "SaNetIov_base", .off = 0 },
    .{ .name = "SaNetIov_len", .off = 8 },
    .{ .name = "SaProcessArgv_data", .off = 0 },
    .{ .name = "SaProcessArgv_len", .off = 8 },
    .{ .name = "SaRegexGroup_len", .off = 8 },
    .{ .name = "SaRegexGroup_ptr", .off = 0 },
    .{ .name = "SaRegexMatch_group_count", .off = 4 },
    .{ .name = "SaRegexMatch_groups", .off = 8 },
    .{ .name = "SaRegexMatch_matched", .off = 0 },
    .{ .name = "SaTermEpollEvent_data", .off = 8 },
    .{ .name = "SaTermEpollEvent_events", .off = 0 },
    .{ .name = "SaTermWinsize_col", .off = 2 },
    .{ .name = "SaTermWinsize_row", .off = 0 },
    .{ .name = "SaTermWinsize_xpixel", .off = 4 },
    .{ .name = "SaTermWinsize_ypixel", .off = 6 },
    .{ .name = "SaturatingI64_value", .off = 0 },
    .{ .name = "SaturatingU64_value", .off = 0 },
    .{ .name = "SendErrorU64_value", .off = 0 },
    .{ .name = "Slice_len", .off = 8 },
    .{ .name = "Slice_ptr", .off = 0 },
    .{ .name = "SystemTimeError_duration", .off = 0 },
    .{ .name = "SystemTime_nanos", .off = 0 },
    .{ .name = "Task_context", .off = 8 },
    .{ .name = "Task_future", .off = 0 },
    .{ .name = "Task_result", .off = 16 },
    .{ .name = "Task_state", .off = 24 },
    .{ .name = "Ticket_flags", .off = 7 },
    .{ .name = "Ticket_op_code", .off = 4 },
    .{ .name = "Ticket_pad", .off = 20 },
    .{ .name = "Ticket_payload", .off = 8 },
    .{ .name = "Ticket_payload_len", .off = 16 },
    .{ .name = "Ticket_proto", .off = 6 },
    .{ .name = "Ticket_slot_id", .off = 0 },
    .{ .name = "TimeDate_day", .off = 19 },
    .{ .name = "TimeDate_hour", .off = 20 },
    .{ .name = "TimeDate_millisecond", .off = 24 },
    .{ .name = "TimeDate_minute", .off = 21 },
    .{ .name = "TimeDate_month", .off = 18 },
    .{ .name = "TimeDate_second", .off = 22 },
    .{ .name = "TimeDate_unix_ms", .off = 0 },
    .{ .name = "TimeDate_unix_ns", .off = 8 },
    .{ .name = "TimeDate_year", .off = 16 },
    .{ .name = "TryFromIntError_code", .off = 0 },
    .{ .name = "TryFromSliceError_code", .off = 0 },
    .{ .name = "TryLockErrorU64_data", .off = 8 },
    .{ .name = "TryLockErrorU64_kind", .off = 0 },
    .{ .name = "TryLockErrorU64_poison", .off = 8 },
    .{ .name = "TryRecvError_kind", .off = 0 },
    .{ .name = "TryReserveErrorKind_kind", .off = 0 },
    .{ .name = "TryReserveErrorKind_layout", .off = 8 },
    .{ .name = "TrySendErrorU64_kind", .off = 0 },
    .{ .name = "TrySendErrorU64_value", .off = 8 },
    .{ .name = "TypeId_hi", .off = 8 },
    .{ .name = "TypeId_lo", .off = 0 },
    .{ .name = "Utf8Error_error_len", .off = 8 },
    .{ .name = "Utf8Error_valid_up_to", .off = 0 },
    .{ .name = "VecDeque_buf", .off = 0 },
    .{ .name = "VecDeque_cap", .off = 8 },
    .{ .name = "VecDeque_head", .off = 16 },
    .{ .name = "VecDeque_len", .off = 24 },
    .{ .name = "Vec_cap", .off = 8 },
    .{ .name = "Vec_data", .off = 0 },
    .{ .name = "Vec_len", .off = 16 },
    .{ .name = "Vec_ptr", .off = 0 },
    .{ .name = "WakeWakeByRefSlot", .off = 8 },
    .{ .name = "WakeWakeSlot", .off = 0 },
    .{ .name = "Wake_data", .off = 0 },
    .{ .name = "Wake_vtable", .off = 8 },
    .{ .name = "WakerCloneSlot", .off = 0 },
    .{ .name = "WakerDropSlot", .off = 24 },
    .{ .name = "WakerWakeByRefSlot", .off = 16 },
    .{ .name = "WakerWakeSlot", .off = 8 },
    .{ .name = "Waker_data", .off = 0 },
    .{ .name = "Waker_raw_data", .off = 0 },
    .{ .name = "Waker_raw_vtable", .off = 8 },
    .{ .name = "Waker_vtable", .off = 8 },
    .{ .name = "WeakBox_data", .off = 16 },
    .{ .name = "WeakBox_strong", .off = 0 },
    .{ .name = "WeakBox_weak", .off = 8 },
    .{ .name = "WrappingI64_value", .off = 0 },
    .{ .name = "WrappingU32_value", .off = 0 },
    .{ .name = "WrappingU64_value", .off = 0 },
};

fn fieldOffset(name: []const u8) ?i64 {
    for (field_offsets) |f| {
        if (std.mem.eql(u8, f.name, name)) return f.off;
    }
    return null;
}

fn parseOperand(tok_in: []const u8) Operand {
    var tok = std.mem.trim(u8, tok_in, " \t");
    // Capability prefixes on call/param operands (ebnf_cn.md:23): ^move and
    // *raw are bit copies in this backend; &borrow is handled below.
    // Instances: sa_std/core/sa_core.sa:59 `panic_msg(103, *%msg_ptr, ...)`.
    if (tok.len > 1 and (tok[0] == '^' or tok[0] == '*')) tok = std.mem.trim(u8, tok[1..], " \t");
    if (tok.len == 0) return .{ .imm = 0 };
    if (tok[0] == '&') return .{ .addr = plainName(std.mem.trim(u8, tok[1..], " \t")) };
    // A stand-alone signed field displacement (+0, +8) is an integer
    // operand. Standard layout declarations intentionally use that spelling.
    // Only a remaining name+offset expression is a frame-address operand.
    if (std.fmt.parseInt(i64, tok, 10)) |value| return .{ .imm = value } else |_| {}
    // SA u64 literals above i64::max keep their full bit pattern.
    if (std.fmt.parseInt(u64, tok, 10)) |value| return .{ .imm = @bitCast(value) } else |_| {}
    if (std.mem.indexOfScalar(u8, tok, '+')) |plus| {
        const name = std.mem.trim(u8, tok[0..plus], " \t");
        const off_text = std.mem.trim(u8, tok[plus + 1 ..], " \t");
        const off = std.fmt.parseInt(i64, off_text, 10) catch fieldOffset(off_text) orelse 0;
        return .{ .slot = .{ .name = name, .off = off } };
    }
    if (std.mem.indexOfAny(u8, tok, ".eE") != null) {
        if (std.fmt.parseFloat(f64, tok)) |value| return .{ .float = value } else |_| {}
    }
    return .{ .variable = tok };
}

test "asm operands distinguish a signed literal from a named slot displacement" {
    try std.testing.expectEqual(@as(i64, 0), parseOperand("+0").imm);
    try std.testing.expectEqual(@as(i64, 8), parseOperand("+8").imm);
    try std.testing.expectEqual(@as(i64, -8), parseOperand("-8").imm);
    try std.testing.expectEqual(@as(i64, -1), parseOperand("18446744073709551615").imm);
    try std.testing.expectEqualStrings("pair", parseOperand("pair+8").slot.name);
    try std.testing.expectEqual(@as(i64, 8), parseOperand("pair++8").slot.off);
}

/// Resolve `stack_alloc`/`alloc` size. Numeric literals arrive through #def
/// expansion; this table covers sa_std .sal size constants that can still
/// appear as bare symbols in a flattened .sa (slice.sal:1, hash.sal:1).
/// A genuinely runtime-sized operand (e.g. `stack_alloc elem_size`) would
/// need a dynamic frame, which the fixed-frame emitter cannot express
/// (GAPS_T4.md E); it conservatively reserves one slot.
fn stackAllocSize(text_in: []const u8) i64 {
    const text = std.mem.trim(u8, text_in, " \t");
    if (std.fmt.parseInt(i64, text, 10)) |n| return @max(n, 8) else |_| {}
    const known = [_]struct { name: []const u8, size: i64 }{
        .{ .name = "Slice_SIZE", .size = 16 },
        .{ .name = "Vec_SIZE", .size = 24 },
        .{ .name = "DefaultHasher_SIZE", .size = 8 },
    };
    for (known) |k| if (std.mem.eql(u8, text, k.name)) return k.size;
    return 8;
}

fn isDynamicStackSize(text_in: []const u8) bool {
    const text = std.mem.trim(u8, text_in, " \t");
    if (std.fmt.parseInt(i64, text, 10)) |_| return false else |_| {}
    return !std.mem.eql(u8, text, "Slice_SIZE") and !std.mem.eql(u8, text, "Vec_SIZE") and
        !std.mem.eql(u8, text, "DefaultHasher_SIZE");
}

fn isPointerReturningCall(rhs: []const u8, declared_ptr_returns: *const std.StringHashMap(void)) bool {
    if (!std.mem.startsWith(u8, rhs, "call ")) return false;
    const paren = std.mem.indexOfScalarPos(u8, rhs, 5, '(') orelse return false;
    const callee = std.mem.trim(u8, rhs[5..paren], " \t@");
    return declared_ptr_returns.contains(callee) or returnsPtr(callee);
}

// SLA emits `dst = add ptr, 0` for some pointer value copies. Keep
// provenance on an identity copy without treating scalar arithmetic as pointers.
fn isPointerIdentityAdd(func: *const Func, rhs: []const u8) bool {
    if (!std.mem.startsWith(u8, rhs, "add ")) return false;
    const args = rhs["add ".len..];
    const comma = std.mem.indexOfScalar(u8, args, ',') orelse return false;
    const lhs = std.mem.trim(u8, args[0..comma], " \t");
    const right = std.mem.trim(u8, args[comma + 1 ..], " \t");
    return (std.mem.eql(u8, right, "0") and func.heap_vars.contains(plainName(lhs))) or
        (std.mem.eql(u8, lhs, "0") and func.heap_vars.contains(plainName(right)));
}

fn collectVarNames(func: *Func, raw: []const u8, declared_ptr_returns: *const std.StringHashMap(void)) !void {
    const line = stripComment(raw);
    if (line.len == 0 or isOwnershipMarker(line) or isMacroDecl(line) or std.mem.endsWith(u8, line, ":")) return;
    if (checkedU64Call(line)) |macro| {
        var parts = std.mem.splitScalar(u8, macro.args, ',');
        for (0..2) |_| {
            const dest = plainName(std.mem.trim(u8, parts.next() orelse return error.BadOp, " \t"));
            if (dest.len == 0) return error.BadOp;
            _ = try func.reserve(dest, 8);
        }
        return;
    }
    if (sliceMacroCall(line)) |macro| {
        if (macro.kind == .init) return; // Writes an existing Slice, not a new destination.
        const comma = std.mem.indexOfScalar(u8, macro.args, ',') orelse return error.BadOp;
        const dest = plainName(std.mem.trim(u8, macro.args[0..comma], " \t"));
        if (dest.len == 0) return error.BadOp;
        _ = try func.reserve(dest, 8);
        if (macro.kind == .get_ptr) try func.heap_vars.put(dest, {});
        return;
    }
    if (expandDest(line)) |dest| {
        // seg-63 pointer builtins write their result into the FIRST macro
        // argument, not into a slot named after the macro. Reserving the
        // macro name leaves the real dest at offset 0 (%rbp), where a
        // PTR_BYTE_AT write would clobber the saved frame pointer.
        // expandDest returns the macro name plus its first operand ("PTR_X
        // tmp"), so match on the macro-name prefix.
        const ptr_builtin = std.mem.startsWith(u8, dest, "PTR_WRITE_U64 ") or
            std.mem.startsWith(u8, dest, "PTR_READ_U64 ") or
            std.mem.startsWith(u8, dest, "PTR_BYTE_ADD ") or
            std.mem.startsWith(u8, dest, "PTR_BYTE_AT ") or
            std.mem.startsWith(u8, dest, "PTR_SCAN_U8 ") or
            std.mem.startsWith(u8, dest, "PTR_SCAN_U8_PAIR ") or
            std.mem.startsWith(u8, dest, "PTR_SCAN_JSON_STR ") or
            std.mem.startsWith(u8, dest, "PTR_JSON_INDEX ") or
            std.mem.startsWith(u8, dest, "PTR_SKIP_WS ") or
            std.mem.startsWith(u8, dest, "PTR_WRITE_NODE ");
        if (ptr_builtin) {
            const rest = std.mem.trimStart(u8, line["EXPAND".len..], " \t");
            const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const tail = std.mem.trimStart(u8, rest[sp..], " \t");
            const end = std.mem.indexOfScalar(u8, tail, ',') orelse tail.len;
            const out_name = plainName(std.mem.trim(u8, tail[0..end], " \t"));
            if (out_name.len > 0 and isIdentChar(out_name[0])) {
                _ = try func.reserve(out_name, 8);
                if (std.mem.startsWith(u8, dest, "PTR_BYTE_ADD ")) try func.heap_vars.put(out_name, {});
            }
        } else if (isIdentChar(dest[0])) _ = try func.reserve(dest, 8);
        return;
    }
    const assignment = assignmentEquals(line);
    if (assignment == null and std.mem.startsWith(u8, line, "store ")) {
        const rest = line[6..];
        if (std.mem.indexOfScalar(u8, rest, ',')) |comma| {
            const target = parseOperand(rest[0..comma]);
            if (target == .slot) _ = try func.reserve(target.slot.name, 8);
            return;
        }
        // No comma means this is an assignment (store = X), not a store
        // instruction: fall through to the '=' branch below so the name
        // gets a slot.
    }
    if (assignment) |eq| {
        const dests = std.mem.trim(u8, line[0..eq], " \t");
        const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
        const stack_expr: ?[]const u8 = if (std.mem.startsWith(u8, rhs, "stack_alloc"))
            std.mem.trim(u8, rhs["stack_alloc".len..], " \t")
        else
            null;
        const dynamic = if (stack_expr) |e| isDynamicStackSize(e) else false;
        var size: i64 = 8;
        if (stack_expr) |e| size = stackAllocSize(e);
        var dest_it = std.mem.splitScalar(u8, dests, ',');
        while (dest_it.next()) |part| {
            const dest = std.mem.trim(u8, part, " \t");
            if (dest.len > 0 and isIdentChar(dest[0])) {
                _ = try func.reserve(dest, size);
                const is_ptr_rhs = std.mem.startsWith(u8, rhs, "alloc ") or
                    std.mem.startsWith(u8, rhs, "ptr_add ") or
                    (std.mem.startsWith(u8, rhs, "load ") and std.mem.endsWith(u8, rhs, " as ptr")) or
                    (std.mem.startsWith(u8, rhs, "bitcast ") and std.mem.endsWith(u8, rhs, " as ptr")) or
                    std.mem.endsWith(u8, rhs, " as ptr") or
                    (rhs.len > 0 and (rhs[0] == '*' or rhs[0] == '&')) or
                    isPointerReturningCall(rhs, declared_ptr_returns) or
                    isPointerIdentityAdd(func, rhs) or
                    func.heap_vars.contains(plainName(std.mem.trimStart(u8, rhs, "^ ")));
                if (is_ptr_rhs) try func.heap_vars.put(dest, {});
                if (stack_expr != null and !dynamic) try func.stack_vars.put(dest, {});
                if (dynamic) {
                    // The slot holds the runtime pointer, not the bytes.
                    try func.heap_vars.put(dest, {});
                    try func.dyn_stack.put(dest, stack_expr.?);
                }
            }
        }
    }
}

/// `@test "quoted name"():` needs a stable GNU-as label. Keep identifier
/// characters, map everything else to '_', and prefix a sequence number so
/// several quoted test names cannot collide.
fn declLabel(allocator: std.mem.Allocator, name: []const u8, seq: usize) ![]const u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    for (name) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '_' or c == '$')
            try out.append(c)
        else
            try out.append('_');
    }
    return try std.fmt.allocPrint(allocator, "sa_test_{d}_{s}", .{ seq, out.items });
}

/// SEG70: collect the identifiers mentioned on one source line. Tokenising
/// once per line keeps the liveness pass linear in the source size instead of
/// O(vars x lines). `%`/`$` are part of an identifier here (macro params).
fn lineTokens(line: []const u8, out: *std.array_list.Managed([]const u8)) !void {
    out.clearRetainingCapacity();
    var i: usize = 0;
    while (i < line.len) {
        if (isIdentChar(line[i])) {
            const start = i;
            i += 1;
            while (i < line.len and isIdentChar(line[i])) i += 1;
            try out.append(line[start..i]);
        } else i += 1;
    }
}

/// SEG86: collect `(src, dst)` body-index pairs for every loop back-edge.
/// The emitter lays blocks out in source order, so a branch whose target
/// label is defined earlier in `func.body` is a back-edge. Only source-level
/// labels/branches matter here: intrinsic loops (`PTR_SCAN_U8` et al.) use
/// synthetic labels generated at emission time and keep their state in
/// registers, never in `func.var_offsets`.
const BackEdge = struct { src: usize, dst: usize };

fn collectBackEdges(func: *Func, allocator: std.mem.Allocator) !std.array_list.Managed(BackEdge) {
    var edges = std.array_list.Managed(BackEdge).init(allocator);
    errdefer edges.deinit();

    var label_pos = std.StringHashMap(usize).init(allocator);
    defer label_pos.deinit();
    for (func.body.items, 0..) |raw, idx| {
        const line = stripComment(raw);
        if (line.len < 2 or line[line.len - 1] != ':') continue;
        const name = std.mem.trim(u8, line[0 .. line.len - 1], " \t");
        if (name.len != 0) try label_pos.put(name, idx);
    }

    for (func.body.items, 0..) |raw, idx| {
        const line = stripComment(raw);
        if (line.len == 0 or assignmentEquals(line) != null) continue;
        var branch_targets: []const u8 = undefined;
        if (hasHeadWord(line, "jmp")) {
            branch_targets = line[3..];
        } else if (hasHeadWord(line, "br_null")) {
            const arrow = std.mem.indexOf(u8, line, "->") orelse continue;
            branch_targets = line[arrow + 2 ..];
        } else if (isBranch(line)) {
            const arrow = std.mem.indexOf(u8, line, "->") orelse continue;
            branch_targets = line[arrow + 2 ..];
        } else continue;
        var parts = try splitOperandList(branch_targets, allocator);
        defer parts.deinit();
        for (parts.items) |part| {
            const name = std.mem.trim(u8, part, " \t");
            if (label_pos.get(name)) |dst| {
                if (dst < idx) try edges.append(.{ .src = idx, .dst = dst });
            }
        }
    }
    return edges;
}

/// SEG70: liveness-based stack-slot reuse, done in the emitter because only
/// the emitter knows the source-level variables behind an offset (the seg-57
/// peephole sees GNU-as text and cannot distinguish a dead scalar slot from a
/// stack array or an aliased address).
///
/// The live interval of a variable is the span between its first and last
/// appearance in the function body. Using *appearances* rather than a precise
/// def/use CFG is deliberately conservative for straight-line code: a later
/// mention keeps the slot occupied. That reasoning does NOT hold across a
/// back-edge (SEG86): the back-edge re-executes the loop header, so a value
/// defined before the loop and read in the header is still live after a
/// loop-body temporary's source-order last appearance. A variable whose
/// span overlaps a loop region [dst, src] is therefore marked loop-live and
/// its slot is never donated to another value. Variables whose address is
/// taken are pinned for the whole function.
fn reuseSlots(func: *Func) !void {
    const allocator = func.var_offsets.allocator;
    var back_edges = try collectBackEdges(func, allocator);
    defer back_edges.deinit();
    var tokens = std.array_list.Managed([]const u8).init(allocator);
    defer tokens.deinit();
    const Seen = struct { first: usize, last: usize, pinned: bool = false, loop_live: bool = false };
    var seen = std.StringHashMap(Seen).init(allocator);
    defer seen.deinit();

    // Parameters are spilled by the prologue before the first body line,
    // so their live interval starts at function entry even if the body
    // mentions them only later. Otherwise a short-lived local could reuse
    // (and clobber) a parameter slot before its first body read.
    for (func.params.items) |p| try seen.put(p, .{ .first = 0, .last = 0, .pinned = false });

    for (func.body.items, 0..) |raw, idx| {
        const line = stripComment(raw);
        try lineTokens(line, &tokens);
        for (tokens.items) |tok| {
            if (!func.var_offsets.contains(tok)) continue;
            const gop = try seen.getOrPut(tok);
            if (!gop.found_existing) gop.value_ptr.* = .{ .first = idx, .last = idx };
            gop.value_ptr.last = idx;
        }
        // `&v` (and `&mut v`) leaks the frame address; v's slot must stay put.
        var k: usize = 0;
        while (k < line.len) : (k += 1) {
            if (line[k] != '&') continue;
            var j = k + 1;
            while (j < line.len and (line[j] == ' ' or line[j] == '\t')) j += 1;
            if (j + 4 <= line.len and std.mem.startsWith(u8, line[j..], "mut ")) j += 4;
            const start = j;
            while (j < line.len and isIdentChar(line[j])) j += 1;
            if (j > start) {
                if (seen.getPtr(line[start..j])) |s| s.pinned = true;
            }
        }
    }

    // SEG86: a value whose source-order span overlaps any loop region may be
    // read again after the back-edge re-executes the header. Its slot must not
    // be recycled, even when a loop-body temporary's first appearance is
    // strictly after the value's last appearance in source order.
    if (back_edges.items.len != 0) {
        var lit = seen.iterator();
        while (lit.next()) |e| {
            const s = e.value_ptr;
            for (back_edges.items) |be| {
                if (s.first <= be.src and s.last >= be.dst) {
                    s.loop_live = true;
                    break;
                }
            }
        }
    }

    func.has_write_only = false;
    var wsit = seen.iterator();
    while (wsit.next()) |e| {
        if (e.value_ptr.first == e.value_ptr.last and func.var_offsets.contains(e.key_ptr.*)) {
            func.has_write_only = true;
            break;
        }
    }

    const Span = struct {
        name: []const u8,
        first_idx: usize,
        last_idx: usize,
        off: i64,
        size: i64,
        pinned: bool,
        loop_live: bool,
    };
    var spans = std.array_list.Managed(Span).init(allocator);
    defer spans.deinit();
    var sit = seen.iterator();
    while (sit.next()) |e| {
        const name = e.key_ptr.*;
        try spans.append(.{
            .name = name,
            .first_idx = e.value_ptr.first,
            .last_idx = e.value_ptr.last,
            .off = func.var_offsets.get(name) orelse continue,
            .size = func.var_sizes.get(name) orelse 8,
            // Textual last-use is not the lifetime of a frame object:
            // a later call may still use an address derived by ptr_add.
            .pinned = e.value_ptr.pinned or func.pinned_vars.contains(name),
            .loop_live = e.value_ptr.loop_live,
        });
    }
    const SpanLess = struct {
        fn lessThan(_: void, a: Span, b: Span) bool {
            if (a.first_idx != b.first_idx) return a.first_idx < b.first_idx;
            return std.mem.lessThan(u8, a.name, b.name);
        }
    };
    std.mem.sort(Span, spans.items, {}, SpanLess.lessThan);

    const Slot = struct { off: i64, last_idx: usize, size: i64, loop_live: bool = false };
    var free_slots = std.array_list.Managed(Slot).init(allocator);
    defer free_slots.deinit();
    for (spans.items) |sp| {
        // Pinned vars keep their original slot and never donate it.
        if (sp.pinned) continue;
        var chosen: ?usize = null;
        for (free_slots.items, 0..) |s, idx| {
            // SEG86: a slot owned by a loop-live value is never a donor. The
            // back-edge can return to a read of that value after this value's
            // source-order last appearance, so `last_idx < first_idx` alone is
            // not sufficient to prove the slot is dead.
            if (!s.loop_live and s.size == sp.size and s.last_idx < sp.first_idx) {
                chosen = idx;
                break;
            }
        }
        if (chosen) |idx| {
            try func.var_offsets.put(sp.name, free_slots.items[idx].off);
            free_slots.items[idx].last_idx = sp.last_idx;
            // A loop-live borrower makes the recycled slot loop-live too.
            if (sp.loop_live) free_slots.items[idx].loop_live = true;
        } else {
            try free_slots.append(.{ .off = sp.off, .last_idx = sp.last_idx, .size = sp.size, .loop_live = sp.loop_live });
        }
    }
    // Frame size follows the lowest offset actually still in use.
    var min_off: i64 = 0;
    var final_it = func.var_offsets.iterator();
    while (final_it.next()) |e| min_off = @min(min_off, e.value_ptr.*);
    func.next_offset = min_off;
}

/// SEG91 step 1: lower the active SA-IR body into machine IR and compute
/// precise CFG liveness. This call is a pure shadow analysis in the identity
/// step: no slot offset, no emitted line and no frame size is read from it.
fn buildMirForFunc(func: *Func) !void {
    const a = func.var_offsets.allocator;
    var inputs = std.array_list.Managed(mir.SlotInput).init(a);
    defer inputs.deinit();
    var it = func.var_offsets.iterator();
    while (it.next()) |e| {
        try inputs.append(.{
            .name = e.key_ptr.*,
            .size = func.var_sizes.get(e.key_ptr.*) orelse 8,
            // Share the same address-exposure facts as the legacy path.
            // This also protects the object from MIR-driven dead stores.
            .pinned = func.pinned_vars.contains(e.key_ptr.*),
        });
    }
    var body = std.array_list.Managed([]const u8).init(a);
    defer body.deinit();
    for (func.body.items) |raw| try body.append(stripComment(raw));
    func.mir = try mir.build(a, body.items, inputs.items, .{});
    // Parameters are spilled by the prologue before body line 0. Same rule
    // the legacy reuseSlots applies to its source-order spans.
    for (func.params.items) |p| {
        for (func.mir.?.slots, 0..) |s, i| {
            if (std.mem.eql(u8, s, p)) {
                func.mir.?.intervals[i].first = 0;
                break;
            }
        }
    }
}

fn computePinnedVars(func: *Func) !void {
    var sit = func.stack_vars.iterator();
    while (sit.next()) |e| try func.pinned_vars.put(e.key_ptr.*, {});
    var dit = func.dyn_stack.iterator();
    while (dit.next()) |e| try func.pinned_vars.put(e.key_ptr.*, {});
    for (func.body.items) |raw| {
        const line = stripComment(raw);
        if (line.len == 0 or isOwnershipMarker(line) or isMacroDecl(line)) continue;
        // `&v` / `&mut v` leaks frame address unless v is already a heap_var,
        // conservatively pin any variable appearing after `&`.
        var k: usize = 0;
        while (k < line.len) : (k += 1) {
            if (line[k] == '&') {
                var j = k + 1;
                while (j < line.len and (line[j] == ' ' or line[j] == '\t')) j += 1;
                if (j + 4 <= line.len and std.mem.startsWith(u8, line[j..], "mut ")) j += 4;
                const start = j;
                while (j < line.len and isIdentChar(line[j])) j += 1;
                if (j > start) {
                    const name = line[start..j];
                    if (func.var_offsets.contains(name)) try func.pinned_vars.put(name, {});
                }
            } else if (line[k] == '+') {
                // `name+off` on a non-heap variable indexes into its frame slot.
                var j = k;
                while (j > 0 and (line[j - 1] == ' ' or line[j - 1] == '\t')) j -= 1;
                var start = j;
                while (start > 0 and isIdentChar(line[start - 1])) start -= 1;
                if (start < j) {
                    const name = line[start..j];
                    if (func.var_offsets.contains(name) and !func.heap_vars.contains(name)) {
                        try func.pinned_vars.put(name, {});
                    }
                }
            }
        }
    }
}

fn isFloatOpLine(line: []const u8) bool {
    const eq = std.mem.indexOfScalar(u8, line, '=') orelse return false;
    const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
    return std.mem.startsWith(u8, rhs, "fadd ") or
        std.mem.startsWith(u8, rhs, "fsub ") or
        std.mem.startsWith(u8, rhs, "fmul ") or
        std.mem.startsWith(u8, rhs, "fdiv ") or
        std.mem.startsWith(u8, rhs, "fcmp_") or
        std.mem.startsWith(u8, rhs, "uitofp ") or
        std.mem.startsWith(u8, rhs, "sitofp ") or
        std.mem.startsWith(u8, rhs, "fptosi ") or
        std.mem.startsWith(u8, rhs, "fpext ") or
        std.mem.startsWith(u8, rhs, "fptrunc ") or
        std.mem.startsWith(u8, rhs, "fneg ");
}

/// Only large, strictly scalar loop leaves amortize a dedicated register home.
/// Reject unknown operations or ABI shapes rather than assuming caller-saved
/// or scratch behavior. All selected homes remain distinct for the entire call.
fn hostedScalarLoopLeaf(func: *const Func) bool {
    if (!opt_config.hosted_heap or func.params.items.len > 6 or func.mir == null or
        func.mir.?.back_edges == 0 or func.dyn_stack.count() != 0) return false;
    var scalar_ops: usize = 0;
    for (func.body.items) |raw| {
        const line = stripComment(raw);
        // Canonical hosted imports interleave source-location records with
        // instructions. These lines are dropped by structural MIR and emission.
        if (line.len == 0 or isOwnershipMarker(line) or std.mem.endsWith(u8, line, ":") or
            std.mem.startsWith(u8, line, "#loc ") or std.mem.startsWith(u8, line, "#def ")) continue;
        if (assignmentEquals(line)) |eq| {
            const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
            const op = firstWord(rhs);
            if (!isOp(op, &.{ "add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "and", "or", "xor", "shl", "lshr", "ashr", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge", "eq", "ne", "ptr_add", "load", "stack_alloc", "zext", "sext", "trunc", "bitcast", "select" })) {
                const tail = std.mem.trim(u8, rhs[op.len..], " \t");
                if (tail.len != 0 and !std.mem.startsWith(u8, tail, "as ")) return false;
                if (!func.var_offsets.contains(plainName(op)) and immOf(parseOperand(op)) == null) return false;
            }
        } else if (!isOp(firstWord(line), &.{ "br", "br_null", "jmp", "return", "ret", "store" }) and
            !std.mem.startsWith(u8, line, "panic(")) return false;
        scalar_ops += 1;
    }
    return scalar_ops >= 48;
}

/// Assign callee-saved registers (`%rbx, %r12, %r13, %r14, %r15`) to the hottest
/// non-pinned scalar variables. Because callee-saved registers survive `call`,
/// `EXPAND`, and arbitrary loops untouched, this works on functions with
/// branches, back-edges, calls, and intrinsics with zero spill/reload traffic.
fn assignCalleeRegs(func: *Func) !void {
    const hosted_leaf = !ra_emission_allowed and hostedScalarLoopLeaf(func);
    if (!use_linear_scan_ra or (!ra_emission_allowed and !hosted_leaf) or func.dyn_stack.count() != 0) {
        lsra_fallback_count += 1;
        return;
    }
    const alloc = func.var_offsets.allocator;
    var float_vars = std.StringHashMap(void).init(alloc);
    defer float_vars.deinit();
    var tokens = std.array_list.Managed([]const u8).init(alloc);
    defer tokens.deinit();

    var back_edges = try collectBackEdges(func, alloc);
    defer back_edges.deinit();

    const Stat = struct {
        defs: usize = 0,
        uses: usize = 0,
        weighted_refs: usize = 0,
        const_init: bool = false,
        blocks: usize = 0,
        last_block: usize = std.math.maxInt(usize),
    };
    var stats = std.StringHashMap(Stat).init(alloc);
    defer stats.deinit();

    for (func.params.items) |p| {
        try stats.put(p, .{ .defs = 1, .uses = 0, .weighted_refs = 1, .blocks = 1, .last_block = 0 });
    }

    var cur_block: usize = 0;
    for (func.body.items, 0..) |raw, idx| {
        const line = stripComment(raw);
        if (line.len == 0 or isOwnershipMarker(line) or isMacroDecl(line) or std.mem.startsWith(u8, line, "#") or std.mem.startsWith(u8, line, "[")) continue;
        if (std.mem.endsWith(u8, line, ":")) {
            cur_block += 1;
            continue;
        }
        if (isFloatOpLine(line)) {
            try lineTokens(line, &tokens);
            for (tokens.items) |tok| {
                if (func.var_offsets.contains(tok)) try float_vars.put(tok, {});
            }
        }
        // Exclude cmpxchg destinations from register homes.
        if (std.mem.indexOf(u8, line, " = cmpxchg ")) |eq| {
            var dit = std.mem.splitScalar(u8, std.mem.trim(u8, line[0..eq], " \t"), ',');
            while (dit.next()) |part| {
                const d = std.mem.trim(u8, part, " \t");
                if (d.len > 0) try float_vars.put(d, {});
            }
        }
        var depth: usize = 0;
        for (back_edges.items) |be| {
            if (idx >= be.dst and idx <= be.src) depth += 1;
        }
        const weight: usize = 1 + depth * 16;

        // Track def vs uses.
        var def_name: ?[]const u8 = null;
        var def_const = false;
        if (expandDest(line)) |_| {
            const rest = std.mem.trimStart(u8, line["EXPAND".len..], " \t");
            const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const tail = std.mem.trimStart(u8, rest[sp..], " \t");
            const end = std.mem.indexOfScalar(u8, tail, ',') orelse tail.len;
            const out_name = plainName(std.mem.trim(u8, tail[0..end], " \t"));
            if (func.var_offsets.contains(out_name)) def_name = out_name;
        } else if (std.mem.indexOfScalar(u8, line, '=')) |eq| {
            const d = firstWord(std.mem.trim(u8, line[0..eq], " \t"));
            if (func.var_offsets.contains(d)) {
                def_name = d;
                const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
                def_const = immOf(parseOperand(rhs)) != null;
            }
        }

        try lineTokens(line, &tokens);
        for (tokens.items, 0..) |tok, ti| {
            if (!func.var_offsets.contains(tok)) continue;
            const gop = try stats.getOrPut(tok);
            if (!gop.found_existing) gop.value_ptr.* = .{};
            const st = gop.value_ptr;
            if (st.last_block != cur_block) {
                st.blocks += 1;
                st.last_block = cur_block;
            }
            if (ti == 0 and def_name != null and std.mem.eql(u8, tok, def_name.?)) {
                st.defs += 1;
                if (st.defs == 1 and def_const) st.const_init = true else st.const_init = false;
            } else {
                st.uses += 1;
                st.weighted_refs += weight;
            }
        }
        if (assignmentEquals(line) == null and (isBranch(line) or hasHeadWord(line, "br_null") or
            hasHeadWord(line, "jmp") or hasHeadWord(line, "return") or std.mem.eql(u8, line, "ret")))
        {
            cur_block += 1;
        }
    }

    const Cand = struct { name: []const u8, score: usize, mir_idx: ?usize };
    var cands = std.array_list.Managed(Cand).init(alloc);
    defer cands.deinit();

    var it = stats.iterator();
    while (it.next()) |e| {
        const name = e.key_ptr.*;
        const st = e.value_ptr.*;
        if (st.uses == 0) continue;
        if (st.defs == 1 and st.const_init and st.blocks <= 1) continue;
        if ((func.var_sizes.get(name) orelse 8) != 8) continue;
        if (func.pinned_vars.contains(name)) continue;
        if (float_vars.contains(name)) continue;
        if (func.var_width.get(name)) |w| {
            if (w.len > 0 and w[0] == 'f') continue;
        }
        const m_idx = if (func.mir) |*m| indexOfSlot(m, name) else null;
        if (func.mir) |*m| {
            if (m_idx) |mi| {
                if (m.isNeverRead(mi)) continue;
            }
        }
        try cands.append(.{ .name = name, .score = st.weighted_refs, .mir_idx = m_idx });
    }

    if (cands.items.len == 0) {
        lsra_fallback_count += 1;
        return;
    }

    std.mem.sort(Cand, cands.items, {}, struct {
        fn lessThan(_: void, a: Cand, b: Cand) bool {
            if (a.score != b.score) return a.score > b.score;
            return std.mem.lessThan(u8, a.name, b.name);
        }
    }.lessThan);

    if (hosted_leaf) {
        // No sharing by interval, no caller-saved register, no incoming stack
        // argument: just place the most repeatedly used values in SysV homes.
        // Others keep their original stack path; save/restore is already emitted.
        for (cands.items[0..@min(cands.items.len, lsra.REG_COUNT)], 0..) |c, r| {
            if (c.score < 3) break;
            try func.reg_homes.put(c.name, lsra.reg_names[r]);
            func.used_callee_regs[r] = true;
        }
        return;
    }
    if (func.mir) |*m| {
        var is_param = try alloc.alloc(bool, m.slots.len);
        defer alloc.free(is_param);
        @memset(is_param, false);
        for (func.params.items) |p| {
            if (indexOfSlot(m, p)) |pi| is_param[pi] = true;
        }

        var crosses_clobber = try alloc.alloc(bool, m.slots.len);
        defer alloc.free(crosses_clobber);
        @memset(crosses_clobber, false);
        for (m.slots, 0..) |_, si| {
            if (is_param[si]) crosses_clobber[si] = true;
        }
        const w = m.words_per_block;
        for (m.ops, 0..) |op, oi| {
            const oline = stripComment(func.body.items[op.pos]);
            const clobbers = std.mem.startsWith(u8, oline, "call ") or
                std.mem.startsWith(u8, oline, "call_indirect ") or
                std.mem.indexOf(u8, oline, " = call ") != null or
                std.mem.indexOf(u8, oline, " = call_indirect ") != null or
                std.mem.startsWith(u8, oline, "memcpy ") or
                std.mem.startsWith(u8, oline, "memset ") or
                std.mem.startsWith(u8, oline, "memmove ") or
                std.mem.startsWith(u8, oline, "panic") or
                std.mem.indexOf(u8, oline, " = atomic_rmw_") != null or
                std.mem.startsWith(u8, oline, "EXPAND PTR_SCAN_") or
                std.mem.startsWith(u8, oline, "EXPAND PTR_SKIP_WS ") or
                std.mem.startsWith(u8, oline, "EXPAND PTR_JSON_INDEX ");
            if (!clobbers) continue;
            const base = oi * w;
            for (0..m.slots.len) |si| {
                if (mir.Mir.getBit(m.op_live[base..], si)) crosses_clobber[si] = true;
            }
            for (op.uses) |u| crosses_clobber[u] = true;
        }

        var occupants: [lsra.REG_COUNT]std.array_list.Managed(usize) = undefined;
        for (&occupants) |*occ| occ.* = std.array_list.Managed(usize).init(alloc);
        defer for (&occupants) |*occ| occ.deinit();

        var caller_occ: [lsra.CALLER_REG_COUNT]std.array_list.Managed(usize) = undefined;
        for (&caller_occ) |*occ| occ.* = std.array_list.Managed(usize).init(alloc);
        defer for (&caller_occ) |*occ| occ.deinit();

        // Pass 1: allocate variables that cross clobbers/calls/params into
        // callee-saved registers first so short-lived temps don't steal them.
        for (cands.items) |c| {
            const ci = c.mir_idx orelse continue;
            if (!crosses_clobber[ci]) continue;
            for (0..lsra.REG_COUNT) |r| {
                var ok = true;
                for (occupants[r].items) |oi| {
                    if ((is_param[oi] and is_param[ci]) or !m.regSetsDisjoint(oi, ci)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    try occupants[r].append(ci);
                    try func.reg_homes.put(c.name, lsra.reg_names[r]);
                    func.used_callee_regs[r] = true;
                    break;
                }
            }
        }
        // Pass 2: allocate non-clobber-crossing variables into any remaining
        // callee-saved slots first, then overflow into caller-saved regs.
        for (cands.items) |c| {
            const ci = c.mir_idx orelse continue;
            if (crosses_clobber[ci]) continue;
            var placed = false;
            for (0..lsra.REG_COUNT) |r| {
                var ok = true;
                for (occupants[r].items) |oi| {
                    if (!m.regSetsDisjoint(oi, ci)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    try occupants[r].append(ci);
                    try func.reg_homes.put(c.name, lsra.reg_names[r]);
                    func.used_callee_regs[r] = true;
                    placed = true;
                    break;
                }
            }
            if (!placed) {
                for (0..lsra.CALLER_REG_COUNT) |r| {
                    var ok = true;
                    for (caller_occ[r].items) |oi| {
                        if (!m.regSetsDisjoint(oi, ci)) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        try caller_occ[r].append(ci);
                        try func.reg_homes.put(c.name, lsra.caller_reg_names[r]);
                        break;
                    }
                }
            }
        }
    } else {
        var r: usize = 0;
        for (cands.items) |c| {
            if (r >= lsra.REG_COUNT) break;
            try func.reg_homes.put(c.name, lsra.reg_names[r]);
            func.used_callee_regs[r] = true;
            r += 1;
        }
    }
}

fn isLeafInlinable(func: *const Func) bool {
    if (func.fallible or func.params.items.len > 6) return false;
    if (func.stack_vars.count() != 0 or func.dyn_stack.count() != 0) return false;
    var active: usize = 0;
    for (func.body.items) |raw| {
        const line = stripComment(raw);
        if (line.len == 0 or isOwnershipMarker(line) or std.mem.startsWith(u8, line, "#")) continue;
        if (isMacroDecl(line) or std.mem.startsWith(u8, line, "[")) return false;
        if (line.len >= 2 and line[0] == '$') return false;
        if (std.mem.startsWith(u8, line, "call ") or std.mem.startsWith(u8, line, "call_indirect ")) return false;
        if (std.mem.indexOf(u8, line, " = call ") != null or std.mem.indexOf(u8, line, " = call_indirect ") != null) return false;
        if (std.mem.indexOf(u8, line, "stack_alloc") != null or std.mem.indexOf(u8, line, " = alloc ") != null) return false;
        if (std.mem.indexOf(u8, line, " = cmpxchg ") != null or std.mem.startsWith(u8, line, "panic")) return false;
        var k: usize = 0;
        while (k < line.len) : (k += 1) {
            if (line[k] == '&') {
                var j = k + 1;
                while (j < line.len and (line[j] == ' ' or line[j] == '\t')) j += 1;
                if (j + 4 <= line.len and std.mem.startsWith(u8, line[j..], "mut ")) j += 4;
                const start = j;
                while (j < line.len and isIdentChar(line[j])) j += 1;
                if (j > start and func.var_offsets.contains(line[start..j])) return false;
            } else if (line[k] == '+') {
                var j = k;
                while (j > 0 and (line[j - 1] == ' ' or line[j - 1] == '\t')) j -= 1;
                var start = j;
                while (start > 0 and isIdentChar(line[start - 1])) start -= 1;
                if (start < j) {
                    const name = line[start..j];
                    if (func.var_offsets.contains(name) and !func.heap_vars.contains(name)) return false;
                }
            }
        }
        active += 1;
        if (active > 45) return false;
    }
    return active > 0;
}

fn renameLeafVars(allocator: std.mem.Allocator, text: []const u8, vars: *const std.StringHashMap(i64), pfx: []const u8) ![]const u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    var i: usize = 0;
    while (i < text.len) {
        if (isIdentChar(text[i])) {
            const start = i;
            i += 1;
            while (i < text.len and isIdentChar(text[i])) i += 1;
            const tok = text[start..i];
            const prev_special = start > 0 and (text[start - 1] == '@' or text[start - 1] == '#' or text[start - 1] == '+');
            if (!prev_special and vars.contains(tok)) {
                try out.appendSlice(pfx);
            }
            try out.appendSlice(tok);
        } else {
            try out.append(text[i]);
            i += 1;
        }
    }
    return out.items;
}

fn inlineMicroFuncs(allocator: std.mem.Allocator, funcs: *std.array_list.Managed(Func), declared_ptr_returns: *const std.StringHashMap(void)) !void {
    var by_name = std.StringHashMap(usize).init(allocator);
    defer by_name.deinit();
    for (funcs.items, 0..) |*f, idx| {
        if (isLeafInlinable(f)) try by_name.put(f.name, idx);
    }
    if (by_name.count() == 0) return;

    var inl_seq: usize = 0;
    for (funcs.items) |*caller| {
        if (caller.body.items.len >= 4000) continue;
        var changed = false;
        var new_body = std.array_list.Managed([]const u8).init(allocator);
        for (caller.body.items) |raw| {
            const line = stripComment(raw);
            var call_dest: ?[]const u8 = null;
            var call_text: ?[]const u8 = null;
            if (std.mem.startsWith(u8, line, "call ")) {
                call_text = line[5..];
            } else if (std.mem.indexOfScalar(u8, line, '=')) |eq| {
                const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
                if (std.mem.startsWith(u8, rhs, "call ")) {
                    call_dest = firstWord(std.mem.trim(u8, line[0..eq], " \t"));
                    call_text = rhs[5..];
                }
            }
            var inlined = false;
            if (call_text) |ct| blk: {
                const open = std.mem.indexOfScalar(u8, ct, '(') orelse break :blk;
                const close = std.mem.lastIndexOfScalar(u8, ct, ')') orelse break :blk;
                const callee_name = plainName(std.mem.trim(u8, ct[0..open], " \t@"));
                if (std.mem.eql(u8, callee_name, caller.name)) break :blk;
                const f_idx = by_name.get(callee_name) orelse break :blk;
                const callee = &funcs.items[f_idx];
                const args = try splitOperandList(ct[open + 1 .. close], allocator);
                if (args.items.len != callee.params.items.len) break :blk;
                if (caller.body.items.len + new_body.items.len >= 4000) break :blk;

                const pfx = try std.fmt.allocPrint(allocator, "__inl_{d}_", .{inl_seq});
                inl_seq += 1;

                for (callee.params.items, args.items) |param, arg| {
                    const atrim = std.mem.trim(u8, arg, " \t");
                    if (callee.heap_vars.contains(param)) {
                        if (atrim.len > 0 and atrim[0] == '&') {
                            try new_body.append(try std.fmt.allocPrint(allocator, "    {s}{s} = {s}", .{ pfx, param, atrim }));
                        } else {
                            var acap = atrim;
                            if (acap.len > 1 and (acap[0] == '^' or acap[0] == '*')) acap = std.mem.trim(u8, acap[1..], " \t");
                            try new_body.append(try std.fmt.allocPrint(allocator, "    {s}{s} = *{s}", .{ pfx, param, acap }));
                        }
                    } else {
                        try new_body.append(try std.fmt.allocPrint(allocator, "    {s}{s} = {s}", .{ pfx, param, atrim }));
                    }
                }

                // Count active lines in callee to detect non-trailing returns.
                var last_active_idx: usize = 0;
                for (callee.body.items, 0..) |craw, ci| {
                    const cl = stripComment(craw);
                    if (cl.len == 0 or isOwnershipMarker(cl) or std.mem.startsWith(u8, cl, "#")) continue;
                    last_active_idx = ci;
                }
                var need_exit = false;
                for (callee.body.items, 0..) |craw, ci| {
                    const cl = stripComment(craw);
                    if (cl.len == 0 or isOwnershipMarker(cl) or std.mem.startsWith(u8, cl, "#")) continue;
                    if (std.mem.endsWith(u8, cl, ":")) {
                        const lbl = std.mem.trimEnd(u8, cl, ":");
                        try new_body.append(try std.fmt.allocPrint(allocator, "{s}{s}:", .{ pfx, lbl }));
                        continue;
                    }
                    if (std.mem.startsWith(u8, cl, "jmp")) {
                        const tgt = std.mem.trim(u8, cl[3..], " \t");
                        try new_body.append(try std.fmt.allocPrint(allocator, "    jmp {s}{s}", .{ pfx, tgt }));
                        continue;
                    }
                    if (std.mem.startsWith(u8, cl, "br_null")) {
                        const arrow = std.mem.indexOf(u8, cl, "->") orelse break :blk;
                        const cond = try renameLeafVars(allocator, std.mem.trim(u8, cl[7..arrow], " \t"), &callee.var_offsets, pfx);
                        const tgts = try splitOperandList(cl[arrow + 2 ..], allocator);
                        if (tgts.items.len < 2) break :blk;
                        try new_body.append(try std.fmt.allocPrint(allocator, "    br_null {s} -> {s}{s}, {s}{s}", .{ cond, pfx, tgts.items[0], pfx, tgts.items[1] }));
                        continue;
                    }
                    if (isBranch(cl)) {
                        const arrow = std.mem.indexOf(u8, cl, "->") orelse break :blk;
                        const cond = try renameLeafVars(allocator, std.mem.trim(u8, cl[2..arrow], " \t"), &callee.var_offsets, pfx);
                        const tgts = try splitOperandList(cl[arrow + 2 ..], allocator);
                        if (tgts.items.len < 2) break :blk;
                        try new_body.append(try std.fmt.allocPrint(allocator, "    br {s} -> {s}{s}, {s}{s}", .{ cond, pfx, tgts.items[0], pfx, tgts.items[1] }));
                        continue;
                    }
                    if (std.mem.eql(u8, cl, "ret")) {
                        if (ci != last_active_idx) {
                            try new_body.append(try std.fmt.allocPrint(allocator, "    jmp {s}EXIT", .{pfx}));
                            need_exit = true;
                        }
                        continue;
                    }
                    if (std.mem.startsWith(u8, cl, "return")) {
                        const rest = std.mem.trim(u8, cl[6..], " \t");
                        if (call_dest) |cd| {
                            if (rest.len != 0) {
                                const rrest = try renameLeafVars(allocator, rest, &callee.var_offsets, pfx);
                                if (callee.returns_ptr or callee.heap_vars.contains(plainName(rest))) {
                                    if (rrest[0] == '&' or rrest[0] == '*')
                                        try new_body.append(try std.fmt.allocPrint(allocator, "    {s} = {s}", .{ cd, rrest }))
                                    else
                                        try new_body.append(try std.fmt.allocPrint(allocator, "    {s} = *{s}", .{ cd, rrest }));
                                } else {
                                    try new_body.append(try std.fmt.allocPrint(allocator, "    {s} = {s}", .{ cd, rrest }));
                                }
                            }
                        }
                        if (ci != last_active_idx) {
                            try new_body.append(try std.fmt.allocPrint(allocator, "    jmp {s}EXIT", .{pfx}));
                            need_exit = true;
                        }
                        continue;
                    }
                    try new_body.append(try renameLeafVars(allocator, craw, &callee.var_offsets, pfx));
                }
                if (need_exit) {
                    try new_body.append(try std.fmt.allocPrint(allocator, "{s}EXIT:", .{pfx}));
                }
                inlined = true;
                changed = true;
            }
            if (!inlined) try new_body.append(raw);
        }
        if (changed) {
            caller.body = new_body;
            for (new_body.items) |nraw| try collectVarNames(caller, nraw, declared_ptr_returns);
        } else {
            new_body.deinit();
        }
    }
}

fn frameSize(func: *const Func) i64 {
    return std.mem.alignForward(i64, -func.next_offset, 16);
}

/// Verify that no two distinct variables that were assigned the same frame
/// offset have overlapping precise live intervals. This is the runtime
/// assertion behind the step-2 slot assignment: if MIR liveness were unsound,
/// the checksum would drift; this catches it at emit time.
fn verifyPreciseSharing(func: *const Func) !void {
    const m = &func.mir.?;
    var names = std.array_list.Managed([]const u8).init(func.var_offsets.allocator);
    defer names.deinit();
    var it = func.var_offsets.iterator();
    while (it.next()) |e| try names.append(e.key_ptr.*);
    for (names.items, 0..) |a, i| {
        for (names.items[0..i]) |b| {
            if (func.var_offsets.get(a).? != func.var_offsets.get(b).?) continue;
            const ia = indexOfSlot(m, a) orelse continue;
            const ib = indexOfSlot(m, b) orelse continue;
            if (!m.regSetsDisjoint(ia, ib)) return error.UnsoundSlotSharing;
        }
    }
}

fn indexOfSlot(m: *const mir.Mir, name: []const u8) ?usize {
    for (m.slots, 0..) |s, i| if (std.mem.eql(u8, s, name)) return i;
    return null;
}

/// SEG91 step 2: linear scan over precise machine-IR live intervals. Same
/// size-class / pinned / back-edge rules as the byte-identical `reuseSlots`,
/// but the live interval is a CFG dataflow result instead of a source-order
/// first/last mention span. Slots with no live point are kept in their own
/// frame slot (their stores are still emitted) and cannot donate or borrow.
fn reuseSlotsPrecise(func: *Func) !void {
    const allocator = func.var_offsets.allocator;
    const m = &func.mir.?;
    const Span = struct {
        name: []const u8,
        first_idx: usize,
        last_idx: usize,
        off: i64,
        size: i64,
        pinned: bool,
        loop_live: bool,
    };
    var spans = std.array_list.Managed(Span).init(allocator);
    defer spans.deinit();
    var it = func.var_offsets.iterator();
    while (it.next()) |e| {
        const name = e.key_ptr.*;
        const idx = indexOfSlot(m, name) orelse continue;
        const iv = m.intervals[idx];
        const dead = iv.first > iv.last;
        const orig = func.orig_offsets.get(name) orelse e.value_ptr.*;
        // A dead slot still has its store emitted, so it must never be
        // donated to (or borrow) a live slot. Keep its own frame offset.
        try spans.append(.{
            .name = name,
            .first_idx = if (dead) 0 else iv.first,
            .last_idx = if (dead) std.math.maxInt(usize) else iv.last,
            .off = orig,
            .size = func.var_sizes.get(name) orelse 8,
            .pinned = m.slot_pinned[idx] or dead,
            .loop_live = m.slot_pinned[idx] or dead or iv.live_at_backedge,
        });
    }
    const SpanLess = struct {
        fn lessThan(_: void, a: Span, b: Span) bool {
            if (a.first_idx != b.first_idx) return a.first_idx < b.first_idx;
            return std.mem.lessThan(u8, a.name, b.name);
        }
    };
    std.mem.sort(Span, spans.items, {}, SpanLess.lessThan);

    const Slot = struct {
        off: i64,
        last_idx: usize,
        size: i64,
        loop_live: bool = false,
        occupants: std.array_list.Managed(usize),
    };
    var free_slots = std.array_list.Managed(Slot).init(allocator);
    defer free_slots.deinit();
    for (spans.items) |sp| {
        if (sp.pinned) {
            try func.var_offsets.put(sp.name, sp.off);
            continue;
        }
        var chosen: ?usize = null;
        const sp_idx = indexOfSlot(m, sp.name) orelse continue;
        for (free_slots.items, 0..) |s, idx| {
            if (s.loop_live or s.size != sp.size) continue;
            var ok = true;
            for (s.occupants.items) |occ| {
                // Emission can still write a dead definition. Sharing
                // must account for those writes as well as live values.
                if (!m.regSetsDisjoint(occ, sp_idx)) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                chosen = idx;
                break;
            }
        }
        if (chosen) |idx| {
            try func.var_offsets.put(sp.name, free_slots.items[idx].off);
            free_slots.items[idx].last_idx = sp.last_idx;
            try free_slots.items[idx].occupants.append(sp_idx);
            if (sp.loop_live) free_slots.items[idx].loop_live = true;
        } else {
            // Restore the original distinct offset. The legacy reuse pass
            // already collapsed offsets in `var_offsets`; without this reset
            // a non-donor would silently inherit a legacy (unsound) slot.
            try func.var_offsets.put(sp.name, sp.off);
            try free_slots.append(.{ .off = sp.off, .last_idx = sp.last_idx, .size = sp.size, .loop_live = sp.loop_live, .occupants = blk: {
                var occ = std.array_list.Managed(usize).init(allocator);
                try occ.append(sp_idx);
                break :blk occ;
            } });
        }
    }
    var min_off: i64 = 0;
    var final_it = func.var_offsets.iterator();
    while (final_it.next()) |e| min_off = @min(min_off, e.value_ptr.*);
    func.next_offset = min_off;
    try verifyPreciseSharing(func);
}

/// Apply the precise assignment only when it strictly reduces the frame.
/// `parse_value` is the known Q1 case where source-order spans beat precise
/// liveness on a huge flattened body; falling back keeps step 2 monotone
/// against the byte-identical base on every shape.
fn chooseSlotAssignment(func: *Func) !bool {
    // SEG94: seg-92's precise live sets under-approximate liveness across a
    // back edge (two slots that are not co-live in the acyclic projection
    // are redefined on successive loop iterations). The emit-time sharing
    // assertion cannot see a use that liveness missed. Keep seg-86's
    // sound loop_live frame on every loop function and count the fallback.
    if (func.mir != null and func.mir.?.back_edges != 0) {
        precise_fallback_count += 1;
        return false;
    }
    var legacy_offsets = std.StringHashMap(i64).init(func.var_offsets.allocator);
    var copy_it = func.var_offsets.iterator();
    while (copy_it.next()) |e| try legacy_offsets.put(e.key_ptr.*, e.value_ptr.*);
    const legacy_next = func.next_offset;
    const legacy_has_write_only = func.has_write_only;
    try reuseSlotsPrecise(func);
    const precise_frame = frameSize(func);
    const legacy_frame = std.mem.alignForward(i64, -legacy_next, 16);
    if (precise_frame >= legacy_frame) {
        func.var_offsets = legacy_offsets;
        func.next_offset = legacy_next;
        func.has_write_only = legacy_has_write_only;
        return false;
    }
    return true;
}

// SLA spills pointer parameters with a three-line prologue using the same
// name for the incoming pointer and its new stack home. Keep separate names
// so stack-home classification does not apply to the incoming copy.
fn separatePointerParamHomes(func: *Func) !void {
    const allocator = func.var_offsets.allocator;
    for (func.params.items) |*param| {
        const name = param.*;
        if (!func.heap_vars.contains(name)) continue;
        for (func.body.items, 0..) |raw, index| {
            const line = stripComment(raw);
            var tokens = std.array_list.Managed([]const u8).init(allocator);
            defer tokens.deinit();
            try lineTokens(line, &tokens);
            var mentions = false;
            for (tokens.items) |token| {
                if (std.mem.eql(u8, plainName(token), name)) {
                    mentions = true;
                    break;
                }
            }
            if (!mentions) continue;
            // Only handle the first use when it has the exact compiler spill
            // shape; handwritten functions and earlier uses are left alone.
            if (index + 2 >= func.body.items.len) break;
            const eq = assignmentEquals(line) orelse break;
            if (!std.mem.eql(u8, std.mem.trim(u8, line[eq + 1 ..], " \t"), name)) break;
            const temp = std.mem.trim(u8, line[0..eq], " \t");
            if (temp.len == 0 or std.mem.indexOfScalar(u8, temp, ',') != null or std.mem.eql(u8, temp, name)) break;
            const alloc_line = try std.fmt.allocPrint(allocator, "{s} = stack_alloc 8", .{name});
            if (!std.mem.eql(u8, stripComment(func.body.items[index + 1]), alloc_line)) break;
            const write_line = try std.fmt.allocPrint(allocator, "store {s}+0, {s} as ptr", .{ name, temp });
            if (!std.mem.eql(u8, stripComment(func.body.items[index + 2]), write_line)) break;
            var suffix: usize = 0;
            const incoming = while (true) : (suffix += 1) {
                const candidate = try std.fmt.allocPrint(allocator, "__asm_incoming_{s}_{d}", .{ name, suffix });
                if (func.var_offsets.contains(candidate)) continue;
                for (func.body.items) |body_line| {
                    if (std.mem.indexOf(u8, body_line, candidate) != null) break;
                } else break candidate;
            };
            _ = func.heap_vars.remove(name);
            _ = try func.reserve(incoming, 8);
            try func.heap_vars.put(incoming, {});
            param.* = incoming;
            func.body.items[index] = try std.fmt.allocPrint(allocator, "{s} = {s}", .{ temp, incoming });
            break;
        }
    }
}

fn signatureReturnsPtr(tail: []const u8) bool {
    const arrow = std.mem.lastIndexOf(u8, tail, "->") orelse return false;
    const rt = std.mem.trim(u8, std.mem.trimEnd(u8, tail[arrow + 2 ..], ":!"), " \t^*&");
    return std.mem.eql(u8, rt, "ptr");
}

fn parseFuncs(allocator: std.mem.Allocator, source: []const u8) !std.array_list.Managed(Func) {
    var declared_ptr_returns = std.StringHashMap(void).init(allocator);
    defer declared_ptr_returns.deinit();
    var funcs = std.array_list.Managed(Func).init(allocator);
    var current: ?Func = null;
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |raw| {
        const line = stripComment(raw);
        if (line.len == 0) continue;
        // This text reader does not consume a checked failure terminator.
        // Reject the whole keyword (including missing or invalid arguments)
        // before an unscoped line can be dropped or an inline pass can
        // interpret it as an ordinary return. Leave other names untouched.
        if (hasHeadWord(line, "return!")) return error.UnsupportedFailureLowering;
        // An extern has no emitted body but carries the same result type as
        // a definition. Gather it even when declared after the call.
        if (std.mem.startsWith(u8, line, "@extern ") and !std.mem.endsWith(u8, line, ":")) {
            const open = std.mem.indexOfScalar(u8, line, '(') orelse continue;
            const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse continue;
            if (close > open and signatureReturnsPtr(line[close + 1 ..])) {
                const name = std.mem.trim(u8, line["@extern ".len..open], " \t");
                if (name.len > 0) try declared_ptr_returns.put(name, {});
            }
            continue;
        }
        if (std.mem.startsWith(u8, line, "@") and std.mem.endsWith(u8, line, ":")) {
            if (current) |f| try funcs.append(f);
            const paren = std.mem.indexOfScalar(u8, line, '(') orelse return error.BadFunctionHeader;
            var head = std.mem.trim(u8, line[1..paren], " \t");
            // Declaration-kind prefixes are not part of the symbol name
            // (ebnf_cn.md:20-24). Bodyless externs were collected above.
            const prefixes = [_][]const u8{ "export ", "ffi_wrapper ", "test ", "gpu ", "extern " };
            var exported = false;
            for (prefixes) |p| {
                if (std.mem.startsWith(u8, head, p)) {
                    exported = std.mem.eql(u8, p, "export ");
                    head = std.mem.trim(u8, head[p.len..], " \t");
                    break;
                }
            }
            var name = head;
            // Quoted test names may be preceded by modifiers (`should_panic`,
            // `ignored`), so checking only name[0] for a quote misses them and
            // leaks `should_panic "text"` straight into the GNU-as label slot.
            var needs_label = false;
            for (name) |c| {
                if (!isIdentChar(c)) {
                    needs_label = true;
                    break;
                }
            }
            if (needs_label)
                name = try declLabel(allocator, name, funcs.items.len);
            var params = std.array_list.Managed([]const u8).init(allocator);
            const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.BadFunctionHeader;
            const args = try splitOperandList(line[paren + 1 .. close], allocator);
            var ptr_params = std.array_list.Managed([]const u8).init(allocator);
            for (args.items) |arg| {
                var p = std.mem.trimStart(u8, arg, "&^* ");
                // A `: ptr` parameter receives a pointer value, so `store
                // p+off, v` / `load p+off` must dereference it, not write the
                // local frame slot that merely holds the pointer (卡点 A).
                const is_ptr = if (std.mem.indexOfScalar(u8, arg, ':')) |colon|
                    std.mem.eql(u8, std.mem.trim(u8, arg[colon + 1 ..], " \t"), "ptr")
                else
                    false;
                if (std.mem.indexOfScalar(u8, p, ':')) |colon| p = std.mem.trim(u8, p[0..colon], " \t");
                try params.append(p);
                if (is_ptr) try ptr_params.append(p);
            }
            const ret_ptr = signatureReturnsPtr(line[close + 1 ..]);
            current = .{
                .name = name,
                .exported = exported,
                .fallible = std.mem.endsWith(u8, std.mem.trimEnd(u8, line, ":"), "!"),
                .returns_ptr = ret_ptr,
                .params = params,
                .param_decls = args.items,
                .body = std.array_list.Managed([]const u8).init(allocator),
                .var_offsets = std.StringHashMap(i64).init(allocator),
                .heap_vars = std.StringHashMap(void).init(allocator),
                .stack_vars = std.StringHashMap(void).init(allocator),
                .dyn_stack = std.StringHashMap([]const u8).init(allocator),
                .var_width = std.StringHashMap([]const u8).init(allocator),
                .var_sizes = std.StringHashMap(i64).init(allocator),
                .next_offset = 0,
                .orig_offsets = std.StringHashMap(i64).init(allocator),
                .pinned_vars = std.StringHashMap(void).init(allocator),
                .reg_homes = std.StringHashMap([]const u8).init(allocator),
                .const_vals = std.StringHashMap(i64).init(allocator),
            };
            for (current.?.params.items) |p| _ = try current.?.reserve(p, 8);
            for (ptr_params.items) |p| try current.?.heap_vars.put(p, {});
            continue;
        }
        if (current) |*f| try f.body.append(raw);
    }
    if (current) |f| {
        try funcs.append(f);
    }
    // Resolve forward calls before classifying local slots. A pointer returned by
    // a defined function must be used as an address, independent of its name.
    for (funcs.items) |*f| {
        if (f.returns_ptr) try declared_ptr_returns.put(f.name, {});
    }
    for (funcs.items) |*f| {
        try separatePointerParamHomes(f);
        for (f.body.items) |raw| try collectVarNames(f, raw, &declared_ptr_returns);
    }
    if (opt_config.emitter_roundtrip) {
        try inlineMicroFuncs(allocator, &funcs, &declared_ptr_returns);
        for (funcs.items) |*f| {
            var oit = f.var_offsets.iterator();
            while (oit.next()) |e| try f.orig_offsets.put(e.key_ptr.*, e.value_ptr.*);
            try computePinnedVars(f);
            try reuseSlots(f);
            try buildMirForFunc(f);
        }
        // SEG91 step 2: switch slot assignment to the precise intervals only
        // when it strictly shrinks the frame; never regress a shape.
        if (use_precise_slot_assignment) {
            for (funcs.items) |*f| {
                _ = try chooseSlotAssignment(f);
            }
        }
        for (funcs.items) |*f| try assignCalleeRegs(f);
    } else {
        for (funcs.items) |*f| {
            var oit = f.var_offsets.iterator();
            while (oit.next()) |e| try f.orig_offsets.put(e.key_ptr.*, e.value_ptr.*);
        }
    }
    return funcs;
}

fn isFloatVar(func: *const Func, name: []const u8) bool {
    if (func.var_width.get(name)) |w| {
        return w.len > 0 and w[0] == 'f';
    }
    return false;
}

fn invalidateVar(func: *Func, name: []const u8) void {
    _ = func.const_vals.remove(name);
    if (func.r11_var) |rv| {
        if (std.mem.eql(u8, rv, name)) func.r11_var = null;
    }
}

fn resolveImm(func: *const Func, text: []const u8) ?i64 {
    const op = parseOperand(text);
    if (immOf(op)) |v| return v;
    if (op == .variable) return func.const_vals.get(op.variable);
    return null;
}

fn storeRegToVar(writer: *std.Io.Writer, func: *Func, dest: []const u8, src_reg: []const u8, update_r11: bool) !void {
    if (func.reg_homes.get(dest)) |r| {
        if (!std.mem.eql(u8, r, src_reg)) {
            try encoder.line(writer, "    movq %{s}, %{s}", .{ src_reg, r });
        }
        if (func.r11_var) |rv| {
            if (std.mem.eql(u8, rv, dest)) func.r11_var = null;
        }
        return;
    }
    try encoder.line(writer, "    movq %{s}, {d}(%rbp)", .{ src_reg, func.slotOffset(dest) });
    if (update_r11 and opt_config.emitter_roundtrip and !func.pinned_vars.contains(dest) and
        !std.mem.eql(u8, src_reg, "r11") and !isFloatVar(func, dest))
    {
        try encoder.line(writer, "    movq %{s}, %r11", .{src_reg});
        func.r11_var = dest;
    } else if (func.r11_var) |rv| {
        if (std.mem.eql(u8, rv, dest)) func.r11_var = null;
    }
}

fn evalOperand(writer: *std.Io.Writer, func: *Func, op: Operand, reg: []const u8) !void {
    switch (op) {
        .imm => |v| try encoder.line(writer, "    movq ${d}, %{s}", .{ v, reg }),
        .float => |v| {
            const bits: u64 = @bitCast(v);
            try encoder.line(writer, "    movabsq ${d}, %rax", .{bits});
            if (!std.mem.eql(u8, reg, "rax")) try encoder.line(writer, "    movq %rax, %{s}", .{reg});
        },
        .variable => |name| {
            // `stack_alloc` slots are addresses, not scalar values. A bare
            // use (ptr_add base, bitcast, pointer arg, ...) must take the
            // frame address; loading the slot yields its last stored value
            // and dereferences it (DEF-ASM-PTRADD-STACKALLOC).
            if (func.stack_vars.contains(name)) {
                try encoder.line(writer, "    leaq {d}(%rbp), %{s}", .{ func.slotOffset(name), reg });
            } else if (func.const_vals.get(name)) |cv| {
                try encoder.line(writer, "    movq ${d}, %{s}", .{ cv, reg });
            } else if (func.reg_homes.get(name)) |r| {
                if (!std.mem.eql(u8, r, reg)) try encoder.line(writer, "    movq %{s}, %{s}", .{ r, reg });
            } else if (func.r11_var != null and std.mem.eql(u8, func.r11_var.?, name)) {
                if (!std.mem.eql(u8, "r11", reg)) try encoder.line(writer, "    movq %r11, %{s}", .{reg});
            } else {
                try encoder.line(writer, "    movq {d}(%rbp), %{s}", .{ func.slotOffset(name), reg });
            }
        },
        .addr => |name| {
            const n = plainName(name);
            if (func.dyn_stack.contains(n) or func.heap_vars.contains(n)) {
                // A pointer-valued slot (alloc/ptr_add/borrow/raw_cast/dyn
                // stack_alloc) holds the address itself. borrow = value copy
                // (interpreter_execfunction.zig .borrow: coerce(readValue,.ptr)),
                // so &p must yield p's value, not the frame slot address.
                if (func.reg_homes.get(n)) |r| {
                    if (!std.mem.eql(u8, r, reg)) try encoder.line(writer, "    movq %{s}, %{s}", .{ r, reg });
                } else if (func.r11_var != null and std.mem.eql(u8, func.r11_var.?, n)) {
                    if (!std.mem.eql(u8, "r11", reg)) try encoder.line(writer, "    movq %r11, %{s}", .{reg});
                } else {
                    try encoder.line(writer, "    movq {d}(%rbp), %{s}", .{ func.slotOffset(n), reg });
                }
            } else if (func.var_offsets.contains(n))
                try encoder.line(writer, "    leaq {d}(%rbp), %{s}", .{ func.slotOffset(n), reg })
            else
                try encoder.line(writer, "    leaq {s}(%rip), %{s}", .{ n, reg });
        },
        .slot => |s| {
            if (s.off == 0)
                try encoder.line(writer, "    leaq {d}(%rbp), %{s}", .{ func.slotOffset(s.name), reg })
            else
                try encoder.line(writer, "    leaq {d}(%rbp), %{s}", .{ func.slotOffset(s.name) + s.off, reg });
        },
    }
}

fn storeReg(writer: *std.Io.Writer, mem: []const u8, size: []const u8) !void {
    if (std.mem.eql(u8, size, "i8") or std.mem.eql(u8, size, "u8") or std.mem.eql(u8, size, "i1"))
        try encoder.line(writer, "    movb %al, {s}", .{mem})
    else if (std.mem.eql(u8, size, "i16") or std.mem.eql(u8, size, "u16"))
        try encoder.line(writer, "    movw %ax, {s}", .{mem})
    else if (std.mem.eql(u8, size, "i32") or std.mem.eql(u8, size, "u32") or std.mem.eql(u8, size, "f32"))
        try encoder.line(writer, "    movl %eax, {s}", .{mem})
    else
        // i64/u64/f64/ptr/blob_handle are 8-byte slots; v128 belongs to the
        // SIMD hard blocker (GAPS_T4.md E).
        try encoder.line(writer, "    movq %rax, {s}", .{mem});
}

/// Resolve a `slot+off` target to an x86 memory operand. Variables produced
/// by `alloc`/`ptr_add` hold pointers: their offsets must be applied to the
/// pointer value, not to the stack frame slot holding that pointer.
fn targetMem(writer: *std.Io.Writer, func: *Func, target: Operand) ![]const u8 {
    const name: []const u8 = switch (target) {
        .slot => |s| s.name,
        .variable => |n| n,
        else => return error.BadStore,
    };
    const off: i64 = switch (target) {
        .slot => |s| s.off,
        else => 0,
    };
    const slot = func.slotOffset(name);
    if (func.heap_vars.contains(name)) {
        const fits_disp32 = off >= -2147483648 and off <= 2147483647;
        if (func.reg_homes.get(name)) |r| {
            if (off == 0) return try std.fmt.allocPrint(func.var_offsets.allocator, "(%{s})", .{r});
            if (fits_disp32) return try std.fmt.allocPrint(func.var_offsets.allocator, "{d}(%{s})", .{ off, r });
            try encoder.line(writer, "    movq %{s}, %r10", .{r});
            try encoder.line(writer, "    addq ${d}, %r10", .{off});
            return "(%r10)";
        }
        if (func.r11_var != null and std.mem.eql(u8, func.r11_var.?, name)) {
            if (off == 0) return "(%r11)";
            if (fits_disp32) return try std.fmt.allocPrint(func.var_offsets.allocator, "{d}(%r11)", .{off});
            try writer.writeAll("    movq %r11, %r10\n");
            try encoder.line(writer, "    addq ${d}, %r10", .{off});
            return "(%r10)";
        }
        try encoder.line(writer, "    movq {d}(%rbp), %r10", .{slot});
        if (off != 0) try encoder.line(writer, "    addq ${d}, %r10", .{off});
        return "(%r10)";
    }
    return try std.fmt.allocPrint(func.var_offsets.allocator, "{d}(%rbp)", .{slot + off});
}

fn recordWidth(func: *Func, line: []const u8) !void {
    const eq = assignmentEquals(line) orelse return;
    const dest = firstWord(std.mem.trim(u8, line[0..eq], " \t"));
    if (dest.len == 0 or !isIdentChar(dest[0])) return;
    const rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
    if (std.mem.indexOf(u8, rhs, " as ")) |as_idx| {
        const width = firstWord(std.mem.trim(u8, rhs[as_idx + 4 ..], " \t"));
        if (width.len != 0) try func.var_width.put(dest, width);
        return;
    }
    if (isOp(firstWord(rhs), &.{ "fadd", "fsub", "fmul", "fdiv", "fneg", "uitofp", "sitofp", "fpext" })) {
        try func.var_width.put(dest, "f64");
        return;
    }
    if (std.mem.indexOfAny(u8, rhs, " \t") == null) {
        switch (parseOperand(rhs)) {
            .float => try func.var_width.put(dest, "f64"),
            .variable => |src| {
                if (func.var_width.get(src)) |width| try func.var_width.put(dest, width);
            },
            else => {},
        }
    }
}

fn operandWidth(func: *Func, text: []const u8) []const u8 {
    const tok = std.mem.trim(u8, text, " \t");
    return func.var_width.get(tok) orelse "i64";
}

fn emitExtend(writer: *std.Io.Writer, func: *Func, dest: []const u8, operand: []const u8, signed: bool) !void {
    try evalOperand(writer, func, parseOperand(operand), "rax");
    const width = operandWidth(func, operand);
    if (signed) {
        if (std.mem.eql(u8, width, "i8") or std.mem.eql(u8, width, "u8"))
            try writer.writeAll("    movsbq %al, %rax\n")
        else if (std.mem.eql(u8, width, "i16") or std.mem.eql(u8, width, "u16"))
            try writer.writeAll("    movswq %ax, %rax\n")
        else if (std.mem.eql(u8, width, "i32") or std.mem.eql(u8, width, "u32"))
            try writer.writeAll("    movslq %eax, %rax\n");
    } else {
        if (std.mem.eql(u8, width, "i8") or std.mem.eql(u8, width, "u8"))
            try writer.writeAll("    movzbl %al, %eax\n")
        else if (std.mem.eql(u8, width, "i16") or std.mem.eql(u8, width, "u16"))
            try writer.writeAll("    movzwl %ax, %eax\n")
        else if (std.mem.eql(u8, width, "i32") or std.mem.eql(u8, width, "u32"))
            try writer.writeAll("    movl %eax, %eax\n");
    }
    invalidateVar(func, dest);
    try storeRegToVar(writer, func, dest, "rax", true);
}

fn evalFloatOperand(writer: *std.Io.Writer, func: *Func, op: Operand, reg: []const u8) !void {
    switch (op) {
        .float => |value| {
            const bits: u64 = @bitCast(value);
            try encoder.line(writer, "    movabsq ${d}, %rax", .{bits});
            try encoder.line(writer, "    movq %rax, %{s}", .{reg});
        },
        .variable => |name| try encoder.line(writer, "    movq {d}(%rbp), %{s}", .{ func.slotOffset(name), reg }),
        else => return error.BadFloatOperand,
    }
}

fn emitFloatBinary(writer: *std.Io.Writer, func: *Func, dest: []const u8, op_name: []const u8, args: []const []const u8) !void {
    try evalFloatOperand(writer, func, parseOperand(args[0]), "xmm0");
    try evalFloatOperand(writer, func, parseOperand(args[1]), "xmm1");
    if (std.mem.eql(u8, op_name, "fadd"))
        try writer.writeAll("    addsd %xmm1, %xmm0\n")
    else if (std.mem.eql(u8, op_name, "fsub"))
        try writer.writeAll("    subsd %xmm1, %xmm0\n")
    else if (std.mem.eql(u8, op_name, "fmul"))
        try writer.writeAll("    mulsd %xmm1, %xmm0\n")
    else if (std.mem.eql(u8, op_name, "fdiv"))
        try writer.writeAll("    divsd %xmm1, %xmm0\n")
    else if (std.mem.startsWith(u8, op_name, "fcmp_")) {
        try writer.writeAll("    ucomisd %xmm1, %xmm0\n");
        const set = if (std.mem.eql(u8, op_name, "fcmp_eq")) "sete" else if (std.mem.eql(u8, op_name, "fcmp_ne")) "setne" else if (std.mem.eql(u8, op_name, "fcmp_lt")) "setb" else if (std.mem.eql(u8, op_name, "fcmp_gt")) "seta" else if (std.mem.eql(u8, op_name, "fcmp_le")) "setbe" else "setae";
        try encoder.line(writer, "    {s} %al", .{set});
        try writer.writeAll("    movzbq %al, %rax\n");
        invalidateVar(func, dest);
        try storeRegToVar(writer, func, dest, "rax", true);
        return;
    } else return error.UnsupportedOp;
    invalidateVar(func, dest);
    try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
}

fn emitUnaryKind(writer: *std.Io.Writer, func: *Func, dest: []const u8, kind: []const u8, operand: []const u8, target: []const u8) !void {
    // f32 bitcasts reinterpret the 32-bit pattern and keep the SA f64
    // register shape by widening; the reverse narrows before extracting.
    if (std.mem.eql(u8, kind, "bitcast") and std.mem.eql(u8, target, "f32")) {
        try evalOperand(writer, func, parseOperand(operand), "rax");
        try writer.writeAll("    movd %eax, %xmm0\n    cvtss2sd %xmm0, %xmm0\n");
        invalidateVar(func, dest);
        try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
        return;
    }
    if (std.mem.eql(u8, kind, "bitcast") and
        (std.mem.eql(u8, target, "i32") or std.mem.eql(u8, target, "u32")))
    {
        const source_width = operandWidth(func, operand);
        if (source_width.len == 0 or source_width[0] != 'f') {
            try evalOperand(writer, func, parseOperand(operand), "rax");
            try writer.writeAll(if (std.mem.eql(u8, target, "u32")) "    movl %eax, %eax\n" else "    movslq %eax, %rax\n");
            invalidateVar(func, dest);
            try storeRegToVar(writer, func, dest, "rax", true);
            return;
        }
        try evalFloatOperand(writer, func, parseOperand(operand), "xmm0");
        try writer.writeAll("    cvtsd2ss %xmm0, %xmm0\n    movd %xmm0, %eax\n");
        try writer.writeAll(if (std.mem.eql(u8, target, "u32")) "    movl %eax, %eax\n" else "    movslq %eax, %rax\n");
        invalidateVar(func, dest);
        try storeRegToVar(writer, func, dest, "rax", true);
        return;
    }
    try evalOperand(writer, func, parseOperand(operand), "rax");
    if (std.mem.eql(u8, kind, "trunc")) {
        if (std.mem.eql(u8, target, "i8"))
            try writer.writeAll("    movsbq %al, %rax\n")
        else if (std.mem.eql(u8, target, "u8"))
            try writer.writeAll("    movzbl %al, %eax\n")
        else if (std.mem.eql(u8, target, "i16"))
            try writer.writeAll("    movswq %ax, %rax\n")
        else if (std.mem.eql(u8, target, "u16"))
            try writer.writeAll("    movzwl %ax, %eax\n")
        else if (std.mem.eql(u8, target, "i32"))
            try writer.writeAll("    movslq %eax, %rax\n")
        else if (std.mem.eql(u8, target, "u32"))
            try writer.writeAll("    movl %eax, %eax\n")
        else if (target.len == 0)
            try writer.writeAll("    movslq %eax, %rax\n");
    } else if (std.mem.eql(u8, kind, "inext"))
        try writer.writeAll("    movslq %eax, %rax\n")
    else if (std.mem.eql(u8, kind, "zext"))
        try writer.writeAll("    movl %eax, %eax\n");
    // bitcast / assume_borrow / assume_safe are bit-preserving annotations.
    invalidateVar(func, dest);
    try storeRegToVar(writer, func, dest, "rax", true);
}

fn emitCast(writer: *std.Io.Writer, func: *Func, value_text: []const u8, size: []const u8) !bool {
    const op = parseOperand(value_text);
    const from = if (op == .float) "f64" else operandWidth(func, value_text);
    const to_f64 = std.mem.eql(u8, size, "f64");
    const from_f64 = std.mem.eql(u8, from, "f64");
    const int_dest = isOp(size, &.{ "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64" });
    const int_src = isOp(from, &.{ "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "i1" });
    try evalOperand(writer, func, op, "rax");
    if (to_f64 and int_src) {
        if (std.mem.eql(u8, from, "u64")) {
            // Fold the low bit into the half before conversion, so rounding
            // is done once even above the signed integer range.
            const label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_cast_u64_{d}", .{ func.name, func.ui_seq });
            func.ui_seq += 1;
            try writer.writeAll("    testq %rax, %rax\n");
            try encoder.line(writer, "    jns {s}_small", .{label});
            try writer.writeAll("    movq %rax, %rcx\n    andq $1, %rax\n    shrq $1, %rcx\n    orq %rax, %rcx\n    cvtsi2sdq %rcx, %xmm0\n    addsd %xmm0, %xmm0\n");
            try encoder.line(writer, "    jmp {s}_done", .{label});
            try encoder.line(writer, "{s}_small:", .{label});
            try writer.writeAll("    cvtsi2sdq %rax, %xmm0\n");
            try encoder.line(writer, "{s}_done:", .{label});
        } else try writer.writeAll("    cvtsi2sdq %rax, %xmm0\n");
        try writer.writeAll("    movq %xmm0, %rax\n");
        return true;
    }
    if (from_f64 and int_dest) {
        try writer.writeAll("    movq %rax, %xmm0\n");
        if (std.mem.eql(u8, size, "u64")) {
            const label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_cast_f64_{d}", .{ func.name, func.ui_seq });
            func.ui_seq += 1;
            try writer.writeAll("    movabsq $4890909195324358656, %rcx\n    movq %rcx, %xmm1\n    ucomisd %xmm1, %xmm0\n");
            try encoder.line(writer, "    jb {s}_small", .{label});
            try writer.writeAll("    subsd %xmm1, %xmm0\n    cvttsd2siq %xmm0, %rax\n    btsq $63, %rax\n");
            try encoder.line(writer, "    jmp {s}_done", .{label});
            try encoder.line(writer, "{s}_small:", .{label});
            try writer.writeAll("    cvttsd2siq %xmm0, %rax\n");
            try encoder.line(writer, "{s}_done:", .{label});
        } else try writer.writeAll("    cvttsd2siq %xmm0, %rax\n");
    }

    if (std.mem.eql(u8, size, "i8"))
        try writer.writeAll("    movsbq %al, %rax\n")
    else if (std.mem.eql(u8, size, "u8"))
        try writer.writeAll("    movzbl %al, %eax\n")
    else if (std.mem.eql(u8, size, "i16"))
        try writer.writeAll("    movswq %ax, %rax\n")
    else if (std.mem.eql(u8, size, "u16"))
        try writer.writeAll("    movzwl %ax, %eax\n")
    else if (std.mem.eql(u8, size, "i32"))
        try writer.writeAll("    movslq %eax, %rax\n")
    else if (std.mem.eql(u8, size, "u32"))
        try writer.writeAll("    movl %eax, %eax\n");
    return from_f64 and int_dest;
}

/// Narrow signed loads sign-extend into the SA i64 register shape; narrow
/// unsigned loads zero-extend. Both land in %rax.
fn loadReg(writer: *std.Io.Writer, mem: []const u8, size: []const u8) !void {
    if (std.mem.eql(u8, size, "i8"))
        try encoder.line(writer, "    movsbq {s}, %rax", .{mem})
    else if (std.mem.eql(u8, size, "u8") or std.mem.eql(u8, size, "i1"))
        try encoder.line(writer, "    movzbl {s}, %eax", .{mem})
    else if (std.mem.eql(u8, size, "i16"))
        try encoder.line(writer, "    movswq {s}, %rax", .{mem})
    else if (std.mem.eql(u8, size, "u16"))
        try encoder.line(writer, "    movzwq {s}, %rax", .{mem})
    else if (std.mem.eql(u8, size, "i32"))
        try encoder.line(writer, "    movslq {s}, %rax", .{mem})
    else if (std.mem.eql(u8, size, "u32") or std.mem.eql(u8, size, "f32"))
        try encoder.line(writer, "    movl {s}, %eax", .{mem})
    else
        try encoder.line(writer, "    movq {s}, %rax", .{mem});
}

fn operandsUnsigned(func: *Func, args: []const []const u8) bool {
    for (args) |arg| {
        const width = operandWidth(func, arg);
        if (width.len > 0 and width[0] == 'u') return true;
    }
    return false;
}

fn storeResult(writer: *std.Io.Writer, func: *Func, dest: []const u8) !void {
    try storeRegToVar(writer, func, dest, "rax", true);
}

fn immOf(op: Operand) ?i64 {
    return switch (op) {
        .imm => |v| v,
        else => null,
    };
}

fn isOp(name: []const u8, comptime candidates: []const []const u8) bool {
    inline for (candidates) |c| {
        if (std.mem.eql(u8, name, c)) return true;
    }
    return false;
}

/// log2 of a positive i64 power of two, or null. 2^0 is excluded: multiplying
/// by one is left alone so the two-fold path stays byte-identical there.
fn pow2Shift(v: i64) ?u6 {
    if (v <= 0) return null;
    const u: u64 = @intCast(v);
    if ((u & (u -% 1)) != 0) return null;
    var n: u6 = 0;
    var cur = u;
    while (cur > 1) : (n += 1) cur >>= 1;
    if (n == 0) return null;
    return n;
}

/// Match `v == factor * 2^shift` for `factor in {3, 5, 9}` and `shift >= 1`
/// (e.g. `40 = 5 * 8` for `NODE_SIZE`).
fn mulLeaShift(v: i64) ?struct { scale: u8, shift: u6 } {
    if (v <= 0) return null;
    const u: u64 = @intCast(v);
    const tz: u6 = @intCast(@ctz(u));
    if (tz == 0) return null;
    const odd = u >> tz;
    if (odd == 3 or odd == 5 or odd == 9) {
        return .{ .scale = @intCast(odd - 1), .shift = tz };
    }
    return null;
}

fn shiftMnemonic(func: *Func, op_name: []const u8, args: []const []const u8) ?[]const u8 {
    if (std.mem.eql(u8, op_name, "shl")) return "shlq";
    if (std.mem.eql(u8, op_name, "lshr")) return "shrq";
    if (std.mem.eql(u8, op_name, "ashr")) return "sarq";
    if (std.mem.eql(u8, op_name, "shr")) return if (operandsUnsigned(func, args)) "shrq" else "sarq";
    return null;
}

/// Fold a literal-only binary/unary operation into one immediate move.
/// Division/remainder are intentionally NOT folded: the emitted idiv traps on
/// divide-by-zero / overflow and folding would erase that trap.
fn foldConstBinary(writer: *std.Io.Writer, func: *Func, dest: []const u8, op_name: []const u8, args: []const []const u8) !bool {
    if (args.len == 1) {
        const a = resolveImm(func, args[0]) orelse return false;
        const r: i64 = if (std.mem.eql(u8, op_name, "neg")) -%a else if (std.mem.eql(u8, op_name, "not")) ~a else return false;
        try encoder.line(writer, "    movq ${d}, %rax", .{r});
        invalidateVar(func, dest);
        if (!func.pinned_vars.contains(dest)) try func.const_vals.put(dest, r);
        try storeRegToVar(writer, func, dest, "rax", false);
        return true;
    }
    if (args.len < 2) return false;
    const a = resolveImm(func, args[0]) orelse return false;
    const b = resolveImm(func, args[1]) orelse return false;

    var result: ?i64 = null;
    if (std.mem.eql(u8, op_name, "add")) result = a +% b else if (std.mem.eql(u8, op_name, "sub")) result = a -% b else if (std.mem.eql(u8, op_name, "mul")) result = a *% b else if (std.mem.eql(u8, op_name, "and")) result = a & b else if (std.mem.eql(u8, op_name, "or")) result = a | b else if (std.mem.eql(u8, op_name, "xor")) result = a ^ b;
    if (result == null) {
        // Shifts: hardware masks the count to 6 bits.
        const n: u6 = @intCast(b & 63);
        if (std.mem.eql(u8, op_name, "shl")) {
            result = @as(i64, @bitCast(@as(u64, @bitCast(a)) << n));
        } else if (std.mem.eql(u8, op_name, "lshr") or (std.mem.eql(u8, op_name, "shr") and operandsUnsigned(func, args))) {
            result = @as(i64, @bitCast(@as(u64, @bitCast(a)) >> n));
        } else if (std.mem.eql(u8, op_name, "ashr") or std.mem.eql(u8, op_name, "shr")) {
            result = a >> n;
        } else {
            // Comparisons: `cmpq %rcx, %rax; setcc %al; movzbq %al, %rax`
            // yields 0/1. With literal operands operandWidth is i64, so
            // operandsUnsigned() is false and the signed setcc is selected.
            if (operandsUnsigned(func, args)) return false;
            const ua: u64 = @bitCast(a);
            const ub: u64 = @bitCast(b);
            const cond: ?bool = if (std.mem.eql(u8, op_name, "eq")) a == b else if (std.mem.eql(u8, op_name, "ne")) a != b else if (std.mem.eql(u8, op_name, "slt") or std.mem.eql(u8, op_name, "lt")) a < b else if (std.mem.eql(u8, op_name, "sle") or std.mem.eql(u8, op_name, "le")) a <= b else if (std.mem.eql(u8, op_name, "sgt") or std.mem.eql(u8, op_name, "gt")) a > b else if (std.mem.eql(u8, op_name, "sge") or std.mem.eql(u8, op_name, "ge")) a >= b else if (std.mem.eql(u8, op_name, "ult")) ua < ub else if (std.mem.eql(u8, op_name, "ule")) ua <= ub else if (std.mem.eql(u8, op_name, "ugt")) ua > ub else if (std.mem.eql(u8, op_name, "uge")) ua >= ub else null;
            if (cond == null) return false;
            result = if (cond.?) @as(i64, 1) else @as(i64, 0);
        }
    }
    try encoder.line(writer, "    movq ${d}, %rax", .{result.?});
    invalidateVar(func, dest);
    if (!func.pinned_vars.contains(dest)) try func.const_vals.put(dest, result.?);
    try storeRegToVar(writer, func, dest, "rax", false);
    return true;
}

/// Keep hardware division whenever width, sign, or the reciprocal is not
/// proved. Only baseline division scratch registers (rax, rcx, rdx) are
/// touched; the original numerator is still evaluated, even for remainder 1.
fn foldHostedUnsignedDiv(writer: *std.Io.Writer, func: *Func, dest: []const u8, lhs: Operand, divisor: i64, remainder: bool) !bool {
    if (!opt_config.hosted_heap or divisor <= 0 or (remainder and divisor > std.math.maxInt(i32))) return false;
    const d: u64 = @intCast(divisor);
    const plan = unsigned_div.forDivisor(d) orelse return false;
    try evalOperand(writer, func, lhs, "rax");
    switch (plan) {
        .shift => |s| {
            if (remainder) {
                try encoder.line(writer, "    andq ${d}, %rax", .{d - 1});
            } else if (s != 0) {
                try encoder.line(writer, "    shrq ${d}, %rax", .{s});
            }
        },
        .high_product => |p| {
            if (remainder) try writer.writeAll("    movq %rax, %rcx\n");
            if (p.pre != 0) try encoder.line(writer, "    shrq ${d}, %rax", .{p.pre});
            try encoder.line(writer, "    movabsq $0x{x}, %rdx", .{p.multiplier});
            try writer.writeAll("    mulq %rdx\n");
            if (p.post != 0) try encoder.line(writer, "    shrq ${d}, %rdx", .{p.post});
            if (remainder) {
                try encoder.line(writer, "    imulq ${d}, %rdx", .{d});
                try writer.writeAll("    subq %rdx, %rcx\n    movq %rcx, %rax\n");
            } else try writer.writeAll("    movq %rdx, %rax\n");
        },
    }
    invalidateVar(func, dest);
    try storeResult(writer, func, dest);
    return true;
}

/// Propagate a literal operand directly into an ALU instruction instead of
/// first materializing it in %rcx. Only immediate forms the assembler can
/// encode (imm32 for ALU, imm8 for shifts) are used.
fn foldImmOperand(writer: *std.Io.Writer, func: *Func, dest: []const u8, op_name: []const u8, args: []const []const u8) !bool {
    if (args.len < 2) return false;
    const imm0 = resolveImm(func, args[0]);
    const imm1 = resolveImm(func, args[1]);
    if (imm0 != null and imm1 != null) return false; // both-fold path

    if (opt_config.const_fold) {
        if (func.reg_homes.get(dest)) |dreg| {
            if (imm1) |b| {
                if (directSrcReg(func, args[0])) |sreg| {
                    const same = std.mem.eql(u8, sreg, dreg);
                    if (std.mem.eql(u8, op_name, "add") and b >= -2147483648 and b <= 2147483647) {
                        if (same) {
                            if (b != 0) try encoder.line(writer, "    addq ${d}, %{s}", .{ b, dreg });
                        } else if (b == 0) {
                            try encoder.line(writer, "    movq %{s}, %{s}", .{ sreg, dreg });
                        } else {
                            try encoder.line(writer, "    leaq {d}(%{s}), %{s}", .{ b, sreg, dreg });
                        }
                        invalidateVar(func, dest);
                        return true;
                    }
                    if (same and std.mem.eql(u8, op_name, "sub") and b >= -2147483648 and b <= 2147483647) {
                        if (b != 0) try encoder.line(writer, "    subq ${d}, %{s}", .{ b, dreg });
                        invalidateVar(func, dest);
                        return true;
                    }
                    if (same and isOp(op_name, &.{ "and", "or", "xor" }) and b >= -2147483648 and b <= 2147483647) {
                        try encoder.line(writer, "    {s}q ${d}, %{s}", .{ op_name, b, dreg });
                        invalidateVar(func, dest);
                        return true;
                    }
                    if (std.mem.eql(u8, op_name, "mul") and (b == 3 or b == 5 or b == 9)) {
                        const scale: u8 = @intCast(b - 1);
                        try encoder.line(writer, "    leaq (%{s},%{s},{d}), %{s}", .{ sreg, sreg, scale, dreg });
                        invalidateVar(func, dest);
                        return true;
                    }
                    if (same and std.mem.eql(u8, op_name, "mul")) {
                        if (pow2Shift(b)) |n| {
                            try encoder.line(writer, "    shlq ${d}, %{s}", .{ n, dreg });
                            invalidateVar(func, dest);
                            return true;
                        }
                    }
                    if (same) {
                        if (shiftMnemonic(func, op_name, args)) |mnem| {
                            const skip_u32_shr = std.mem.eql(u8, op_name, "shr") and operandsUnsigned(func, args) and
                                (std.mem.eql(u8, operandWidth(func, args[0]), "i32") or std.mem.eql(u8, operandWidth(func, args[0]), "u32"));
                            if (!skip_u32_shr) {
                                const n: u6 = @intCast(b & 63);
                                try encoder.line(writer, "    {s} ${d}, %{s}", .{ mnem, n, dreg });
                                invalidateVar(func, dest);
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    // SEG94: identity selection. SLA emits these constantly (e.g. `x = add
    // zero, 0`); materialising the identity operand in %rcx is pure noise.
    if (imm1) |b| {
        const identity = (std.mem.eql(u8, op_name, "add") or
            std.mem.eql(u8, op_name, "or") or std.mem.eql(u8, op_name, "sub")) and b == 0 or
            (std.mem.eql(u8, op_name, "mul") and b == 1) or
            (std.mem.eql(u8, op_name, "and") and b == -1);
        if (identity) {
            try evalOperand(writer, func, parseOperand(args[0]), "rax");
            invalidateVar(func, dest);
            try storeResult(writer, func, dest);
            return true;
        }
        if (std.mem.eql(u8, op_name, "mul") and b == 0) {
            try writer.writeAll("    xorq %rax, %rax\n");
            invalidateVar(func, dest);
            if (!func.pinned_vars.contains(dest)) try func.const_vals.put(dest, 0);
            try storeRegToVar(writer, func, dest, "rax", false);
            return true;
        }
    }

    // `and x, 0xffffffff` -> zero-extending `movl %eax, %eax` (2 bytes, no imm64).
    if (std.mem.eql(u8, op_name, "and")) {
        if (imm1) |b| {
            if (b == 0xffffffff) {
                try evalOperand(writer, func, parseOperand(args[0]), "rax");
                try writer.writeAll("    movl %eax, %eax\n");
                invalidateVar(func, dest);
                try storeResult(writer, func, dest);
                return true;
            }
        }
    }

    // SEG94: mul-by-small-constant -> one VEX-free LEA (plus optional shift).
    if (std.mem.eql(u8, op_name, "mul")) {
        if (imm1) |b| {
            if (b == 3 or b == 5 or b == 9) {
                const scale: u8 = @intCast(b - 1);
                try evalOperand(writer, func, parseOperand(args[0]), "rax");
                try encoder.line(writer, "    leaq (%rax,%rax,{d}), %rax", .{scale});
                invalidateVar(func, dest);
                try storeResult(writer, func, dest);
                return true;
            }
            if (mulLeaShift(b)) |ls| {
                try evalOperand(writer, func, parseOperand(args[0]), "rax");
                try encoder.line(writer, "    leaq (%rax,%rax,{d}), %rax", .{ls.scale});
                try encoder.line(writer, "    shlq ${d}, %rax", .{ls.shift});
                invalidateVar(func, dest);
                try storeResult(writer, func, dest);
                return true;
            }
        }
    }
    const op0 = parseOperand(args[0]);
    const op1 = parseOperand(args[1]);

    // `mul` by a positive power of two -> left shift (low 64 bits agree).
    if (std.mem.eql(u8, op_name, "mul")) {
        if (imm1) |b| {
            if (pow2Shift(b)) |n| {
                try evalOperand(writer, func, op0, "rax");
                try encoder.line(writer, "    shlq ${d}, %rax", .{n});
                invalidateVar(func, dest);
                try storeResult(writer, func, dest);
                return true;
            }
        }
        if (imm0) |a| {
            if (pow2Shift(a)) |n| {
                try evalOperand(writer, func, op1, "rcx");
                try encoder.line(writer, "    shlq ${d}, %rcx", .{n});
                try writer.writeAll("    movq %rcx, %rax\n");
                invalidateVar(func, dest);
                try storeResult(writer, func, dest);
                return true;
            }
        }
        return false;
    }

    const b = imm1 orelse return false;
    if (isOp(op_name, &.{ "udiv", "urem" }) and try foldHostedUnsignedDiv(writer, func, dest, op0, b, std.mem.eql(u8, op_name, "urem"))) return true;
    if (isOp(op_name, &.{ "add", "sub", "and", "or", "xor" })) {
        if (b < -2147483648 or b > 2147483647) return false;
        try evalOperand(writer, func, op0, "rax");
        try encoder.line(writer, "    {s}q ${d}, %rax", .{ op_name, b });
        invalidateVar(func, dest);
        try storeResult(writer, func, dest);
        return true;
    }
    if (shiftMnemonic(func, op_name, args)) |mnem| {
        // `shr` on a u32-typed value has a trailing zero-extension in the
        // original emission; leave that path untouched.
        if (std.mem.eql(u8, op_name, "shr") and operandsUnsigned(func, args)) {
            const w = operandWidth(func, args[0]);
            if (std.mem.eql(u8, w, "i32") or std.mem.eql(u8, w, "u32")) return false;
        }
        const n: u6 = @intCast(b & 63);
        try evalOperand(writer, func, op0, "rax");
        try encoder.line(writer, "    {s} ${d}, %rax", .{ mnem, n });
        invalidateVar(func, dest);
        try storeResult(writer, func, dest);
        return true;
    }
    return false;
}

/// If operand `arg` is a variable currently resident in a callee-saved home
/// register or `%r11`, return `"%reg"` so binary/cmp ops can read it directly.
fn directSrcReg(func: *const Func, arg: []const u8) ?[]const u8 {
    const op = parseOperand(arg);
    if (op != .variable) return null;
    const name = op.variable;
    if (func.stack_vars.contains(name)) return null;
    if (func.const_vals.contains(name)) return null;
    if (func.reg_homes.get(name)) |r| return r;
    if (func.r11_var) |rv| {
        if (std.mem.eql(u8, rv, name)) return "r11";
    }
    return null;
}

fn emitBinary(writer: *std.Io.Writer, func: *Func, dest: []const u8, op_name: []const u8, args: []const []const u8) !void {
    if (opt_config.const_fold) {
        if (try foldConstBinary(writer, func, dest, op_name, args)) return;
        if (try foldImmOperand(writer, func, dest, op_name, args)) return;
        if (args.len >= 2) {
            if (func.reg_homes.get(dest)) |dreg| {
                if (directSrcReg(func, args[0])) |sreg| {
                    if (std.mem.eql(u8, sreg, dreg) and isOp(op_name, &.{ "add", "sub", "mul", "and", "or", "xor" })) {
                        const rhs_reg: []const u8 = directSrcReg(func, args[1]) orelse blk: {
                            try evalOperand(writer, func, parseOperand(args[1]), "rcx");
                            break :blk "rcx";
                        };
                        const mnem = if (std.mem.eql(u8, op_name, "mul")) "imulq" else null;
                        if (mnem) |m| {
                            try encoder.line(writer, "    {s} %{s}, %{s}", .{ m, rhs_reg, dreg });
                        } else {
                            try encoder.line(writer, "    {s}q %{s}, %{s}", .{ op_name, rhs_reg, dreg });
                        }
                        invalidateVar(func, dest);
                        return;
                    }
                }
            }
        }
    }
    try evalOperand(writer, func, parseOperand(args[0]), "rax");
    if (std.mem.eql(u8, op_name, "neg")) {
        try writer.writeAll("    negq %rax\n");
    } else if (std.mem.eql(u8, op_name, "not")) {
        try writer.writeAll("    notq %rax\n");
    } else if (args.len >= 2) {
        const direct_eligible = isOp(op_name, &.{ "add", "sub", "mul", "and", "or", "xor", "eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge", "gt", "lt", "ge", "le" });
        const rhs_reg: []const u8 = if (direct_eligible) (directSrcReg(func, args[1]) orelse blk: {
            try evalOperand(writer, func, parseOperand(args[1]), "rcx");
            break :blk "rcx";
        }) else blk: {
            try evalOperand(writer, func, parseOperand(args[1]), "rcx");
            break :blk "rcx";
        };
        if (std.mem.eql(u8, op_name, "add"))
            try encoder.line(writer, "    addq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "sub"))
            try encoder.line(writer, "    subq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "mul"))
            try encoder.line(writer, "    imulq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "and"))
            try encoder.line(writer, "    andq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "or"))
            try encoder.line(writer, "    orq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "xor"))
            try encoder.line(writer, "    xorq %{s}, %rax", .{rhs_reg})
        else if (std.mem.eql(u8, op_name, "sdiv") or std.mem.eql(u8, op_name, "div")) {
            try writer.writeAll("    cqto\n    idivq %rcx\n");
        } else if (std.mem.eql(u8, op_name, "srem") or std.mem.eql(u8, op_name, "rem")) {
            if (std.mem.eql(u8, op_name, "rem") and operandsUnsigned(func, args))
                try writer.writeAll("    xorq %rdx, %rdx\n    divq %rcx\n    movq %rdx, %rax\n")
            else
                try writer.writeAll("    cqto\n    idivq %rcx\n    movq %rdx, %rax\n");
        } else if (std.mem.eql(u8, op_name, "udiv")) {
            try writer.writeAll("    xorq %rdx, %rdx\n    divq %rcx\n");
        } else if (std.mem.eql(u8, op_name, "urem")) {
            try writer.writeAll("    xorq %rdx, %rdx\n    divq %rcx\n    movq %rdx, %rax\n");
        } else if (std.mem.eql(u8, op_name, "shl")) {
            try writer.writeAll("    shlq %cl, %rax\n");
        } else if (std.mem.eql(u8, op_name, "lshr") or std.mem.eql(u8, op_name, "shr")) {
            if (std.mem.eql(u8, op_name, "shr") and !operandsUnsigned(func, args))
                try writer.writeAll("    sarq %cl, %rax\n")
            else {
                try writer.writeAll("    shrq %cl, %rax\n");
                if (args.len > 0) {
                    const w = operandWidth(func, args[0]);
                    if (std.mem.eql(u8, w, "i32") or std.mem.eql(u8, w, "u32"))
                        try writer.writeAll("    movl %eax, %eax\n");
                }
            }
        } else if (std.mem.eql(u8, op_name, "ashr")) {
            try writer.writeAll("    sarq %cl, %rax\n");
        } else if (std.mem.eql(u8, op_name, "eq") or std.mem.eql(u8, op_name, "ne") or
            std.mem.eql(u8, op_name, "slt") or std.mem.eql(u8, op_name, "sle") or
            std.mem.eql(u8, op_name, "sgt") or std.mem.eql(u8, op_name, "sge") or
            std.mem.eql(u8, op_name, "ult") or std.mem.eql(u8, op_name, "ule") or
            std.mem.eql(u8, op_name, "ugt") or std.mem.eql(u8, op_name, "uge") or
            std.mem.eql(u8, op_name, "gt") or std.mem.eql(u8, op_name, "lt") or
            std.mem.eql(u8, op_name, "ge") or std.mem.eql(u8, op_name, "le"))
        {
            const unsigned = operandsUnsigned(func, args);
            const set = if (std.mem.eql(u8, op_name, "eq")) "sete" else if (std.mem.eql(u8, op_name, "ne")) "setne" else if (std.mem.eql(u8, op_name, "slt")) "setl" else if (std.mem.eql(u8, op_name, "sle")) "setle" else if (std.mem.eql(u8, op_name, "sgt")) "setg" else if (std.mem.eql(u8, op_name, "sge")) "setge" else if (std.mem.eql(u8, op_name, "ult")) "setb" else if (std.mem.eql(u8, op_name, "ule")) "setbe" else if (std.mem.eql(u8, op_name, "ugt")) "seta" else if (std.mem.eql(u8, op_name, "uge")) "setae" else if (std.mem.eql(u8, op_name, "gt")) (if (unsigned) "seta" else "setg") else if (std.mem.eql(u8, op_name, "lt")) (if (unsigned) "setb" else "setl") else if (std.mem.eql(u8, op_name, "ge")) (if (unsigned) "setae" else "setge") else (if (unsigned) "setbe" else "setle");
            try encoder.line(writer, "    cmpq %{s}, %rax", .{rhs_reg});
            try encoder.line(writer, "    {s} %al", .{set});
            try writer.writeAll("    movzbq %al, %rax\n");
        } else {
            std.debug.print("unsupported op: {s}\n", .{op_name});
            return error.UnsupportedOp;
        }
    } else {
        std.debug.print("unary op unsupported: {s}\n", .{op_name});
        return error.UnsupportedOp;
    }
    invalidateVar(func, dest);
    try storeResult(writer, func, dest);
}

/// SysV AMD64: integer arguments 7+ travel on the stack, pushed right-to-left
/// so the 7th lands at (%rsp) at the call site. Keep 16-byte alignment with an
/// extra slot when the count is odd. Returns the byte count to pop afterwards.
fn emitStackArgs(writer: *std.Io.Writer, func: *Func, args: anytype) !usize {
    const count = args.items.len;
    if (count <= 6) return 0;
    const n = count - 6;
    const pad: usize = if (n % 2 == 1) 8 else 0;
    if (pad != 0) try writer.writeAll("    subq $8, %rsp\n");
    var i = count;
    while (i > 6) {
        i -= 1;
        try evalOperand(writer, func, parseOperand(args.items[i]), "rax");
        try writer.writeAll("    pushq %rax\n");
    }
    return n * 8 + pad;
}

/// Runtime callees known to return a heap pointer (`-> ^ptr` in sa_std).
/// A `dest = call @foo(...)` to one of these must join `heap_vars`, or a
/// later `dest+field` resolves as a stack slot instead of a dereference
/// (t100k vec_0_2: `v = call @sa_vec_new()` then `v+Vec_len` read the
/// pointer slot itself as the length and a push overwrote the data
/// pointer). The table is generated from sa_std `@export ... -> ^ptr`;
/// the suffix fallback covers constructors added after this list.
const ptr_returning_calls = [_][]const u8{
    "sa_binary_heap_into_sorted_vec",
    "sa_binary_heap_into_vec",
    "sa_binary_heap_new",
    "sa_binary_heap_with_capacity",
    "sa_btree_map_iter_mut_ptrs_vec",
    "sa_btree_map_iter_vec",
    "sa_btree_map_keys_set",
    "sa_btree_map_keys_vec",
    "sa_btree_map_new",
    "sa_btree_map_range",
    "sa_btree_map_range_mut_ptrs_vec",
    "sa_btree_map_split_off",
    "sa_btree_map_value_mut_ptrs_vec",
    "sa_btree_map_values_vec",
    "sa_btree_map_values_word_vec",
    "sa_btree_set_difference",
    "sa_btree_set_intersection",
    "sa_btree_set_iter_vec",
    "sa_btree_set_new",
    "sa_btree_set_range",
    "sa_btree_set_split_off",
    "sa_btree_set_symmetric_difference",
    "sa_btree_set_union",
    // sa_std/fmt/fmt.sai declares `-> &ptr`; without this the owned
    // buffer pointer is treated as a plain u64, so `&buf` for a later
    // sa_print_bytes passes the frame slot address instead of the bytes.
    "sa_fmt_buffer_data",
    "sa_growvec_extend_from_slice",
    "sa_growvec_new",
    "sa_growvec_push",
    "sa_map_iter_mut_ptrs_vec",
    "sa_map_iter_vec",
    "sa_map_keys_vec",
    "sa_map_new",
    "sa_map_value_mut_ptrs_vec",
    "sa_map_values_vec",
    "sa_map_with_capacity",
    "sa_map_with_capacity_seed",
    "sa_map_with_seed",
    "sa_set_difference",
    "sa_set_intersection",
    "sa_set_new",
    "sa_set_symmetric_difference",
    "sa_set_union",
    "sa_set_with_capacity",
    // sa_std/http/request/multipart.sai declares `-> &ptr` too; without it
    // `&bdata` for the re-parse passes the frame slot address, not the bytes.
    "sa_std_multipart_buffer_data",
    "sa_vec_append",
    "sa_vec_deque_new",
    "sa_vec_deque_with_capacity",
    "sa_vec_extend",
    "sa_vec_extend_from_slice",
    "sa_vec_extend_vec",
    "sa_mem_realloc",
    "sa_vec_new",
    "sa_vec_push",
    "sa_vec_push_borrow_ret",
    "sa_vec_push_unchecked",
    "sa_vec_reserve",
    "sa_vec_reserve_grow",
    "sa_vec_resize",
    "sa_vec_shrink_to",
    "sa_vec_shrink_to_fit",
    "sa_vec_try_split_off",
    "sa_vec_with_capacity",
    "sa_vec_with_capacity_nozero",
};

fn returnsPtr(callee: []const u8) bool {
    for (ptr_returning_calls) |f| {
        if (std.mem.eql(u8, f, callee)) return true;
    }
    // Constructor family: *_new / *_clone / *_with_capacity and
    // *_into_vec / *_keys_vec / *_values_vec return fresh heap handles.
    if (std.mem.endsWith(u8, callee, "_new")) return true;
    if (std.mem.endsWith(u8, callee, "_clone")) return true;
    if (std.mem.indexOf(u8, callee, "_with_capacity") != null) return true;
    if (std.mem.endsWith(u8, callee, "_into_vec")) return true;
    if (std.mem.endsWith(u8, callee, "_keys_vec")) return true;
    if (std.mem.endsWith(u8, callee, "_values_vec")) return true;
    if (std.mem.endsWith(u8, callee, "_iter_vec")) return true;
    return false;
}

fn emitCall(writer: *std.Io.Writer, func: *Func, dest: ?[]const u8, text: []const u8) !void {
    const open = std.mem.indexOfScalar(u8, text, '(') orelse return error.BadCall;
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return error.BadCall;
    const callee = std.mem.trim(u8, text[0..open], " \t@");
    const args = try splitOperandList(text[open + 1 .. close], func.var_offsets.allocator);
    if (std.mem.eql(u8, callee, "sa_print_i64")) {
        if (args.items.len == 0) return error.BadCall;
        try evalOperand(writer, func, parseOperand(args.items[0]), "rdi");
        func.r11_var = null;
        try writer.writeAll("    call __sa_print_i64\n");
        return;
    }
    if (std.mem.eql(u8, callee, "sa_print_bytes")) {
        if (args.items.len == 0) return error.BadCall;
        try evalOperand(writer, func, parseOperand(args.items[0]), "rsi");
        if (args.items.len > 1) try evalOperand(writer, func, parseOperand(args.items[1]), "rdx") else try writer.writeAll("    movq $0, %rdx\n");
        func.r11_var = null;
        try writer.writeAll("    movq $1, %rdi\n    movq $1, %rax\n    syscall\n");
        return;
    }
    if (!opt_config.hosted_heap and std.mem.eql(u8, callee, "sa_mem_free")) {
        // The asm backend lowers `alloc` to a bump allocation from the
        // 64 KiB __sa_heap (no reclamation); freeing is a no-op. Emitting
        // a real call would hand a bump pointer to libc free, which
        // aborts with "free(): invalid pointer". (t100k: rec_0_1 freed
        // its bump record.)
        return;
    }
    if (std.mem.eql(u8, callee, "sys_exit")) {
        // clxxi A-case (muse 45177): @sys_exit has no asm lowering. Fail
        // at emit time with a named diagnostic instead of emitting
        // `call sys_exit` and dying later in ld with an undefined
        // reference. (sys_argc/sys_argv/sys_print/sys_write_file/
        // sys_read_file are separate follow-ups, not diagnosed here.)
        return error.UnsupportedSysExit;
    }
    const argregs = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
    // The native formatting exports use the SysV ABI. Their first argument
    // is f64 in xmm0, and the remaining arguments start in rdi. Keep internal
    // SA calls on the existing all-GPR convention.
    const fp_fmt_arity: usize = if (std.mem.eql(u8, callee, "sa_fmt_f64_into"))
        5
    else if (std.mem.eql(u8, callee, "sa_fmt_f64_shortest_into"))
        4
    else if (std.mem.eql(u8, callee, "sa_fmt_f64"))
        2
    else if (std.mem.eql(u8, callee, "sa_fmt_f64_shortest"))
        1
    else
        0;
    const cleanup = if (fp_fmt_arity != 0) blk: {
        if (args.items.len != fp_fmt_arity) return error.BadCall;
        try evalOperand(writer, func, parseOperand(args.items[0]), "rax");
        try writer.writeAll("    movq %rax, %xmm0\n");
        for (args.items[1..], 0..) |arg, i| {
            try evalOperand(writer, func, parseOperand(arg), argregs[i]);
        }
        break :blk 0;
    } else blk: {
        const stack_cleanup = try emitStackArgs(writer, func, args);
        for (args.items[0..@min(args.items.len, argregs.len)], 0..) |arg, i| {
            try evalOperand(writer, func, parseOperand(arg), argregs[i]);
        }
        break :blk stack_cleanup;
    };
    func.r11_var = null;
    try encoder.line(writer, "    call {s}", .{plainName(callee)});
    if (cleanup != 0) try encoder.line(writer, "    addq ${d}, %rsp", .{cleanup});
    if (dest) |name| {
        invalidateVar(func, name);
        try storeRegToVar(writer, func, name, "rax", true);
        // A call returning a heap pointer yields a pointer value: later
        // `name+off` accesses must dereference it, not index the frame slot.
        if (returnsPtr(callee)) try func.heap_vars.put(name, {});
    }
}

fn emitIndirectCall(writer: *std.Io.Writer, func: *Func, dest: ?[]const u8, text: []const u8) !void {
    const open = std.mem.indexOfScalar(u8, text, '(') orelse return error.BadCall;
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return error.BadCall;
    const callee = std.mem.trim(u8, text[0..open], " \t");
    const args = try splitOperandList(text[open + 1 .. close], func.var_offsets.allocator);
    const argregs = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
    const cleanup = try emitStackArgs(writer, func, args);
    for (args.items[0..@min(args.items.len, argregs.len)], 0..) |arg, i| {
        try evalOperand(writer, func, parseOperand(arg), argregs[i]);
    }
    // Resolve the target last: stack-arg evaluation may use %r10 itself.
    try evalOperand(writer, func, parseOperand(callee), "r10");
    func.r11_var = null;
    if (opt_config.retpoline) {
        // Classic retpoline: `call setup` pushes the address of the capture
        // loop as the fake return address; `setup` replaces it with the real
        // target in %r10 and `ret`s there. Speculation follows the capture
        // loop instead of the attacker-controlled target. No `call *`/`jmp *`
        // remains in the emitted stream.
        // Correct NOSPEC_CALL form: the call site pushes the real return
        // address with a direct `call`, then pushes the target, then enters
        // the thunk. The thunk's `call` fills the RSB with the capture loop;
        // `lea 8(%rsp),%rsp` drops that fake return address so `ret` consumes
        // the pushed target while leaving the real return address on top for
        // the target function's own `ret`. Architecture section 4 of Intel's
        // retpoline white paper (337131-003).
        const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_rtp_{d}", .{ func.name, func.retpoline_seq });
        func.retpoline_seq += 1;
        const push_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_push", .{suffix});
        const thunk_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_thunk", .{suffix});
        const skip_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_skip", .{suffix});
        const capture = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_capture", .{suffix});
        const setup = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_setup", .{suffix});
        try writer.writeAll("    # SEG105 retpoline thunk\n");
        try encoder.line(writer, "    jmp {s}", .{skip_label});
        try encoder.label(writer, push_label);
        try writer.writeAll("    pushq %r10\n");
        try encoder.line(writer, "    jmp {s}", .{thunk_label});
        try encoder.label(writer, skip_label);
        try encoder.line(writer, "    call {s}", .{push_label});
        // The thunk body sits after the call site's continuation; jump over
        // it so the fall-through path resumes at the original call site.
        const after_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_after", .{suffix});
        try encoder.line(writer, "    jmp {s}", .{after_label});
        try encoder.label(writer, thunk_label);
        try encoder.line(writer, "    call {s}", .{setup});
        try encoder.label(writer, capture);
        try writer.writeAll("    pause\n    lfence\n");
        try encoder.line(writer, "    jmp {s}", .{capture});
        try encoder.label(writer, setup);
        try writer.writeAll("    leaq 8(%rsp), %rsp\n    ret\n");
        try encoder.label(writer, after_label);
    } else {
        try writer.writeAll("    call *%r10\n");
    }
    if (cleanup != 0) try encoder.line(writer, "    addq ${d}, %rsp", .{cleanup});
    if (dest) |name| {
        invalidateVar(func, name);
        try storeRegToVar(writer, func, name, "rax", true);
    }
}

/// SEG70 (emitter proper): drop stores to frame slots that are never read
/// anywhere in the function. This is the store half of the round-trip; the
/// load half is handled by the seg-57 peephole. Deciding here (on the emitted
/// GNU-as text, but scoped to one function and with the emitter's knowledge of
/// `N(%rbp)` addressing) is safe because:
///   * any `leaq N(%rbp)` / `cmpq ..., N(%rbp)` / load counts as a read, so an
///     address-taken or aliased slot is never classified dead;
///   * a store is only dropped when its whole line has exactly one memory
///     operand and that operand is the store destination;
///   * liveness is function-wide, so a loop back edge that reads the slot
///     keeps it alive.
fn deadStoreOffset(operand: []const u8) ?[]const u8 {
    const open = std.mem.indexOfScalar(u8, operand, '(') orelse return null;
    if (!std.mem.eql(u8, std.mem.trim(u8, operand[open..], " \t"), "(%rbp)")) return null;
    const num = std.mem.trim(u8, operand[0..open], " \t");
    return if (num.len == 0) "0" else num;
}

fn isMovStoreMnemonic(mnem: []const u8) bool {
    return std.mem.eql(u8, mnem, "movq") or std.mem.eql(u8, mnem, "movb") or
        std.mem.eql(u8, mnem, "movl") or std.mem.eql(u8, mnem, "movw");
}

const RegMov = struct { src: []const u8, dst: []const u8 };

fn parseMovRegToReg64(line: []const u8) ?RegMov {
    const t = std.mem.trimStart(u8, line, " \t");
    if (!std.mem.startsWith(u8, t, "movq ")) return null;
    const args = std.mem.trim(u8, t["movq ".len..], " \t\r\n");
    const comma = std.mem.indexOfScalar(u8, args, ',') orelse return null;
    const src = std.mem.trim(u8, args[0..comma], " \t");
    const dst = std.mem.trim(u8, args[comma + 1 ..], " \t");
    if (src.len < 2 or dst.len < 2 or src[0] != '%' or dst[0] != '%') return null;
    if (std.mem.indexOfScalar(u8, src, '(') != null or std.mem.indexOfScalar(u8, dst, '(') != null) return null;
    return .{ .src = src, .dst = dst };
}

fn isPureMovToReg64(t: []const u8, target_reg: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, t, "movq ")) return null;
    const args = std.mem.trim(u8, t["movq ".len..], " \t\r\n");
    const comma = std.mem.indexOfScalar(u8, args, ',') orelse return null;
    const src = std.mem.trim(u8, args[0..comma], " \t");
    const dst = std.mem.trim(u8, args[comma + 1 ..], " \t");
    if (!std.mem.eql(u8, dst, target_reg)) return null;
    if (src.len == 0 or (src[0] != '$' and src[0] != '%')) return null;
    if (std.mem.indexOfScalar(u8, src, '(') != null) return null;
    return src;
}

fn dropDeadStores(allocator: std.mem.Allocator, writer: *std.Io.Writer, text: []const u8, func: *const Func) !void {
    // Pass 1: store->load forwarding, redundant reload, self-mov removal,
    // adjacent inverse reg-mov removal, and fallthrough jmp removal.
    var fwd_buf: std.Io.Writer.Allocating = .init(allocator);
    defer fwd_buf.deinit();

    var known_mem: ?[]const u8 = null;
    var held: ?[]const u8 = null;
    var rewrite: [256]u8 = undefined;
    var pos: usize = 0;
    while (pos < text.len) {
        const nl = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        const line = text[pos..nl];
        pos = if (nl < text.len) nl + 1 else text.len;

        if (parseMovRegToReg64(line)) |rm| {
            if (std.mem.eql(u8, rm.src, rm.dst)) continue;
        }

        if (held) |h| {
            var forwarded = false;
            var dropped_curr = false;
            if (opt_config.dead_jmp) {
                if (peephole.jmpTarget(h)) |target| {
                    if (peephole.isLabelLine(line, target)) {
                        known_mem = null;
                        held = line;
                        continue;
                    }
                }
            }
            if (peephole.parseMovRegToMem(h)) |st| {
                if (peephole.parseMovMemToReg(line)) |ld| {
                    if (std.mem.eql(u8, st.mem, ld.mem)) {
                        try emitHeldLine(&fwd_buf.writer, h, &known_mem);
                        try fwd_buf.writer.writeAll("\n");
                        if (std.mem.eql(u8, st.reg, ld.reg)) {
                            dropped_curr = true;
                        } else {
                            held = std.fmt.bufPrint(&rewrite, "    movq {s}, {s}", .{ st.reg, ld.reg }) catch h;
                            forwarded = true;
                        }
                    }
                }
            } else if (parseMovRegToReg64(h)) |r1| {
                if (parseMovRegToReg64(line)) |r2| {
                    if (std.mem.eql(u8, r1.src, r2.dst) and std.mem.eql(u8, r1.dst, r2.src)) {
                        try emitHeldLine(&fwd_buf.writer, h, &known_mem);
                        try fwd_buf.writer.writeAll("\n");
                        dropped_curr = true;
                    }
                }
            }
            if (!forwarded and !dropped_curr) {
                try emitHeldLine(&fwd_buf.writer, h, &known_mem);
                try fwd_buf.writer.writeAll("\n");
                held = line;
            } else if (dropped_curr) {
                held = null;
            }
        } else {
            held = line;
        }
    }
    if (held) |h| {
        try emitHeldLine(&fwd_buf.writer, h, &known_mem);
        try fwd_buf.writer.writeAll("\n");
    }

    const fwd_text = fwd_buf.written();

    // Pass 2: collect frame-slot read/write flags on the forwarded stream so
    // slots whose reads were all eliminated by forwarding or constant folding
    // become dead stores and are dropped too.
    var mir_dead = std.StringHashMap(void).init(allocator);
    defer mir_dead.deinit();
    if (func.mir) |*m| {
        var is_param = try allocator.alloc(bool, m.slots.len);
        defer allocator.free(is_param);
        @memset(is_param, false);
        for (func.params.items) |p| {
            if (indexOfSlot(m, p)) |pi| is_param[pi] = true;
        }
        var off_live = std.StringHashMap(bool).init(allocator);
        defer off_live.deinit();
        for (m.slots, 0..) |name, i| {
            const off = func.var_offsets.get(name) orelse continue;
            var buf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&buf, "{d}", .{off}) catch continue;
            const slot_dead = m.isNeverRead(i) and !m.slot_pinned[i] and !is_param[i];
            if (off_live.get(key)) |already_live| {
                if (!slot_dead and !already_live) try off_live.put(try allocator.dupe(u8, key), true);
            } else {
                try off_live.put(try allocator.dupe(u8, key), !slot_dead);
            }
        }
        var oit = off_live.iterator();
        while (oit.next()) |e| {
            if (!e.value_ptr.*) try mir_dead.put(e.key_ptr.*, {});
        }
    }

    var mem_flags = std.StringHashMap(u8).init(allocator);
    defer mem_flags.deinit();
    var frame_address_taken = false;

    var lines = std.array_list.Managed([]const u8).init(allocator);
    defer lines.deinit();

    pos = 0;
    while (pos < fwd_text.len) {
        const nl = std.mem.indexOfScalarPos(u8, fwd_text, pos, '\n') orelse fwd_text.len;
        const line = fwd_text[pos..nl];
        pos = if (nl < fwd_text.len) nl + 1 else fwd_text.len;
        try lines.append(line);

        const t = std.mem.trimStart(u8, line, " \t");
        if (t.len != 0 and t[0] != '.' and t[0] != '#') {
            if (std.mem.indexOfAny(u8, t, " \t")) |s| {
                const mnem = t[0..s];
                if (std.mem.eql(u8, mnem, "leaq")) {
                    const a = std.mem.trim(u8, t[s..], " \t\n");
                    if (std.mem.indexOf(u8, a, "(%rbp)") != null) frame_address_taken = true;
                }
                const args = std.mem.trim(u8, t[s..], " \t\n");
                var ops: [4][]const u8 = undefined;
                var nops: usize = 0;
                var ai = std.mem.splitScalar(u8, args, ',');
                while (ai.next()) |raw_op| {
                    if (nops >= ops.len) break;
                    ops[nops] = std.mem.trim(u8, raw_op, " \t");
                    nops += 1;
                }
                if (isMovStoreMnemonic(mnem) and nops == 2) {
                    if (deadStoreOffset(ops[0])) |off| {
                        const gop = try mem_flags.getOrPut(off);
                        if (!gop.found_existing) gop.value_ptr.* = 0;
                        gop.value_ptr.* |= 1;
                    }
                    if (deadStoreOffset(ops[1])) |off| {
                        const gop = try mem_flags.getOrPut(off);
                        if (!gop.found_existing) gop.value_ptr.* = 0;
                        gop.value_ptr.* |= 2;
                    }
                } else {
                    for (ops[0..nops]) |op| {
                        if (deadStoreOffset(op)) |off| {
                            const gop = try mem_flags.getOrPut(off);
                            if (!gop.found_existing) gop.value_ptr.* = 0;
                            gop.value_ptr.* |= 1;
                        }
                    }
                }
            }
        }
    }

    const allow_drop = !frame_address_taken;
    const dead = try allocator.alloc(bool, lines.items.len);
    defer allocator.free(dead);
    @memset(dead, false);

    // Mark dead frame-slot stores.
    for (lines.items, 0..) |line, i| {
        const t = std.mem.trimStart(u8, line, " \t");
        if (t.len == 0 or t[0] == '.' or t[0] == '#') continue;
        const s = std.mem.indexOfAny(u8, t, " \t") orelse continue;
        const mnem = t[0..s];
        if (!isMovStoreMnemonic(mnem)) continue;
        const args = std.mem.trim(u8, t[s..], " \t\n");
        const comma = std.mem.indexOfScalar(u8, args, ',') orelse continue;
        const op0 = std.mem.trim(u8, args[0..comma], " \t");
        const op1 = std.mem.trim(u8, args[comma + 1 ..], " \t");
        if (deadStoreOffset(op0) == null) {
            if (deadStoreOffset(op1)) |off| {
                if (mir_dead.contains(off) or (allow_drop and (mem_flags.get(off) orelse 0) == 2)) {
                    dead[i] = true;
                }
            }
        }
    }

    // Pass 3: backward intra-block dead %rax / %r11 move cleanup (drops dead
    // `movq $imm, %rax` left behind by dropped frame stores and unused `%r11`
    // write-through copies). Conservative across all labels and branches.
    var rax_live = true;
    var r11_live = true;
    var i = lines.items.len;
    while (i > 0) {
        i -= 1;
        if (dead[i]) continue;
        const t = std.mem.trim(u8, lines.items[i], " \t\r\n");
        if (t.len == 0 or t[0] == '.' or t[0] == '#') continue;
        if (t[t.len - 1] == ':' or std.mem.startsWith(u8, t, "jmp ") or std.mem.startsWith(u8, t, "j")) {
            rax_live = true;
            r11_live = true;
            continue;
        }
        if (std.mem.startsWith(u8, t, "ret") or std.mem.startsWith(u8, t, "leave") or std.mem.startsWith(u8, t, "syscall")) {
            rax_live = true;
            r11_live = false;
            continue;
        }
        if (std.mem.startsWith(u8, t, "call")) {
            rax_live = true;
            r11_live = false;
            continue;
        }
        if (isPureMovToReg64(t, "%rax")) |src| {
            const reads_rax = std.mem.indexOf(u8, src, "rax") != null or std.mem.indexOf(u8, src, "eax") != null or
                std.mem.indexOf(u8, src, "ax") != null or std.mem.indexOf(u8, src, "al") != null;
            if (!reads_rax) {
                if (!rax_live) {
                    dead[i] = true;
                    continue;
                }
                rax_live = false;
                if (std.mem.indexOf(u8, src, "r11") != null) r11_live = true;
                continue;
            }
        }
        if (isPureMovToReg64(t, "%r11")) |src| {
            const reads_r11 = std.mem.indexOf(u8, src, "r11") != null;
            if (!reads_r11) {
                if (!r11_live) {
                    dead[i] = true;
                    continue;
                }
                r11_live = false;
                if (std.mem.indexOf(u8, src, "rax") != null or std.mem.indexOf(u8, src, "eax") != null or
                    std.mem.indexOf(u8, src, "ax") != null or std.mem.indexOf(u8, src, "al") != null)
                {
                    rax_live = true;
                }
                continue;
            }
        }
        if (std.mem.indexOf(u8, t, "rax") != null or std.mem.indexOf(u8, t, "eax") != null or
            std.mem.indexOf(u8, t, "ax") != null or std.mem.indexOf(u8, t, "al") != null or
            std.mem.indexOf(u8, t, "cqto") != null or std.mem.indexOf(u8, t, "idiv") != null or
            std.mem.indexOf(u8, t, "divq") != null or
            // One-operand unsigned MUL reads rax and produces rdx:rax.
            // Its input is live even when only the high product is used.
            std.mem.startsWith(u8, t, "mulq "))
        {
            rax_live = true;
        }
        if (std.mem.indexOf(u8, t, "r11") != null) {
            r11_live = true;
        }
    }

    for (lines.items, 0..) |line, idx| {
        if (dead[idx]) continue;
        try writer.writeAll(line);
        try writer.writeAll("\n");
    }
}

/// SEG70: one emitted line of the redundant-reload rule, shared with the
/// buffered function pass. `known_mem` names the slot whose value is live in
/// %rax. Kept conservative exactly like the seg-57 peephole: only cmpq/testq
/// preserve the fact.
fn emitHeldLine(writer: *std.Io.Writer, line: []const u8, known_mem: *?[]const u8) !void {
    // SEG94: RA markers are emitted into the buffered text but are not real
    // instructions; they must not invalidate the %rax reload fact.
    if (std.mem.startsWith(u8, std.mem.trimStart(u8, line, " \t"), "#RAOP:")) {
        try writer.writeAll(line);
        return;
    }
    if (peephole.parseMovMemToReg(line)) |ld| {
        if (std.mem.eql(u8, ld.reg, "%rax")) {
            if (known_mem.*) |m| {
                if (std.mem.eql(u8, m, ld.mem)) return;
            }
            known_mem.* = ld.mem;
            try writer.writeAll(line);
            return;
        }
    }
    if (!peephole.preservesRaxAndMem(line)) known_mem.* = null;
    try writer.writeAll(line);
}

fn emitFunction(writer: *std.Io.Writer, func: *Func) !void {
    if (!opt_config.emitter_roundtrip) {
        try emitFunctionBody(writer, func);
        return;
    }
    var aw: std.Io.Writer.Allocating = .init(func.var_offsets.allocator);
    defer aw.deinit();
    try emitFunctionBody(&aw.writer, func);
    try dropDeadStores(func.var_offsets.allocator, writer, aw.written(), func);
}

/// SEG94: jump condition for a comparison op whose bool feeds a `br`.
/// Must be the exact inverse of the setcc selected in emitBinary.
fn branchCond(op_name: []const u8, unsigned: bool) ?[]const u8 {
    if (std.mem.eql(u8, op_name, "eq")) return "je";
    if (std.mem.eql(u8, op_name, "ne")) return "jne";
    if (std.mem.eql(u8, op_name, "slt") or std.mem.eql(u8, op_name, "lt")) return if (unsigned) "jb" else "jl";
    if (std.mem.eql(u8, op_name, "sle") or std.mem.eql(u8, op_name, "le")) return if (unsigned) "jbe" else "jle";
    if (std.mem.eql(u8, op_name, "sgt") or std.mem.eql(u8, op_name, "gt")) return if (unsigned) "ja" else "jg";
    if (std.mem.eql(u8, op_name, "sge") or std.mem.eql(u8, op_name, "ge")) return if (unsigned) "jae" else "jge";
    if (std.mem.eql(u8, op_name, "ult")) return "jb";
    if (std.mem.eql(u8, op_name, "ule")) return "jbe";
    if (std.mem.eql(u8, op_name, "ugt")) return "ja";
    if (std.mem.eql(u8, op_name, "uge")) return "jae";
    return null;
}

fn isCompareOp(op_name: []const u8) bool {
    return branchCond(op_name, false) != null;
}

const NextActive = struct { idx: usize, line: []const u8 };

/// Next non-metadata body line after `idx` (source-level lookahead).
fn nextActiveLine(func: *const Func, idx: usize) ?NextActive {
    var i = idx + 1;
    while (i < func.body.items.len) : (i += 1) {
        const line = stripComment(func.body.items[i]);
        if (line.len == 0 or isOwnershipMarker(line) or isMacroDecl(line)) continue;
        if (std.mem.startsWith(u8, line, "#")) continue;
        return .{ .idx = i, .line = line };
    }
    return null;
}

fn emitEpilogue(writer: *std.Io.Writer, func: *const Func) !void {
    var k: usize = lsra.REG_COUNT;
    while (k > 0) {
        k -= 1;
        if (func.used_callee_regs[k]) try encoder.line(writer, "    popq %{s}", .{lsra.reg_names[k]});
    }
    try writer.writeAll("    leave\n    ret\n");
}

fn resolveForwardTarget(func: *const Func, raw_target: []const u8) ![]const u8 {
    var cur: []const u8 = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_{s}", .{ func.name, std.mem.trim(u8, raw_target, " \t") });
    if (func.forwarding) |map| {
        var hops: usize = 0;
        while (hops < 16) : (hops += 1) {
            if (map.get(cur)) |nxt| {
                cur = nxt;
            } else break;
        }
    }
    return cur;
}

fn castConstVal(val: i64, size: []const u8) ?i64 {
    const u: u64 = @bitCast(val);
    if (std.mem.eql(u8, size, "i8")) return @as(i64, @as(i8, @bitCast(@as(u8, @truncate(u)))));
    if (std.mem.eql(u8, size, "u8")) return @as(i64, @as(u8, @truncate(u)));
    if (std.mem.eql(u8, size, "i16")) return @as(i64, @as(i16, @bitCast(@as(u16, @truncate(u)))));
    if (std.mem.eql(u8, size, "u16")) return @as(i64, @as(u16, @truncate(u)));
    if (std.mem.eql(u8, size, "i32")) return @as(i64, @as(i32, @bitCast(@as(u32, @truncate(u)))));
    if (std.mem.eql(u8, size, "u32")) return @as(i64, @as(u32, @truncate(u)));
    if (std.mem.eql(u8, size, "i64") or std.mem.eql(u8, size, "u64") or std.mem.eql(u8, size, "ptr")) return val;
    return null;
}

// The proof in fresh_zero.zig and the actual allocation sequence below use
// this same provider choice. Additional providers must not inherit its contract.
const HeapProvider = enum { freestanding_bump, checked_libc_calloc };

fn emitFunctionBody(writer: *std.Io.Writer, func: *Func) !void {
    const heap_provider: HeapProvider = if (opt_config.hosted_heap) .checked_libc_calloc else .freestanding_bump;
    func.const_vals.clearRetainingCapacity();
    func.r11_var = null;
    try encoder.label(writer, func.name);
    if (opt_config.cet_endbr64) {
        if (cet_targets) |targets| {
            if (targets.contains(func.name) or func.exported) {
                try writer.writeAll("    endbr64 # SEG105 CET IBT entry\n");
            }
        }
    }
    try writer.writeAll("    pushq %rbp\n    movq %rsp, %rbp\n");
    // Callee side of the SysV 7+ argument rule: on entry the stack args are
    // at 16(%rbp), 24(%rbp), ... (8(%rbp) holds the return address).
    if (func.params.items.len > 6) {
        for (func.params.items[6..], 0..) |p, j| {
            try encoder.line(writer, "    movq {d}(%rbp), %rax", .{16 + 8 * j});
            try storeRegToVar(writer, func, p, "rax", false);
        }
    }
    var used_count: usize = 0;
    for (func.used_callee_regs) |u| if (u) {
        used_count += 1;
    };
    const frame = std.mem.alignForward(i64, -func.next_offset, 16);
    const pad: i64 = if (used_count % 2 == 1) 8 else 0;
    try encoder.line(writer, "    subq ${d}, %rsp", .{frame + pad});
    for (0..lsra.REG_COUNT) |k| {
        if (func.used_callee_regs[k]) try encoder.line(writer, "    pushq %{s}", .{lsra.reg_names[k]});
    }
    const argregs = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
    for (func.params.items[0..@min(func.params.items.len, argregs.len)], 0..) |p, i| {
        try storeRegToVar(writer, func, p, argregs[i], false);
    }
    // Macro-time conditionals (line_classifier.zig:525-542, docs/progress.md:107).
    // `[IF 0]` suppresses its branch through the matching `[END_IF]`; `[ELSE]`
    // flips the current level. Nested levels are ANDed.
    var rotations = if (opt_config.hosted_heap and opt_config.const_fold and opt_config.emitter_roundtrip)
        try rotate_idiom.plan(func.var_offsets.allocator, func, stripComment, isOwnershipMarker)
    else
        rotate_idiom.Actions.init(func.var_offsets.allocator);
    defer rotations.deinit();
    // Only the driver's checked calloc(1,N) path establishes these zero bytes.
    var zero_stores = if (heap_provider == .checked_libc_calloc and opt_config.const_fold and opt_config.emitter_roundtrip)
        try fresh_zero.plan(func.var_offsets.allocator, func, stripComment, isOwnershipMarker)
    else
        fresh_zero.Marked.init(func.var_offsets.allocator);
    defer zero_stores.deinit();
    var cond_stack = std.array_list.Managed(bool).init(func.var_offsets.allocator);
    var skip_idx: ?usize = null;
    for (func.body.items, 0..) |raw, body_idx| {
        if (skip_idx) |si| {
            if (body_idx == si) {
                skip_idx = null;
                continue;
            }
        }
        const line = stripComment(raw);
        last_asm_func = func.name;
        last_asm_inst = line;
        if (line.len == 0 or isOwnershipMarker(line) or isMacroDecl(line)) continue;
        if (std.mem.startsWith(u8, line, "[IF ")) {
            const close = std.mem.lastIndexOfScalar(u8, line, ']') orelse continue;
            const cond = std.mem.trim(u8, line[4..close], " \t");
            try cond_stack.append(cond.len != 0 and !std.mem.eql(u8, cond, "0"));
            continue;
        }
        if (std.mem.eql(u8, line, "[ELSE]")) {
            if (cond_stack.items.len != 0)
                cond_stack.items[cond_stack.items.len - 1] = !cond_stack.items[cond_stack.items.len - 1];
            continue;
        }
        if (std.mem.eql(u8, line, "[END_IF]")) {
            if (cond_stack.items.len != 0) _ = cond_stack.pop();
            continue;
        }
        var suppressed = false;
        for (cond_stack.items) |active| {
            if (!active) {
                suppressed = true;
                break;
            }
        }
        if (suppressed) continue;
        if (std.mem.startsWith(u8, line, "#loc ") or std.mem.startsWith(u8, line, "#")) {
            // Preprocessor location markers / leftover #def lines: metadata only.
            continue;
        }
        if (zero_stores.contains(body_idx)) continue;
        if (rotations.get(body_idx)) |step| {
            switch (step) {
                .skip => {},
                .rotate => |r| {
                    try evalOperand(writer, func, .{ .variable = r.input }, "rax");
                    try encoder.line(writer, "    rolq ${d}, %rax", .{r.amount});
                    invalidateVar(func, r.out);
                    try storeResult(writer, func, r.out);
                },
            }
            continue;
        }
        if (std.mem.startsWith(u8, line, "EXPAND STR_FROM_CONST ")) {
            const args = try splitOperandList(line["EXPAND STR_FROM_CONST ".len..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            const dname = plainName(args.items[0]);
            const label = plainName(args.items[1]);
            const len = std.fmt.parseInt(i64, args.items[2], 10) catch 0;
            // Slice layout: pointer @0, length @8 (sa_std/core/slice.sal).
            try evalOperand(writer, func, .{ .variable = dname }, "r10");
            try encoder.line(writer, "    leaq {s}(%rip), %rax", .{label});
            try writer.writeAll("    movq %rax, 0(%r10)\n");
            try encoder.line(writer, "    movq ${d}, 8(%r10)", .{len});
            continue;
        }
        if (checkedU64Call(line)) |macro| {
            const args = try splitOperandList(macro.args, func.var_offsets.allocator);
            defer args.deinit();
            if (args.items.len != 4) return error.BadOp;
            const ok = plainName(args.items[0]);
            const value = plainName(args.items[1]);
            try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
            try evalOperand(writer, func, parseOperand(args.items[3]), "rcx");
            if (macro.multiply)
                try writer.writeAll("    mulq %rcx\n")
            else
                try writer.writeAll("    addq %rcx, %rax\n");
            // Both checked operations return zero as the value on overflow.
            // mov/setcc do not change the flags left by the operation.
            try writer.writeAll("    movq $0, %r8\n    setnc %r8b\n    movq $0, %r9\n    cmovcq %r9, %rax\n");
            invalidateVar(func, ok);
            invalidateVar(func, value);
            try storeRegToVar(writer, func, value, "rax", false);
            try storeRegToVar(writer, func, ok, "r8", false);
            continue;
        }
        if (sliceMacroCall(line)) |macro| {
            const args = try splitOperandList(macro.args, func.var_offsets.allocator);
            defer args.deinit();
            const expected: usize = if (macro.kind == .init) 3 else 2;
            if (args.items.len != expected) return error.BadOp;
            switch (macro.kind) {
                .init => {
                    try evalOperand(writer, func, parseOperand(args.items[0]), "r10");
                    try evalOperand(writer, func, parseOperand(args.items[1]), "rax");
                    try writer.writeAll("    movq %rax, 0(%r10)\n");
                    try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                    try writer.writeAll("    movq %rax, 8(%r10)\n");
                },
                .get_ptr, .get_len => {
                    const dest = plainName(args.items[0]);
                    try evalOperand(writer, func, parseOperand(args.items[1]), "r10");
                    const off: u8 = if (macro.kind == .get_ptr) 0 else 8;
                    try encoder.line(writer, "    movq {d}(%r10), %rax", .{off});
                    invalidateVar(func, dest);
                    try storeRegToVar(writer, func, dest, "rax", true);
                },
            }
            continue;
        }
        // seg-63: builtin expansions for the sa_std/ptr.sa macros used by
        // SLA-emitted parsers.
        if (std.mem.startsWith(u8, line, "EXPAND PTR_WRITE_U64 ")) {
            const args = try splitOperandList(line["EXPAND PTR_WRITE_U64 ".len..], func.var_offsets.allocator);
            if (args.items.len < 2) return error.BadOp;
            try evalOperand(writer, func, parseOperand(args.items[0]), "r10");
            try evalOperand(writer, func, parseOperand(args.items[1]), "rax");
            try writer.writeAll("    movq %rax, 0(%r10)\n");
            continue;
        }
        if (std.mem.startsWith(u8, line, "EXPAND PTR_READ_U64 ")) {
            const args = try splitOperandList(line["EXPAND PTR_READ_U64 ".len..], func.var_offsets.allocator);
            if (args.items.len < 2) return error.BadOp;
            const dname = plainName(args.items[0]);
            try evalOperand(writer, func, parseOperand(args.items[1]), "r10");
            try writer.writeAll("    movq 0(%r10), %rax\n");
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        if (std.mem.startsWith(u8, line, "EXPAND PTR_BYTE_ADD ")) {
            const args = try splitOperandList(line["EXPAND PTR_BYTE_ADD ".len..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            const dname = plainName(args.items[0]);
            try evalOperand(writer, func, parseOperand(args.items[1]), "r10");
            const imm_off = if (opt_config.const_fold) resolveImm(func, args.items[2]) else null;
            if (imm_off != null and imm_off.? >= -2147483648 and imm_off.? <= 2147483647) {
                if (imm_off.? != 0) try encoder.line(writer, "    addq ${d}, %r10", .{imm_off.?});
            } else {
                try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                try writer.writeAll("    addq %rax, %r10\n");
            }
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "r10", true);
            continue;
        }
        if (std.mem.startsWith(u8, line, "EXPAND PTR_BYTE_AT ")) {
            const args = try splitOperandList(line["EXPAND PTR_BYTE_AT ".len..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            const dname = plainName(args.items[0]);
            try evalOperand(writer, func, parseOperand(args.items[1]), "r10");
            const imm_off = if (opt_config.const_fold) resolveImm(func, args.items[2]) else null;
            if (imm_off != null and imm_off.? >= -2147483648 and imm_off.? <= 2147483647) {
                if (imm_off.? == 0)
                    try writer.writeAll("    movzbl 0(%r10), %eax\n")
                else
                    try encoder.line(writer, "    movzbl {d}(%r10), %eax", .{imm_off.?});
            } else {
                try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                try writer.writeAll("    movzbl (%r10,%rax), %eax\n");
            }
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // SEG-78 + SSE2-first/AVX2 vzeroupper fix: `PTR_SCAN_U8 <out>, <ptr>, <byte>, <n>`.
        // Probes 16 bytes with SSE2 first (zero VEX, zero vzeroupper on short hits)
        // and enters AVX2 YMM only when remaining >= 32 after the first 16 bytes,
        // emitting `vzeroupper` on every YMM exit (hit or fallthrough to SSE2).
        if (std.mem.startsWith(u8, line, "EXPAND PTR_SCAN_U8 ")) {
            const args = try splitOperandList(line["EXPAND PTR_SCAN_U8 ".len..], func.var_offsets.allocator);
            if (args.items.len < 4) return error.BadOp;
            const dname = plainName(args.items[0]);
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_scan_{d}", .{ func.name, func.scan_seq });
            func.scan_seq += 1;
            const first_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_first_hit", .{suffix});
            const vec32_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec32", .{suffix});
            const ymm_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_hit", .{suffix});
            const ymm_to_sse_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_to_sse", .{suffix});
            const vec_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec", .{suffix});
            const tail_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tail_hit", .{suffix});
            const tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tail", .{suffix});
            const scalar_tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_scalar_tail", .{suffix});
            const hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit", .{suffix});
            const index_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_index", .{suffix});
            const miss_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_miss", .{suffix});
            const end_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_end", .{suffix});
            try evalOperand(writer, func, parseOperand(args.items[1]), "rdi");
            try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
            try evalOperand(writer, func, parseOperand(args.items[3]), "r10");
            try writer.writeAll("    movq %r10, %rcx\n    movq %rdi, %r8\n    movq %rax, %r9\n");
            try encoder.line(writer, "    testq %rcx, %rcx\n    jz {s}", .{miss_label});
            try writer.writeAll("    movd %r9d, %xmm1\n    pxor %xmm4, %xmm4\n    pshufb %xmm4, %xmm1\n");
            try writer.writeAll("    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    pcmpeqb %xmm1, %xmm0\n");
            try writer.writeAll("    pmovmskb %xmm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{first_hit_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{vec_label});
            try writer.writeAll("    vpbroadcastb %xmm1, %ymm1\n");
            try encoder.label(writer, vec32_label);
            try writer.writeAll("    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{ymm_to_sse_label});
            try writer.writeAll("    vmovdqu (%rdi), %ymm0\n    vpcmpeqb %ymm1, %ymm0, %ymm0\n");
            try writer.writeAll("    vpmovmskb %ymm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{ymm_hit_label});
            try writer.writeAll("    addq $32, %rdi\n    subq $32, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec32_label});
            try encoder.label(writer, ymm_hit_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.line(writer, "    jmp {s}", .{hit_label});
            try encoder.label(writer, ymm_to_sse_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.label(writer, vec_label);
            try writer.writeAll("    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    pcmpeqb %xmm1, %xmm0\n");
            try writer.writeAll("    pmovmskb %xmm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{hit_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec_label});
            try encoder.label(writer, tail_label);
            try writer.writeAll("    testq %rcx, %rcx\n");
            try encoder.line(writer, "    jz {s}", .{miss_label});
            try writer.writeAll("    cmpq $8, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{scalar_tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    pcmpeqb %xmm1, %xmm0\n    pmovmskb %xmm0, %eax\n");
            try writer.writeAll("    movl $1, %edx\n    shll %cl, %edx\n    decl %edx\n    andl %edx, %eax\n");
            try writer.writeAll("    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{hit_label});
            try writer.writeAll("    addq %rcx, %rdi\n    xorl %ecx, %ecx\n");
            try encoder.line(writer, "    jmp {s}", .{miss_label});
            try encoder.label(writer, scalar_tail_label);
            try writer.writeAll("    cmpb %r9b, (%rdi)\n");
            try encoder.line(writer, "    je {s}", .{tail_hit_label});
            try writer.writeAll("    incq %rdi\n    decq %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{scalar_tail_label});
            try encoder.label(writer, tail_hit_label);
            try writer.writeAll("    xorl %eax, %eax\n");
            try encoder.line(writer, "    jmp {s}", .{index_label});
            try encoder.label(writer, first_hit_label);
            try writer.writeAll("    bsfl %eax, %eax\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, hit_label);
            try writer.writeAll("    bsfl %eax, %eax\n");
            try encoder.label(writer, index_label);
            try writer.writeAll("    subq %r8, %rdi\n    addq %rdi, %rax\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, miss_label);
            try writer.writeAll("    movq %r10, %rax\n");
            try encoder.label(writer, end_label);
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // SEG-78 + SSE2-first/AVX2 vzeroupper fix: `PTR_SCAN_U8_PAIR <out>, <ptr>, <a>, <b>, <n>`.
        if (std.mem.startsWith(u8, line, "EXPAND PTR_SCAN_U8_PAIR ")) {
            const args = try splitOperandList(line["EXPAND PTR_SCAN_U8_PAIR ".len..], func.var_offsets.allocator);
            if (args.items.len < 5) return error.BadOp;
            const dname = plainName(args.items[0]);
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_scanpair_{d}", .{ func.name, func.scan_seq });
            func.scan_seq += 1;
            const first_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_first_hit", .{suffix});
            const vec32_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec32", .{suffix});
            const ymm_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_hit", .{suffix});
            const ymm_to_sse_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_to_sse", .{suffix});
            const vec_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec", .{suffix});
            const tail_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tail_hit", .{suffix});
            const tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tail", .{suffix});
            const scalar_tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_scalar_tail", .{suffix});
            const hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit", .{suffix});
            const index_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_index", .{suffix});
            const miss_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_miss", .{suffix});
            const end_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_end", .{suffix});
            try evalOperand(writer, func, parseOperand(args.items[1]), "rdi");
            try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
            try writer.writeAll("    movq %rax, %r9\n");
            try evalOperand(writer, func, parseOperand(args.items[3]), "rax");
            try writer.writeAll("    movq %rax, %r10\n");
            try evalOperand(writer, func, parseOperand(args.items[4]), "r11");
            func.r11_var = null;
            try writer.writeAll("    movq %rdi, %r8\n    movq %r11, %rcx\n");
            try encoder.line(writer, "    testq %rcx, %rcx\n    jz {s}", .{miss_label});
            try writer.writeAll("    movd %r9d, %xmm1\n    movd %r10d, %xmm2\n    pxor %xmm4, %xmm4\n    pshufb %xmm4, %xmm1\n    pshufb %xmm4, %xmm2\n");
            try writer.writeAll("    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    movdqa %xmm0, %xmm3\n");
            try writer.writeAll("    pcmpeqb %xmm1, %xmm0\n    pcmpeqb %xmm2, %xmm3\n");
            try writer.writeAll("    por %xmm3, %xmm0\n    pmovmskb %xmm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{first_hit_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{vec_label});
            try writer.writeAll("    vpbroadcastb %xmm1, %ymm1\n");
            try writer.writeAll("    vpbroadcastb %xmm2, %ymm2\n");
            try encoder.label(writer, vec32_label);
            try writer.writeAll("    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{ymm_to_sse_label});
            try writer.writeAll("    vmovdqu (%rdi), %ymm0\n    vmovdqa %ymm0, %ymm3\n");
            try writer.writeAll("    vpcmpeqb %ymm1, %ymm0, %ymm0\n    vpcmpeqb %ymm2, %ymm3, %ymm3\n");
            try writer.writeAll("    vpor %ymm3, %ymm0, %ymm0\n    vpmovmskb %ymm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{ymm_hit_label});
            try writer.writeAll("    addq $32, %rdi\n    subq $32, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec32_label});
            try encoder.label(writer, ymm_hit_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.line(writer, "    jmp {s}", .{hit_label});
            try encoder.label(writer, ymm_to_sse_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.label(writer, vec_label);
            try writer.writeAll("    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    movdqa %xmm0, %xmm3\n");
            try writer.writeAll("    pcmpeqb %xmm1, %xmm0\n    pcmpeqb %xmm2, %xmm3\n");
            try writer.writeAll("    por %xmm3, %xmm0\n    pmovmskb %xmm0, %eax\n    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{hit_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec_label});
            try encoder.label(writer, tail_label);
            try writer.writeAll("    testq %rcx, %rcx\n");
            try encoder.line(writer, "    jz {s}", .{miss_label});
            try writer.writeAll("    cmpq $8, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{scalar_tail_label});
            try writer.writeAll("    movdqu (%rdi), %xmm0\n    movdqa %xmm0, %xmm3\n");
            try writer.writeAll("    pcmpeqb %xmm1, %xmm0\n    pcmpeqb %xmm2, %xmm3\n");
            try writer.writeAll("    por %xmm3, %xmm0\n    pmovmskb %xmm0, %eax\n");
            try writer.writeAll("    movl $1, %edx\n    shll %cl, %edx\n    decl %edx\n    andl %edx, %eax\n");
            try writer.writeAll("    testl %eax, %eax\n");
            try encoder.line(writer, "    jnz {s}", .{hit_label});
            try writer.writeAll("    addq %rcx, %rdi\n    xorl %ecx, %ecx\n");
            try encoder.line(writer, "    jmp {s}", .{miss_label});
            try encoder.label(writer, scalar_tail_label);
            try writer.writeAll("    cmpb %r9b, (%rdi)\n");
            try encoder.line(writer, "    je {s}", .{tail_hit_label});
            try writer.writeAll("    cmpb %r10b, (%rdi)\n");
            try encoder.line(writer, "    je {s}", .{tail_hit_label});
            try writer.writeAll("    incq %rdi\n    decq %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{scalar_tail_label});
            try encoder.label(writer, tail_hit_label);
            try writer.writeAll("    xorl %eax, %eax\n");
            try encoder.line(writer, "    jmp {s}", .{index_label});
            try encoder.label(writer, first_hit_label);
            try writer.writeAll("    bsfl %eax, %eax\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, hit_label);
            try writer.writeAll("    bsfl %eax, %eax\n");
            try encoder.label(writer, index_label);
            try writer.writeAll("    subq %r8, %rdi\n    addq %rdi, %rax\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, miss_label);
            try writer.writeAll("    movq %r11, %rax\n");
            try encoder.label(writer, end_label);
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // Closed register-only JSON string scanner:
        // `EXPAND PTR_SCAN_JSON_STR <out>, <data>, <n>, <start>`
        // Keeps data=%r8, n=%r9, j=%rsi, dl=%rdx, xmm1=16x'"', xmm2=16x'\'
        // across all escape segments. Probes 16B SSE2 first, uses AVX2 YMM
        // only when remaining >= 48 (vzeroupper on every YMM exit).
        if (std.mem.startsWith(u8, line, "EXPAND PTR_SCAN_JSON_STR ")) {
            const args = try splitOperandList(line["EXPAND PTR_SCAN_JSON_STR ".len..], func.var_offsets.allocator);
            if (args.items.len < 4) return error.BadOp;
            const dname = plainName(args.items[0]);
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_jstr_{d}", .{ func.name, func.json_str_seq });
            func.json_str_seq += 1;
            const loop_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_loop", .{suffix});
            const hit_first_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit_first", .{suffix});
            const vec32_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec32", .{suffix});
            const ymm_hit_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_hit", .{suffix});
            const ymm_to_sse_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_ymm_to_sse", .{suffix});
            const vec_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_vec", .{suffix});
            const tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tail", .{suffix});
            const scalar_tail_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_scalar_tail", .{suffix});
            const hit_vec_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit_vec", .{suffix});
            const hit_scalar_quote_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit_sq", .{suffix});
            const hit_scalar_bs_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hit_sbs", .{suffix});
            const escape_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_esc", .{suffix});
            const esc_not_1b_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_esc_u", .{suffix});
            const high_surr_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hsurr", .{suffix});
            const utf8_1_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_u1", .{suffix});
            const utf8_2_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_u2", .{suffix});
            const quote_done_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_qdone", .{suffix});
            const bad_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_bad", .{suffix});
            const end_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_end", .{suffix});

            try evalOperand(writer, func, parseOperand(args.items[1]), "r8");
            try evalOperand(writer, func, parseOperand(args.items[2]), "r9");
            try evalOperand(writer, func, parseOperand(args.items[3]), "rsi");
            func.r11_var = null;
            try writer.writeAll(
                \\    incq %rsi
                \\    xorl %edx, %edx
                \\    movl $0x22222222, %eax
                \\    movd %eax, %xmm1
                \\    pshufd $0, %xmm1, %xmm1
                \\    movl $0x5c5c5c5c, %eax
                \\    movd %eax, %xmm2
                \\    pshufd $0, %xmm2, %xmm2
                \\
            );
            try encoder.label(writer, loop_label);
            try writer.writeAll("    movq %r9, %rcx\n    subq %rsi, %rcx\n");
            try encoder.line(writer, "    jbe {s}", .{bad_label});
            try writer.writeAll("    leaq (%r8,%rsi), %rdi\n    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll(
                \\    movdqu (%rdi), %xmm0
                \\    movdqa %xmm0, %xmm3
                \\    pcmpeqb %xmm1, %xmm0
                \\    pcmpeqb %xmm2, %xmm3
                \\    por %xmm3, %xmm0
                \\    pmovmskb %xmm0, %eax
                \\    testl %eax, %eax
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{hit_first_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{vec_label});
            try writer.writeAll("    vpbroadcastb %xmm1, %ymm1\n    vpbroadcastb %xmm2, %ymm2\n");
            try encoder.label(writer, vec32_label);
            try writer.writeAll("    cmpq $32, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{ymm_to_sse_label});
            try writer.writeAll(
                \\    vmovdqu (%rdi), %ymm0
                \\    vmovdqa %ymm0, %ymm3
                \\    vpcmpeqb %ymm1, %ymm0, %ymm0
                \\    vpcmpeqb %ymm2, %ymm3, %ymm3
                \\    vpor %ymm3, %ymm0, %ymm0
                \\    vpmovmskb %ymm0, %eax
                \\    testl %eax, %eax
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{ymm_hit_label});
            try writer.writeAll("    addq $32, %rdi\n    subq $32, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec32_label});
            try encoder.label(writer, ymm_hit_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.line(writer, "    jmp {s}", .{hit_vec_label});
            try encoder.label(writer, ymm_to_sse_label);
            try writer.writeAll("    vzeroupper\n");
            try encoder.label(writer, vec_label);
            try writer.writeAll("    cmpq $16, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_label});
            try writer.writeAll(
                \\    movdqu (%rdi), %xmm0
                \\    movdqa %xmm0, %xmm3
                \\    pcmpeqb %xmm1, %xmm0
                \\    pcmpeqb %xmm2, %xmm3
                \\    por %xmm3, %xmm0
                \\    pmovmskb %xmm0, %eax
                \\    testl %eax, %eax
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{hit_vec_label});
            try writer.writeAll("    addq $16, %rdi\n    subq $16, %rcx\n");
            try encoder.line(writer, "    jmp {s}", .{vec_label});
            try encoder.label(writer, tail_label);
            try writer.writeAll("    cmpq $8, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{scalar_tail_label});
            try writer.writeAll(
                \\    movdqu (%rdi), %xmm0
                \\    movdqa %xmm0, %xmm3
                \\    pcmpeqb %xmm1, %xmm0
                \\    pcmpeqb %xmm2, %xmm3
                \\    por %xmm3, %xmm0
                \\    pmovmskb %xmm0, %eax
                \\    movl $1, %r10d
                \\    shll %cl, %r10d
                \\    decl %r10d
                \\    andl %r10d, %eax
                \\    testl %eax, %eax
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{hit_vec_label});
            try encoder.line(writer, "    jmp {s}", .{bad_label});
            try encoder.label(writer, scalar_tail_label);
            try writer.writeAll("    movzbl (%rdi), %eax\n    cmpb $34, %al\n");
            try encoder.line(writer, "    je {s}", .{hit_scalar_quote_label});
            try writer.writeAll("    cmpb $92, %al\n");
            try encoder.line(writer, "    je {s}", .{hit_scalar_bs_label});
            try writer.writeAll("    incq %rdi\n    decq %rcx\n");
            try encoder.line(writer, "    jnz {s}", .{scalar_tail_label});
            try encoder.line(writer, "    jmp {s}", .{bad_label});
            try encoder.label(writer, hit_scalar_quote_label);
            try writer.writeAll("    subq %r8, %rdi\n    movq %rdi, %rcx\n    subq %rsi, %rcx\n    addq %rcx, %rdx\n    movq %rdi, %rsi\n");
            try encoder.line(writer, "    jmp {s}", .{quote_done_label});
            try encoder.label(writer, hit_scalar_bs_label);
            try writer.writeAll("    subq %r8, %rdi\n    movq %rdi, %rcx\n    subq %rsi, %rcx\n    addq %rcx, %rdx\n    movq %rdi, %rsi\n");
            try encoder.line(writer, "    jmp {s}", .{escape_label});
            try encoder.label(writer, hit_first_label);
            try writer.writeAll("    bsfl %eax, %eax\n    addq %rax, %rdx\n    addq %rax, %rsi\n    cmpb $34, (%r8,%rsi)\n");
            try encoder.line(writer, "    je {s}", .{quote_done_label});
            try encoder.line(writer, "    jmp {s}", .{escape_label});
            try encoder.label(writer, hit_vec_label);
            try writer.writeAll("    bsfl %eax, %eax\n    subq %r8, %rdi\n    addq %rdi, %rax\n    movq %rax, %rcx\n    subq %rsi, %rcx\n    addq %rcx, %rdx\n    movq %rax, %rsi\n    cmpb $34, (%r8,%rsi)\n");
            try encoder.line(writer, "    je {s}", .{quote_done_label});
            try encoder.label(writer, escape_label);
            try writer.writeAll("    leaq 1(%rsi), %rax\n    cmpq %r9, %rax\n");
            try encoder.line(writer, "    jae {s}", .{bad_label});
            try writer.writeAll(
                \\    movzbl (%r8,%rax), %ecx
                \\    leaq __sa_json_esc_lut(%rip), %r11
                \\    movzbl (%r11,%rcx), %eax
                \\    cmpl $1, %eax
                \\
            );
            try encoder.line(writer, "    jne {s}", .{esc_not_1b_label});
            try writer.writeAll("    incq %rdx\n    addq $2, %rsi\n");
            try encoder.line(writer, "    jmp {s}", .{loop_label});
            try encoder.label(writer, esc_not_1b_label);
            try writer.writeAll("    cmpl $2, %eax\n");
            try encoder.line(writer, "    jne {s}", .{bad_label});
            try writer.writeAll("    leaq 6(%rsi), %rax\n    cmpq %r9, %rax\n");
            try encoder.line(writer, "    ja {s}", .{bad_label});
            try writer.writeAll(
                \\    leaq __sa_json_hex_lut(%rip), %r10
                \\    movzbl 2(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %ecx
                \\    movl %ecx, %edi
                \\    movzbl 3(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    movzbl 4(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    movzbl 5(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    testl $0xf0, %edi
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{bad_label});
            try writer.writeAll("    addq $6, %rsi\n    leal -0xd800(%rcx), %eax\n    cmpl $0x400, %eax\n");
            try encoder.line(writer, "    jb {s}", .{high_surr_label});
            try writer.writeAll("    cmpl $0x800, %eax\n");
            try encoder.line(writer, "    jb {s}", .{bad_label});
            try writer.writeAll("    cmpl $128, %ecx\n");
            try encoder.line(writer, "    jb {s}", .{utf8_1_label});
            try writer.writeAll("    cmpl $2048, %ecx\n");
            try encoder.line(writer, "    jb {s}", .{utf8_2_label});
            try writer.writeAll("    addq $3, %rdx\n");
            try encoder.line(writer, "    jmp {s}", .{loop_label});
            try encoder.label(writer, utf8_2_label);
            try writer.writeAll("    addq $2, %rdx\n");
            try encoder.line(writer, "    jmp {s}", .{loop_label});
            try encoder.label(writer, utf8_1_label);
            try writer.writeAll("    incq %rdx\n");
            try encoder.line(writer, "    jmp {s}", .{loop_label});
            try encoder.label(writer, high_surr_label);
            try writer.writeAll("    leaq 6(%rsi), %rax\n    cmpq %r9, %rax\n");
            try encoder.line(writer, "    ja {s}", .{bad_label});
            try writer.writeAll("    cmpw $0x755c, (%r8,%rsi)\n");
            try encoder.line(writer, "    jne {s}", .{bad_label});
            try writer.writeAll(
                \\    movzbl 2(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %ecx
                \\    movl %ecx, %edi
                \\    movzbl 3(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    movzbl 4(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    movzbl 5(%r8,%rsi), %eax
                \\    movzbl (%r10,%rax), %r11d
                \\    orl %r11d, %edi
                \\    shll $4, %ecx
                \\    orl %r11d, %ecx
                \\    testl $0xf0, %edi
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{bad_label});
            try writer.writeAll("    subl $0xdc00, %ecx\n    cmpl $0x400, %ecx\n");
            try encoder.line(writer, "    jae {s}", .{bad_label});
            try writer.writeAll("    addq $6, %rsi\n    addq $4, %rdx\n");
            try encoder.line(writer, "    jmp {s}", .{loop_label});
            try encoder.label(writer, quote_done_label);
            try writer.writeAll("    leal 1(%rsi), %eax\n    shlq $32, %rax\n    movl %edx, %edx\n    orq %rdx, %rax\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, bad_label);
            try writer.writeAll("    xorl %eax, %eax\n");
            try encoder.label(writer, end_label);
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // Stage-1 SIMD JSON structural indexer:
        // `EXPAND PTR_JSON_INDEX <out>, <data>, <start>, <end>, <out_buf>, <out_cap>, <state_ptr>`
        // Scans 64B/iter with AVX2 (vpshufb nibble LUT + vpclmulqdq quote parity +
        // branchless backslash parity + tzcnt/blsr), plus scalar tail and vzeroupper.
        if (std.mem.startsWith(u8, line, "EXPAND PTR_JSON_INDEX ")) {
            const args = try splitOperandList(line["EXPAND PTR_JSON_INDEX ".len..], func.var_offsets.allocator);
            if (args.items.len < 7) return error.BadOp;
            const dname = plainName(args.items[0]);
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_jidx_{d}", .{ func.name, func.json_idx_seq });
            func.json_idx_seq += 1;
            const avx2_loop = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_avx2", .{suffix});
            const has_bs_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_hasbs", .{suffix});
            const after_bs_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_afterbs", .{suffix});
            const emit_loop = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_emit", .{suffix});
            const next_64 = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_next64", .{suffix});
            const avx2_exit = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_aexit", .{suffix});
            const tail_head = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_thead", .{suffix});
            const tail_in_str = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tinstr", .{suffix});
            const tail_str_unesc = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tunesc", .{suffix});
            const tail_str_bs = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tbs", .{suffix});
            const tail_str_close = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tclose", .{suffix});
            const tail_set_err = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_terr", .{suffix});
            const tail_ws = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tws", .{suffix});
            const tail_open_q = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_topenq", .{suffix});
            const tail_op = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_top", .{suffix});
            const tail_emit = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_temit", .{suffix});
            const tail_next = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_tnext", .{suffix});
            const done_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_done", .{suffix});

            try evalOperand(writer, func, parseOperand(args.items[1]), "r8");
            try evalOperand(writer, func, parseOperand(args.items[2]), "rsi");
            try evalOperand(writer, func, parseOperand(args.items[3]), "r9");
            try evalOperand(writer, func, parseOperand(args.items[4]), "r10");
            try evalOperand(writer, func, parseOperand(args.items[5]), "rcx");
            try evalOperand(writer, func, parseOperand(args.items[6]), "rdx");
            func.r11_var = null;
            try writer.writeAll(
                \\    pushq %rbx
                \\    pushq %r12
                \\    pushq %r13
                \\    subq $48, %rsp
                \\    movq %r10, 0(%rsp)
                \\    leaq (%r10,%rcx,4), %r11
                \\    movq %r11, 8(%rsp)
                \\    movq %rdx, 16(%rsp)
                \\    movq %r9, 24(%rsp)
                \\    movq (%rdx), %rax
                \\    movq %rax, %r12
                \\    andq $1, %r12
                \\    negq %r12
                \\    movl %eax, %r13d
                \\    shrl $1, %r13d
                \\    andl $1, %r13d
                \\    movl %eax, %edi
                \\    andl $4, %edi
                \\    shll $6, %edi
                \\    orl %edi, %r13d
                \\    andl $8, %eax
                \\    shll $6, %eax
                \\    orl %eax, %r13d
                \\    leaq __sa_json_tag_lut(%rip), %rbx
                \\
            );
            try encoder.line(writer, "    cmpq %r9, %rsi\n    jae {s}", .{done_label});
            try writer.writeAll("    movq %r9, %rax\n    subq %rsi, %rax\n    cmpq $64, %rax\n");
            try encoder.line(writer, "    jb {s}", .{tail_head});
            try writer.writeAll("    cmpq $64, %rcx\n");
            try encoder.line(writer, "    jb {s}", .{tail_head});
            try writer.writeAll(
                \\    subq $64, %r9
                \\    subq $256, %r11
                \\    vbroadcasti128 __sa_json_low_lut(%rip), %ymm8
                \\    vbroadcasti128 __sa_json_high_lut(%rip), %ymm9
                \\    movl $0x0f0f0f0f, %eax
                \\    vmovd %eax, %xmm10
                \\    vpbroadcastb %xmm10, %ymm10
                \\    movl $0x22222222, %eax
                \\    vmovd %eax, %xmm11
                \\    vpbroadcastb %xmm11, %ymm11
                \\    movl $0x5c5c5c5c, %eax
                \\    vmovd %eax, %xmm12
                \\    vpbroadcastb %xmm12, %ymm12
                \\    movl $0x20202020, %eax
                \\    vmovd %eax, %xmm13
                \\    vpbroadcastb %xmm13, %ymm13
                \\    movl $0x07070707, %eax
                \\    vmovd %eax, %xmm14
                \\    vpbroadcastb %xmm14, %ymm14
                \\    movl $0x18181818, %eax
                \\    vmovd %eax, %xmm15
                \\    vpbroadcastb %xmm15, %ymm15
                \\    vpxor %ymm7, %ymm7, %ymm7
                \\    vpcmpeqd %xmm6, %xmm6, %xmm6
                \\
            );
            try encoder.label(writer, avx2_loop);
            try writer.writeAll(
                \\    vmovdqu (%r8,%rsi), %ymm0
                \\    vmovdqu 32(%r8,%rsi), %ymm1
                \\    vpcmpeqb %ymm12, %ymm0, %ymm2
                \\    vpcmpeqb %ymm12, %ymm1, %ymm3
                \\    vpmovmskb %ymm2, %eax
                \\    vpmovmskb %ymm3, %edx
                \\    shlq $32, %rdx
                \\    orq %rdx, %rax
                \\    vpcmpeqb %ymm11, %ymm0, %ymm2
                \\    vpcmpeqb %ymm11, %ymm1, %ymm3
                \\    vpmovmskb %ymm2, %ecx
                \\    vpmovmskb %ymm3, %edx
                \\    shlq $32, %rdx
                \\    orq %rdx, %rcx
                \\    movzbl %r13b, %edx
                \\    movq %rax, %rdi
                \\    orq %rdx, %rdi
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{has_bs_label});
            try writer.writeAll("    xorl %edi, %edi\n    movb $0, %r13b\n");
            try encoder.line(writer, "    jmp {s}", .{after_bs_label});
            try encoder.label(writer, has_bs_label);
            try writer.writeAll(
                \\    vmovq %rcx, %xmm4
                \\    vmovd %edx, %xmm5
                \\    notq %rdx
                \\    andq %rax, %rdx
                \\    movq %rdx, %rdi
                \\    movq %rdi, %rax
                \\    shlq $1, %rax
                \\    notq %rax
                \\    andq %rdi, %rax
                \\    movabsq $0x5555555555555555, %rdx
                \\    movq %rax, %rcx
                \\    andq %rdx, %rcx
                \\    xorq %rcx, %rax
                \\    addq %rdi, %rcx
                \\    xorq %rdi, %rcx
                \\    addq %rdi, %rax
                \\    setc %r13b
                \\    xorq %rdi, %rax
                \\    andq %rdx, %rax
                \\    notq %rdx
                \\    andq %rdx, %rcx
                \\    orq %rcx, %rax
                \\    vmovd %xmm5, %edx
                \\    orq %rdx, %rax
                \\    movq %rax, %rdx
                \\    notq %rdx
                \\    andq %rdx, %rdi
                \\    vmovq %xmm4, %rcx
                \\    andq %rdx, %rcx
                \\
            );
            try encoder.label(writer, after_bs_label);
            try writer.writeAll(
                \\    vmovq %rcx, %xmm4
                \\    vpclmulqdq $0, %xmm6, %xmm4, %xmm4
                \\    vmovq %xmm4, %rax
                \\    xorq %r12, %rax
                \\    movq %rax, %r12
                \\    sarq $63, %r12
                \\    andq %rax, %rdi
                \\    orq %rcx, %rdi
                \\    movq %rdi, 32(%rsp)
                \\    movq %rax, 40(%rsp)
                \\    vpminub %ymm13, %ymm0, %ymm2
                \\    vpminub %ymm13, %ymm1, %ymm3
                \\    vpcmpeqb %ymm13, %ymm2, %ymm2
                \\    vpcmpeqb %ymm13, %ymm3, %ymm3
                \\    vpmovmskb %ymm2, %eax
                \\    vpmovmskb %ymm3, %edx
                \\    shlq $32, %rdx
                \\    orq %rdx, %rax
                \\    notq %rax
                \\    andq 40(%rsp), %rax
                \\    negq %rax
                \\    sbbl %eax, %eax
                \\    andl $512, %eax
                \\    orl %eax, %r13d
                \\    vpshufb %ymm0, %ymm8, %ymm2
                \\    vpsrlw $4, %ymm0, %ymm4
                \\    vpand %ymm10, %ymm4, %ymm4
                \\    vpshufb %ymm4, %ymm9, %ymm4
                \\    vpand %ymm4, %ymm2, %ymm2
                \\    vpshufb %ymm1, %ymm8, %ymm3
                \\    vpsrlw $4, %ymm1, %ymm5
                \\    vpand %ymm10, %ymm5, %ymm5
                \\    vpshufb %ymm5, %ymm9, %ymm5
                \\    vpand %ymm5, %ymm3, %ymm3
                \\    vpand %ymm14, %ymm2, %ymm4
                \\    vpand %ymm14, %ymm3, %ymm5
                \\    vpcmpeqb %ymm7, %ymm4, %ymm4
                \\    vpcmpeqb %ymm7, %ymm5, %ymm5
                \\    vpmovmskb %ymm4, %eax
                \\    vpmovmskb %ymm5, %edx
                \\    shlq $32, %rdx
                \\    orq %rdx, %rax
                \\    notq %rax
                \\    vpand %ymm15, %ymm2, %ymm4
                \\    vpand %ymm15, %ymm3, %ymm5
                \\    vpcmpeqb %ymm7, %ymm4, %ymm4
                \\    vpcmpeqb %ymm7, %ymm5, %ymm5
                \\    vpmovmskb %ymm4, %ecx
                \\    vpmovmskb %ymm5, %edx
                \\    shlq $32, %rdx
                \\    orq %rdx, %rcx
                \\    notq %rcx
                \\    movq 40(%rsp), %rdx
                \\    movq 32(%rsp), %rdi
                \\    orq %rax, %rcx
                \\    orq %rdx, %rcx
                \\    orq %rdi, %rcx
                \\    notq %rcx
                \\    movl %r13d, %edi
                \\    shrl $8, %edi
                \\    andl $1, %edi
                \\    andl $-257, %r13d
                \\    movq %rcx, %rdx
                \\    shrq $63, %rdx
                \\    shll $8, %edx
                \\    orl %edx, %r13d
                \\    movq %rcx, %rdx
                \\    shlq $1, %rdx
                \\    orq %rdi, %rdx
                \\    notq %rdx
                \\    andq %rcx, %rdx
                \\    movq 40(%rsp), %rcx
                \\    notq %rcx
                \\    andq %rcx, %rax
                \\    orq 32(%rsp), %rax
                \\    orq %rdx, %rax
                \\    testq %rax, %rax
                \\
            );
            try encoder.line(writer, "    jz {s}", .{next_64});
            try writer.writeAll("    popcntq %rax, %rdi\n    leaq (%r10,%rdi,4), %rdi\n");
            try encoder.label(writer, emit_loop);
            try writer.writeAll(
                \\    tzcntq %rax, %rcx
                \\    blsrq %rax, %rax
                \\    andl $63, %ecx
                \\    addq %rsi, %rcx
                \\    movzbl (%r8,%rcx), %edx
                \\    movzbl (%rbx,%rdx), %edx
                \\    shll $4, %ecx
                \\    orl %edx, %ecx
                \\    movl %ecx, (%r10)
                \\    tzcntq %rax, %rcx
                \\    blsrq %rax, %rax
                \\    andl $63, %ecx
                \\    addq %rsi, %rcx
                \\    movzbl (%r8,%rcx), %edx
                \\    movzbl (%rbx,%rdx), %edx
                \\    shll $4, %ecx
                \\    orl %edx, %ecx
                \\    movl %ecx, 4(%r10)
                \\    tzcntq %rax, %rcx
                \\    blsrq %rax, %rax
                \\    andl $63, %ecx
                \\    addq %rsi, %rcx
                \\    movzbl (%r8,%rcx), %edx
                \\    movzbl (%rbx,%rdx), %edx
                \\    shll $4, %ecx
                \\    orl %edx, %ecx
                \\    movl %ecx, 8(%r10)
                \\    tzcntq %rax, %rcx
                \\    blsrq %rax, %rax
                \\    andl $63, %ecx
                \\    addq %rsi, %rcx
                \\    movzbl (%r8,%rcx), %edx
                \\    movzbl (%rbx,%rdx), %edx
                \\    shll $4, %ecx
                \\    orl %edx, %ecx
                \\    movl %ecx, 12(%r10)
                \\    addq $16, %r10
                \\    testq %rax, %rax
                \\
            );
            try encoder.line(writer, "    jnz {s}", .{emit_loop});
            try writer.writeAll("    movq %rdi, %r10\n");
            try encoder.label(writer, next_64);
            try writer.writeAll("    addq $64, %rsi\n    cmpq %r9, %rsi\n");
            try encoder.line(writer, "    ja {s}", .{avx2_exit});
            try writer.writeAll("    cmpq %r11, %r10\n");
            try encoder.line(writer, "    jbe {s}", .{avx2_loop});
            try encoder.label(writer, avx2_exit);
            try writer.writeAll("    vzeroupper\n    cmpq %r11, %r10\n");
            try encoder.line(writer, "    ja {s}", .{done_label});
            try writer.writeAll("    movq 8(%rsp), %r11\n    movq 24(%rsp), %r9\n");

            try encoder.label(writer, tail_head);
            try writer.writeAll("    cmpq %r9, %rsi\n");
            try encoder.line(writer, "    jae {s}", .{done_label});
            try writer.writeAll("    cmpq %r11, %r10\n");
            try encoder.line(writer, "    jae {s}", .{done_label});
            try writer.writeAll("    movzbl (%r8,%rsi), %eax\n    testq %r12, %r12\n");
            try encoder.line(writer, "    jnz {s}", .{tail_in_str});
            try writer.writeAll("    movb $0, %r13b\n    movzbl (%rbx,%rax), %edx\n    cmpl $5, %edx\n");
            try encoder.line(writer, "    jbe {s}", .{tail_op});
            try writer.writeAll("    cmpl $6, %edx\n");
            try encoder.line(writer, "    je {s}", .{tail_open_q});
            try writer.writeAll("    cmpl $32, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_ws});
            try writer.writeAll("    cmpl $9, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_ws});
            try writer.writeAll("    cmpl $10, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_ws});
            try writer.writeAll("    cmpl $13, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_ws});
            try writer.writeAll("    testl $256, %r13d\n");
            try encoder.line(writer, "    jnz {s}", .{tail_next});
            try writer.writeAll("    orl $256, %r13d\n");
            try encoder.line(writer, "    jmp {s}", .{tail_emit});
            try encoder.label(writer, tail_ws);
            try writer.writeAll("    andl $-257, %r13d\n");
            try encoder.line(writer, "    jmp {s}", .{tail_next});
            try encoder.label(writer, tail_open_q);
            try writer.writeAll("    movq $-1, %r12\n");
            try encoder.label(writer, tail_op);
            try writer.writeAll("    andl $-257, %r13d\n");
            try encoder.line(writer, "    jmp {s}", .{tail_emit});
            try encoder.label(writer, tail_in_str);
            try writer.writeAll("    andl $-257, %r13d\n    testb $1, %r13b\n");
            try encoder.line(writer, "    jz {s}", .{tail_str_unesc});
            try writer.writeAll("    movb $0, %r13b\n    cmpl $32, %eax\n");
            try encoder.line(writer, "    jb {s}", .{tail_set_err});
            try encoder.line(writer, "    jmp {s}", .{tail_next});
            try encoder.label(writer, tail_str_unesc);
            try writer.writeAll("    cmpl $92, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_str_bs});
            try writer.writeAll("    cmpl $34, %eax\n");
            try encoder.line(writer, "    je {s}", .{tail_str_close});
            try writer.writeAll("    cmpl $32, %eax\n");
            try encoder.line(writer, "    jb {s}", .{tail_set_err});
            try encoder.line(writer, "    jmp {s}", .{tail_next});
            try encoder.label(writer, tail_str_bs);
            try writer.writeAll("    movb $1, %r13b\n    movl $7, %edx\n");
            try encoder.line(writer, "    jmp {s}", .{tail_emit});
            try encoder.label(writer, tail_str_close);
            try writer.writeAll("    xorq %r12, %r12\n    movl $6, %edx\n");
            try encoder.line(writer, "    jmp {s}", .{tail_emit});
            try encoder.label(writer, tail_set_err);
            try writer.writeAll("    orl $512, %r13d\n");
            try encoder.line(writer, "    jmp {s}", .{tail_next});
            try encoder.label(writer, tail_emit);
            try writer.writeAll("    movl %esi, %ecx\n    shll $4, %ecx\n    orl %edx, %ecx\n    movl %ecx, (%r10)\n    addq $4, %r10\n");
            try encoder.label(writer, tail_next);
            try writer.writeAll("    incq %rsi\n");
            try encoder.line(writer, "    jmp {s}", .{tail_head});

            try encoder.label(writer, done_label);
            try writer.writeAll(
                \\    movq %r12, %rax
                \\    andl $1, %eax
                \\    movl %r13d, %ecx
                \\    andl $1, %ecx
                \\    shll $1, %ecx
                \\    orl %ecx, %eax
                \\    movl %r13d, %ecx
                \\    andl $256, %ecx
                \\    shrl $6, %ecx
                \\    orl %ecx, %eax
                \\    movl %r13d, %ecx
                \\    andl $512, %ecx
                \\    shrl $6, %ecx
                \\    orl %ecx, %eax
                \\    movq 16(%rsp), %rdx
                \\    movq %rax, (%rdx)
                \\    movq %r10, %rcx
                \\    subq 0(%rsp), %rcx
                \\    shrq $2, %rcx
                \\    movl %ecx, %ecx
                \\    movq %rsi, %rax
                \\    shlq $32, %rax
                \\    orq %rcx, %rax
                \\    addq $48, %rsp
                \\    popq %r13
                \\    popq %r12
                \\    popq %rbx
                \\
            );
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // SEG-79: `PTR_SKIP_WS <out>, <ptr>, <n>, <start>`.
        if (std.mem.startsWith(u8, line, "EXPAND PTR_SKIP_WS ")) {
            const args = try splitOperandList(line["EXPAND PTR_SKIP_WS ".len..], func.var_offsets.allocator);
            if (args.items.len < 4) return error.BadOp;
            const dname = plainName(args.items[0]);
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_skipws_{d}", .{ func.name, func.skip_seq });
            func.skip_seq += 1;
            const head_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_head", .{suffix});
            const next_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_next", .{suffix});
            const done_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_done", .{suffix});
            try evalOperand(writer, func, parseOperand(args.items[1]), "rdi");
            try evalOperand(writer, func, parseOperand(args.items[2]), "r10");
            try evalOperand(writer, func, parseOperand(args.items[3]), "rax");
            try encoder.label(writer, head_label);
            try writer.writeAll("    cmpq %r10, %rax\n");
            try encoder.line(writer, "    jae {s}", .{done_label});
            try writer.writeAll("    movzbl (%rdi,%rax), %ecx\n");
            try writer.writeAll("    cmpq $32, %rcx\n");
            try encoder.line(writer, "    je {s}", .{next_label});
            try writer.writeAll("    cmpq $9, %rcx\n");
            try encoder.line(writer, "    je {s}", .{next_label});
            try writer.writeAll("    cmpq $10, %rcx\n");
            try encoder.line(writer, "    je {s}", .{next_label});
            try writer.writeAll("    cmpq $13, %rcx\n");
            try encoder.line(writer, "    je {s}", .{next_label});
            try encoder.line(writer, "    jmp {s}", .{done_label});
            try encoder.label(writer, next_label);
            try writer.writeAll("    incq %rax\n");
            try encoder.line(writer, "    jmp {s}", .{head_label});
            try encoder.label(writer, done_label);
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        // SEG-79: `PTR_WRITE_NODE <out>, <arena>, <idx>, <kind>, <payload>,
        // <link>, <key_len>, <parent>` writes the five words of one 40-byte
        // DOM node with a single base computation.
        if (std.mem.startsWith(u8, line, "EXPAND PTR_WRITE_NODE ")) {
            const args = try splitOperandList(line["EXPAND PTR_WRITE_NODE ".len..], func.var_offsets.allocator);
            if (args.items.len < 8) return error.BadOp;
            const dname = plainName(args.items[0]);
            try evalOperand(writer, func, parseOperand(args.items[1]), "r10");
            const idx_imm = if (opt_config.const_fold) resolveImm(func, args.items[2]) else null;
            const idx_reg = if (opt_config.const_fold) directSrcReg(func, args.items[2]) else null;
            if (idx_imm) |iv| {
                const byte_off = iv *% 40;
                if (byte_off != 0) {
                    if (byte_off >= -2147483648 and byte_off <= 2147483647) {
                        try encoder.line(writer, "    addq ${d}, %r10", .{byte_off});
                    } else {
                        try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                        try writer.writeAll("    leaq (%rax,%rax,4), %rax\n    shlq $3, %rax\n    addq %rax, %r10\n");
                    }
                }
            } else if (idx_reg) |ireg| {
                try encoder.line(writer, "    leaq (%{s},%{s},4), %rax", .{ ireg, ireg });
                try writer.writeAll("    shlq $3, %rax\n    addq %rax, %r10\n");
            } else {
                try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                try writer.writeAll("    leaq (%rax,%rax,4), %rax\n    shlq $3, %rax\n");
                try writer.writeAll("    addq %rax, %r10\n");
            }
            const fields = [_][]const u8{ args.items[3], args.items[4], args.items[5], args.items[6], args.items[7] };
            for (fields, 0..) |field, i| {
                if (opt_config.const_fold) {
                    if (resolveImm(func, field)) |fv| {
                        if (fv >= -2147483648 and fv <= 2147483647) {
                            try encoder.line(writer, "    movq ${d}, {d}(%r10)", .{ fv, i * 8 });
                            continue;
                        }
                    }
                    if (directSrcReg(func, field)) |freg| {
                        try encoder.line(writer, "    movq %{s}, {d}(%r10)", .{ freg, i * 8 });
                        continue;
                    }
                }
                try evalOperand(writer, func, parseOperand(field), "rax");
                try encoder.line(writer, "    movq %rax, {d}(%r10)", .{i * 8});
            }
            if (idx_imm) |iv| {
                try encoder.line(writer, "    movq ${d}, %rax", .{iv +% 1});
            } else if (idx_reg) |ireg| {
                try encoder.line(writer, "    leaq 1(%{s}), %rax", .{ireg});
            } else {
                try evalOperand(writer, func, parseOperand(args.items[2]), "rax");
                try writer.writeAll("    addq $1, %rax\n");
            }
            invalidateVar(func, dname);
            try storeRegToVar(writer, func, dname, "rax", true);
            continue;
        }
        if (expandDest(line) != null) continue;
        if (std.mem.endsWith(u8, line, ":")) {
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try encoder.label(writer, try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_{s}", .{ func.name, std.mem.trimEnd(u8, line, ":") }));
            continue;
        }
        const assignment = assignmentEquals(line);
        // E3: allocate a runtime-sized stack region at the point the SA
        // statement executes.
        if (std.mem.indexOf(u8, line, "= stack_alloc")) |eq| {
            const dest = std.mem.trim(u8, line[0..eq], " \t");
            const expr = std.mem.trim(u8, line[eq + "= stack_alloc".len ..], " \t");
            if (func.dyn_stack.contains(dest)) {
                try evalOperand(writer, func, parseOperand(expr), "rax");
                try writer.writeAll("    subq %rax, %rsp\n");
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %rsp, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
        }
        if ((assignment == null and hasHeadWord(line, "stack_alloc")) or std.mem.startsWith(u8, line, "@")) continue;
        if (line.len >= 2 and line[0] == '$' and line[line.len - 1] == '$') {
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            const body = line[1 .. line.len - 1];
            if (std.mem.indexOf(u8, body, "asm sideeffect \"")) |q| {
                const start = q + "asm sideeffect \"".len;
                const rel = std.mem.indexOfScalar(u8, body[start..], '"') orelse return error.BadNative;
                var it = std.mem.splitSequence(u8, body[start .. start + rel], "\\0A");
                while (it.next()) |ins| {
                    const t = std.mem.trim(u8, ins, " \t");
                    if (t.len != 0) try encoder.line(writer, "    {s}", .{t});
                }
            }
            continue;
        }
        try recordWidth(func, line);
        if (std.mem.eql(u8, line, "ret")) {
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try emitEpilogue(writer, func);
            continue;
        }
        if (assignment == null and hasHeadWord(line, "return")) {
            const rest = std.mem.trim(u8, line[6..], " \t");
            if (rest.len != 0) try evalOperand(writer, func, parseOperand(rest), "rax");
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            if (func.fallible) {
                // Wire layout: {u32 status @0, T payload @8}; return its address.
                try writer.writeAll("    leaq __sa_fallible_buf(%rip), %r10\n");
                try writer.writeAll("    movq %rax, 8(%r10)\n");
                try writer.writeAll("    testq %rax, %rax\n    setne %dl\n    movzbq %dl, %rax\n    movl %eax, 0(%r10)\n");
                try writer.writeAll("    movq %r10, %rax\n");
            }
            try emitEpilogue(writer, func);
            continue;
        }
        if (assignment == null and hasHeadWord(line, "jmp")) {
            const target = try resolveForwardTarget(func, line[3..]);
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try encoder.line(writer, "    jmp {s}", .{target});
            continue;
        }
        if (assignment == null and hasHeadWord(line, "br_null")) {
            const arrow = std.mem.indexOf(u8, line, "->") orelse return error.BadBranch;
            const cond = std.mem.trim(u8, line[7..arrow], " \t");
            const targets = try splitOperandList(line[arrow + 2 ..], func.var_offsets.allocator);
            if (targets.items.len < 2) return error.BadBranch;
            const creg = if (opt_config.const_fold) directSrcReg(func, cond) else null;
            if (creg) |r| {
                try encoder.line(writer, "    testq %{s}, %{s}", .{ r, r });
            } else {
                try evalOperand(writer, func, parseOperand(cond), "rax");
                try writer.writeAll("    cmpq $0, %rax\n");
            }
            const t0 = try resolveForwardTarget(func, targets.items[0]);
            const t1 = try resolveForwardTarget(func, targets.items[1]);
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try encoder.line(writer, "    je {s}", .{t0});
            try encoder.line(writer, "    jmp {s}", .{t1});
            continue;
        }
        if (assignment == null and isBranch(line)) {
            const arrow = std.mem.indexOf(u8, line, "->") orelse return error.BadBranch;
            const cond = std.mem.trim(u8, line[2..arrow], " \t");
            const targets = try splitOperandList(line[arrow + 2 ..], func.var_offsets.allocator);
            if (targets.items.len < 2) return error.BadBranch;
            const creg = if (opt_config.const_fold) directSrcReg(func, cond) else null;
            if (creg) |r| {
                try encoder.line(writer, "    testq %{s}, %{s}", .{ r, r });
            } else {
                try evalOperand(writer, func, parseOperand(cond), "rax");
                try writer.writeAll("    cmpq $0, %rax\n");
            }
            const t0 = try resolveForwardTarget(func, targets.items[0]);
            const t1 = try resolveForwardTarget(func, targets.items[1]);
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try encoder.line(writer, "    jne {s}", .{t0});
            try encoder.line(writer, "    jmp {s}", .{t1});
            continue;
        }
        if (assignment == null and std.mem.startsWith(u8, line, "atomic_store ")) {
            const rest = line[13..];
            const comma = std.mem.indexOfScalar(u8, rest, ',') orelse return error.BadStore;
            const target = parseOperand(std.mem.trim(u8, rest[0..comma], " \t"));
            var value_text = std.mem.trim(u8, rest[comma + 1 ..], " \t");
            var size: []const u8 = "i64";
            if (std.mem.indexOf(u8, value_text, " as ")) |as_idx| {
                size = firstWord(std.mem.trim(u8, value_text[as_idx + 4 ..], " \t"));
                value_text = std.mem.trim(u8, value_text[0..as_idx], " \t");
            }
            const mem = try targetMem(writer, func, target);
            try evalOperand(writer, func, parseOperand(value_text), "rax");
            try storeReg(writer, mem, size);
            continue;
        }
        // SEG105 Tier 1: secure wipe. The stores below are the primitive's
        // observable behaviour: immediate-to-memory byte writes through a
        // caller-supplied pointer, never a frame slot, so neither the
        // emitter's frame-slot dead-store pass nor the peephole's movq
        // store/load forwarding can remove them. The SA_WIPE_STORE marker
        // makes the guarantee machine-checkable by the emitted-shape gate.
        if (assignment == null and std.mem.startsWith(u8, line, "wipe ")) {
            const args = try splitOperandList(line[5..], func.var_offsets.allocator);
            if (args.items.len != 2) return error.BadWipe;
            const ptr_text = std.mem.trim(u8, args.items[0], " \t");
            const len_text = std.mem.trim(u8, args.items[1], " \t");
            if (ptr_text.len == 0 or len_text.len == 0) return error.BadWipe;
            if (resolveImm(func, len_text)) |n| {
                if (n < 0) return error.BadWipe;
                // rep stosb pins rdi/rcx/rax by hardware. The buffered
                // emitter may home live variables there, so preserve all
                // three across the primitive.
                try writer.writeAll("    pushq %rax\n    pushq %rcx\n    pushq %rdi\n");
                try evalOperand(writer, func, parseOperand(ptr_text), "rdi");
                try writer.writeAll("    # SA_WIPE_NONELIDABLE: rep stosb, static length\n");
                try writer.writeAll("    xorl %eax, %eax\n");
                try encoder.line(writer, "    movq ${d}, %rcx", .{n});
                try writer.writeAll("    cld\n    rep stosb # SA_WIPE_STORE\n");
                try writer.writeAll("    popq %rdi\n    popq %rcx\n    popq %rax\n");
            } else {
                try evalOperand(writer, func, parseOperand(ptr_text), "r10");
                try evalOperand(writer, func, parseOperand(len_text), "r11");
                const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_wipe_{d}", .{ func.name, func.wipe_seq });
                func.wipe_seq += 1;
                const loop_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_loop", .{suffix});
                const done_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_done", .{suffix});
                try writer.writeAll("    # SA_WIPE_NONELIDABLE: byte-store loop, dynamic length\n");
                try encoder.label(writer, loop_label);
                try writer.writeAll("    testq %r11, %r11\n");
                try encoder.line(writer, "    jz {s}", .{done_label});
                try writer.writeAll("    movb $0, (%r10) # SA_WIPE_STORE\n");
                try writer.writeAll("    incq %r10\n    decq %r11\n");
                try encoder.line(writer, "    jmp {s}", .{loop_label});
                try encoder.label(writer, done_label);
            }
            continue;
        }
        // SEG105 Tier 1: lfence-class speculation fence.
        if (std.mem.eql(u8, line, "lfence")) {
            try writer.writeAll("    lfence # SA_SPEC_FENCE\n");
            continue;
        }
        // SEG105 Tier 2: VERW with the current data-segment selector. This is
        // an exit-point helper only; its effect is microcode-dependent (see
        // the CT_VERW_EXIT doc comment in sa_std/crypto/ct.sa).
        if (std.mem.eql(u8, line, "verw")) {
            try writer.writeAll("    pushq %rax\n    movw %ds, %ax\n    verw %ax # SA_VERW\n    popq %rax\n");
            continue;
        }
        if (std.mem.indexOf(u8, line, " = cmpxchg ")) |eq| {
            const dests = std.mem.trim(u8, line[0..eq], " \t");
            const text = std.mem.trim(u8, line[eq + 11 ..], " \t");
            const args = try splitOperandList(text, func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            const target = parseOperand(std.mem.trim(u8, args.items[0], " \t"));
            const mem = try targetMem(writer, func, target);
            var desired = std.mem.trim(u8, args.items[2], " \t");
            if (std.mem.indexOf(u8, desired, " as ")) |as_idx| desired = std.mem.trim(u8, desired[0..as_idx], " \t");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rax");
            try evalOperand(writer, func, parseOperand(desired), "rcx");
            try encoder.line(writer, "    lock cmpxchgq %rcx, {s}", .{mem});
            try writer.writeAll("    sete %dl\n    movzbq %dl, %rdx\n");
            var dit = std.mem.splitScalar(u8, dests, ',');
            const old_dest = std.mem.trim(u8, dit.next() orelse return error.BadOp, " \t");
            const ok_dest = std.mem.trim(u8, dit.next() orelse return error.BadOp, " \t");
            invalidateVar(func, old_dest);
            invalidateVar(func, ok_dest);
            try storeRegToVar(writer, func, old_dest, "rax", false);
            try storeRegToVar(writer, func, ok_dest, "rdx", false);
            continue;
        }
        // Bulk byte-copy primitive: emit one inline rep movsb block instead
        // of a per-byte store loop. dst->rdi, src->rsi, count->rcx are all
        // scratch registers in the frame layout used by this backend.
        if (assignment == null and std.mem.startsWith(u8, line, "memcpy ")) {
            const args = try splitOperandList(line[7..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[0], " \t")), "rdi");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rsi");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[2], " \t")), "rcx");
            try writer.writeAll("    cld\n    rep movsb\n");
            continue;
        }
        // Bulk byte-fill primitive: emit one inline rep stosb block instead
        // of a per-byte store loop. al = val, rdi = dst, rcx = count are all
        // scratch registers in the frame layout used by this backend.
        if (assignment == null and std.mem.startsWith(u8, line, "memset ")) {
            const args = try splitOperandList(line[7..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[0], " \t")), "rdi");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rax");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[2], " \t")), "rcx");
            try writer.writeAll("    cld\n    rep stosb\n");
            continue;
        }
        // Overlap-safe bulk byte-copy: unlike memcpy the two regions may
        // overlap, so the copy direction is chosen at run time. dst<=src
        // (including the identical case) or no overlap -> forward rep
        // movsb; dst>src AND overlapping (dst < src+n) -> std + rep movsb
        // (backward) then cld. A leading cld guarantees DF=0 on every exit
        // path, including n==0 (DF discipline matches seg-50 memcpy).
        if (assignment == null and std.mem.startsWith(u8, line, "memmove ")) {
            const args = try splitOperandList(line[8..], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadOp;
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[0], " \t")), "rdi");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rsi");
            try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[2], " \t")), "rcx");
            const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_mmv_{d}", .{ func.name, func.mmv_seq });
            func.mmv_seq += 1;
            const fwd_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_fwd", .{suffix});
            const end_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_end", .{suffix});
            try writer.writeAll("    cld\n    testq %rcx, %rcx\n");
            try encoder.line(writer, "    jz {s}", .{end_label});
            // rax = dst - src (unsigned). jbe covers dst<=src and the
            // underflow case dst<src, both of which want a forward copy.
            try writer.writeAll("    movq %rdi, %rax\n    subq %rsi, %rax\n");
            try encoder.line(writer, "    jbe {s}", .{fwd_label});
            // dst>src: forward is still safe when n <= dst-src (no overlap).
            try writer.writeAll("    cmpq %rax, %rcx\n");
            try encoder.line(writer, "    jbe {s}", .{fwd_label});
            // dst>src and dst<src+n: overlapping upward move, copy high->low.
            // With DF=1 rep movsb decrements the pointers AFTER each byte, so
            // it still starts at the low end; aim rdi/rsi at the last byte
            // (dst+n-1 / src+n-1) to get a true high-to-low copy.
            try writer.writeAll("    addq %rcx, %rdi\n    addq %rcx, %rsi\n    decq %rdi\n    decq %rsi\n");
            try writer.writeAll("    std\n    rep movsb\n    cld\n");
            try encoder.line(writer, "    jmp {s}", .{end_label});
            try encoder.label(writer, fwd_label);
            try writer.writeAll("    rep movsb\n");
            try encoder.label(writer, end_label);
            continue;
        }
        if (assignment == null and std.mem.startsWith(u8, line, "store ")) {
            const rest = line[6..];
            const comma = std.mem.indexOfScalar(u8, rest, ',') orelse return error.BadStore;
            const target = parseOperand(std.mem.trim(u8, rest[0..comma], " \t"));
            var value_text = std.mem.trim(u8, rest[comma + 1 ..], " \t");
            var size: []const u8 = "i64";
            if (std.mem.indexOf(u8, value_text, " as ")) |as_idx| {
                size = firstWord(std.mem.trim(u8, value_text[as_idx + 4 ..], " \t"));
                value_text = std.mem.trim(u8, value_text[0..as_idx], " \t");
            }
            const mem = try targetMem(writer, func, target);
            if (opt_config.const_fold) {
                if (resolveImm(func, value_text)) |iv| {
                    if (iv >= -2147483648 and iv <= 2147483647) {
                        if (std.mem.eql(u8, size, "i8") or std.mem.eql(u8, size, "u8") or std.mem.eql(u8, size, "i1")) {
                            try encoder.line(writer, "    movb ${d}, {s}", .{ @as(i8, @truncate(iv)), mem });
                            continue;
                        } else if (std.mem.eql(u8, size, "i16") or std.mem.eql(u8, size, "u16")) {
                            try encoder.line(writer, "    movw ${d}, {s}", .{ @as(i16, @truncate(iv)), mem });
                            continue;
                        } else if (std.mem.eql(u8, size, "i32") or std.mem.eql(u8, size, "u32") or std.mem.eql(u8, size, "f32")) {
                            try encoder.line(writer, "    movl ${d}, {s}", .{ @as(i32, @truncate(iv)), mem });
                            continue;
                        } else {
                            try encoder.line(writer, "    movq ${d}, {s}", .{ iv, mem });
                            continue;
                        }
                    }
                }
                if (directSrcReg(func, value_text)) |vreg| {
                    if (!std.mem.eql(u8, size, "i8") and !std.mem.eql(u8, size, "u8") and !std.mem.eql(u8, size, "i1") and
                        !std.mem.eql(u8, size, "i16") and !std.mem.eql(u8, size, "u16") and
                        !std.mem.eql(u8, size, "i32") and !std.mem.eql(u8, size, "u32") and !std.mem.eql(u8, size, "f32"))
                    {
                        try encoder.line(writer, "    movq %{s}, {s}", .{ vreg, mem });
                        continue;
                    }
                }
            }
            try evalOperand(writer, func, parseOperand(value_text), "rax");
            try storeReg(writer, mem, size);
            continue;
        }
        if (assignment) |eq| {
            const dest = firstWord(std.mem.trim(u8, line[0..eq], " \t"));
            var rhs = std.mem.trim(u8, line[eq + 1 ..], " \t");
            if (std.mem.startsWith(u8, rhs, "atomic_load ")) rhs = rhs["atomic_".len..];
            // InstKind.try_ is rendered as `early_return` in SAB
            // (flattener/renderwithtokenreplacements.zig:541). Accept both the
            // `? r` source form and its flattened `early_return r` spelling;
            // both unwrap the fallible wire payload (status@0, payload@8).
            var try_src: ?[]const u8 = null;
            if (rhs.len > 0 and rhs[0] == '?')
                try_src = std.mem.trim(u8, rhs[1..], " \t")
            else if (std.mem.startsWith(u8, rhs, "early_return "))
                try_src = std.mem.trim(u8, rhs[13..], " \t");
            if (try_src) |src| {
                try evalOperand(writer, func, parseOperand(src), "rax");
                try writer.writeAll("    movq 8(%rax), %rax\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                continue;
            }
            // SEG105 Tier 2: read the time-stamp counter as one 64-bit value.
            if (std.mem.eql(u8, rhs, "rdtsc")) {
                try writer.writeAll("    rdtsc # SA_RDTSC\n    salq $32, %rdx\n    orq %rdx, %rax\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", false);
                continue;
            }
            // SEG105 Tier 2: ct_select via cmov. Both arms are materialised
            // before the flags are set, so no secret-dependent branch exists.
            // Operand order: ct_select cond, a, b -> cond ? b : a.
            if (std.mem.startsWith(u8, rhs, "ctsel ")) {
                const args = try splitOperandList(rhs[6..], func.var_offsets.allocator);
                if (args.items.len != 3) return error.BadOp;
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rax");
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[2], " \t")), "rcx");
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[0], " \t")), "rdx");
                try writer.writeAll("    testq %rdx, %rdx\n    cmovne %rcx, %rax # SA_CT_SELECT\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", false);
                continue;
            }
            // SEG105 amendment: mask-arithmetic fallback for ct_select when
            // the cmov timing gate fails. `mask = -(cond != 0)` is branchless;
            // `out = (mask & b) | (~mask & a)`.
            if (std.mem.startsWith(u8, rhs, "ctsel_mask ")) {
                const args = try splitOperandList(rhs[11..], func.var_offsets.allocator);
                if (args.items.len != 3) return error.BadOp;
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[0], " \t")), "rax");
                try writer.writeAll("    testq %rax, %rax\n    setne %al\n    movzbq %al, %rax\n    negq %rax\n    movq %rax, %r11\n");
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[2], " \t")), "rcx");
                try evalOperand(writer, func, parseOperand(std.mem.trim(u8, args.items[1], " \t")), "rdx");
                try writer.writeAll("    movq %r11, %rax\n    andq %rax, %rcx\n    notq %rax\n    andq %rax, %rdx\n    orq %rcx, %rdx\n    movq %rdx, %rax # SA_CT_SELECT_MASK\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", false);
                continue;
            }
            // Variadic batch: a real SysV register-save ABI needs a host/libc
            // runtime (interp/interpreter_execfunction.zig returns
            // UnsupportedVariadic; no sa_std/rosetta instance exists). Accept
            // the assignment forms as an explicit zero stub — see GAPS_T4.md E.
            if (std.mem.startsWith(u8, rhs, "va_start") or std.mem.startsWith(u8, rhs, "va_arg")) {
                try writer.writeAll("    xorq %rax, %rax\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", false);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "stack_alloc")) continue;
            if (std.mem.startsWith(u8, rhs, "call ")) {
                try emitCall(writer, func, dest, rhs[5..]);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "call_indirect ")) {
                try emitIndirectCall(writer, func, dest, rhs[14..]);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "atomic_rmw_")) {
                const rest = rhs["atomic_rmw_".len..];
                const space = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.BadOp;
                const op = rest[0..space];
                const args = try splitOperandList(rest[space + 1 ..], func.var_offsets.allocator);
                if (args.items.len < 2) return error.BadOp;
                const target = parseOperand(std.mem.trim(u8, args.items[0], " \t"));
                const mem = try targetMem(writer, func, target);
                var value_text = std.mem.trim(u8, args.items[1], " \t");
                if (std.mem.indexOf(u8, value_text, " as ")) |as_idx| value_text = std.mem.trim(u8, value_text[0..as_idx], " \t");
                try loadReg(writer, mem, "i64");
                try evalOperand(writer, func, parseOperand(value_text), "rcx");
                const minmax = std.mem.eql(u8, op, "min") or std.mem.eql(u8, op, "max") or
                    std.mem.eql(u8, op, "umin") or std.mem.eql(u8, op, "umax");
                if (minmax) {
                    const keep = if (std.mem.eql(u8, op, "min")) "jle" else if (std.mem.eql(u8, op, "max")) "jge" else if (std.mem.eql(u8, op, "umin")) "jbe" else "jae";
                    const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_rmw_{d}", .{ func.name, func.rmw_seq });
                    func.rmw_seq += 1;
                    const loop_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_loop", .{suffix});
                    const done_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_done", .{suffix});
                    const retry_label = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_retry", .{suffix});
                    // r8 holds the value observed at entry (the returned old value).
                    try writer.writeAll("    movq %rax, %r8\n");
                    try encoder.label(writer, loop_label);
                    try writer.writeAll("    movq %r8, %rax\n");
                    try writer.writeAll("    cmpq %rcx, %rax\n");
                    try encoder.line(writer, "    {s} {s}", .{ keep, done_label });
                    try encoder.line(writer, "    lock cmpxchgq %rcx, {s}", .{mem});
                    try encoder.line(writer, "    jne {s}", .{retry_label});
                    try encoder.line(writer, "    jmp {s}", .{done_label});
                    try encoder.label(writer, retry_label);
                    try writer.writeAll("    movq %rax, %r8\n");
                    try encoder.line(writer, "    jmp {s}", .{loop_label});
                    try encoder.label(writer, done_label);
                    try writer.writeAll("    movq %r8, %rax\n");
                } else {
                    try encoder.line(writer, "    lock {s}q %rcx, {s}", .{ op, mem });
                }
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "load ")) {
                const load_text = rhs[5..];
                var size: []const u8 = "i64";
                var addr_text = load_text;
                if (std.mem.indexOf(u8, load_text, " as ")) |as_idx| {
                    size = firstWord(std.mem.trim(u8, load_text[as_idx + 4 ..], " \t"));
                    addr_text = std.mem.trim(u8, load_text[0..as_idx], " \t");
                }
                const target = parseOperand(addr_text);
                const mem = try targetMem(writer, func, target);
                const is_word64 = !std.mem.eql(u8, size, "i8") and !std.mem.eql(u8, size, "u8") and !std.mem.eql(u8, size, "i1") and
                    !std.mem.eql(u8, size, "i16") and !std.mem.eql(u8, size, "u16") and
                    !std.mem.eql(u8, size, "i32") and !std.mem.eql(u8, size, "u32") and !std.mem.eql(u8, size, "f32");
                if (opt_config.const_fold and is_word64) {
                    if (func.reg_homes.get(dest)) |dreg| {
                        try encoder.line(writer, "    movq {s}, %{s}", .{ mem, dreg });
                        invalidateVar(func, dest);
                        if (std.mem.eql(u8, size, "ptr")) try func.heap_vars.put(dest, {});
                        continue;
                    }
                }
                try loadReg(writer, mem, size);
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                // A `load ... as ptr` yields a pointer: later `dest+off`
                // accesses must dereference it (heap), not index the frame
                // slot holding it.
                if (std.mem.eql(u8, size, "ptr")) try func.heap_vars.put(dest, {});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "alloc ")) {
                const amount = std.mem.trim(u8, rhs[6..], " \t");
                if (heap_provider == .checked_libc_calloc) {
                    // Native Vec growth uses realloc and sa_mem_free uses
                    // libc free. Give every owner in a hosted module a block
                    // from that same family. Dynamic sizes are real values,
                    // not the minimum slot reserved for an unknown stack size.
                    if (isDynamicStackSize(amount)) {
                        if (!func.var_offsets.contains(plainName(amount))) return error.BadAllocSize;
                        try evalOperand(writer, func, parseOperand(amount), "rsi");
                        try writer.writeAll("    movl $8, %eax\n    cmpq %rax, %rsi\n    cmovbq %rax, %rsi\n");
                    } else {
                        try encoder.line(writer, "    movq ${d}, %rsi", .{stackAllocSize(amount)});
                    }
                    func.r11_var = null;
                    try writer.writeAll("    movl $1, %edi\n    call calloc\n    testq %rax, %rax\n    jnz 9f\n    call abort\n9:\n");
                    invalidateVar(func, dest);
                    try storeRegToVar(writer, func, dest, "rax", true);
                    continue;
                }
                const n = stackAllocSize(amount);
                try writer.writeAll("    movq __sa_heap_off(%rip), %rax\n    leaq __sa_heap(%rip), %r10\n    addq %r10, %rax\n");
                try encoder.line(writer, "    addq ${d}, __sa_heap_off(%rip)", .{n});
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "ptr_add ")) {
                const args = try splitOperandList(rhs[8..], func.var_offsets.allocator);
                if (args.items.len < 2) return error.BadOp;
                const imm_off = if (opt_config.const_fold) resolveImm(func, args.items[1]) else null;
                if (opt_config.const_fold) {
                    if (func.reg_homes.get(dest)) |dreg| {
                        if (directSrcReg(func, args.items[0])) |breg| {
                            if (imm_off != null and imm_off.? >= -2147483648 and imm_off.? <= 2147483647) {
                                if (imm_off.? == 0) {
                                    if (!std.mem.eql(u8, breg, dreg)) try encoder.line(writer, "    movq %{s}, %{s}", .{ breg, dreg });
                                } else {
                                    try encoder.line(writer, "    leaq {d}(%{s}), %{s}", .{ imm_off.?, breg, dreg });
                                }
                                invalidateVar(func, dest);
                                try func.heap_vars.put(dest, {});
                                continue;
                            }
                        }
                    }
                }
                try evalOperand(writer, func, parseOperand(args.items[0]), "rax");
                if (imm_off != null and imm_off.? >= -2147483648 and imm_off.? <= 2147483647) {
                    if (imm_off.? != 0) try encoder.line(writer, "    addq ${d}, %rax", .{imm_off.?});
                } else {
                    try evalOperand(writer, func, parseOperand(args.items[1]), "rcx");
                    try writer.writeAll("    addq %rcx, %rax\n");
                }
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                try func.heap_vars.put(dest, {});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "take ")) {
                var take_text = std.mem.trim(u8, rhs[5..], " \t");
                if (std.mem.indexOf(u8, take_text, " as ")) |as_idx| take_text = std.mem.trim(u8, take_text[0..as_idx], " \t");
                const target = parseOperand(take_text);
                const mem = try targetMem(writer, func, target);
                try loadReg(writer, mem, "i64");
                try encoder.line(writer, "    movq $0, {s}", .{mem});
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "sext ")) {
                var operand = std.mem.trim(u8, rhs[5..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try emitExtend(writer, func, dest, operand, true);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "zext ")) {
                var operand = std.mem.trim(u8, rhs[5..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try emitExtend(writer, func, dest, operand, false);
                continue;
            }
            const unary_kinds = [_][]const u8{ "bitcast", "assume_borrow", "assume_safe", "inext", "trunc" };
            var handled_unary = false;
            for (unary_kinds) |kind| {
                if (!std.mem.startsWith(u8, rhs, kind) or rhs.len <= kind.len or rhs[kind.len] != ' ') continue;
                var operand = std.mem.trim(u8, rhs[kind.len..], " \t");
                var target: []const u8 = "";
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| {
                    target = firstWord(std.mem.trim(u8, operand[as_idx + 4 ..], " \t"));
                    operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                }
                try emitUnaryKind(writer, func, dest, kind, operand, target);
                handled_unary = true;
                break;
            }
            if (handled_unary) continue;
            const float_bins = [_][]const u8{ "fadd ", "fsub ", "fmul ", "fdiv ", "fcmp_" };
            var handled_float = false;
            for (float_bins) |kind| {
                if (!std.mem.startsWith(u8, rhs, kind)) continue;
                const space = std.mem.indexOfScalar(u8, rhs, ' ') orelse return error.BadOp;
                const op_name = rhs[0..space];
                const args = try splitOperandList(rhs[space + 1 ..], func.var_offsets.allocator);
                if (args.items.len < 2) return error.BadOp;
                try emitFloatBinary(writer, func, dest, op_name, args.items);
                handled_float = true;
                break;
            }
            if (handled_float) continue;
            if (std.mem.startsWith(u8, rhs, "uitofp ")) {
                var operand = std.mem.trim(u8, rhs[7..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try evalOperand(writer, func, parseOperand(operand), "rax");
                const suffix = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_uitofp_{d}", .{ func.name, func.ui_seq });
                func.ui_seq += 1;
                const pos = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_pos", .{suffix});
                const done = try std.fmt.allocPrint(func.var_offsets.allocator, "{s}_done", .{suffix});
                try writer.writeAll("    testq %rax, %rax\n");
                try encoder.line(writer, "    jns {s}", .{pos});
                try writer.writeAll("    movq %rax, %rcx\n    shrq $1, %rcx\n    andq $1, %rax\n");
                try writer.writeAll("    cvtsi2sdq %rcx, %xmm0\n    addsd %xmm0, %xmm0\n");
                try writer.writeAll("    cvtsi2sdq %rax, %xmm1\n    addsd %xmm1, %xmm0\n");
                try encoder.line(writer, "    jmp {s}", .{done});
                try encoder.label(writer, pos);
                try writer.writeAll("    cvtsi2sdq %rax, %xmm0\n");
                try encoder.label(writer, done);
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "sitofp ")) {
                var operand = std.mem.trim(u8, rhs[7..], " \t");
                var target: []const u8 = "";
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| {
                    target = firstWord(std.mem.trim(u8, operand[as_idx + 4 ..], " \t"));
                    operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                }
                try evalOperand(writer, func, parseOperand(operand), "rax");
                try writer.writeAll("    cvtsi2sdq %rax, %xmm0\n");
                if (std.mem.eql(u8, target, "f32"))
                    try writer.writeAll("    cvtsd2ss %xmm0, %xmm0\n    cvtss2sd %xmm0, %xmm0\n");
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "fptosi ")) {
                var operand = std.mem.trim(u8, rhs[7..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try evalFloatOperand(writer, func, parseOperand(operand), "xmm0");
                try writer.writeAll("    cvttsd2si %xmm0, %rax\n");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "fpext ")) {
                var operand = std.mem.trim(u8, rhs[6..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try evalFloatOperand(writer, func, parseOperand(operand), "xmm0");
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "fptrunc ")) {
                var operand = std.mem.trim(u8, rhs[8..], " \t");
                if (std.mem.indexOf(u8, operand, " as ")) |as_idx| operand = std.mem.trim(u8, operand[0..as_idx], " \t");
                try evalFloatOperand(writer, func, parseOperand(operand), "xmm0");
                try writer.writeAll("    cvtsd2ss %xmm0, %xmm0\n    cvtss2sd %xmm0, %xmm0\n");
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
            if (std.mem.startsWith(u8, rhs, "fneg ")) {
                try evalFloatOperand(writer, func, parseOperand(std.mem.trim(u8, rhs[5..], " \t")), "xmm0");
                try writer.writeAll("    movabsq $-9223372036854775808, %rax\n    movq %rax, %xmm1\n    xorps %xmm1, %xmm0\n");
                invalidateVar(func, dest);
                try encoder.line(writer, "    movq %xmm0, {d}(%rbp)", .{func.slotOffset(dest)});
                continue;
            }
            if (std.mem.indexOf(u8, rhs, " as ")) |as_idx| {
                const value_text = std.mem.trim(u8, rhs[0..as_idx], " \t");
                const size = std.mem.trim(u8, rhs[as_idx + 4 ..], " \t");
                const float_conversion = try emitCast(writer, func, value_text, size);
                invalidateVar(func, dest);
                var is_const = false;
                if (!float_conversion and opt_config.const_fold and !func.pinned_vars.contains(dest)) {
                    if (resolveImm(func, value_text)) |cv| {
                        if (castConstVal(cv, size)) |casted| {
                            try func.const_vals.put(dest, casted);
                            is_const = true;
                        }
                    }
                }
                try storeRegToVar(writer, func, dest, "rax", !is_const);
                continue;
            }
            // InstKind.borrow: `dest = &name` / `&mut name`.
            if (rhs.len > 0 and rhs[0] == '&') {
                var name = std.mem.trim(u8, rhs[1..], " \t");
                if (std.mem.startsWith(u8, name, "mut ")) name = std.mem.trim(u8, name[4..], " \t");
                name = plainName(name);
                if (func.heap_vars.contains(name) or func.dyn_stack.contains(name)) {
                    try evalOperand(writer, func, .{ .addr = name }, "rax");
                } else if (func.var_offsets.contains(name))
                    try encoder.line(writer, "    leaq {d}(%rbp), %rax", .{func.slotOffset(name)})
                else
                    try encoder.line(writer, "    leaq {s}(%rip), %rax", .{name});
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                try func.heap_vars.put(dest, {});
                continue;
            }
            // InstKind.raw_cast: `dest = *src`.
            if (rhs.len > 0 and rhs[0] == '*') {
                const name = std.mem.trim(u8, rhs[1..], " \t");
                if (name.len == 0) return error.BadOp;
                try evalOperand(writer, func, parseOperand(name), "rax");
                invalidateVar(func, dest);
                try storeRegToVar(writer, func, dest, "rax", true);
                try func.heap_vars.put(dest, {});
                continue;
            }
            // InstKind.assign: `dest = <single operand>`.
            if (std.mem.indexOfScalar(u8, rhs, ' ') == null and rhs.len > 0 and
                rhs[0] != '&' and rhs[0] != '*')
            {
                var value_text = rhs;
                if (value_text[0] == '^') value_text = std.mem.trim(u8, value_text[1..], " \t");
                if (value_text.len == 0) return error.BadOp;
                try evalOperand(writer, func, parseOperand(value_text), "rax");
                invalidateVar(func, dest);
                var is_const = false;
                if (opt_config.const_fold and !func.pinned_vars.contains(dest)) {
                    if (resolveImm(func, value_text)) |cv| {
                        try func.const_vals.put(dest, cv);
                        is_const = true;
                    }
                }
                try storeRegToVar(writer, func, dest, "rax", !is_const);
                // A pointer copy stays a pointer: `v = tmp` where tmp holds
                // a heap address must keep `v+off` dereferencing it.
                if (func.heap_vars.contains(value_text)) try func.heap_vars.put(dest, {});
                continue;
            }
            const space = std.mem.indexOfScalar(u8, rhs, ' ') orelse return error.BadOp;
            const op_name = rhs[0..space];
            const args = try splitOperandList(rhs[space + 1 ..], func.var_offsets.allocator);
            // SEG94: cmp/test fusion. `c = cmp a,b; br c -> T,F` becomes
            // `cmpq b,a; jcc T; jmp F` — no setcc, movzbq, materialised
            // bool slot or cmpq $0. The jump uses the flags of the original
            // comparison, so the truth value is identical.
            if (opt_config.const_fold and isCompareOp(op_name) and args.items.len >= 2) {
                if (nextActiveLine(func, body_idx)) |na| {
                    const nl = na.line;
                    if (std.mem.startsWith(u8, nl, "br ")) {
                        const arrow = std.mem.indexOf(u8, nl, "->") orelse nl.len;
                        const cond = std.mem.trim(u8, nl[3..arrow], " \t");
                        if (std.mem.eql(u8, cond, dest)) {
                            const targets = try splitOperandList(nl[arrow + 2 ..], func.var_offsets.allocator);
                            defer targets.deinit();
                            if (targets.items.len >= 2) {
                                const uns = operandsUnsigned(func, args.items);
                                const op0 = parseOperand(args.items[0]);
                                const lhs_reg: []const u8 = if (op0 == .variable) (func.reg_homes.get(op0.variable) orelse blk: {
                                    try evalOperand(writer, func, op0, "rax");
                                    break :blk "rax";
                                }) else blk: {
                                    try evalOperand(writer, func, op0, "rax");
                                    break :blk "rax";
                                };
                                if (resolveImm(func, args.items[1])) |b_imm| {
                                    if (b_imm == 0 and (std.mem.eql(u8, op_name, "eq") or std.mem.eql(u8, op_name, "ne"))) {
                                        try encoder.line(writer, "    testq %{s}, %{s}", .{ lhs_reg, lhs_reg });
                                    } else if (b_imm >= -2147483648 and b_imm <= 2147483647) {
                                        try encoder.line(writer, "    cmpq ${d}, %{s}", .{ b_imm, lhs_reg });
                                    } else {
                                        try evalOperand(writer, func, parseOperand(args.items[1]), "rcx");
                                        try encoder.line(writer, "    cmpq %rcx, %{s}", .{lhs_reg});
                                    }
                                } else if (directSrcReg(func, args.items[1])) |rhs_reg| {
                                    try encoder.line(writer, "    cmpq %{s}, %{s}", .{ rhs_reg, lhs_reg });
                                } else {
                                    try evalOperand(writer, func, parseOperand(args.items[1]), "rcx");
                                    try encoder.line(writer, "    cmpq %rcx, %{s}", .{lhs_reg});
                                }
                                const t0 = try resolveForwardTarget(func, targets.items[0]);
                                const t1 = try resolveForwardTarget(func, targets.items[1]);
                                func.const_vals.clearRetainingCapacity();
                                func.r11_var = null;
                                try encoder.line(writer, "    {s} {s}", .{ branchCond(op_name, uns).?, t0 });
                                try encoder.line(writer, "    jmp {s}", .{t1});
                                skip_idx = na.idx;
                                continue;
                            }
                        }
                    }
                }
            }
            try emitBinary(writer, func, dest, op_name, args.items);
            continue;
        }
        if (std.mem.startsWith(u8, line, "call ")) {
            try emitCall(writer, func, null, line[5..]);
            continue;
        }
        if (std.mem.startsWith(u8, line, "call_indirect ")) {
            try emitIndirectCall(writer, func, null, line[14..]);
            continue;
        }
        if (std.mem.startsWith(u8, line, "va_start") or
            std.mem.startsWith(u8, line, "va_arg") or
            std.mem.startsWith(u8, line, "va_end") or
            std.mem.startsWith(u8, line, "early_return ") or
            std.mem.startsWith(u8, line, "native "))
        {
            continue;
        }
        if (std.mem.startsWith(u8, line, "transfer ")) {
            continue;
        }
        if (std.mem.startsWith(u8, line, "fence ")) {
            try writer.writeAll("    mfence\n");
            continue;
        }
        if (std.mem.startsWith(u8, line, "panic_msg(")) {
            const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.BadPanic;
            const args = try splitOperandList(line[10..close], func.var_offsets.allocator);
            if (args.items.len < 3) return error.BadPanic;
            try evalOperand(writer, func, parseOperand(args.items[0]), "r10");
            try evalOperand(writer, func, parseOperand(args.items[1]), "rsi");
            try evalOperand(writer, func, parseOperand(args.items[2]), "rdx");
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try writer.writeAll("    movq $1, %rax\n    movq $1, %rdi\n    syscall\n");
            try writer.writeAll("    movq %r10, %rdi\n    movq $60, %rax\n    syscall\n");
            continue;
        }
        if (std.mem.startsWith(u8, line, "panic(")) {
            const close = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.BadPanic;
            const code = std.fmt.parseInt(i64, std.mem.trim(u8, line[6..close], " \t"), 10) catch 0;
            func.const_vals.clearRetainingCapacity();
            func.r11_var = null;
            try encoder.line(writer, "    movq ${d}, %rdi", .{code});
            try writer.writeAll("    movq $60, %rax\n    syscall\n");
            continue;
        }
        std.debug.print("unsupported line: {s}\n", .{line});
        return error.UnsupportedLine;
    }
    if (func.body.items.len == 0 or !std.mem.startsWith(u8, stripComment(func.body.items[func.body.items.len - 1]), "return")) {
        try emitEpilogue(writer, func);
    }
}

/// Emit a `hex:\xNN\xNN...` byte literal (common/const_decl.zig:436) as
/// one `.byte` directive per byte.
fn emitHexBytes(writer: *std.Io.Writer, text: []const u8) !void {
    var i: usize = 0;
    while (i + 3 < text.len) : (i += 1) {
        if (text[i] != '\\' or (text[i + 1] != 'x' and text[i + 1] != 'X')) continue;
        if (i + 4 > text.len) continue;
        const b = std.fmt.parseInt(u8, text[i + 2 .. i + 4], 16) catch continue;
        try encoder.line(writer, "    .byte {d}", .{b});
        i += 3;
    }
}

fn vtableTargets(allocator: std.mem.Allocator, value: []const u8) !std.array_list.Managed([]const u8) {
    const open = std.mem.indexOfScalar(u8, value, '{') orelse return error.BadConst;
    const close = std.mem.lastIndexOfScalar(u8, value, '}') orelse return error.BadConst;
    if (close <= open) return error.BadConst;
    var targets = std.array_list.Managed([]const u8).init(allocator);
    var it = std.mem.splitScalar(u8, value[open + 1 .. close], ',');
    while (it.next()) |part| {
        const entry = std.mem.trim(u8, part, " \t");
        if (entry.len == 0) continue;
        const eq = std.mem.lastIndexOfScalar(u8, entry, '=') orelse return error.BadConst;
        const target = std.mem.trim(u8, entry[eq + 1 ..], " \t@");
        if (target.len == 0 or (!std.ascii.isAlphabetic(target[0]) and target[0] != '_')) return error.BadConst;
        try targets.append(target);
    }
    if (targets.items.len == 0) return error.BadConst;
    return targets;
}

const MacroDef = struct {
    params: std.array_list.Managed([]const u8),
    body: std.array_list.Managed([]const u8),
};

fn collectMacros(allocator: std.mem.Allocator, source: []const u8) !std.StringHashMap(MacroDef) {
    var macros = std.StringHashMap(MacroDef).init(allocator);
    var lines = std.mem.splitScalar(u8, source, '\n');
    var current_name: ?[]const u8 = null;
    var def: ?MacroDef = null;
    while (lines.next()) |raw| {
        const line = stripComment(raw);
        if (std.mem.startsWith(u8, line, "[MACRO]")) {
            const rest = std.mem.trim(u8, line["[MACRO]".len..], " \t");
            const space = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            var params = std.array_list.Managed([]const u8).init(allocator);
            if (space < rest.len) {
                var it = std.mem.splitScalar(u8, rest[space..], ',');
                while (it.next()) |part| {
                    const param = std.mem.trim(u8, part, " \t");
                    if (param.len != 0) try params.append(param);
                }
            }
            def = .{
                .params = params,
                .body = std.array_list.Managed([]const u8).init(allocator),
            };
            current_name = std.mem.trim(u8, rest[0..space], " \t");
            continue;
        }
        if (std.mem.startsWith(u8, line, "[END_MACRO]")) {
            if (current_name) |name| {
                if (def) |d| try macros.put(name, d);
            }
            current_name = null;
            def = null;
            continue;
        }
        if (current_name != null and def != null) try def.?.body.append(raw);
    }
    // Built-in sa_std Vec macros. The `.sa` text keeps `EXPAND VEC_NEW` /
    // `VEC_PUSH` / `VEC_FREE` but the [MACRO] definitions live in sa_std
    // (collections/vec/vec.sa, reached via `@import`), which this backend
    // does not resolve — so an unexpanded EXPAND was silently skipped by
    // emitFunction (`expandDest != null` → continue), leaving the dest
    // uninitialized and the Vec code reading garbage (t100k vec_0_2:
    // `v = call @sa_vec_new()` never ran, `v+Vec_ptr` read a stack
    // address). Pre-seed the three macros the .sa actually uses, but only
    // when the source EXPANDs them: adding any macro flips emitSourceEx
    // into expandMacros, which swallows everything after an unterminated
    // [MACRO] block (the `%`-register test has one). An explicit [MACRO]
    // in the source still wins (addBuiltinMacro skips existing names).
    if (std.mem.indexOf(u8, source, "EXPAND VEC_NEW") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_NEW", &[_][]const u8{"%out_vec"}, &[_][]const u8{"    %out_vec = call @sa_vec_new()"});
    if (std.mem.indexOf(u8, source, "EXPAND VEC_PUSH") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_PUSH", &[_][]const u8{ "%vec_reg", "%value", "%elem_size" }, &[_][]const u8{"    %vec_reg = call @sa_vec_push(^%vec_reg, %value, %elem_size)"});
    if (std.mem.indexOf(u8, source, "EXPAND VEC_FREE") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_FREE", &[_][]const u8{"%vec_reg"}, &[_][]const u8{"    call @sa_vec_free(^%vec_reg)"});
    // Mirror the two-word option layout in sa_std/core/option/option.sal.
    if (std.mem.indexOf(u8, source, "EXPAND OPTION_NEW_NONE ") != null)
        try addBuiltinMacro(allocator, &macros, "OPTION_NEW_NONE", &.{"%out"}, &.{
            "    %out = alloc 16",
            "    store %out+Option_tag, 0 as u64",
            "    store %out+Option_value, 0 as u64",
        });
    if (std.mem.indexOf(u8, source, "EXPAND OPTION_NEW_SOME ") != null)
        try addBuiltinMacro(allocator, &macros, "OPTION_NEW_SOME", &.{ "%out", "%value" }, &.{
            "    %out = alloc 16",
            "    store %out+Option_tag, 1 as u64",
            "    store %out+Option_value, %value as u64",
        });
    if (std.mem.indexOf(u8, source, "EXPAND OPTION_IS_SOME ") != null)
        try addBuiltinMacro(allocator, &macros, "OPTION_IS_SOME", &.{ "%out", "%opt" }, &.{
            "    __asm_option_tag_%out = load %opt+Option_tag as u64",
            "    %out = eq __asm_option_tag_%out, 1",
        });
    if (std.mem.indexOf(u8, source, "EXPAND OPTION_GET ") != null)
        try addBuiltinMacro(allocator, &macros, "OPTION_GET", &.{ "%out", "%opt" }, &.{
            "    %out = load %opt+Option_value as u64",
        });
    // VEC_REMOVE is an imported alias for VEC_TRY_REMOVE. The runtime
    // writes the removed element into an eight-byte output home.
    inline for (.{ "VEC_REMOVE", "VEC_TRY_REMOVE" }) |name| {
        if (std.mem.indexOf(u8, source, "EXPAND " ++ name ++ " ") != null)
            try addBuiltinMacro(allocator, &macros, name, &.{ "%ok", "%value", "%vec", "%index", "%width" }, &.{
                "    __asm_remove_slot_%ok = stack_alloc 8",
                "    %ok = call @sa_vec_try_remove(&%vec, %index, &__asm_remove_slot_%ok, %width)",
                "    %value = load __asm_remove_slot_%ok+0 as u64",
            });
    }
    // Bulk byte append uses these standard-library macros via @import.
    if (std.mem.indexOf(u8, source, "EXPAND VEC_RESERVE_GROW ") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_RESERVE_GROW", &.{ "%vec", "%count", "%size" }, &.{
            "    %vec = call @sa_vec_reserve_grow(^%vec, %count, %size)",
        });
    if (std.mem.indexOf(u8, source, "EXPAND VEC_EXTEND ") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_EXTEND", &.{ "%vec", "%src", "%count", "%size" }, &.{
            "    %vec = call @sa_vec_extend(^%vec, %src, %count, %size)",
        });
    if (std.mem.indexOf(u8, source, "EXPAND VEC_SET_LEN ") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_SET_LEN", &.{ "%vec", "%len" }, &.{
            "    store %vec+Vec_len, %len as u64",
        });
    if (std.mem.indexOf(u8, source, "EXPAND VEC_AS_PTR ") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_AS_PTR", &.{ "%out", "%vec" }, &.{
            "    __asm_vec_view_%out = & %vec",
            "    %out = load __asm_vec_view_%out+Vec_ptr as ptr",
            "    !__asm_vec_view_%out",
        });
    if (std.mem.indexOf(u8, source, "EXPAND PTR_MEMCPY_BLOCK ") != null)
        try addBuiltinMacro(allocator, &macros, "PTR_MEMCPY_BLOCK", &.{ "%dst", "%src", "%count" }, &.{
            "    memcpy %dst, %src, %count",
        });
    // Match the value/length semantics of sa_std's VEC_CLONE. Allocate the
    // backing buffer through the same runtime that VEC_PUSH uses for growth.
    if (std.mem.indexOf(u8, source, "EXPAND VEC_CLONE ") != null)
        try addBuiltinMacro(allocator, &macros, "VEC_CLONE", &.{ "%out_vec", "%vec_reg", "%elem_size" }, &.{
            "    __clone_len_%out_vec = load %vec_reg+Vec_len as u64",
            "    __clone_ptr_%out_vec = load %vec_reg+Vec_ptr as ptr",
            "    EXPAND NUM_U64_CHECKED_MUL __clone_ok_%out_vec, __clone_bytes_%out_vec, __clone_len_%out_vec, %elem_size",
            "    br __clone_ok_%out_vec -> L_CLONE_SIZE_OK, L_CLONE_FAIL",
            "L_CLONE_FAIL:",
            "    panic(1209)",
            "L_CLONE_SIZE_OK:",
            "    %out_vec = call @sa_vec_new()",
            "    __clone_empty_%out_vec = eq __clone_bytes_%out_vec, 0",
            "    br __clone_empty_%out_vec -> L_CLONE_END, L_CLONE_COPY",
            "L_CLONE_COPY:",
            "    __clone_buf_%out_vec = call @sa_mem_realloc(0, __clone_bytes_%out_vec)",
            "    call @sa_mem_copy(__clone_buf_%out_vec, __clone_ptr_%out_vec, __clone_bytes_%out_vec)",
            "    store %out_vec+Vec_ptr, __clone_buf_%out_vec as ptr",
            "    store %out_vec+Vec_cap, __clone_len_%out_vec as u64",
            "    store %out_vec+Vec_len, __clone_len_%out_vec as u64",
            "L_CLONE_END:",
        });
    // Match the imported sa_std/core/memory/raw.sa Box definitions.
    // The source definition, when present, takes precedence.
    if (std.mem.indexOf(u8, source, "EXPAND BOX_NEW ") != null)
        try addBuiltinMacro(allocator, &macros, "BOX_NEW", &.{ "%out_box", "%value" }, &.{
            "    %out_box = alloc 8",
            "    store %out_box+Box_value, %value as u64",
        });
    if (std.mem.indexOf(u8, source, "EXPAND BOX_INTO_RAW ") != null)
        try addBuiltinMacro(allocator, &macros, "BOX_INTO_RAW", &.{ "%out_ptr", "%box_reg" }, &.{"    %out_ptr = ptr_add %box_reg, 0"});
    if (std.mem.indexOf(u8, source, "EXPAND BOX_FROM_RAW ") != null)
        try addBuiltinMacro(allocator, &macros, "BOX_FROM_RAW", &.{ "%out_box", "%raw_ptr" }, &.{"    %out_box = ptr_add %raw_ptr, 0"});
    // Same import blindness for the thread facade: `@import "sa_std/thread.sa"`
    // defines THREAD_SPAWN / THREAD_JOIN_STATUS / THREAD_DROP, but this
    // backend never resolves imports, so the EXPAND lines were dropped by
    // emitFunction and their outputs read uninitialised stack slots (rc=17
    // panic in the spawn42 shape). Mirror the sa_std bodies here; callers
    // already pass `*cell` for the out pointer, which parseOperand lowers to
    // the pointer value in the slot.
    if (std.mem.indexOf(u8, source, "EXPAND THREAD_SPAWN ") != null)
        try addBuiltinMacro(allocator, &macros, "THREAD_SPAWN", &[_][]const u8{ "%out_handle", "%entry_ptr", "%arg_ptr" }, &[_][]const u8{"    %out_handle = call @pthread_spawn(%entry_ptr, %arg_ptr)"});
    if (std.mem.indexOf(u8, source, "EXPAND THREAD_JOIN_STATUS ") != null)
        try addBuiltinMacro(allocator, &macros, "THREAD_JOIN_STATUS", &[_][]const u8{ "%out_status", "%handle", "%out_ptr" }, &[_][]const u8{"    %out_status = call @sa_pthread_join(%handle, %out_ptr)"});
    if (std.mem.indexOf(u8, source, "EXPAND THREAD_DROP ") != null)
        try addBuiltinMacro(allocator, &macros, "THREAD_DROP", &[_][]const u8{"%handle"}, &[_][]const u8{"    call @pthread_drop(%handle)"});
    // Same import blindness for the string/slice facade (clxxiv STR_PTR,
    // muse 45652): STR_PTR lives in sa_std/string/string/string.sa and
    // SLICE_NEW in sa_std/core/slice/slice.sa, both reached only via
    // @import, so the EXPAND lines were dropped and the dest never got a
    // slot: value uses read offset 0 (%rbp) and address-of-dest fell through to
    // the global-label path (leaq tmp_N(%rip), undefined at link; 6 such
    // in slaredis main.sa, the other 402 STR_PTR value uses silently
    // wrong). Mirror the sa_std bodies; SLICE_NEW is seeded with it
    // because every real STR_PTR site builds its slice with SLICE_NEW.
    if (std.mem.indexOf(u8, source, "EXPAND SLICE_NEW ") != null)
        try addBuiltinMacro(allocator, &macros, "SLICE_NEW", &[_][]const u8{ "%slice_reg", "%data_ptr", "%length" }, &[_][]const u8{ "    store %slice_reg+Slice_ptr, %data_ptr as ptr", "    store %slice_reg+Slice_len, %length as u64" });
    if (std.mem.indexOf(u8, source, "EXPAND STR_PTR ") != null)
        try addBuiltinMacro(allocator, &macros, "STR_PTR", &[_][]const u8{ "%out_ptr", "%slice_reg" }, &[_][]const u8{"    %out_ptr = load %slice_reg+Slice_ptr as ptr"});
    return macros;
}

fn addBuiltinMacro(allocator: std.mem.Allocator, macros: *std.StringHashMap(MacroDef), name: []const u8, params: []const []const u8, body: []const []const u8) !void {
    if (macros.contains(name)) return;
    var ps = std.array_list.Managed([]const u8).init(allocator);
    for (params) |p| try ps.append(p);
    var bs = std.array_list.Managed([]const u8).init(allocator);
    for (body) |b| try bs.append(b);
    try macros.put(name, .{ .params = ps, .body = bs });
}

fn replaceWord(allocator: std.mem.Allocator, line: []const u8, from: []const u8, to: []const u8) ![]const u8 {
    // Most (line, definition) pairs do not match. With the emitter's
    // program-lifetime arena, copying a line on every miss retains
    // O(lines * definitions) temporary buffers. Reuse the source on misses
    // and copy only the unmatched spans of a line we actually change.
    if (from.len == 0 or from.len > line.len) return line;
    var out = std.array_list.Managed(u8).init(allocator);
    var next: usize = 0;
    var copied_until: usize = 0;
    var changed = false;
    while (std.mem.indexOfPos(u8, line, next, from)) |i| {
        const end = i + from.len;
        // '%' starts a parameter even after an identifier, e.g. HEAD_%out.
        const before_ok = from[0] == '%' or i == 0 or
            (!std.ascii.isAlphanumeric(line[i - 1]) and line[i - 1] != '_');
        const after_ok = end == line.len or (!std.ascii.isAlphanumeric(line[end]) and line[end] != '_');
        if (!before_ok or !after_ok) {
            next = i + 1;
            continue;
        }
        try out.appendSlice(line[copied_until..i]);
        try out.appendSlice(to);
        copied_until = end;
        next = end;
        changed = true;
    }
    if (!changed) return line;
    try out.appendSlice(line[copied_until..]);
    return out.items;
}

test "asm substitutions preserve whole-word and parameter boundaries without allocating on a miss" {
    var empty: [0]u8 = .{};
    var fixed = std.heap.FixedBufferAllocator.init(&empty);
    const no_match: []const u8 = "prefix_Box Boxed word";
    const untouched = try replaceWord(fixed.allocator(), no_match, "Box", "+8");
    try std.testing.expectEqual(no_match.ptr, untouched.ptr);
    try std.testing.expectEqualStrings(no_match, untouched);
    const absent = try replaceWord(fixed.allocator(), no_match, "unused", "value");
    try std.testing.expectEqual(no_match.ptr, absent.ptr);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("x+8 8 Boxed prefix_Box 8", try replaceWord(a, "x+Box Box Boxed prefix_Box Box", "Box", "8"));
    try std.testing.expectEqualStrings("HEAD_tmp12 tmp12 %v2", try replaceWord(a, "HEAD_%v %v %v2", "%v", "tmp12"));
    try std.testing.expectEqualStrings("a::b", try replaceWord(a, "a:X:b", "X", ""));
}

/// Expand source-defined invocations introduced by another macro too.
/// Leaving a nested VEC_CLONE helper as a raw EXPAND can drop its result:
/// the emitter only recognizes a limited set of remaining intrinsics.
fn appendExpandedMacroLine(
    allocator: std.mem.Allocator,
    raw: []const u8,
    macros: *std.StringHashMap(MacroDef),
    seq: *usize,
    out: *std.array_list.Managed(u8),
    depth: u16,
) anyerror!void {
    // Same depth limit as the canonical SA macro expander. The output ceiling
    // also prevents one large expansion from allocating without a bound.
    if (depth > 256) return error.MacroRecursionLimit;
    const line = stripComment(raw);
    if (std.mem.startsWith(u8, line, "EXPAND ")) {
        const rest = std.mem.trim(u8, line["EXPAND ".len..], " \t");
        const space = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
        const name = rest[0..space];
        if (macros.get(name)) |def| {
            const args = if (space < rest.len) try splitOperandList(rest[space + 1 ..], allocator) else std.array_list.Managed([]const u8).init(allocator);
            const id = seq.*;
            seq.* += 1;
            var labels = std.array_list.Managed([]const u8).init(allocator);
            for (def.body.items) |body| {
                const b = std.mem.trim(u8, body, " \t");
                if (std.mem.endsWith(u8, b, ":")) try labels.append(std.mem.trimEnd(u8, b, ":"));
            }
            for (def.body.items) |body| {
                var text: []const u8 = body;
                for (def.params.items, 0..) |param, i| {
                    const arg = if (i < args.items.len) args.items[i] else "";
                    text = try replaceWord(allocator, text, param, arg);
                }
                for (labels.items) |raw_label| {
                    // The hygiene key must be the parameter-substituted
                    // label, otherwise `%out_len` never matches the body
                    // and the unique name itself leaks the '%' into GNU as.
                    var label = raw_label;
                    for (def.params.items, 0..) |param, i| {
                        const arg = if (i < args.items.len) args.items[i] else "";
                        label = try replaceWord(allocator, label, param, arg);
                    }
                    const unique = try std.fmt.allocPrint(allocator, "{s}_{d}_{s}", .{ name, id, label });
                    text = try replaceWord(allocator, text, label, unique);
                }
                try appendExpandedMacroLine(allocator, text, macros, seq, out, depth + 1);
            }
            return;
        }
    }
    const max_output: usize = 1024 * 1024 * 1024;
    if (raw.len >= max_output or out.items.len >= max_output - raw.len) return error.MacroOutputLimit;
    try out.appendSlice(raw);
    try out.append('\n');
}

fn expandMacros(allocator: std.mem.Allocator, source: []const u8, macros: *std.StringHashMap(MacroDef), seq: *usize) ![]const u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    var lines = std.mem.splitScalar(u8, source, '\n');
    var in_macro = false;
    while (lines.next()) |raw| {
        const line = stripComment(raw);
        // The definition body lives in `macros` already; emitting it verbatim
        // would leak its `%param` labels into GNU as (sa_std btree/hashmap/...).
        if (std.mem.startsWith(u8, line, "[MACRO]")) {
            in_macro = true;
            continue;
        }
        if (std.mem.startsWith(u8, line, "[END_MACRO]")) {
            in_macro = false;
            continue;
        }
        if (in_macro) continue;
        try appendExpandedMacroLine(allocator, raw, macros, seq, &out, 0);
    }
    return out.items;
}

/// Emit GNU as (AT&T syntax) x86-64 assembly for the supported SA subset.
/// Mirrors src/emit_wasm/mod.zig: a small text emitter with no backend deps.
/// `#def NAME = LITERAL` (ebnf_cn.md:18) is a preprocessor constant. Collect
/// the declarations, drop their lines and substitute them word-wise.
fn collectDefs(allocator: std.mem.Allocator, source: []const u8) !std.StringHashMap([]const u8) {
    var defs = std.StringHashMap([]const u8).init(allocator);
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |raw| {
        const line = stripComment(raw);
        if (!std.mem.startsWith(u8, line, "#def ")) continue;
        const rest = std.mem.trim(u8, line[5..], " \t");
        const eq = std.mem.indexOfScalar(u8, rest, '=') orelse continue;
        const name = std.mem.trim(u8, rest[0..eq], " \t");
        const value = std.mem.trim(u8, rest[eq + 1 ..], " \t");
        if (name.len != 0 and value.len != 0) try defs.put(name, value);
    }
    return defs;
}

fn expandDefs(allocator: std.mem.Allocator, source: []const u8, defs: *std.StringHashMap([]const u8)) ![]const u8 {
    var out = std.array_list.Managed(u8).init(allocator);
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |raw| {
        if (std.mem.startsWith(u8, stripComment(raw), "#def ")) continue;
        var text: []const u8 = raw;
        var it = defs.iterator();
        while (it.next()) |entry| text = try replaceWord(allocator, text, entry.key_ptr.*, entry.value_ptr.*);
        try out.appendSlice(text);
        try out.append('\n');
    }
    return out.items;
}

/// Default entry behavior: emit the `.global _start / call main` stub so a
/// single module links as a standalone static executable (T2–T5 harness).
pub fn emitSource(allocator: std.mem.Allocator, source: []const u8, writer: *std.Io.Writer) !void {
    return emitSourceWithOpts(allocator, source, writer, true, .{});
}

/// Link-model variant. When `emit_start` is false the `_start` stub is omitted
/// so several module objects can be linked together with a single entry stub
/// (see experiments/asm_exp/link_model.py). Function labels and `@export`
/// symbols keep their normal global visibility.
pub fn emitSourceEx(allocator: std.mem.Allocator, source: []const u8, writer: *std.Io.Writer, emit_start: bool) !void {
    return emitSourceWithOpts(allocator, source, writer, emit_start, .{});
}

/// CB 57 entry point. With `opts.enabled == false` this emits through the
/// original writer with every pass off, byte-for-byte identical to the
/// pre-change backend. With it on, a streaming peephole filter sits between
/// the emitter and `writer`; all decisions stay within one function.
pub fn emitSourceWithOpts(
    allocator: std.mem.Allocator,
    source: []const u8,
    writer: *std.Io.Writer,
    emit_start: bool,
    opts: peephole.Options,
) !void {
    cet_targets = null;
    last_asm_func = "";
    last_asm_inst = "";
    opt_config = .{
        .retpoline = opts.retpoline,
        .cet_endbr64 = opts.cet_endbr64,
        .enabled = opts.enabled,
        // SEG94 step (a): the CB 57 passes run on the MIR-backed default
        // path too. `.enabled` only selects the streaming text filter
        // (`basic`). The legacy `.{}` wrappers keep every pass off; the CLI
        // sets `mir_basic_passes` for `roundtrip` and `basic`.
        .redundant_mov = opts.mir_basic_passes or (opts.enabled and opts.redundant_mov),
        .store_load = opts.mir_basic_passes or (opts.enabled and opts.store_load),
        .dead_jmp = opts.mir_basic_passes or (opts.enabled and opts.dead_jmp),
        .reload = opts.mir_basic_passes or (opts.enabled and opts.reload),
        .const_fold = opts.mir_basic_passes or (opts.enabled and opts.const_fold),
        .emitter_roundtrip = opts.emitter_roundtrip,
        .hosted_heap = opts.hosted_heap,
    };
    if (!opts.enabled) {
        try emitSourceInner(allocator, source, writer, emit_start, null);
        return;
    }
    var filter = try peephole.Filter.init(allocator, writer, opt_config);
    defer filter.deinit();
    try emitSourceInner(allocator, source, filter.writer(), emit_start, &filter.forwarding);
    try filter.finish();
}

/// Collect labels whose entire body is one unconditional `jmp`. These are the
/// only forwarding targets the peephole layer is allowed to thread through:
/// the source-level scan keeps targets inside the same function and never
/// depends on emitted labels from a different unit.
fn buildForwardingMap(funcs: []const Func, map: *std.StringHashMap([]const u8)) !void {
    for (funcs) |func| {
        var i: usize = 0;
        while (i + 1 < func.body.items.len) : (i += 1) {
            const line = stripComment(func.body.items[i]);
            if (line.len == 0 or line[line.len - 1] != ':') continue;
            var j = i + 1;
            var next: []const u8 = "";
            while (j < func.body.items.len) : (j += 1) {
                const cand = stripComment(func.body.items[j]);
                if (cand.len == 0 or isOwnershipMarker(cand) or isMacroDecl(cand) or std.mem.startsWith(u8, cand, "#")) continue;
                next = cand;
                break;
            }
            if (!std.mem.startsWith(u8, next, "jmp")) continue;
            const target_name = std.mem.trim(u8, next[3..], " \t");
            if (target_name.len == 0) continue;
            const label = std.mem.trimEnd(u8, line, ":");
            const key = try std.fmt.allocPrint(map.allocator, "{s}_{s}", .{ func.name, label });
            const value = try std.fmt.allocPrint(map.allocator, "{s}_{s}", .{ func.name, target_name });
            try map.put(key, value);
        }
    }
}

fn emitJsonStrLuts(writer: *std.Io.Writer) !void {
    try writer.writeAll("    .section .rodata\n");
    try encoder.label(writer, "__sa_json_esc_lut");
    for (0..256) |b| {
        const v: u8 = switch (b) {
            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' => 1,
            'u' => 2,
            else => 0,
        };
        try encoder.line(writer, "    .byte {d}", .{v});
    }
    try encoder.label(writer, "__sa_json_hex_lut");
    for (0..256) |b| {
        const v: u8 = if (b >= '0' and b <= '9')
            @intCast(b - '0')
        else if (b >= 'a' and b <= 'f')
            @intCast(b - 'a' + 10)
        else if (b >= 'A' and b <= 'F')
            @intCast(b - 'A' + 10)
        else
            255;
        try encoder.line(writer, "    .byte {d}", .{v});
    }
    try writer.writeAll("    .text\n");
}

fn emitJsonIndexLuts(writer: *std.Io.Writer) !void {
    try writer.writeAll("    .section .rodata\n");
    try writer.writeAll("    .p2align 4\n");
    try encoder.label(writer, "__sa_json_low_lut");
    const low_lut = [16]u8{
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x08, 0x0a, 0x01, 0x04, 0x09, 0x00, 0x00,
    };
    for (low_lut) |v| try encoder.line(writer, "    .byte {d}", .{v});
    try writer.writeAll("    .p2align 4\n");
    try encoder.label(writer, "__sa_json_high_lut");
    const high_lut = [16]u8{
        0x08, 0x00, 0x14, 0x02, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    for (high_lut) |v| try encoder.line(writer, "    .byte {d}", .{v});
    try encoder.label(writer, "__sa_json_tag_lut");
    for (0..256) |b| {
        const v: u8 = switch (b) {
            '{' => 0,
            '}' => 1,
            '[' => 2,
            ']' => 3,
            ':' => 4,
            ',' => 5,
            '"' => 6,
            '\\' => 7,
            '-', '0'...'9' => 8,
            't' => 9,
            'f' => 10,
            'n' => 11,
            else => 15,
        };
        try encoder.line(writer, "    .byte {d}", .{v});
    }
    try writer.writeAll("    .text\n");
}

fn emitSourceInner(allocator: std.mem.Allocator, source: []const u8, writer: *std.Io.Writer, emit_start: bool, forwarding: ?*std.StringHashMap([]const u8)) !void {
    var macros = try collectMacros(allocator, source);
    var seq: usize = 0;
    const expanded_source = if (macros.count() == 0) source else try expandMacros(allocator, source, &macros, &seq);
    var defs = try collectDefs(allocator, expanded_source);
    // Numeric @const declarations are preprocessor constants too: make their
    // symbol usable in operand position (symmetric with the .quad emission).
    var const_lines = std.mem.splitScalar(u8, expanded_source, '\n');
    while (const_lines.next()) |raw| {
        const l = stripComment(raw);
        if (!isConstDecl(l)) continue;
        const eq = std.mem.indexOfScalar(u8, l, '=') orelse continue;
        var name = std.mem.trim(u8, l[6..eq], " \t");
        if (std.mem.indexOfScalar(u8, name, ':')) |c| name = std.mem.trim(u8, name[0..c], " \t");
        const value = std.mem.trim(u8, l[eq + 1 ..], " \t");
        if (std.fmt.parseInt(i64, value, 10)) |_| try defs.put(name, value) else |_| {}
    }
    const final_source = if (defs.count() == 0) expanded_source else try expandDefs(allocator, expanded_source, &defs);
    ra_emission_allowed = emit_start;
    const funcs = try parseFuncs(allocator, final_source);
    // SEG105 Phase 3: the Phase-1 indirect inventory says vtable targets and
    // exported functions are the indirectly reachable set. Collect vtable
    // entries from @const declarations; @export is handled by Func.exported.
    var indirect_targets = std.StringHashMap(void).init(allocator);
    {
        var clines = std.mem.splitScalar(u8, final_source, '\n');
        while (clines.next()) |raw| {
            const l = stripComment(raw);
            if (!isConstDecl(l)) continue;
            const eq = std.mem.indexOfScalar(u8, l, '=') orelse continue;
            const value = std.mem.trim(u8, l[eq + 1 ..], " \t");
            if (!std.mem.startsWith(u8, value, "vtable")) continue;
            const targets = try vtableTargets(allocator, value);
            for (targets.items) |t| try indirect_targets.put(t, {});
        }
    }
    if (opt_config.cet_endbr64) cet_targets = &indirect_targets;
    var local_fwd = std.StringHashMap([]const u8).init(allocator);
    defer local_fwd.deinit();
    const fwd_map: ?*std.StringHashMap([]const u8) = if (forwarding) |map| map else if (opt_config.dead_jmp) &local_fwd else null;
    if (fwd_map) |map| {
        try buildForwardingMap(funcs.items, map);
        for (funcs.items) |*f| f.forwarding = map;
    }
    try writer.writeAll("    .text\n");
    if (std.mem.indexOf(u8, final_source, "EXPAND PTR_SCAN_JSON_STR ") != null) {
        try emitJsonStrLuts(writer);
    }
    if (std.mem.indexOf(u8, final_source, "EXPAND PTR_JSON_INDEX ") != null) {
        try emitJsonIndexLuts(writer);
    }
    var lines = std.mem.splitScalar(u8, final_source, '\n');
    while (lines.next()) |raw| {
        const line = stripComment(raw);
        if (!isConstDecl(line)) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.BadConst;
        var name = std.mem.trim(u8, line[6..eq], " \t");
        if (std.mem.indexOfScalar(u8, name, ':')) |colon| name = std.mem.trim(u8, name[0..colon], " \t");
        if (name.len == 0) return error.BadConst;
        const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
        try writer.writeAll("    .section .rodata\n");
        try encoder.label(writer, name);
        if (std.mem.startsWith(u8, value, "vtable")) {
            const targets = try vtableTargets(allocator, value);
            for (targets.items) |target| try encoder.line(writer, "    .quad {s}", .{target});
        } else if (std.mem.startsWith(u8, value, "struct")) {
            // struct { field: SIZE = hex:\xNN..., ... } — concatenate the
            // field bytes in declaration order (rosetta 29_const_data).
            var seg_it = std.mem.splitScalar(u8, value, ',');
            while (seg_it.next()) |seg| {
                if (std.mem.indexOf(u8, seg, "hex:")) |hi| try emitHexBytes(writer, seg[hi + 4 ..]);
            }
        } else if (std.mem.startsWith(u8, value, "repeat:")) {
            // repeat:N of 0xXX (docs/whitepaper.md:147).
            const rest = value[7..];
            const of = std.mem.indexOf(u8, rest, " of ") orelse return error.BadConst;
            const n = std.fmt.parseInt(usize, std.mem.trim(u8, rest[0..of], " \t"), 10) catch 0;
            const btext = std.mem.trim(u8, rest[of + 4 ..], " \t");
            const b: u8 = if (std.mem.startsWith(u8, btext, "0x"))
                (std.fmt.parseInt(u8, btext[2..], 16) catch 0)
            else
                (std.fmt.parseInt(u8, btext, 10) catch 0);
            for (0..n) |_| try encoder.line(writer, "    .byte {d}", .{b});
        } else if (std.mem.startsWith(u8, value, "hex:")) {
            try emitHexBytes(writer, value[4..]);
        } else if (std.mem.indexOfScalar(u8, value, '"')) |quote| {
            const last = std.mem.lastIndexOfScalar(u8, value, '"') orelse return error.BadConst;
            try encoder.asciiBytes(writer, value[quote + 1 .. last]);
        } else if (std.mem.startsWith(u8, value, "bytes:[")) {
            // Tolerant fallback for a byte-list literal: emit one .byte per item.
            const close = std.mem.lastIndexOfScalar(u8, value, ']') orelse return error.BadConst;
            var it = std.mem.splitScalar(u8, value["bytes:[".len..close], ',');
            while (it.next()) |part| {
                const b = std.fmt.parseInt(i64, std.mem.trim(u8, part, " \t"), 10) catch 0;
                try encoder.line(writer, "    .byte {d}", .{b});
            }
        } else {
            const n = std.fmt.parseInt(i64, value, 10) catch return error.BadConst;
            try encoder.line(writer, "    .quad {d}", .{n});
        }
        try writer.writeAll("    .text\n");
    }
    try writer.writeAll("    .section .text\n");
    if (emit_start)
        try writer.writeAll(".global _start\n_start:\n    call main\n    movl %eax, %edi\n    movq $60, %rax\n    syscall\n");
    // Cross-link-unit visibility: `@export` labels are the module ABI and
    // `main` must override the weak entry stub in a multi-object link.
    // All helper labels (including `main_L_*`) stay local on purpose.
    for (funcs.items) |*func| {
        if (func.exported or std.mem.eql(u8, func.name, "main"))
            try writer.print("    .global {s}\n", .{func.name});
    }
    for (funcs.items) |*func| {
        if (std.mem.eql(u8, func.name, "sa_print_i64")) continue;
        try emitFunction(writer, func);
    }
    // Bump-heap size: 8 MiB = next power of two above the largest single
    // program demand across all asm corpora (7 MiB, peer_b64nbig.sa).
    try writer.writeAll(
        \\    .lcomm __pi_buf, 32
        \\    .lcomm __sa_heap, 8388608
        \\    .lcomm __sa_heap_off, 8
        \\    .lcomm __sa_fallible_buf, 16
        \\    .text
        \\__sa_print_i64:
        \\    pushq %rbp
        \\    movq %rsp, %rbp
        \\    subq $96, %rsp
        \\    movq %rdi, -8(%rbp)
        \\    movq $0, -16(%rbp)
        \\    movq $0, -24(%rbp)
        \\    testq %rdi, %rdi
        \\    jns .Lpi_pos
        \\    negq %rdi
        \\    movq %rdi, -8(%rbp)
        \\    movq $1, -24(%rbp)
        \\.Lpi_pos:
        \\    leaq -80(%rbp), %r9
        \\.Lpi_digit:
        \\    movq -8(%rbp), %rax
        \\    testq %rax, %rax
        \\    jz .Lpi_reverse
        \\    xorq %rdx, %rdx
        \\    movq $10, %r8
        \\    divq %r8
        \\    movq %rax, -8(%rbp)
        \\    addq $48, %rdx
        \\    movq -16(%rbp), %rcx
        \\    movb %dl, (%r9,%rcx,1)
        \\    addq $1, %rcx
        \\    movq %rcx, -16(%rbp)
        \\    jmp .Lpi_digit
        \\.Lpi_reverse:
        \\    cmpq $0, -16(%rbp)
        \\    jne .Lpi_out
        \\    movb $48, (%r9)
        \\    movq $1, -16(%rbp)
        \\.Lpi_out:
        \\    leaq __pi_buf(%rip), %rdi
        \\    movq $0, -32(%rbp)
        \\    cmpq $0, -24(%rbp)
        \\    je .Lpi_loop
        \\    movb $45, (%rdi)
        \\    addq $1, %rdi
        \\    movq $1, -32(%rbp)
        \\.Lpi_loop:
        \\    movq -16(%rbp), %rcx
        \\    testq %rcx, %rcx
        \\    jz .Lpi_write
        \\.Lpi_copy:
        \\    subq $1, %rcx
        \\    movb (%r9,%rcx,1), %dl
        \\    movb %dl, (%rdi)
        \\    addq $1, %rdi
        \\    addq $1, -32(%rbp)
        \\    testq %rcx, %rcx
        \\    jnz .Lpi_copy
        \\.Lpi_write:
        \\    movq $1, %rax
        \\    movq $1, %rdi
        \\    leaq __pi_buf(%rip), %rsi
        \\    movq -32(%rbp), %rdx
        \\    syscall
        \\    leave
        \\    ret
        \\
    );
    if (opt_config.cet_endbr64) {
        // GNU_PROPERTY_X86_FEATURE_1_AND with IBT only. SHSTK is NOT asserted:
        // it is a separate honest-status item (AMEND-105.md).
        try writer.writeAll(
            \\    .section .note.gnu.property,"a",@note
            \\    .align 8
            \\    .long 4
            \\    .long 16
            \\    .long 5
            \\    .asciz "GNU"
            \\    .long 0xc0000002
            \\    .long 4
            \\    .long 0x00000001
            \\    .long 0
            \\
        );
    }
}

test "emits a minimal integer program" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = add 7, 5
        \\    return a
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    try std.testing.expect(std.mem.indexOf(u8, aw.writer.buffered(), "addq %rcx, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, aw.writer.buffered(), "_start:") != null);
}

test "treats % registers as slots and strips % from symbol addresses" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@const NL = utf8:"\n"
        \\@main() -> i32:
        \\L_ENTRY:
        \\    [MACRO] FILL %dst, %val
        \\    %tmp_0 = add 7, 5
        \\    !%tmp_0
        \\    call @sa_print_bytes(&%NL, 1)
        \\    return %tmp_0
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq NL(%rip), %rsi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "%tmp_0") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "[MACRO]") == null);
}

test "ignores EXPAND macro-prefix calls but reserves their dest slot" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    EXPAND FAKE_ADD tmp_0, 7, 5
        \\    tmp_1 = add tmp_0, 1
        \\    !tmp_0
        \\    return tmp_1
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "EXPAND") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "FAKE_ADD") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addq %rcx, %rax") != null);
}

test "ignores !tmp release and bare ^tmp move markers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    tmp_0 = add 7, 5
        \\    !tmp_0
        \\    ^tmp_0
        \\    return tmp_0
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "!tmp") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "^tmp") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addq %rcx, %rax") != null);
}

test "emits vtable @const as a rodata function-pointer array" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@const SLA_FNPTR_VT_barrier_worker = vtable { call = @sla__barrier_worker }
        \\@const SLA_FNPTR_VT_pair = vtable { call = @one, drop = @two }
        \\@one() -> i32:
        \\L_ENTRY:
        \\    return 1
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "SLA_FNPTR_VT_barrier_worker:\n    .quad sla__barrier_worker\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "SLA_FNPTR_VT_pair:\n    .quad one\n    .quad two\n") != null);
}

test "emits recursive self-call with function-scoped branch labels" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@fact(n: i64) -> i64:
        \\L_ENTRY:
        \\    base = sle n, 1
        \\    br base -> L_BASE, L_REC
        \\L_BASE:
        \\    return 1
        \\L_REC:
        \\    n1 = sub n, 1
        \\    rest = call @fact(n1)
        \\    r = mul n, rest
        \\    return r
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "fact:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jne fact_L_BASE\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp fact_L_REC\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "call fact\n") != null);
}

test "emits nested loops with distinct function-scoped label pairs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    jmp L_OUTER_COND
        \\L_OUTER_COND:
        \\    more = sle 1, 3
        \\    br more -> L_INNER_COND, L_DONE
        \\L_INNER_COND:
        \\    jmp L_INNER_COND
        \\L_DONE:
        \\    return 60
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "main_L_OUTER_COND:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_L_INNER_COND:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp main_L_INNER_COND\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp main_L_DONE\n") != null);
}

// SEG86 regression helpers: read a stack-slot number out of emitted text.
fn slotAfterAsmAnchor(text: []const u8, anchor: []const u8, marker: []const u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, text, anchor) orelse return null;
    const tail = text[at + anchor.len ..];
    const m = std.mem.indexOf(u8, tail, marker) orelse return null;
    const start = m + marker.len;
    const end = std.mem.indexOf(u8, tail[start..], "(%rbp)") orelse return null;
    if (end == 0) return null;
    return tail[start .. start + end];
}

/// Slot reloaded into %rcx immediately before the loop-header `cmpq`.
fn slotReloadedBeforeCmp(text: []const u8) ?[]const u8 {
    const cmp = std.mem.indexOf(u8, text, "(%rbp), %rcx\n    cmpq %rcx, %rax") orelse return null;
    const prefix = text[0..cmp];
    const m = std.mem.lastIndexOf(u8, prefix, "movq -") orelse return null;
    return prefix[m + "movq -".len .. cmp];
}

test "SEG86: slot reuse keeps a loop-invariant value across a back-edge" {
    // Flattened form of the pinned CVI minim
    // (25027:/media/vdb/xiaomao-cvi/minim_reuse_backedge.sa): `n` is defined
    // in L_ENTRY and read in L_HEAD on EVERY iteration, while `t` is a
    // loop-body temporary. Before SEG86, roundtrip/basic gave both the same
    // slot (-8), so the second iteration read the clobbered value and the
    // program printed 1 instead of 100.
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    n = add 0, 100
        \\    i_slot = stack_alloc 8
        \\    s_slot = stack_alloc 8
        \\    store i_slot+0, 0 as i64
        \\    store s_slot+0, 0 as i64
        \\    jmp L_HEAD
        \\L_HEAD:
        \\    i = load i_slot+0 as i64
        \\    more = slt i, n
        \\    br more -> L_BODY, L_END
        \\L_BODY:
        \\    t = mul i, 3
        \\    s = load s_slot+0 as i64
        \\    s2 = add s, t
        \\    store s_slot+0, s2 as i64
        \\    i_next = add i, 1
        \\    store i_slot+0, i_next as i64
        \\    jmp L_HEAD
        \\L_END:
        \\    i2 = load i_slot+0 as i64
        \\    return i2
        \\
    ;
    const tiers = [_]peephole.Options{
        .{}, // off
        .{ .emitter_roundtrip = true }, // roundtrip
        .{ // basic
            .enabled = true,
            .redundant_mov = true,
            .store_load = true,
            .dead_jmp = true,
            .reload = true,
            .const_fold = true,
            .emitter_roundtrip = true,
        },
    };
    for (tiers) |opts| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        var aw: std.Io.Writer.Allocating = .init(allocator);
        defer aw.deinit();
        try emitSourceWithOpts(allocator, src, &aw.writer, false, opts);
        const out = aw.writer.buffered();
        const invariant = slotReloadedBeforeCmp(out) orelse return error.TestUnexpectedResult;
        // SEG94: mul-by-3 may now select `leaq (%rax,%rax,2)`; the slot
        // identity assertion is about the body temp, not the ALU form.
        const body_temp = slotAfterAsmAnchor(out, "imulq %rcx, %rax", "movq %rax, -") orelse
            slotAfterAsmAnchor(out, "leaq (%rax,%rax,2), %rax", "movq %rax, -") orelse
            return error.TestUnexpectedResult;
        try std.testing.expect(!std.mem.eql(u8, invariant, body_temp));
    }
}

test "emits a multi-function chain with independent frames" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@leaf(v: i64) -> i64:
        \\L_ENTRY:
        \\    r = sub v, 5
        \\    return r
        \\
        \\@mid(v: i64) -> i64:
        \\L_ENTRY:
        \\    slot = stack_alloc 8
        \\    store slot+0, v as i64
        \\    loaded = load slot+0 as i64
        \\    w = call @leaf(loaded)
        \\    return w
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    r = call @mid(22)
        \\    return r
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaf:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "mid:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "call leaf\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "call mid\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movl %edi, ") == null); // i64 params keep 64-bit stores
}

test "hosted heap uses the dynamic allocation size and the native owner for free" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const src =
        \\@make(amount: u64) -> i64:
        \\L_ENTRY:
        \\    p = alloc amount
        \\    call @sa_mem_free(^p)
        \\    return 1
        \\
    ;
    for ([_]bool{ false, true }) |hosted| {
        var aw: std.Io.Writer.Allocating = .init(allocator);
        defer aw.deinit();
        try emitSourceWithOpts(allocator, src, &aw.writer, false, .{ .hosted_heap = hosted });
        const out = aw.writer.buffered();
        try std.testing.expectEqual(hosted, std.mem.indexOf(u8, out, "call sa_mem_free") != null);
        try std.testing.expectEqual(hosted, std.mem.indexOf(u8, out, "cmovbq %rax, %rsi") != null);
        try std.testing.expectEqual(hosted, std.mem.indexOf(u8, out, "call calloc\n    testq %rax, %rax\n    jnz 9f\n    call abort") != null);
        try std.testing.expectEqual(!hosted, std.mem.indexOf(u8, out, "movq __sa_heap_off(%rip), %rax") != null);
    }
}

test "stack_alloc reserves the declared size and array offsets stay below rbp" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    arr = stack_alloc 32
        \\    store arr+0, 3 as i64
        \\    store arr+24, 11 as i64
        \\    last = load arr+24 as i64
        \\    return last
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "subq $48, %rsp") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq $3, %rax\n    movq %rax, -32(%rbp)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq $11, %rax\n    movq %rax, -8(%rbp)") != null);
}

test "emits the full integer op and comparison families" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = add 20, 3
        \\    b = sub a, 5
        \\    c = mul b, 2
        \\    d = and c, 21
        \\    e = or d, 8
        \\    f = xor e, 5
        \\    g = sdiv f, 3
        \\    h = udiv 40, 6
        \\    i = srem 17, 5
        \\    j = urem 19, 7
        \\    k = shl j, 1
        \\    m = neg k
        \\    n = not m
        \\    c1 = eq 7, 7
        \\    c2 = ne 7, 7
        \\    c3 = slt -1, 0
        \\    c4 = sle 5, 5
        \\    c5 = sgt 6, 9
        \\    c6 = sge 6, 6
        \\    c7 = ult -1, 1
        \\    c8 = ule -1, -1
        \\    c9 = ugt 9, 2
        \\    c10 = uge 2, 2
        \\    return n
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        "addq %rcx, %rax", "subq %rcx, %rax", "imulq %rcx, %rax",
        "andq %rcx, %rax", "orq %rcx, %rax",  "xorq %rcx, %rax",
        "idivq %rcx",      "divq %rcx",       "shlq %cl, %rax",
        "negq %rax",       "notq %rax",       "sete %al",
        "setne %al",       "setl %al",        "setle %al",
        "setg %al",        "setge %al",       "setb %al",
        "setbe %al",       "seta %al",        "setae %al",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits atomic min/max as a locked cmpxchg retry loop" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    s = stack_alloc 8
        \\    a = atomic_rmw_min s+0, 3 as i64 acq_rel
        \\    b = atomic_rmw_umax s+0, 9 as i64 acq_rel
        \\    return a
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.count(u8, out, "lock cmpxchgq %rcx, ") == 2);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_rmw_0_loop:\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_rmw_1_retry:\n") != null);
}

test "emits fptrunc rounding and all fcmp predicates" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    b = sitofp 16777217 as f64
        \\    n = fptrunc b as f32
        \\    e = fcmp_eq b, n
        \\    ne = fcmp_ne b, n
        \\    le = fcmp_le b, n
        \\    ge = fcmp_ge b, n
        \\    return ne
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{ "cvtsd2ss %xmm0, %xmm0", "cvtss2sd %xmm0, %xmm0", "sete %al", "setne %al", "setbe %al", "setae %al" };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits uitofp with high-bit handling" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    big = 18446744073709551615 as u64
        \\    f = uitofp big as f64
        \\    return 0
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "shrq $1, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addsd %xmm0, %xmm0") != null);
}

test "parses full-width u64 immediates" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    m = 18446744073709551615 as u64
        \\    return 0
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "movq $-1, %rax") != null);
}

test "expands hygiene macros and dereferences heap pointer targets" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\[MACRO] CSTRING_LEN %out, %buf
        \\    %out = add 0, 0
        \\L_SCAN:
        \\    _p = ptr_add %buf, %out
        \\    _b = load _p+0 as i32
        \\    br _b -> L_DONE, L_NEXT
        \\L_NEXT:
        \\    %out = add %out, 1
        \\    jmp L_SCAN
        \\L_DONE:
        \\[END_MACRO]
        \\@main() -> i32:
        \\L_ENTRY:
        \\    buf = alloc 8
        \\    store buf+0, 104 as i32
        \\    EXPAND CSTRING_LEN len, buf
        \\    return len
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "main_CSTRING_LEN_0_L_SCAN:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp main_CSTRING_LEN_0_L_SCAN") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movl %eax, (%r10)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movslq (%r10), %rax") != null);
}

test "emits string Slice macros from rosetta 15" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@const WORD = utf8:"rust"
        \\@main() -> i32:
        \\L_ENTRY:
        \\    word = alloc Slice_SIZE
        \\    EXPAND STR_FROM_CONST word, WORD, 4
        \\    EXPAND SLICE_GET_LEN len, word
        \\    return len
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq WORD(%rip), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq $4, 8(%r10)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq 8(%r10), %rax") != null);
}

test "EXPAND STR_PTR and SLICE_NEW resolve without imports (clxxiv)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@const WORD = utf8:"A"
        \\@main() -> i32:
        \\L_ENTRY:
        \\    n = 1
        \\    word = stack_alloc Slice_SIZE
        \\    EXPAND SLICE_NEW word, &WORD, n
        \\    EXPAND STR_PTR p, word
        \\    b = load p+0 as u8
        \\    return b
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    // SLICE_NEW stores the const address into the slice; STR_PTR loads it
    // back. Before the builtin seeding both EXPANDs were dropped, p had
    // no slot, and address-of-p emitted leaq p(%rip) (undefined at link).
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq WORD(%rip), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq p(%rip)") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "EXPAND") == null);
}

test "emits Slice initialization and String field aliases" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@const LETTERS = utf8:"abcd"
        \\@main() -> i32:
        \\L_ENTRY:
        \\    view = stack_alloc Slice_SIZE
        \\    EXPAND SLICE_NEW view, &LETTERS, 4
        \\    EXPAND STR_PTR ptr_result, view
        \\    EXPAND STR_LEN len_result, view
        \\    first_byte = load ptr_result+0 as u8
        \\    result = add first_byte, len_result
        \\    return result
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq LETTERS(%rip), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq %rax, 0(%r10)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq %rax, 8(%r10)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq 0(%r10), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq 8(%r10), %rax") != null);
}

test "uses a forward-declared pointer result as a memory base" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = call @example()
        \\    value = load p+0 as i32
        \\    return value
        \\@example() -> ptr:
        \\L_ENTRY:
        \\    p = alloc 8
        \\    store p+0, 27 as i32
        \\    return p
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "call example") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movslq (%r10), %rax") != null);
}

test "uses an external pointer result declared after its caller" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\    buf = call @owned_buffer(7)
        \\    value = load buf+0 as i32
        \\    return value
        \\@extern owned_buffer(handle: u64) -> ptr
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "call owned_buffer") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movslq (%r10), %rax") != null);
}

test "emits sitofp f32 with float32 rounding" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    v = 7 as i32
        \\    f = sitofp v as f32
        \\    b = bitcast f as i32
        \\    return b
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "cvtsi2sdq %rax, %xmm0\n    cvtsd2ss %xmm0, %xmm0\n    cvtss2sd %xmm0, %xmm0") != null);
}

test "emits width-aware f32 bitcasts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    bits = 1065353216 as i32
        \\    f = bitcast bits as f32
        \\    back = bitcast f as i32
        \\    return back
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "movd %eax, %xmm0\n    cvtss2sd %xmm0, %xmm0") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cvtsd2ss %xmm0, %xmm0\n    movd %xmm0, %eax") != null);
}

test "emits fpext as a float-domain widen" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    half = 0.5 as f64
        \\    wide = fpext half as f64
        \\    return 0
        \\
    ;
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    defer aw.deinit();
    try emitSource(arena.allocator(), src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "movq -8(%rbp), %xmm0\n    movq %xmm0, -16(%rbp)") != null);
}

test "emits logical and arithmetic right shifts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = 100 as i64
        \\    b = lshr a, 2
        \\    c = ashr -16, 2
        \\    d = shr 255, 4
        \\    return d
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "shrq %cl, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "sarq %cl, %rax") != null);
}

test "emits f64 ops through xmm registers" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = fadd 1.5, 2.25
        \\    b = fsub 7.5, 2.0
        \\    c = fmul a, b
        \\    d = fdiv c, 2.0
        \\    e = fneg a
        \\    i = sitofp 3 as f64
        \\    j = fptosi d
        \\    eq = fcmp_eq a, d
        \\    lt = fcmp_lt e, a
        \\    gt = fcmp_gt c, b
        \\    return j
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        "addsd %xmm1, %xmm0",    "subsd %xmm1, %xmm0",   "mulsd %xmm1, %xmm0",
        "divsd %xmm1, %xmm0",    "xorps %xmm1, %xmm0",   "cvtsi2sdq %rax, %xmm0",
        "cvttsd2si %xmm0, %rax", "ucomisd %xmm1, %xmm0", "sete %al",
        "setb %al",              "seta %al",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits fallible wire aggregate and ? payload unwrap" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@maybe(v: i64) -> i64!:
        \\L_ENTRY:
        \\    return v
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    r = call @maybe(7)
        \\    x = ? r
        \\    y = ?r
        \\    return x
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, ".lcomm __sa_fallible_buf, 16") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq %rax, 8(%r10)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movl %eax, 0(%r10)") != null);
    var count: usize = 0;
    var it = std.mem.splitSequence(u8, out, "movq 8(%rax), %rax");
    while (it.next()) |_| count += 1;
    try std.testing.expect(count == 3); // splitSequence yields prefix + 2 matches
}

test "emits atomic stores, locked RMW and two-result cmpxchg" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    s = stack_alloc 8
        \\    atomic_store s+0, 10 as i64 seq_cst
        \\    v = atomic_load s+0 as i64 acquire
        \\    old = atomic_rmw_add s+0, 5 as i64 acq_rel
        \\    prev, ok = cmpxchg s+0, 15, 99 as i64 seq_cst seq_cst
        \\    return v
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        "lock addq %rcx, ", "lock cmpxchgq %rcx, ", "sete %dl", "movzbq %dl, %rdx",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits indirect calls through a function-pointer slot" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    f = bitcast &@inc as ptr
        \\    r = call_indirect f(41)
        \\    return r
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq inc(%rip), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "call *%r10") != null);
}

test "emits pointer, take and cast forms" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p0 = alloc 16
        \\    p1 = ptr_add p0, 8
        \\    b = bitcast p0 as u64
        \\    s = stack_alloc 8
        \\    store s+0, 5 as i64
        \\    v = take s+0
        \\    safe = assume_safe p0
        \\    view = assume_borrow p1
        \\    u = 4294967295 as u32
        \\    sx = inext u
        \\    zx = zext u
        \\    t = trunc 4294967297
        \\    return t
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        ".lcomm __sa_heap, 8388608",     "movq __sa_heap_off(%rip), %rax",
        "addq $16, __sa_heap_off(%rip)", "addq %rcx, %rax",
        "movq $0, ",                     "movslq %eax, %rax",
        "movl %eax, %eax",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "DEF-ASM-PTRADD-STACKALLOC: ptr_add on a stack_alloc slot uses its frame address" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    h = stack_alloc 8
        \\    store h+0, 41 as u64
        \\    ho = ptr_add h, 0
        \\    v = load ho+0 as u64
        \\    r = trunc v as i32
        \\    return r
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    // The base of ptr_add must be the rbp-relative address of h's slot.
    // Loading the slot would yield 41 and the load would dereference 41.
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq -8(%rbp), %rax\n    movq $0, %rcx\n    addq %rcx, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq -8(%rbp), %rax\n    movq $0, %rcx\n    addq %rcx, %rax") == null);
}

test "DEF-ASM-PTRADD-STACKALLOC sibling: pointer-returning call value used by &dest" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = call @sa_std_multipart_buffer_data(7)
        \\    st = call @sa_std_multipart_parse(&p, 1, &CT, 1, &h)
        \\    return st
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    // sa_std_multipart_buffer_data returns a pointer: `&p` must pass the
    // pointer value, not the frame slot address of the slot holding it.
    try std.testing.expect(std.mem.indexOf(u8, out, "movq -8(%rbp), %rdi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq -8(%rbp), %rdi") == null);
}

test "emits br_null with null target first" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = 0 as i64
        \\    br_null p -> L_NULL, L_LIVE
        \\L_NULL:
        \\    return 1
        \\L_LIVE:
        \\    return 2
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $0, %rax\n    je main_L_NULL\n    jmp main_L_LIVE\n") != null);
}

test "emits panic(code) as a direct exit syscall" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    panic(77)
        \\    return 0
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "movq $77, %rdi\n    movq $60, %rax\n    syscall\n") != null);
}

test "emits width-correct narrow stores and signed/unsigned loads" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    s = stack_alloc 32
        \\    store s+0, -1 as i8
        \\    a = load s+0 as i8
        \\    store s+1, 255 as u8
        \\    b = load s+1 as u8
        \\    store s+2, -2 as i16
        \\    c = load s+2 as i16
        \\    store s+4, 65535 as u16
        \\    d = load s+4 as u16
        \\    store s+8, -1 as i32
        \\    e = load s+8 as i32
        \\    store s+12, 4294967295 as u32
        \\    f = load s+12 as u32
        \\    store s+16, -7 as i64
        \\    g = load s+16 as i64
        \\    return g
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        "movb %al, -32(%rbp)",  "movsbq -32(%rbp), %rax",
        "movb %al, -31(%rbp)",  "movzbl -31(%rbp), %eax",
        "movw %ax, -30(%rbp)",  "movswq -30(%rbp), %rax",
        "movw %ax, -28(%rbp)",  "movzwq -28(%rbp), %rax",
        "movl %eax, -24(%rbp)", "movslq -24(%rbp), %rax",
        "movl %eax, -20(%rbp)", "movl -20(%rbp), %eax",
        "movq %rax, -16(%rbp)", "movq -16(%rbp), %rax",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
    // itoa digit buffer must not overlap its length/flag/value slots.
    try std.testing.expect(std.mem.indexOf(u8, out, "subq $96, %rsp") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq -80(%rbp), %r9") != null);
}

test "emits borrow of locals and global const symbols" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@const VT = vtable { f = @f }
        \\@f() -> i64:
        \\L_ENTRY:
        \\    return 1
        \\@main() -> i32:
        \\L_ENTRY:
        \\    x = 0
        \\    b = &x
        \\    t = &VT
        \\    return 0
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq -8(%rbp), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq VT(%rip), %rax") != null);
}

test "emits InstKind.assign single-operand copies" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = 42
        \\    b = a
        \\    c = ^b
        \\    d = -7
        \\    return c
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const needles = [_][]const u8{
        "movq $42, %rax", "movq -8(%rbp), %rax", "movq $-7, %rax",
    };
    for (needles) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits PTR_SCAN_U8 builtin as a vector scan with per-site labels" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 8
        \\    c = add 0, 34
        \\    out = add 0, 0
        \\    EXPAND PTR_SCAN_U8 out, p, c, n
        \\    EXPAND PTR_SCAN_U8 out, p, c, n
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    // The closed builtin set must lower to the register-only scan loop,
    // not be silently skipped like an unexpanded macro (pre-SEG-78). The
    // vector compare and lane mask are the fast path; per-site labels keep
    // the two call sites independent.
    try std.testing.expect(std.mem.indexOf(u8, out, "movdqu (%rdi), %xmm0") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pcmpeqb %xmm1, %xmm0") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pmovmskb %xmm0, %eax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jz main_scan_0_miss") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jz main_scan_1_miss") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scan_1_vec:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq %r10, %rcx") != null);
    // SEG-83 additions: masked SSE2 tail and folded hit index.
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $8, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "shll %cl, %edx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "subq %r8, %rdi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addq %rdi, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scan_0_scalar_tail:") != null);
}

test "emits PTR_SCAN_U8_PAIR builtin as one vector scan with per-site labels" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 8
        \\    a = add 0, 34
        \\    b = add 0, 92
        \\    out = add 0, 0
        \\    EXPAND PTR_SCAN_U8_PAIR out, p, a, b, n
        \\    EXPAND PTR_SCAN_U8_PAIR out, p, a, b, n
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "pcmpeqb %xmm1, %xmm0") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "pcmpeqb %xmm2, %xmm3") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "por %xmm3, %xmm0") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpb %r10b, (%rdi)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jz main_scanpair_0_miss") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jz main_scanpair_1_miss") != null);
    // SEG-83 additions: masked SSE2 tail and folded hit index.
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $8, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "shll %cl, %edx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "subq %r8, %rdi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addq %rdi, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scanpair_0_scalar_tail:") != null);
}

test "emits PTR_SKIP_WS builtin as a register-only loop with per-site labels" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 8
        \\    s = add 0, 0
        \\    out = add 0, 0
        \\    EXPAND PTR_SKIP_WS out, p, n, s
        \\    EXPAND PTR_SKIP_WS out, p, n, s
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    // SEG-79: the whitespace check must lower to a register-only byte loop,
    // not be silently skipped like an unexpanded macro. Both call sites get
    // their own labels so control flow never merges across expansions.
    try std.testing.expect(std.mem.indexOf(u8, out, "main_skipws_0_head:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_skipws_1_head:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movzbl (%rdi,%rax), %ecx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $32, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $13, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jae main_skipws_1_done") != null);
    // Whitespace bytes must be ORed: a match advances, a non-match ends.
    try std.testing.expect(std.mem.indexOf(u8, out, "je main_skipws_1_next") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp main_skipws_1_done") != null);
}

test "emits PTR_WRITE_NODE builtin as one base computation and five stores" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = add 0, 0
        \\    i = add 0, 0
        \\    k = add 0, 1
        \\    v = add 0, 2
        \\    l = add 0, 3
        \\    key = add 0, 4
        \\    par = add 0, 5
        \\    out = add 0, 0
        \\    EXPAND PTR_WRITE_NODE out, a, i, k, v, l, key, par
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    // One `idx*40` base, then five stores at 0/8/16/24/32; no per-field
    // pointer temporaries or materialised offsets (the pre-SEG-79 shape).
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq (%rax,%rax,4), %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "shlq $3, %rax") != null);
    for ([_][]const u8{ "movq %rax, 0(%r10)", "movq %rax, 8(%r10)", "movq %rax, 16(%r10)", "movq %rax, 24(%r10)", "movq %rax, 32(%r10)" }) |needle|
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
}

test "emits PTR_SCAN_U8_PAIR broadcast as VEX-encoded bytes with no EVEX prefix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 8
        \\    a = add 0, 34
        \\    b = add 0, 92
        \\    out = add 0, 0
        \\    EXPAND PTR_SCAN_U8_PAIR out, p, a, b, n
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();

    // A GPR->ymm `vpbroadcastb` is EVEX-only (0x62 prefix, AVX-512BW).
    // The emitted text must broadcast from the xmm registers instead.
    try std.testing.expect(std.mem.indexOf(u8, out, "vpbroadcastb %xmm1, %ymm1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "vpbroadcastb %xmm2, %ymm2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "vpbroadcastb %r9d, %ymm1") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "vpbroadcastb %r10d, %ymm2") == null);

    // Assemble exactly the broadcast lines the emitter produced and inspect
    // the .text bytes: EVEX starts with 0x62, VEX-128 starts with 0xc4.
    var asm_text: std.array_list.Managed(u8) = .init(allocator);
    try asm_text.appendSlice("    .text\n");
    var lines = std.mem.splitScalar(u8, out, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        const is_broadcast = std.mem.indexOf(u8, line, "vpbroadcastb") != null;
        const is_movd = std.mem.indexOf(u8, line, "vmovd %r9d, %xmm1") != null or
            std.mem.indexOf(u8, line, "vmovd %r10d, %xmm2") != null;
        if (!is_broadcast and !is_movd) continue;
        try asm_text.appendSlice(line);
        try asm_text.append('\n');
    }

    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var f = try tmp.dir.createFile(tio, "broadcast.s", .{ .truncate = true });
        defer f.close(tio);
        try f.writeStreamingAll(tio, asm_text.items);
    }
    const as_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "as", "--64", "-o", "broadcast.o", "broadcast.s" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(as_res.stdout);
    defer allocator.free(as_res.stderr);
    switch (as_res.term) {
        .exited => |code| if (code != 0) return error.AssembleFailed,
        else => return error.AssembleFailed,
    }

    const objcopy_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "objcopy", "-O", "binary", "--only-section=.text", "broadcast.o", "broadcast.bin" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(objcopy_res.stdout);
    defer allocator.free(objcopy_res.stderr);
    switch (objcopy_res.term) {
        .exited => |code| if (code != 0) return error.ObjcopyFailed,
        else => return error.ObjcopyFailed,
    }

    const bytes = try tmp.dir.readFileAlloc(tio, "broadcast.bin", allocator, .limited(1024));
    try std.testing.expect(std.mem.indexOfScalar(u8, bytes, 0x62) == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0xc4, 0xe2, 0x7d, 0x78, 0xc9 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0xc4, 0xe2, 0x7d, 0x78, 0xd2 }) != null);
}

test "emits PTR_SCAN_U8_PAIR masked SSE2 tail and 2-instruction hit index with no EVEX prefix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 8
        \\    a = add 0, 34
        \\    b = add 0, 92
        \\    out = add 0, 0
        \\    EXPAND PTR_SCAN_U8_PAIR out, p, a, b, n
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();

    // SEG-83: the 8..15-byte tail now uses one masked SSE2 compare, and the
    // hit index is folded into `subq %r8,%rdi; addq %rdi,%rax`.
    try std.testing.expect(std.mem.indexOf(u8, out, "cmpq $8, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "shll %cl, %edx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "subq %r8, %rdi") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "addq %rdi, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "movq %rdi, %rdx") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scanpair_0_scalar_tail:") != null);

    var asm_text: std.array_list.Managed(u8) = .init(allocator);
    try asm_text.appendSlice("    .text\n");
    var in_scan = false;
    var lines = std.mem.splitScalar(u8, out, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!in_scan and std.mem.indexOf(u8, line, "movd %r9d, %xmm1") != null) in_scan = true;
        if (!in_scan) continue;
        if (std.mem.indexOf(u8, line, "_end:") != null) break;
        if (line.len == 0 or line[0] == '.' or std.mem.indexOfScalar(u8, line, ':') != null) continue;
        try asm_text.appendSlice(line);
        try asm_text.append('\n');
    }

    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var f = try tmp.dir.createFile(tio, "seg83_tail.s", .{ .truncate = true });
        defer f.close(tio);
        try f.writeStreamingAll(tio, asm_text.items);
    }
    const as_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "as", "--64", "-o", "seg83_tail.o", "seg83_tail.s" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(as_res.stdout);
    defer allocator.free(as_res.stderr);
    switch (as_res.term) {
        .exited => |code| if (code != 0) return error.AssembleFailed,
        else => return error.AssembleFailed,
    }
    const objcopy_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "objcopy", "-O", "binary", "--only-section=.text", "seg83_tail.o", "seg83_tail.bin" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(objcopy_res.stdout);
    defer allocator.free(objcopy_res.stderr);
    switch (objcopy_res.term) {
        .exited => |code| if (code != 0) return error.ObjcopyFailed,
        else => return error.ObjcopyFailed,
    }
    const bytes = try tmp.dir.readFileAlloc(tio, "seg83_tail.bin", allocator, .limited(4096));
    // No EVEX prefix and no literal 0x62 opcode byte anywhere in the loop.
    try std.testing.expect(std.mem.indexOfScalar(u8, bytes, 0x62) == null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0xc4, 0xe2, 0x7d, 0x78, 0xc9 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0x66, 0x0f, 0x74, 0xc1 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0x66, 0x0f, 0xd7, 0xc0 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0xd3, 0xe2 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0x4c, 0x29, 0xc7 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, &[_]u8{ 0x48, 0x01, 0xf8 }) != null);
}

test "emits PTR_SCAN_U8 and PTR_SCAN_U8_PAIR SSE2-first with vzeroupper on all YMM exits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    p = add 0, 0
        \\    n = add 0, 64
        \\    a = add 0, 34
        \\    b = add 0, 92
        \\    out1 = add 0, 0
        \\    out2 = add 0, 0
        \\    EXPAND PTR_SCAN_U8 out1, p, a, n
        \\    EXPAND PTR_SCAN_U8_PAIR out2, p, a, b, n
        \\    return out2
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();

    try std.testing.expect(std.mem.indexOf(u8, out, "main_scan_0_first_hit:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scan_0_ymm_hit:\n    vzeroupper\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scan_0_ymm_to_sse:\n    vzeroupper\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scanpair_1_first_hit:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scanpair_1_ymm_hit:\n    vzeroupper\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_scanpair_1_ymm_to_sse:\n    vzeroupper\n") != null);
}

test "emits PTR_SCAN_JSON_STR with LUTs, vzeroupper discipline, and zero EVEX bytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    data = 0 as ptr
        \\    n = add 0, 64
        \\    s = add 0, 0
        \\    out = add 0, 0
        \\    EXPAND PTR_SCAN_JSON_STR out, data, n, s
        \\    return out
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "__sa_json_esc_lut:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "__sa_json_hex_lut:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_jstr_0_ymm_hit:\n    vzeroupper\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_jstr_0_ymm_to_sse:\n    vzeroupper\n") != null);

    // Assemble and confirm zero 0x62 EVEX prefixes anywhere in .text.
    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var f = try tmp.dir.createFile(tio, "jstr.s", .{ .truncate = true });
        defer f.close(tio);
        try f.writeStreamingAll(tio, out);
    }
    const as_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "as", "--64", "-o", "jstr.o", "jstr.s" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(as_res.stdout);
    defer allocator.free(as_res.stderr);
    switch (as_res.term) {
        .exited => |code| if (code != 0) return error.AssembleFailed,
        else => return error.AssembleFailed,
    }
    const dis_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "objdump", "-d", "--show-raw-insn", "jstr.o" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(dis_res.stdout);
    defer allocator.free(dis_res.stderr);
    var lines = std.mem.splitScalar(u8, dis_res.stdout, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOfScalar(u8, line, '\t')) |tab1| {
            const rest = line[tab1 + 1 ..];
            const raw = std.mem.trim(u8, rest[0..(std.mem.indexOfScalar(u8, rest, '\t') orelse rest.len)], " \t");
            try std.testing.expect(!std.mem.startsWith(u8, raw, "62 "));
        }
    }
}

test "roundtrip allocates callee-saved regs across loops/calls, inlines leaf fns, and preserves shared-slot live stores" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@add1(x: i64) -> i64:
        \\L_ENTRY:
        \\    y = add x, 1
        \\    return y
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    acc = add 0, 0
        \\    i = add 0, 0
        \\    jmp L_HEAD
        \\L_HEAD:
        \\    more = slt i, 10
        \\    !i
        \\    br more -> L_BODY, L_DONE
        \\L_BODY:
        \\    acc = add acc, i
        \\    i = call @add1(i)
        \\    jmp L_HEAD
        \\L_DONE:
        \\    dead_tail = add acc, 99
        \\    return acc
        \\
    ;
    try emitSourceWithOpts(allocator, src, &aw.writer, true, .{
        .mir_basic_passes = true,
        .emitter_roundtrip = true,
    });
    const out = aw.writer.buffered();
    // Micro leaf function @add1 was inlined into @main (no `call add1` in main).
    const main_start = std.mem.indexOf(u8, out, "main:\n") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, out[main_start..], "call add1") == null);
    // Callee-saved register allocation ran on the loop function.
    try std.testing.expect(std.mem.indexOf(u8, out[main_start..], "pushq %rbx") != null);
    // cmp/test fusion across `!i` skipped the duplicate `br` cleanly.
    try std.testing.expect(std.mem.indexOf(u8, out[main_start..], "jl main_L_BODY") != null);
    try std.testing.expect(std.mem.indexOf(u8, out[main_start..], "jne main_L_BODY") == null);
}

fn refJsonIndex(data: []const u8, start: usize, end: usize, state_in: u64, out: []u32) struct { next: usize, count: usize, state: u64 } {
    var in_str: bool = (state_in & 1) != 0;
    var pesc: bool = (state_in & 2) != 0;
    var pscal: bool = (state_in & 4) != 0;
    var err_bit: bool = (state_in & 8) != 0;
    var pos = start;
    var cnt: usize = 0;
    while (pos < end and cnt < out.len) : (pos += 1) {
        const b = data[pos];
        if (in_str) {
            pscal = false;
            if (pesc) {
                pesc = false;
                if (b < 0x20) err_bit = true;
            } else if (b == '\\') {
                pesc = true;
                out[cnt] = (@as(u32, @intCast(pos)) << 4) | 7;
                cnt += 1;
            } else if (b == '"') {
                in_str = false;
                out[cnt] = (@as(u32, @intCast(pos)) << 4) | 6;
                cnt += 1;
            } else if (b < 0x20) {
                err_bit = true;
            }
        } else {
            pesc = false;
            const tag: u32 = switch (b) {
                '{' => 0,
                '}' => 1,
                '[' => 2,
                ']' => 3,
                ':' => 4,
                ',' => 5,
                '"' => 6,
                '\\' => 7,
                '-', '0'...'9' => 8,
                't' => 9,
                'f' => 10,
                'n' => 11,
                else => 15,
            };
            if (tag <= 5) {
                pscal = false;
                out[cnt] = (@as(u32, @intCast(pos)) << 4) | tag;
                cnt += 1;
            } else if (tag == 6) {
                in_str = true;
                pscal = false;
                out[cnt] = (@as(u32, @intCast(pos)) << 4) | 6;
                cnt += 1;
            } else if (b == ' ' or b == '\t' or b == '\n' or b == '\r') {
                pscal = false;
            } else {
                if (!pscal) {
                    pscal = true;
                    out[cnt] = (@as(u32, @intCast(pos)) << 4) | tag;
                    cnt += 1;
                }
            }
        }
    }
    const st: u64 = (@as(u64, @intFromBool(in_str))) |
        (@as(u64, @intFromBool(pesc)) << 1) |
        (@as(u64, @intFromBool(pscal)) << 2) |
        (@as(u64, @intFromBool(err_bit)) << 3);
    return .{ .next = pos, .count = cnt, .state = st };
}

test "PTR_JSON_INDEX matches scalar reference across 64B boundaries, escapes, and control chars with zero EVEX" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // Craft payload > 128 bytes with:
    // - escapes straddling byte 63->64 boundary ("...\" and "...\\\"")
    // - numbers straddling chunk boundary
    // - whitespace, UTF-8, true/false/null, empty obj/arr
    const json_str =
        "{\"id\":-123.45e+2,\"s\":\"012345678901234567890123456789012345678\\\"a\\\\b\\\"}\t\n\r," ++
        "\"num\":987654321,\"ok\":true,\"no\":false,\"nil\":null,\"u\":\"é😀\",\"empty\":{}}";
    // Second payload with unescaped control byte 0x0a inside string
    const bad_str = "{\"bad\":\"hello\nworld\",\"x\":1,\"y\":2,\"z\":3,\"pad\":\"0123456789012345678901234567890123456789\"}";

    var src_buf: std.Io.Writer.Allocating = .init(allocator);
    defer src_buf.deinit();
    try src_buf.writer.print(
        \\@const DATA = utf8:"{s}"
        \\@const BAD = utf8:"{s}"
        \\@main() -> i32:
        \\L_ENTRY:
        \\    st = stack_alloc 8
        \\    store st+0, 0 as u64
        \\    outbuf = stack_alloc 1024
        \\    r1 = 0
        \\    EXPAND PTR_JSON_INDEX r1, &DATA, 0, 64, outbuf, 256, st
        \\    n1 = and r1, 4294967295
        \\    c1_b = mul n1, 4
        \\    out2 = ptr_add outbuf, c1_b
        \\    rem_cap = sub 256, n1
        \\    p1 = lshr r1, 32
        \\    r2 = 0
        \\    EXPAND PTR_JSON_INDEX r2, &DATA, p1, {d}, out2, rem_cap, st
        \\    n2 = and r2, 4294967295
        \\    tot = add n1, n2
        \\    st1 = load st+0 as u64
        \\    hdr = stack_alloc 16
        \\    store hdr+0, st1 as u64
        \\    store hdr+8, tot as u64
        \\    call @sa_print_bytes(&hdr, 16)
        \\    tot_b = mul tot, 4
        \\    call @sa_print_bytes(outbuf, tot_b)
        \\    store st+0, 0 as u64
        \\    r3 = 0
        \\    EXPAND PTR_JSON_INDEX r3, &BAD, 0, {d}, outbuf, 256, st
        \\    st2 = load st+0 as u64
        \\    store hdr+0, st2 as u64
        \\    store hdr+8, r3 as u64
        \\    call @sa_print_bytes(&hdr, 16)
        \\    return 0
        \\
    , .{
        "{\\\"id\\\":-123.45e+2,\\\"s\\\":\\\"012345678901234567890123456789012345678\\\\\\\"a\\\\\\\\b\\\\\\\"}\\t\\n\\r,\\\"num\\\":987654321,\\\"ok\\\":true,\\\"no\\\":false,\\\"nil\\\":null,\\\"u\\\":\\\"é😀\\\",\\\"empty\\\":{}}",
        "{\\\"bad\\\":\\\"hello\\nworld\\\",\\\"x\\\":1,\\\"y\\\":2,\\\"z\\\":3,\\\"pad\\\":\\\"0123456789012345678901234567890123456789\\\"}",
        json_str.len,
        bad_str.len,
    });

    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try emitSourceWithOpts(allocator, src_buf.writer.buffered(), &aw.writer, true, .{
        .mir_basic_passes = true,
        .emitter_roundtrip = true,
    });
    const asm_out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, asm_out, "__sa_json_tag_lut:") != null);
    try std.testing.expect(std.mem.indexOf(u8, asm_out, "vzeroupper\n") != null);

    const tio = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var f = try tmp.dir.createFile(tio, "jidx.s", .{ .truncate = true });
        defer f.close(tio);
        try f.writeStreamingAll(tio, asm_out);
    }
    const as_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "as", "--64", "-o", "jidx.o", "jidx.s" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(as_res.stdout);
    defer allocator.free(as_res.stderr);
    if (as_res.term != .exited or as_res.term.exited != 0) {
        std.debug.print("as stderr: {s}\n", .{as_res.stderr});
        return error.AssembleFailed;
    }

    const dis_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "objdump", "-d", "--show-raw-insn", "jidx.o" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(dis_res.stdout);
    defer allocator.free(dis_res.stderr);
    var lines = std.mem.splitScalar(u8, dis_res.stdout, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOfScalar(u8, line, '\t')) |tab1| {
            const rest = line[tab1 + 1 ..];
            const raw = std.mem.trim(u8, rest[0..(std.mem.indexOfScalar(u8, rest, '\t') orelse rest.len)], " \t");
            try std.testing.expect(!std.mem.startsWith(u8, raw, "62 "));
        }
    }

    const ld_res = try std.process.run(allocator, tio, .{
        .argv = &.{ "ld", "-static", "-o", "jidx.exe", "jidx.o" },
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(ld_res.stdout);
    defer allocator.free(ld_res.stderr);
    if (ld_res.term != .exited or ld_res.term.exited != 0) return error.LinkFailed;

    const run_res = try std.process.run(allocator, tio, .{
        .argv = &.{"./jidx.exe"},
        .cwd = .{ .dir = tmp.dir },
    });
    defer allocator.free(run_res.stdout);
    defer allocator.free(run_res.stderr);
    if (run_res.term != .exited or run_res.term.exited != 0) return error.RunFailed;

    const real_json =
        "{\"id\":-123.45e+2,\"s\":\"012345678901234567890123456789012345678\\\"a\\\\b\\\"}\t\n\r," ++
        "\"num\":987654321,\"ok\":true,\"no\":false,\"nil\":null,\"u\":\"é😀\",\"empty\":{}}";
    var ref_buf: [256]u32 = undefined;
    const r1 = refJsonIndex(real_json, 0, 64, 0, &ref_buf);
    const r2 = refJsonIndex(real_json, r1.next, real_json.len, r1.state, ref_buf[r1.count..]);
    const ref_tot = r1.count + r2.count;

    const out_bytes = run_res.stdout;
    try std.testing.expect(out_bytes.len == 16 + ref_tot * 4 + 16);
    const got_st1 = std.mem.readInt(u64, out_bytes[0..8], .little);
    const got_tot = std.mem.readInt(u64, out_bytes[8..16], .little);
    try std.testing.expectEqual(r2.state, got_st1);
    try std.testing.expectEqual(@as(u64, ref_tot), got_tot);
    for (0..ref_tot) |k| {
        const off = 16 + k * 4;
        const got_tok = std.mem.readInt(u32, out_bytes[off..][0..4], .little);
        try std.testing.expectEqual(ref_buf[k], got_tok);
    }

    const bad_off = 16 + ref_tot * 4;
    const got_st2 = std.mem.readInt(u64, out_bytes[bad_off..][0..8], .little);
    const ref_bad = refJsonIndex(bad_str, 0, bad_str.len, 0, &ref_buf);
    try std.testing.expectEqual(ref_bad.state, got_st2);
    try std.testing.expect((got_st2 & 8) != 0);
}

test "roundtrip uses caller-saved regs in leaf loops, in-place ALU, and direct PTR_WRITE_NODE stores" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@leaf_sum(arr: ptr, n: u64) -> u64:
        \\L_ENTRY:
        \\    i = add 0, 0
        \\    acc = add 0, 0
        \\    v0 = add 0, 0
        \\    v1 = add 0, 0
        \\    v2 = add 0, 0
        \\    v3 = add 0, 0
        \\    jmp L_HEAD
        \\L_HEAD:
        \\    more = ult i, n
        \\    br more -> L_BODY, L_DONE
        \\L_BODY:
        \\    off = mul i, 8
        \\    p = ptr_add arr, off
        \\    x = load p+0 as u64
        \\    v0 = add x, 1
        \\    v1 = add v0, 2
        \\    v2 = add v1, 3
        \\    v3 = add v2, 4
        \\    acc = add acc, v3
        \\    i = add i, 1
        \\    jmp L_HEAD
        \\L_DONE:
        \\    return acc
        \\
        \\@main() -> i32:
        \\L_ENTRY:
        \\    buf = stack_alloc 64
        \\    nxt = 0
        \\    EXPAND PTR_WRITE_NODE nxt, buf, 0, 6, 0, 0, 0, 0
        \\    s = call @leaf_sum(buf, 1)
        \\    return s
        \\
    ;
    try emitSourceWithOpts(allocator, src, &aw.writer, true, .{
        .mir_basic_passes = true,
        .emitter_roundtrip = true,
    });
    const out = aw.writer.buffered();
    const ls_start = std.mem.indexOf(u8, out, "leaf_sum:\n") orelse return error.TestUnexpectedResult;
    const main_start = std.mem.indexOf(u8, out, "main:\n") orelse return error.TestUnexpectedResult;
    const ls_asm = out[ls_start..main_start];
    // Leaf loop has zero calls/intrinsics so hot locals beyond 5 callee-saved
    // regs use caller-saved regs (%rsi/%rdi/%r8/%r9) and in-place addq $1.
    try std.testing.expect(std.mem.indexOf(u8, ls_asm, "%rsi") != null or std.mem.indexOf(u8, ls_asm, "%rdi") != null);
    try std.testing.expect(std.mem.indexOf(u8, ls_asm, "addq $1, %") != null);
    // PTR_WRITE_NODE with imm fields emits direct `movq $imm, off(%r10)`.
    try std.testing.expect(std.mem.indexOf(u8, out[main_start..], "movq $6, 0(%r10)") != null);
}

// ── SEG105: security primitives ─────────────────────────────────────────────

test "SEG105 wipe: non-elidable store markers survive every pass tier" {
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    buf = stack_alloc 16
        \\    wipe buf, 16
        \\    wipe buf, 16
        \\    return 0
        \\
    ;
    inline for (.{ false, true }) |with_passes| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        var aw: std.Io.Writer.Allocating = .init(allocator);
        defer aw.deinit();
        try emitSourceWithOpts(allocator, src, &aw.writer, true, .{
            .enabled = with_passes,
            .mir_basic_passes = with_passes,
            .redundant_mov = with_passes,
            .store_load = with_passes,
            .dead_jmp = with_passes,
            .reload = with_passes,
            .emitter_roundtrip = with_passes,
        });
        const out = aw.writer.buffered();
        try std.testing.expect(std.mem.indexOf(u8, out, "rep stosb # SA_WIPE_STORE") != null);
        try std.testing.expect(std.mem.count(u8, out, "SA_WIPE_STORE") == 2);
        try std.testing.expect(std.mem.count(u8, out, "SA_WIPE_NONELIDABLE") == 2);
    }
}

test "SEG105 wipe: dynamic length lowers to a byte-store loop" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    buf = stack_alloc 16
        \\    n = add 0, 16
        \\    wipe buf, n
        \\    return 0
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "movb $0, (%r10) # SA_WIPE_STORE") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_wipe_0_loop:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "main_wipe_0_done:") != null);
}

test "SEG105: lfence, rdtsc, ct_select and verw emission shapes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    lfence
        \\    t = rdtsc
        \\    s = ctsel 1, 10, 20
        \\    verw
        \\    return s
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "lfence # SA_SPEC_FENCE") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "rdtsc # SA_RDTSC") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "salq $32, %rdx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmovne %rcx, %rax # SA_CT_SELECT") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "verw %ax # SA_VERW") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmov") != null);
}

test "SEG105: CT_EQ body is xor-accumulate with no secret-dependent branch" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\[MACRO] CT_EQ %out_bool, %left_ptr, %right_ptr, %len
        \\    __ct_eq_diff_slot_%out_bool = stack_alloc 8
        \\    store __ct_eq_diff_slot_%out_bool+0, 0 as u64
        \\    __ct_eq_idx_slot_%out_bool = stack_alloc 8
        \\    store __ct_eq_idx_slot_%out_bool+0, 0 as u64
        \\    jmp L_CT_EQ_HEAD_%out_bool
        \\L_CT_EQ_HEAD_%out_bool:
        \\    __ct_eq_i_%out_bool = load __ct_eq_idx_slot_%out_bool+0 as u64
        \\    __ct_eq_done_%out_bool = eq __ct_eq_i_%out_bool, %len
        \\    br __ct_eq_done_%out_bool -> L_CT_EQ_END_%out_bool, L_CT_EQ_BODY_%out_bool
        \\L_CT_EQ_BODY_%out_bool:
        \\    __ct_eq_lp_%out_bool = ptr_add %left_ptr, __ct_eq_i_%out_bool
        \\    __ct_eq_rp_%out_bool = ptr_add %right_ptr, __ct_eq_i_%out_bool
        \\    __ct_eq_lb_%out_bool = load __ct_eq_lp_%out_bool+0 as u8
        \\    __ct_eq_rb_%out_bool = load __ct_eq_rp_%out_bool+0 as u8
        \\    __ct_eq_x_%out_bool = xor __ct_eq_lb_%out_bool, __ct_eq_rb_%out_bool
        \\    __ct_eq_d_%out_bool = load __ct_eq_diff_slot_%out_bool+0 as u64
        \\    __ct_eq_d2_%out_bool = or __ct_eq_d_%out_bool, __ct_eq_x_%out_bool
        \\    store __ct_eq_diff_slot_%out_bool+0, __ct_eq_d2_%out_bool as u64
        \\    __ct_eq_next_%out_bool = add __ct_eq_i_%out_bool, 1
        \\    store __ct_eq_idx_slot_%out_bool+0, __ct_eq_next_%out_bool as u64
        \\    jmp L_CT_EQ_HEAD_%out_bool
        \\L_CT_EQ_END_%out_bool:
        \\    __ct_eq_diff_%out_bool = load __ct_eq_diff_slot_%out_bool+0 as u64
        \\    %out_bool = eq __ct_eq_diff_%out_bool, 0
        \\[END_MACRO]
        \\@main() -> i32:
        \\L_ENTRY:
        \\    a = stack_alloc 4
        \\    b = stack_alloc 4
        \\    EXPAND CT_EQ eq, a, b, 4
        \\    return eq
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    const body_tag = "L_CT_EQ_BODY_eq:";
    const end_tag = "L_CT_EQ_END_eq:";
    const b = std.mem.indexOf(u8, out, body_tag) orelse return error.TestUnexpectedResult;
    const e = std.mem.indexOf(u8, out, end_tag) orelse return error.TestUnexpectedResult;
    try std.testing.expect(e > b);
    const loop_body = out[b..e];
    try std.testing.expect(std.mem.indexOf(u8, loop_body, "xorq") != null);
    try std.testing.expect(std.mem.indexOf(u8, loop_body, "orq") != null);
    // Only the loop back-edge may branch inside the byte-dependent region.
    var lines = std.mem.splitScalar(u8, loop_body, '\n');
    while (lines.next()) |line| {
        const t = std.mem.trim(u8, line, " \t");
        if (std.mem.startsWith(u8, t, "jne ") or std.mem.startsWith(u8, t, "je ") or
            std.mem.startsWith(u8, t, "jl ") or std.mem.startsWith(u8, t, "jg ") or
            std.mem.startsWith(u8, t, "jb ") or std.mem.startsWith(u8, t, "ja "))
            return error.TestUnexpectedResult;
    }
    // The single secret-dependent test is the final `eq diff, 0`.
    try std.testing.expect(std.mem.indexOf(u8, out[e..], "sete %al") != null);
}

test "SEG105 Phase 3: retpoline removes every bare indirect branch" {
    const src =
        \\@const VT = vtable { call = @target }
        \\@target(&x: ptr) -> i32:
        \\L_ENTRY:
        \\    v = load x+0 as i32
        \\    return v
        \\@main() -> i32:
        \\L_ENTRY:
        \\    slot = stack_alloc 8
        \\    store slot+0, 7 as i32
        \\    vt = &VT
        \\    fp = load vt+0 as ptr
        \\    r = call_indirect fp(&slot)
        \\    return r
        \\
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try emitSourceWithOpts(allocator, src, &aw.writer, true, .{ .retpoline = true });
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "call *") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "jmp *") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "# SEG105 retpoline thunk") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "leaq 8(%rsp), %rsp") != null);
}

test "SEG105 Phase 3: CET endbr64 at indirect targets plus IBT note" {
    const src =
        \\@const VT = vtable { call = @target }
        \\@target(&x: ptr) -> i32:
        \\L_ENTRY:
        \\    v = load x+0 as i32
        \\    return v
        \\@main() -> i32:
        \\L_ENTRY:
        \\    return 0
        \\
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try emitSourceWithOpts(allocator, src, &aw.writer, true, .{ .cet_endbr64 = true });
    const out = aw.writer.buffered();
    const t = std.mem.indexOf(u8, out, "target:\n    endbr64 # SEG105 CET IBT entry") orelse return error.TestUnexpectedResult;
    _ = t;
    try std.testing.expect(std.mem.indexOf(u8, out, ".note.gnu.property") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "0xc0000002") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "0x00000001") != null);
    // main is not a vtable target and not @export: no endbr64 there.
    const m = std.mem.indexOf(u8, out, "main:\n") orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, out[m..], "endbr64") == null);
}

test "SEG105 Phase 3: flags are off by default" {
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    return 0
        \\
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "endbr64") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "note.gnu.property") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "SEG105 retpoline thunk") == null);
}

test "SEG105 Phase 4 wipe probe: fill, read once, wipe, never read again" {
    // Mirrors tests/seg105_wipe_probe.sa; the gate script asserts the same
    // shape on the corpus file itself.
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    buf = stack_alloc 16
        \\    store buf+0, 170 as u8
        \\    store buf+1, 171 as u8
        \\    seen = load buf+0 as u8
        \\    wipe buf, 16
        \\    ok = eq seen, 170
        \\    br ok -> L_OK, L_ERR
        \\L_OK:
        \\    return 0
        \\L_ERR:
        \\    return 1
        \\
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "rep stosb # SA_WIPE_STORE") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "SA_WIPE_NONELIDABLE") != null);
    // No read of buf after the wipe label.
    const after = std.mem.indexOf(u8, out, "rep stosb # SA_WIPE_STORE").?;
    const tail = out[after..];
    try std.testing.expect(std.mem.indexOf(u8, tail, "movzbl -8(%rbp)") == null);
}

test "SEG105 Phase 4: ctsel_mask fallback is branchless mask arithmetic" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    const src =
        \\@main() -> i32:
        \\L_ENTRY:
        \\    s = ctsel_mask 1, 10, 20
        \\    return s
        \\
    ;
    try emitSource(allocator, src, &aw.writer);
    const out = aw.writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "setne %al") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "negq %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "andq %rax, %rcx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "orq %rcx, %rdx") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "SA_CT_SELECT_MASK") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "cmov") == null);
}

test "hosted scalar loop homes honor metadata, address storage, and calling scope" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const old_opts = opt_config;
    const old_ra = ra_emission_allowed;
    const old_master = use_linear_scan_ra;
    defer {
        opt_config = old_opts;
        ra_emission_allowed = old_ra;
        use_linear_scan_ra = old_master;
    }
    opt_config = .{ .emitter_roundtrip = true, .hosted_heap = true, .const_fold = true };
    ra_emission_allowed = false;
    use_linear_scan_ra = true;

    // Four copies of the same ordinary checksum loop. Keep the typed source
    // marker the real hosted import flattener inserts between operations.
    var src: std.Io.Writer.Allocating = .init(a);
    const names = [_][]const u8{ "checksum", "small", "seven_args", "makes_call" };
    for (names, 0..) |name, ix| {
        const extra = if (ix == 2) ", a: u64, b: u64, c: u64, d: u64, e: u64" else "";
        try src.writer.print("@{s}(seed: u64, n: u64{s}) -> u64:\n", .{ name, extra });
        try src.writer.writeAll("entry:\n cell = stack_alloc 8\n store cell+0, seed as u64\n acc = add seed, 0\n i = 0\n jmp head\nhead:\n more = ult i, n\n br more -> body, done\nbody:\n");
        if (ix == 3) try src.writer.writeAll(" acc = call @opaque_step(acc)\n");
        const rounds: usize = if (ix == 1) 1 else 16;
        for (0..rounds) |j| {
            try src.writer.print("#loc \"checksum.sla\" {d}\n acc = xor acc, i\n acc = mul acc, 3\n acc = add acc, {d}\n", .{ j + 1, j + 1 });
        }
        try src.writer.writeAll(" i = add i, 1\n jmp head\ndone:\n initial = load cell+0 as u64\n answer = xor initial, acc\n return answer\n");
    }
    const funcs = try parseFuncs(a, src.writer.buffered());
    try std.testing.expectEqual(names.len, funcs.items.len);
    for (funcs.items, 0..) |f, i| {
        try std.testing.expect(f.mir.?.back_edges > 0);
        if (i != 0) {
            try std.testing.expectEqual(@as(usize, 0), f.reg_homes.count());
            continue;
        }
        try std.testing.expect(f.reg_homes.count() > 0);
        try std.testing.expect(!f.reg_homes.contains("cell"));
        var used = std.StringHashMap(void).init(a);
        var homes = f.reg_homes.valueIterator();
        while (homes.next()) |home| {
            var valid = false;
            for (lsra.reg_names) |r| {
                if (std.mem.eql(u8, home.*, r)) {
                    valid = true;
                    break;
                }
            }
            try std.testing.expect(valid);
            const slot = try used.getOrPut(home.*);
            try std.testing.expect(!slot.found_existing);
        }
    }
}

test "hosted high product preserves its implicit numerator in the cleanup pass" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const old = opt_config;
    defer opt_config = old;
    opt_config = .{};
    const funcs = try parseFuncs(a, "@sum(x: u64) -> u64:\nentry:\n    return x\n");
    var w: std.Io.Writer.Allocating = .init(a);
    // A previous unrelated numerator may die; the one consumed by MUL may not.
    const code = "    movq %r10, %rax\n    movq %r12, %rax\n" ++
        "    movabsq $0xcccccccccccccccd, %rdx\n    mulq %rdx\n    movq %rdx, %rax\n    ret\n";
    try dropDeadStores(a, &w.writer, code, &funcs.items[0]);
    try std.testing.expect(std.mem.indexOf(u8, w.writer.buffered(), "movq %r12, %rax") != null);
    try std.testing.expect(std.mem.indexOf(u8, w.writer.buffered(), "movq %r10, %rax") == null);
}


test "hosted rotate requires complementary logical shifts of the same live 64-bit value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Cases = struct { name: []const u8, right: []const u8, out: []const u8, input: []const u8 = "x", extra: []const u8 = "", ty: []const u8 = "u64", limit: []const u8 = "51", ok: bool = false };
    const cases = [_]Cases{
        .{ .name = "same", .right = "lshr", .out = "lo, hi", .ok = true },                                           .{ .name = "rev_or", .right = "lshr", .out = "hi, lo", .ok = true },
        .{ .name = "arithmetic", .right = "ashr", .out = "lo, hi" },                                                 .{ .name = "different_source", .right = "lshr", .input = "y", .out = "lo, hi" },
        .{ .name = "wrong_count", .right = "lshr", .out = "lo, hi", .limit = "50" },                                 .{ .name = "narrow", .right = "lshr", .out = "lo, hi", .ty = "u32" },
        .{ .name = "shared_shift", .right = "lshr", .out = "lo, hi", .extra = " more = xor z, hi\n return more\n" }, .{ .name = "same_operand", .right = "lshr", .out = "lo, lo" },
        .{ .name = "dynamic", .right = "lshr", .out = "lo, hi", .limit = "y" },
    };
    for (cases) |c| {
        const src = try std.fmt.allocPrint(a, "@{s}(x: {s}, y: u64) -> u64:\nentry:\n k = 13\n lo = shl x, k\n !k\n#loc \"regular.sla\" 12\n m = {s}\n hi = {s} {s}, m\n !m\n z = or {s}\n{s}{s}", .{ c.name, c.ty, c.limit, c.right, c.input, c.out, c.extra, if (c.extra.len == 0) " return z\n" else "" });
        var out: std.Io.Writer.Allocating = .init(a);
        try emitSourceWithOpts(a, src, &out.writer, false, .{ .hosted_heap = true, .const_fold = true, .emitter_roundtrip = true, .mir_basic_passes = true });
        const selected = std.mem.indexOf(u8, out.written(), "rolq $13, %rax") != null;
        if (selected != c.ok) std.debug.print("case {s}: selected {} expected {}\n", .{ c.name, selected, c.ok });
        try std.testing.expectEqual(c.ok, selected);
    }
}

test "fresh heap elision is local to a checked native allocation with no alias or control effect" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const saved = opt_config;
    defer opt_config = saved;
    opt_config = .{ .hosted_heap = true, .const_fold = true, .emitter_roundtrip = true, .mir_basic_passes = true };
    const cases = [_]struct { name: []const u8, setup: []const u8, body: []const u8, count: usize }{
        .{ .name = "yes", .setup = "p = alloc 32", .body = " z = 0\n t = z as u64\n#loc \"x.sla\" 8\n store p+0, t as u64\n store p+8, t as u64\n", .count = 2 },
        .{ .name = "used", .setup = "p = alloc 32", .body = " k = load p+8 as u64\n store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "alias", .setup = "p = alloc 32", .body = " a = p\n store a+0, 7 as u64\n store p+0, 0 as u64\n", .count = 0 },
        .{ .name = "call_case", .setup = "p = alloc 32", .body = " call @observer(p)\n store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "owned_write", .setup = "p = alloc 32", .body = " store p+8, 9 as u64\n store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "branch", .setup = "p = alloc 32", .body = " br flag -> a, b\na:\n jmp b\nb:\n store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "opaque", .setup = "p = call @make_storage(32)", .body = " store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "dynamic", .setup = "p = alloc flag", .body = " store p+8, 0 as u64\n", .count = 0 },
        .{ .name = "atomic", .setup = "p = alloc 32", .body = " atomic_store p+8, 0 as u64\n store p+8, 0 as u64\n", .count = 0 },
    };
    for (cases) |c| {
        const src = try std.fmt.allocPrint(a, "@{s}(flag: u64) -> ptr:\nentry:\n {s}\n{s} return p\n", .{ c.name, c.setup, c.body });
        const fs = try parseFuncs(a, src);
        try std.testing.expectEqual(@as(usize, 1), fs.items.len);
        var marked = try fresh_zero.plan(a, &fs.items[0], stripComment, isOwnershipMarker);
        defer marked.deinit();
        if (marked.count() != c.count) std.debug.print("case {s}: expected {d}, got {d}\n", .{ c.name, c.count, marked.count() });
        try std.testing.expectEqual(c.count, marked.count());
    }
}
