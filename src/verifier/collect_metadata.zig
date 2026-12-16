const std = @import("std");
const builtin = @import("builtin");
const sio = @import("sio");
const call = @import("../referee/call.zig");
const cap = @import("../common/capability.zig");
const atomic = @import("../common/atomic.zig");
const gas = @import("../common/gas.zig");
const const_decl = @import("../common/const_decl.zig");
const inst = @import("../common/instruction.zig");
const pkg_manifest = @import("../pkg/manifest.zig");
const sig = @import("../common/signature.zig");
const trap = @import("../common/trap.zig");
const upstream = @import("../common/upstream_loc.zig");
const classifier = @import("../flattener/line_classifier.zig");
const symbol = @import("../flattener/symbol.zig");

const CollectResult = @import("reg_state_change.zig").CollectResult;
const derivedFrameFlag = @import("reg_state_change.zig").derivedFrameFlag;
const LabelStateChange = @import("reg_state_change.zig").LabelStateChange;
const InteriorContext = @import("reg_state_change.zig").InteriorContext;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const addScopeReg = @import("sax_trap_report.zig").addScopeReg;
const addTextReferencedConsts = @import("sax_trap_report.zig").addTextReferencedConsts;
const clearAllocSizeMeta = @import("snapshot_merge_state_in_scope.zig").clearAllocSizeMeta;
const clearBorrowCtx = @import("clear_borrow_ctx.zig").clearBorrowCtx;
const clearInteriorNode = @import("snapshot_merge_state_in_scope.zig").clearInteriorNode;
const clearInteriorOffsetMeta = @import("snapshot_merge_state_in_scope.zig").clearInteriorOffsetMeta;
const collectConstVtables = @import("const_trap.zig").collectConstVtables;
const constTrap = @import("const_trap.zig").constTrap;
const consumeInteriorValue = @import("snapshot_merge_state_in_scope.zig").consumeInteriorValue;
const detachInteriorChild = @import("snapshot_merge_state_in_scope.zig").detachInteriorChild;
const finalizeFunctionScope = @import("sax_trap_report.zig").finalizeFunctionScope;
const freeSigs = @import("clear_borrow_ctx.zig").freeSigs;
const hasActiveBorrowRefs = @import("const_trap.zig").hasActiveBorrowRefs;
const hasInteriorPtr = @import("const_trap.zig").hasInteriorPtr;
const hasInteriorTree = @import("const_trap.zig").hasInteriorTree;
const isConstData = @import("reg_state_change.zig").isConstData;
const isDecl = @import("const_trap.zig").isDecl;
const isIdentLike = @import("reg_state_change.zig").isIdentLike;
const isImmutableConst = @import("reg_state_change.zig").isImmutableConst;
const maskOf = @import("reg_state_change.zig").maskOf;
const parseDeclKind = @import("sax_trap_report.zig").parseDeclKind;
const parseInstructionCallForVerifier = @import("sax_trap_report.zig").parseInstructionCallForVerifier;
const regFlagBranchCondition = @import("reg_state_change.zig").regFlagBranchCondition;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const regFlagFrameAddress = @import("reg_state_change.zig").regFlagFrameAddress;
const regFlagStackAlloc = @import("reg_state_change.zig").regFlagStackAlloc;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;

pub fn collectMetadata(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    classified_lines: []const classifier.ClassifiedLine,
    const_decls: []const const_decl.ConstDecl,
    requests: ?*@import("text_effects.zig").Receivers,
) !CollectResult {
    std.debug.assert(classified_lines.len == instructions.len);
    var symbols = symbol.SymbolTable.init(allocator);
    errdefer symbols.deinit();

    var sigs = std.array_list.Managed(sig.FunctionSig).init(allocator);
    errdefer {
        for (sigs.items) |*item| item.deinit(allocator);
        sigs.deinit();
    }
    var sig_index_by_name = std.StringHashMap(usize).init(allocator);
    errdefer sig_index_by_name.deinit();
    var function_starts = std.array_list.Managed(usize).init(allocator);
    errdefer function_starts.deinit();
    var current_reg_ids = std.array_list.Managed(u32).init(allocator);
    defer current_reg_ids.deinit();
    var current_reg_seen = std.AutoHashMap(u32, void).init(allocator);
    defer current_reg_seen.deinit();
    var current_sig_index: usize = 0;

    // Demand-driven const scoping: const names, built once (never per
    // function -- rebuilding per function would reintroduce O(F x C)).
    var const_names = std.StringHashMap(void).init(allocator);
    defer const_names.deinit();
    for (const_decls) |decl| {
        if (decl.name.len != 0) try const_names.put(decl.name, {});
    }

    var const_idx: usize = 0;
    for (instructions, 0..) |item, inst_idx| {
        while (const_idx < const_decls.len and const_decls[const_idx].expanded_line <= item.expanded_line) {
            const decl = const_decls[const_idx];
            if (decl.name.len != 0) {
                _ = try symbols.intern(decl.name);
            }
            const_idx += 1;
        }

        const classified = classified_lines[inst_idx];

        if (isDecl(item.kind)) {
            const kind = parseDeclKind(item.kind).?;
            if (sigs.items.len != 0 and current_sig_index < sigs.items.len) {
                try finalizeFunctionScope(&sigs, &current_reg_ids);
            }
            current_reg_ids.clearRetainingCapacity();
            current_reg_seen.clearRetainingCapacity();
            var parsed = sig.parseFunctionHeader(allocator, item.raw_text, @intCast(sigs.items.len), item.expanded_line, kind) catch |err| {
                return switch (err) {
                    sig.ParseError.UnsupportedType => error.UnsupportedType,
                    else => error.InvalidFunctionSig,
                };
            };
            errdefer parsed.deinit(allocator);

            // Validate @test function signatures: must be () -> void
            if (kind == .test_func) {
                if (parsed.params.len != 0) {
                    return error.TestFuncSignatureMismatch;
                }
                if (parsed.return_ty != .void) {
                    return error.TestFuncSignatureMismatch;
                }
            }

            if (item.upstream_loc) |loc| {
                const file_copy = try allocator.dupe(u8, loc.file);
                errdefer allocator.free(file_copy);
                parsed.upstream_file = file_copy;
                parsed.upstream_loc = .{
                    .file = file_copy,
                    .line = loc.line,
                    .col = loc.col,
                };
            }
            if (parsed.params.len != 0) {
                const ids = try allocator.alloc(u32, parsed.params.len);
                errdefer allocator.free(ids);
                for (parsed.params, 0..) |param, idx| {
                    ids[idx] = try symbols.intern(param.name);
                    try addScopeReg(&current_reg_ids, &current_reg_seen, ids[idx]);
                }
                parsed.param_ids = ids;
            }
            _ = try symbols.intern(parsed.name);
            try sigs.append(parsed);
            const inserted_idx = sigs.items.len - 1;
            if (!sig_index_by_name.contains(parsed.name)) {
                try sig_index_by_name.put(parsed.name, inserted_idx);
            }
            try function_starts.append(inst_idx);
            current_sig_index = sigs.items.len - 1;
            continue;
        }

        for (item.operands) |operand| {
            if (operand == .reg) {
                try addScopeReg(&current_reg_ids, &current_reg_seen, operand.reg);
            }
        }
        try addTextReferencedConsts(item.raw_text, &const_names, &symbols, &current_reg_ids, &current_reg_seen);

        if (parseInstructionCallForVerifier(allocator, &symbols, item)) |parsed0| {
            var parsed = parsed0;
            defer parsed.deinit(allocator);
            // Keep the parser's spelling for the compatibility route only.
            // A planned pass has not selected its route at this point.
            if (requests) |set| {
                if (item.kind == .call and !parsed.is_indirect and parsed.args.len == 1) {
                    const prefix = parsed.args[0].prefix;
                    const question = prefix == .by_value and parsed.dest != null and inst_idx + 1 < instructions.len and @import("text_effects.zig").rule(instructions[inst_idx + 1].kind) == .success_or_early_exit;
                    if (prefix == .move or question) try set.remember(allocator, &parsed);
                }
            }
            if (parsed.dest) |dest| {
                if (isIdentLike(dest)) {
                    if (symbols.findId(dest)) |id| {
                        try addScopeReg(&current_reg_ids, &current_reg_seen, id);
                    }
                }
            }
        } else |err| {
            if (requests != null and item.kind == .call and err == error.OutOfMemory) return err;
        }

        switch (item.kind) {
            .label => {
                _ = try symbols.intern(classified.parts[0]);
            },
            .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => unreachable,
            .alloc, .stack_alloc => {
                _ = try symbols.intern(classified.parts[0]);
            },
            .va_start => {
                _ = try symbols.intern(classified.parts[0]);
            },
            .va_arg => {
                _ = try symbols.intern(classified.parts[0]);
                _ = try symbols.intern(classified.parts[1]);
            },
            .va_end => {
                _ = try symbols.intern(classified.parts[0]);
            },
.move_, .release, .raw_cast, .assume_safe, .assume_borrow, .transfer, .memcpy, .memset, .memmove => {
                _ = try symbols.intern(classified.parts[0]);
                if (classified.part_count > 1 and isIdentLike(classified.parts[1])) {
                    _ = try symbols.intern(classified.parts[1]);
                }
                if (classified.part_count > 2 and isIdentLike(classified.parts[2])) {
                    _ = try symbols.intern(classified.parts[2]);
                }
            },
            .assign => {
                _ = try symbols.intern(classified.parts[0]);
                if (item.operands[1] == .reg) {
                    _ = try symbols.intern(classified.parts[1]);
                }
            },
            .load, .take => {
                _ = try symbols.intern(classified.parts[0]);
                if (item.operands[1] == .reg) {
                    _ = try symbols.intern(classified.parts[1]);
                }
            },
            .ptr_add => {
                _ = try symbols.intern(classified.parts[0]);
                if (item.operands[1] == .reg) {
                    _ = try symbols.intern(classified.parts[1]);
                }
            },
            .atomic_load => {
                const parsed = try atomic.parseLoad(item.raw_text);
                _ = try symbols.intern(parsed.dst);
                if (isIdentLike(parsed.base)) _ = try symbols.intern(parsed.base);
            },
            .atomic_store => {
                const parsed = try atomic.parseStore(item.raw_text);
                if (isIdentLike(parsed.base)) _ = try symbols.intern(parsed.base);
            },
            .cmpxchg => {
                const parsed = try atomic.parseCmpxchg(item.raw_text);
                _ = try symbols.intern(parsed.dst);
                _ = try symbols.intern(parsed.ok);
                if (isIdentLike(parsed.base)) _ = try symbols.intern(parsed.base);
            },
            .atomic_rmw => {
                const parsed = try atomic.parseRmw(item.raw_text);
                _ = try symbols.intern(parsed.dst);
                if (isIdentLike(parsed.base)) _ = try symbols.intern(parsed.base);
            },
            .fence => {},
            .borrow => {
                _ = try symbols.intern(classified.parts[0]);
                if (isIdentLike(classified.parts[2])) _ = try symbols.intern(classified.parts[2]);
            },
            .store => {
                _ = try symbols.intern(classified.parts[0]);
                if (item.operands[2] == .text and isIdentLike(item.operands[2].text)) {
                    _ = try symbols.intern(classified.parts[2]);
                }
            },
            .op => {
                _ = try symbols.intern(classified.parts[0]);
                inline for ([_]usize{ 1, 2, 3 }) |op_idx| {
                    if (op_idx >= item.operands.len) break;
                    const part_idx = op_idx + 1;
                    if (part_idx >= classified.part_count) break;
                    switch (item.operands[op_idx]) {
                        .reg => _ = try symbols.intern(classified.parts[part_idx]),
                        .text => |text| {
                            if (isIdentLike(text)) _ = try symbols.intern(classified.parts[part_idx]);
                        },
                        else => {},
                    }
                }
            },
            .jmp => {
                _ = try symbols.intern(classified.parts[0]);
            },
            .br, .br_null => {
                if (isIdentLike(classified.parts[0])) _ = try symbols.intern(classified.parts[0]);
                if (isIdentLike(classified.parts[1])) _ = try symbols.intern(classified.parts[1]);
                if (isIdentLike(classified.parts[2])) _ = try symbols.intern(classified.parts[2]);
            },
            .try_, .early_return => {
                if (classified.part_count > 0 and isIdentLike(classified.parts[0])) _ = try symbols.intern(classified.parts[0]);
                if (classified.part_count > 1 and isIdentLike(classified.parts[1])) _ = try symbols.intern(classified.parts[1]);
            },
            .call, .call_indirect, .panic, .panic_msg, .return_, .native => {
                if (parseInstructionCallForVerifier(allocator, &symbols, item)) |parsed0| {
                    var parsed = parsed0;
                    defer parsed.deinit(allocator);
                    if (parsed.dest) |dest| {
                        if (isIdentLike(dest)) _ = try symbols.intern(dest);
                    }
                } else |_| {}
            },
        }
    }

    while (const_idx < const_decls.len) {
        const decl = const_decls[const_idx];
        if (decl.name.len != 0) {
            _ = try symbols.intern(decl.name);
        }
        const_idx += 1;
    }

    if (sigs.items.len != 0) {
        try finalizeFunctionScope(&sigs, &current_reg_ids);
    }

    var const_ids = std.AutoHashMap(u32, void).init(allocator);
    errdefer const_ids.deinit();
    for (const_decls) |decl| {
        if (decl.name.len != 0) {
            const id = symbols.findId(decl.name) orelse try symbols.intern(decl.name);
            try const_ids.put(id, {});
        }
    }
    return .{
        .symbols = symbols,
        .sigs = sigs,
        .sig_index_by_name = sig_index_by_name,
        .const_vtables = try collectConstVtables(allocator, const_decls, sigs.items, &sig_index_by_name),
        .function_starts = function_starts,
        .const_ids = const_ids,
    };
}

pub fn clonePredecodedFunctionSig(allocator: std.mem.Allocator, source: sig.FunctionSig) !sig.FunctionSig {
    const name = try allocator.dupe(u8, source.name);
    errdefer allocator.free(name);

    const params = try allocator.alloc(sig.ParamSpec, source.params.len);
    errdefer allocator.free(params);
    var param_initialized: usize = 0;
    errdefer for (params[0..param_initialized]) |param| allocator.free(param.name);
    for (source.params, 0..) |param, idx| {
        params[idx] = .{
            .name = try allocator.dupe(u8, param.name),
            .ty = param.ty,
            .cap = param.cap,
        };
        param_initialized += 1;
    }

    const param_ids = if (source.param_ids.len == 0) &.{} else try allocator.dupe(u32, source.param_ids);
    errdefer if (param_ids.len != 0) allocator.free(param_ids);
    const reg_ids = if (source.reg_ids.len == 0) &.{} else try allocator.dupe(u32, source.reg_ids);
    errdefer if (reg_ids.len != 0) allocator.free(reg_ids);

    const upstream_file = if (source.upstream_file) |file| try allocator.dupe(u8, file) else null;
    errdefer if (upstream_file) |file| allocator.free(file);
    var upstream_loc: ?upstream.UpstreamLoc = null;
    errdefer if (upstream_loc) |loc| allocator.free(loc.file);
    if (source.upstream_loc) |loc| {
        upstream_loc = .{ .file = try allocator.dupe(u8, loc.file), .line = loc.line, .col = loc.col };
    }
    const llvm_name = if (source.llvm_name) |nm| try allocator.dupe(u8, nm) else null;
    errdefer if (llvm_name) |nm| allocator.free(nm);

    return .{
        .id = source.id,
        .name = name,
        .params = params,
        .kind = source.kind,
        .return_cap = source.return_cap,
        .return_ty = source.return_ty,
        .return_fallible = source.return_fallible,
        .entry_inst_idx = source.entry_inst_idx,
        .is_ffi_wrapper = source.is_ffi_wrapper,
        .param_ids = param_ids,
        .reg_ids = reg_ids,
        .upstream_file = upstream_file,
        .upstream_loc = upstream_loc,
        .llvm_name = llvm_name,
        .ignored = source.ignored,
        .should_panic = source.should_panic,
        .is_variadic = source.is_variadic,
    };
}

pub fn collectPredecodedMetadata(
    allocator: std.mem.Allocator,
    symbol_names: []const []const u8,
    function_sigs: []const sig.FunctionSig,
    const_decls: []const const_decl.ConstDecl,
) !CollectResult {
    var symbols = symbol.SymbolTable.init(allocator);
    errdefer symbols.deinit();
    for (symbol_names) |name| _ = try symbols.intern(name);

    var sigs = std.array_list.Managed(sig.FunctionSig).init(allocator);
    errdefer freeSigs(allocator, &sigs);
    var sig_index_by_name = std.StringHashMap(usize).init(allocator);
    errdefer sig_index_by_name.deinit();
    var function_starts = std.array_list.Managed(usize).init(allocator);
    errdefer function_starts.deinit();

    for (function_sigs) |source| {
        var cloned = try clonePredecodedFunctionSig(allocator, source);
        errdefer cloned.deinit(allocator);
        try sigs.append(cloned);
        const idx = sigs.items.len - 1;
        if (!sig_index_by_name.contains(cloned.name)) {
            try sig_index_by_name.put(cloned.name, idx);
        }
        try function_starts.append(cloned.entry_inst_idx);
    }

    var const_ids = std.AutoHashMap(u32, void).init(allocator);
    errdefer const_ids.deinit();
    for (const_decls) |decl| {
        if (decl.name.len != 0) {
            const id = symbols.findId(decl.name) orelse try symbols.intern(decl.name);
            try const_ids.put(id, {});
        }
    }
    return .{
        .symbols = symbols,
        .sigs = sigs,
        .sig_index_by_name = sig_index_by_name,
        .const_vtables = try collectConstVtables(allocator, const_decls, sigs.items, &sig_index_by_name),
        .function_starts = function_starts,
        .const_ids = const_ids,
    };
}

pub fn metadataTrapKind(err: anyerror) trap.Trap {
    return switch (err) {
        error.UnsupportedType => .unsupported_type,
        error.OutOfMemory => .arena_oom,
        error.TestFuncSignatureMismatch => .test_func_signature_mismatch,
        error.InvalidAtomicOrdering => .invalid_atomic_ordering,
        error.InvalidFunctionSig, error.InvalidAtomicSyntax => .forbidden_syntax,
        else => .import_resolution_failed,
    };
}

pub fn metadataTrapMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.UnsupportedType => "unsupported type annotation while rebuilding metadata",
        error.OutOfMemory => "out of memory while rebuilding metadata",
        error.TestFuncSignatureMismatch => "@test function must have signature () -> void",
        error.InvalidAtomicOrdering => "invalid atomic ordering while rebuilding metadata",
        error.InvalidFunctionSig => "invalid function signature while rebuilding metadata",
        error.InvalidAtomicSyntax => "invalid atomic syntax while rebuilding metadata",
        else => "unclassified metadata rebuild error",
    };
}

pub fn metadataTrapHint(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.UnsupportedType => "check primitive type names in signatures and atomic suffixes",
        error.TestFuncSignatureMismatch => "test functions cannot have parameters and must return void",
        error.InvalidAtomicOrdering => "check success/failure ordering pairs and atomic ordering suffixes",
        error.InvalidFunctionSig => "check declaration spelling, parentheses, parameters, return arrow, and trailing colon",
        error.InvalidAtomicSyntax => "check atomic instruction spelling, destination registers, address, value, and ordering fields",
        error.OutOfMemory => null,
        else => "metadata collection returned an unclassified error; inspect the declaration or instruction at this source location",
    };
}

pub fn isStackAllocated(flags: []const u8, origins: []const ?u32, state: []const u16, id: u32) bool {
    const idx: usize = @intCast(id);
    if ((flags[idx] & regFlagStackAlloc) != 0) return true;
    if ((state[idx] & maskOf(.borrow_view)) != 0) {
        if (origins[idx]) |origin| {
            const origin_idx: usize = @intCast(origin);
            if (origin_idx >= flags.len) return false;
            return (flags[origin_idx] & regFlagStackAlloc) != 0;
        }
    }
    return false;
}

/// Only use this stronger predicate for ownership crossing a boundary.
/// Releasing a temporary view is not the same as freeing its allocation.
pub fn isFrameBound(flags: []const u8, origins: []const ?u32, state: []const u16, id: u32) bool {
    return (flags[id] & regFlagFrameAddress) != 0 or isStackAllocated(flags, origins, state, id);
}

pub fn readCheck(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
) ?VerifyBodyResult {
    _ = flags;
    const idx: usize = @intCast(id);
    const current = state[idx];
    if (current == 0) return trapReport(.unknown_register, item, function_text, is_ffi_wrapper, name, null, null, "register is not declared in the current scope", null);
    if ((current & maskOf(.consumed)) != 0) return trapReport(.use_after_move, item, function_text, is_ffi_wrapper, name, maskOf(.consumed), current, "moved value is no longer usable", null);
    if ((current & maskOf(.locked_mut)) != 0 and (current & maskOf(.borrow_view)) == 0) {
        return trapReport(.borrow_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), current, "borrow rules reject this access", null);
    }
    return null;
}

pub fn writeCheck(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
    origins: []?u32,
    locks: []u16,
) ?VerifyBodyResult {
    const idx: usize = @intCast(id);
    const current = state[idx];
    if (current == 0) return trapReport(.unknown_register, item, function_text, is_ffi_wrapper, name, null, null, "register is not declared in the current scope", null);
    if ((current & maskOf(.consumed)) != 0) return trapReport(.use_after_move, item, function_text, is_ffi_wrapper, name, maskOf(.consumed), current, "moved value is no longer usable", null);
    if (isImmutableConst(state, flags, id)) {
        // An exclusive borrow grants write access to an immutable binding
        // (the Rust `&mut` grant); const data never receives that grant.
        const exclusive_borrow = (current & maskOf(.locked_mut)) != 0;
        if (!exclusive_borrow or isConstData(flags, id)) {
            return constTrap(item, function_text, is_ffi_wrapper, name, current, "immutable registers cannot be written, moved, or exclusively borrowed");
        }
    }
    if ((current & maskOf(.borrow_view)) != 0) {
        const origin_id = origins[idx] orelse return trapReport(.borrow_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), current, "borrow rules reject this access", null);
        const origin_idx: usize = @intCast(origin_id);
        if (origin_idx >= locks.len) return trapReport(.unknown_register, item, function_text, is_ffi_wrapper, name, null, null, "register is not declared in the current scope", null);
        if (locks[origin_idx] > 1) {
            return trapReport(.read_write_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), current, "cannot write through a shared borrow", null);
        }
    } else if ((current & maskOf(.locked_read)) != 0) {
        return trapReport(.read_write_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), current, "cannot write through a shared borrow", null);
    }
    if ((current & maskOf(.locked_mut)) != 0 and (current & maskOf(.borrow_view)) == 0) {
        return trapReport(.borrow_conflict, item, function_text, is_ffi_wrapper, name, maskOf(.active), current, "borrow rules reject this access", null);
    }
    return null;
}

pub fn assignValueCtx(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
    mask: u16,
    interior: *InteriorContext,
) ?VerifyBodyResult {
    const idx: usize = @intCast(id);
    if (idx >= state.len) {
        return trapReport(.unknown_register, item, function_text, is_ffi_wrapper, name, null, null, "register is not declared in the current scope", null);
    }
    const current = state[idx];
    if (current != 0 and (current & maskOf(.consumed)) == 0 and (current & maskOf(.untracked)) == 0 and (flags[idx] & regFlagEphemeralScalar) == 0 and (flags[idx] & regFlagRawPointer) == 0) {
        return trapReport(.register_redefinition, item, function_text, is_ffi_wrapper, name, null, null, "register is already live", null);
    }
    if (hasInteriorPtr(current) or interior.interior_first_child[idx] != null) {
        consumeInteriorValue(interior.state, interior.interior_parent, interior.interior_first_child, interior.interior_next_sibling, id);
    } else {
        clearInteriorNode(interior.state, interior.interior_parent, interior.interior_first_child, interior.interior_next_sibling, id);
    }
    clearInteriorOffsetMeta(interior, id);
    clearAllocSizeMeta(interior, id);
    state[idx] = mask;
    flags[idx] &= ~(regFlagBranchCondition | regFlagEphemeralScalar | regFlagFrameAddress);
    return null;
}

pub fn assignValue(
    item: inst.Instruction,
    function_text: ?[]const u8,
    is_ffi_wrapper: bool,
    name: []const u8,
    id: u32,
    state: []u16,
    flags: []u8,
    mask: u16,
    interior: *InteriorContext,
) ?VerifyBodyResult {
    return assignValueCtx(item, function_text, is_ffi_wrapper, name, id, state, flags, mask, interior);
}

const SourceDisposition = enum { copy, end_view, borrowed_owner, consume };

/// All direct source uses and moved call arguments share the same
/// disposition. A shared lock permits reading a value, not retiring
/// its owner (R5). Consult only the live local slot, not a spelling or
/// a use of a different binding elsewhere in the function.
fn sourceDisposition(text_body: bool, state: u16, flags: u8, has_borrows: bool) SourceDisposition {
    if (flags & (regFlagRawPointer | regFlagEphemeralScalar) != 0 or state & maskOf(.untracked) != 0) return .copy;
    if (state & maskOf(.borrow_view) != 0) return .end_view;
    const live_owner = state & (maskOf(.active) | maskOf(.locked_read) | maskOf(.locked_mut)) != 0 and
        state & (maskOf(.interior_ptr) | maskOf(.ffi_borrow)) == 0;
    if (text_body and live_owner and has_borrows) return .borrowed_owner;
    return .consume;
}

/// Assignments already checked the read before binding the destination.
/// Keep diagnostic precedence for arguments (hard const before read)
/// and explicit move / transfer (read before hard const).
pub fn consumeSourceValue(
    vb: *VerifyBodyCtx,
    item: inst.Instruction,
    name: []const u8,
    id: u32,
    use: enum { assignment, explicit, argument },
) ?VerifyBodyResult {
    const state = vb.state;
    const flags = vb.flags;
    const text = vb.current_function_text;
    const wrapper = vb.current_is_ffi_wrapper;
    if (use == .explicit) {
        if (readCheck(item, text, wrapper, name, id, state, flags)) |tr| return tr;
    }
    if (use == .assignment and isImmutableConst(state, flags, id)) return null;
    if (isConstData(flags, id)) {
        return constTrap(item, text, wrapper, name, state[id], "immutable registers cannot be moved");
    }
    if (use == .argument) {
        if (readCheck(item, text, wrapper, name, id, state, flags)) |tr| return tr;
    }

    // Local assignments preserve derived provenance on their destination.
    const frame_bound = if (use == .assignment)
        isStackAllocated(flags, vb.origins, state, id)
    else
        isFrameBound(flags, vb.origins, state, id);
    // R10: a local copy of a view moves the view (armAssign re-borrows
    // its origin on the destination, which keeps the frame provenance),
    // so it does not move a stack allocation out of its function.
    const view_move = use == .assignment and
        state[id] & (maskOf(.borrow_view) | maskOf(.untracked)) == maskOf(.borrow_view) and
        flags[id] & (regFlagRawPointer | regFlagEphemeralScalar) == 0;
    if (frame_bound and !view_move) {
        const reason: []const u8 = if (use == .argument) "stack allocation cannot be passed by move" else "stack allocation cannot be moved out of its function";
        return trapReport(.stack_escape, item, text, wrapper, name, maskOf(.active), state[id], reason, null);
    }

    const action = sourceDisposition(vb.isOrdinaryTextBody(), state[id], flags[id], hasActiveBorrowRefs(vb.locks, id));
    return applySourceDisposition(vb, item, name, id, action);
}

// Keep the named operand's existing const check in every mode. In a
// normal text body, R5's explicit ownership return cannot move @const
// data either, regardless of when the flattener interned the operand.
// A non-writable local binding is NOT hard const data.
fn rejectsReturnConst(flags: []const u8, id: u32, named: bool, ordinary_text: bool, cap_prefix: ?inst.CapPrefix) bool {
    return isConstData(flags, id) and (named or (ordinary_text and cap_prefix == .move));
}

// A return ends the register's lifetime, unlike a local copy. Check
// outstanding locks even on scalars and raw pointers, as before.
fn returnDisposition(mask: u16, flags: u8, held: bool, tree: bool) SourceDisposition {
    const view = mask & maskOf(.borrow_view) != 0;
    if (!view and held) return .borrowed_owner;
    if (flags & regFlagRawPointer != 0) return .copy;
    if (view) return .end_view;
    if (!tree and mask & maskOf(.untracked) != 0) return .copy;
    return .consume;
}

pub fn consumeReturnValue(vb: *VerifyBodyCtx, item: inst.Instruction, name: []const u8, id: u32) ?VerifyBodyResult {
    const text = vb.current_function_text;
    const wrapper = vb.current_is_ffi_wrapper;
    const mask = vb.state[id];
    if (readCheck(item, text, wrapper, name, id, vb.state, vb.flags)) |tr| return tr;
    const return_cap = if (vb.current_sig) |*decl| decl.return_cap else null;
    if (rejectsReturnConst(vb.flags, id, item.operands[0] == .text, vb.isOrdinaryTextBody(), return_cap)) {
        return constTrap(item, text, wrapper, name, mask, "immutable registers cannot be returned by move");
    }
    if (mask & maskOf(.fallible) != 0) {
        if (vb.current_sig == null or !vb.current_sig.?.return_fallible) {
            return trapReport(.fallible_contract_mismatch, item, text, wrapper, name, maskOf(.fallible), mask, "fallible values must be propagated with ? or returned from a fallible function", null);
        }
        return applySourceDisposition(vb, item, name, id, .consume);
    }

    const action = returnDisposition(mask, vb.flags[id], hasActiveBorrowRefs(vb.locks, id), hasInteriorTree(vb.state, vb.interior_first_child, id));
    // Preserve the lock diagnostic ahead of the frame test. Neither
    // a raw result nor a returned borrow gets to skip the latter.
    if (action != .borrowed_owner and isFrameBound(vb.flags, vb.origins, vb.state, id)) {
        return trapReport(.stack_escape, item, text, wrapper, name, maskOf(.active), mask, "stack allocation cannot be returned", null);
    }
    return applySourceDisposition(vb, item, name, id, action);
}

const ReleaseRoute = enum { end_view, read_only, checked_raw, checked_value };

// R4: ending a view follows its origin, not the ownership rules of
// the value it points at. Test this first: FFI borrows share the raw
// flag. A plain non-owner stays live so loop joins see no new state.
fn releaseRoute(mask: u16, flags: u8) ReleaseRoute {
    if (mask & maskOf(.borrow_view) != 0) return .end_view;
    if (mask == maskOf(.active) and flags & (regFlagRawPointer | regFlagEphemeralScalar) != 0) return .read_only;
    if (flags & regFlagRawPointer != 0) return .checked_raw;
    return .checked_value;
}

/// Release has its own permission checks, not the move policy. Only
/// the final state transition is shared with move and return.
pub fn releaseSourceValue(vb: *VerifyBodyCtx, item: inst.Instruction, name: []const u8, id: u32) ?VerifyBodyResult {
    const text = vb.current_function_text;
    const wrapper = vb.current_is_ffi_wrapper;
    // R13: the owner of this pass-through view was released first; the
    // view is already dead (consumed), so its own release is a no-op.
    if (vb.state[id] == maskOf(.consumed) and vb.dead_views.remove(id)) return null;
    // R14: the block was already released through a call (a moved
    // laundered copy, or a callee that may release its plain argument).
    // The one `!x` that follows in the same block is a no-op: it records
    // no state change, so the backend's per-release evidence is false and
    // it emits no second `free` (`E/wip/r13/m2.sa`, the SLA drop idiom
    // `a = add h, 0; call @sa_mem_free(^a); !h`).
    if (vb.state[id] == maskOf(.consumed) and vb.released_roots.remove(id)) return null;
    const route = releaseRoute(vb.state[id], vb.flags[id]);
    switch (route) {
        .end_view => return applySourceDisposition(vb, item, name, id, .end_view),
        .read_only => return readCheck(item, text, wrapper, name, id, vb.state, vb.flags),
        .checked_raw, .checked_value => {},
    }
    if (isConstData(vb.flags, id)) {
        return constTrap(item, text, wrapper, name, vb.state[id], "immutable registers cannot be released");
    }
    if (hasActiveBorrowRefs(vb.locks, id) and !invalidatePassThroughViews(vb, id)) {
        return applySourceDisposition(vb, item, name, id, .borrowed_owner);
    }
    if (isStackAllocated(vb.flags, vb.origins, vb.state, id)) {
        return trapReport(.stack_escape, item, text, wrapper, name, maskOf(.active), vb.state[id], "stack allocation cannot be released explicitly", null);
    }
    if (readCheck(item, text, wrapper, name, id, vb.state, vb.flags)) |tr| return tr;
    if (route == .checked_raw and hasInteriorTree(vb.state, vb.interior_first_child, id)) {
        // DEF-D4b: a temporary raw address does not own its derived
        // pointers. Unlink the base and its children without retiring
        // those children; only the base changes state.
        detachInteriorChild(vb.state, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, id);
        clearInteriorNode(vb.state, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, id);
        vb.state[id] = maskOf(.consumed);
        return null;
    }
    return applySourceDisposition(vb, item, name, id, .consume);
}

fn launderSource(vb: *const VerifyBodyCtx, id: u32) bool {
    if (id >= vb.state.len) return false;
    const st = vb.state[id];
    if (st & maskOf(.active) == 0) return false;
    if (st & (maskOf(.untracked) | maskOf(.consumed)) != 0) return false;
    return vb.flags[id] & (regFlagRawPointer | regFlagEphemeralScalar) == 0;
}

/// R14: `dst` was just written from `srcs` (a copy, a cast or integer
/// arithmetic). When one source is a tracked pointer (or already holds
/// one's address) the untracked `dst` now holds that root's address.
pub fn noteLaundered(vb: *VerifyBodyCtx, dst: u32, srcs: []const ?u32, keeps_address: bool) !void {
    _ = vb.laundered.remove(dst);
    if (dst >= vb.state.len or vb.state[dst] & maskOf(.untracked) == 0) return;
    var found: ?@import("verify_body_ctx.zig").Laundered = null;
    var n: usize = 0;
    for (srcs) |maybe| {
        const src = maybe orelse continue;
        if (src == dst) continue;
        const l: ?@import("verify_body_ctx.zig").Laundered = if (vb.laundered.get(src)) |x|
            x
        else if (launderSource(vb, src))
            .{ .root = src, .zero = true }
        else
            null;
        if (l) |v| {
            found = v;
            n += 1;
        }
    }
    const f = found orelse return;
    if (f.root == dst) return;
    try vb.laundered.put(dst, .{ .root = f.root, .zero = f.zero and keeps_address and n == 1 });
}

/// R14: the block behind `root` is released by this call: through a
/// moved laundered copy of its address (`a = add p, 0; call @free(^a)`),
/// or by a callee that may release its plain argument. The root must be
/// a live heap owner of this function; it becomes consumed. One `!root`
/// or `^root` in the same block is then a no-op (no native free); a read
/// or any further release is rejected.
pub fn releaseThroughCall(vb: *VerifyBodyCtx, item: inst.Instruction, name: []const u8, l: @import("verify_body_ctx.zig").Laundered) ?VerifyBodyResult {
    const text = vb.current_function_text;
    const wrapper = vb.current_is_ffi_wrapper;
    const root = l.root;
    if (root >= vb.state.len) return null;
    if (!l.zero) {
        return trapReport(.interior_ptr_escape, item, text, wrapper, name, maskOf(.active), vb.state[root], "an address computed from an owner by arithmetic is not the start of its allocation and cannot be released", null);
    }
    if (vb.state[root] & maskOf(.consumed) != 0) {
        return trapReport(.use_after_move, item, text, wrapper, name, maskOf(.active), vb.state[root], "the allocation behind this address was already released or moved", null);
    }
    if (!launderSource(vb, root) or vb.state[root] & (maskOf(.borrow_view) | maskOf(.ffi_borrow) | maskOf(.interior_ptr)) != 0 or
        hasInteriorTree(vb.state, vb.interior_first_child, root))
    {
        return trapReport(.borrow_conflict, item, text, wrapper, name, maskOf(.active), vb.state[root], "this function does not own the allocation behind this address; it cannot be released here", null);
    }
    if (isStackAllocated(vb.flags, vb.origins, vb.state, root)) {
        return trapReport(.stack_escape, item, text, wrapper, name, maskOf(.active), vb.state[root], "stack allocation cannot be released", null);
    }
    if (hasActiveBorrowRefs(vb.locks, root)) {
        return applySourceDisposition(vb, item, name, root, .borrowed_owner);
    }
    if (applySourceDisposition(vb, item, name, root, .consume)) |tr| return tr;
    vb.released_roots.put(root, {}) catch {
        return trapReport(.arena_oom, item, text, wrapper, name, null, null, "unable to record a released owner", null);
    };
    return null;
}

/// R13: `r = call @f(x)` (f may return x) makes `r` a view that read-locks
/// `x`. Releasing `x` while every lock on it is such a pass-through view
/// ends those views instead of rejecting the release: each becomes
/// consumed, so any later read of it is a use after move (the dangling
/// read stays rejected), and its own `!r` is a no-op. Any other borrow
/// (an `&x`, a copied view, an FFI borrow) keeps the BorrowConflict.
fn invalidatePassThroughViews(vb: *VerifyBodyCtx, id: u32) bool {
    if (id >= vb.locks.len) return false;
    var buf: [16]u32 = undefined;
    var n: usize = 0;
    var it = vb.pass_views.iterator();
    while (it.next()) |e| {
        const v = e.key_ptr.*;
        if (e.value_ptr.* != id or v >= vb.state.len or vb.origins[v] != id) continue;
        const st = vb.state[v];
        if ((st & maskOf(.borrow_view)) == 0 or (st & maskOf(.active)) == 0) continue;
        if ((st & (maskOf(.consumed) | maskOf(.ffi_borrow) | maskOf(.interior_ptr))) != 0) continue;
        if (n == buf.len) return false;
        buf[n] = v;
        n += 1;
    }
    if (n == 0 or n != vb.locks[id]) return false;
    for (buf[0..n]) |v| {
        clearBorrowCtx(vb.state, vb.flags, vb.origins, vb.locks, v, &vb.interior);
        vb.state[v] = maskOf(.consumed);
        _ = vb.pass_views.remove(v);
        vb.dead_views.put(v, {}) catch return false;
    }
    return vb.locks[id] == 0;
}

fn applySourceDisposition(vb: *VerifyBodyCtx, item: inst.Instruction, name: []const u8, id: u32, action: SourceDisposition) ?VerifyBodyResult {
    const state = vb.state;
    const flags = vb.flags;
    const text = vb.current_function_text;
    const wrapper = vb.current_is_ffi_wrapper;
    switch (action) {
        .copy => return null,
        .end_view => clearBorrowCtx(state, flags, vb.origins, vb.locks, id, &vb.interior),
        .borrowed_owner => return trapReport(.borrow_conflict, item, text, wrapper, name, maskOf(.active), state[id], "borrow rules reject this access", null),
        .consume => {
            if (hasInteriorTree(state, vb.interior_first_child, id)) {
                consumeInteriorValue(state, vb.interior_parent, vb.interior_first_child, vb.interior_next_sibling, id);
            } else {
                state[id] = maskOf(.consumed);
            }
        },
    }
    return null;
}

test "text release: classify the view before flags and only skip plain non-owners" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    const view = active | maskOf(.borrow_view);
    try expect(releaseRoute(view, 0) == .end_view);
    try expect(releaseRoute(view | maskOf(.ffi_borrow), regFlagRawPointer) == .end_view);
    try expect(releaseRoute(active, regFlagRawPointer) == .read_only);
    try expect(releaseRoute(active, regFlagEphemeralScalar) == .read_only);
    try expect(releaseRoute(active | maskOf(.interior_ptr), regFlagRawPointer) == .checked_raw);
    try expect(releaseRoute(active | maskOf(.interior_ptr), 0) == .checked_value);
    try expect(releaseRoute(active | maskOf(.immutable), 0) == .checked_value);
    try expect(releaseRoute(maskOf(.locked_read), regFlagEphemeralScalar) == .checked_value);
    try expect(releaseRoute(active, 0) == .checked_value);
}

test "text return: explicit owned results check constant data in either encoding" {
    const expect = std.testing.expect;
    const flags = [_]u8{ @import("reg_state_change.zig").regFlagImmutable, 0 };
    inline for (.{ true, false }) |named| {
        try expect(rejectsReturnConst(&flags, 0, named, true, .move));
        try expect(!rejectsReturnConst(&flags, 1, named, true, .move));
        try expect(rejectsReturnConst(&flags, 0, named, false, .move) == named);
        try expect(rejectsReturnConst(&flags, 0, named, true, .borrow) == named);
        try expect(rejectsReturnConst(&flags, 0, named, true, null) == named);
    }
}

test "text return: final use is distinct from local copying" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    try expect(returnDisposition(active | maskOf(.immutable), 0, false, false) == .consume);
    try expect(returnDisposition(active, regFlagEphemeralScalar, false, false) == .consume);
    try expect(returnDisposition(maskOf(.locked_read), 0, true, false) == .borrowed_owner);
    try expect(returnDisposition(active, regFlagEphemeralScalar, true, false) == .borrowed_owner);
    try expect(returnDisposition(active | maskOf(.borrow_view), 0, false, false) == .end_view);
    try expect(returnDisposition(active, regFlagRawPointer, false, false) == .copy);
    try expect(returnDisposition(maskOf(.untracked), 0, false, false) == .copy);
    try expect(returnDisposition(maskOf(.untracked), 0, false, true) == .consume);
}

test "text ownership: a held owner cannot retire, a released owner can" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    const shared = maskOf(.locked_read);
    try expect(sourceDisposition(true, shared, 0, true) == .borrowed_owner);
    try expect(sourceDisposition(true, shared | maskOf(.immutable), 0, true) == .borrowed_owner);
    try expect(sourceDisposition(true, active | maskOf(.owns_children), 0, true) == .borrowed_owner);
    try expect(sourceDisposition(true, active, 0, false) == .consume);
    try expect(sourceDisposition(true, active | maskOf(.owns_children), 0, false) == .consume);
    try expect(sourceDisposition(false, shared, 0, true) == .consume);
}

test "text ownership: source copies and view cleanup stay distinct" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    for ([_]bool{ false, true }) |held| {
        try expect(sourceDisposition(true, active, regFlagEphemeralScalar, held) == .copy);
        try expect(sourceDisposition(true, active, regFlagRawPointer, held) == .copy);
        try expect(sourceDisposition(true, maskOf(.untracked), 0, held) == .copy);
        try expect(sourceDisposition(true, active | maskOf(.borrow_view), 0, held) == .end_view);
    }
}

pub fn setBorrowState(state: []u16, flags: []u8, origins: []?u32, locks: []u16, dst: u32, src: u32, is_mut: bool, is_ffi: bool) void {
    const dst_idx: usize = @intCast(dst);
    const src_idx: usize = @intCast(src);
    state[dst_idx] = maskOf(.active) | maskOf(.borrow_view) | (if (is_ffi) (if (is_mut) maskOf(.locked_mut) else maskOf(.locked_read)) | maskOf(.ffi_borrow) else 0);
    flags[dst_idx] = if (is_ffi) 0x01 else 0x00;
    origins[dst_idx] = src;
    locks[src_idx] += 1;
    // The immutable bit survives the borrow: an immutable binding stays
    // immutable after the exclusive borrow is released. Const data keeps its
    // historic behaviour and is never locked by a borrow.
    const src_immutable = if (isConstData(flags, src)) 0 else (state[src_idx] & maskOf(.immutable));
    if (src_immutable == 0 and state[src_idx] != maskOf(.active)) return;
    state[src_idx] = (if (is_mut) maskOf(.locked_mut) else maskOf(.locked_read)) | src_immutable;
}

pub fn mergeFrameAddresses(changes: []LabelStateChange, state: []const u16, flags: []const u8) void {
    const live = maskOf(.active) | maskOf(.locked_read) | maskOf(.locked_mut);
    for (changes) |*change| {
        if ((change.state orelse 0) & live == 0 or state[change.reg] & live == 0) continue;
        const address = derivedFrameFlag(flags[change.reg]);
        if (address != 0) change.flags = (change.flags orelse 0) | address;
    }
}

test "text frame: address provenance and local cleanup are independent" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    const view = active | maskOf(.borrow_view);
    const first = derivedFrameFlag(regFlagStackAlloc);
    const next = derivedFrameFlag(first | regFlagBranchCondition);
    try expect(first == regFlagFrameAddress and next == first);
    const flags = [_]u8{ regFlagStackAlloc, first, next, 0, 0, regFlagEphemeralScalar, regFlagRawPointer };
    const state = [_]u16{ maskOf(.locked_read), view, view, active, view | maskOf(.locked_read), active, active };
    const origins = [_]?u32{ null, 0, 1, null, 4, null, null };
    for (0..3) |i| try expect(isFrameBound(&flags, &origins, &state, @intCast(i)));
    // The nested view is frame-bound, but not a stack allocation.
    try expect(!isStackAllocated(&flags, &origins, &state, 2));
    // Heap owner, caller self-borrow, loaded scalar and independent pointer.
    for (3..flags.len) |i| {
        try expect(!isFrameBound(&flags, &origins, &state, @intCast(i)));
        try expect(derivedFrameFlag(flags[i]) == 0);
    }
}

test "text frame: a forward join carries lifetime but not allocation ownership" {
    const expect = std.testing.expect;
    const active = maskOf(.active);
    const consumed = maskOf(.consumed);
    var changes = [_]LabelStateChange{
        .{ .reg = 0, .state = active, .flags = regFlagBranchCondition },
        .{ .reg = 1, .state = active, .flags = regFlagFrameAddress },
        .{ .reg = 2, .state = consumed },
        .{ .reg = 3, .state = active },
    };
    const incoming = [_]u8{ regFlagStackAlloc, 0, regFlagFrameAddress, regFlagFrameAddress };
    mergeFrameAddresses(&changes, &.{ active, active, active, consumed }, &incoming);
    try expect(changes[0].flags == regFlagBranchCondition | regFlagFrameAddress);
    try expect(changes[1].flags == regFlagFrameAddress);
    try expect(changes[2].flags == null and changes[3].flags == null);
    try expect(changes[0].state == active and changes[0].origins == null and changes[0].locks == null);
}
