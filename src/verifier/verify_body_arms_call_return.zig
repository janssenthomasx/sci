const std = @import("std");
const inst = @import("../common/instruction.zig");
const sig = @import("../common/signature.zig");
const classifier = @import("../flattener/line_classifier.zig");
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const assignValue = @import("collect_metadata.zig").assignValue;
const builtinArgSpec = @import("sax_trap_report.zig").builtinArgSpec;
const builtinGrantRequirement = @import("sax_trap_report.zig").builtinGrantRequirement;
const builtinReturnCap = @import("sax_trap_report.zig").builtinReturnCap;
const callPrefixMatchesParam = @import("sax_trap_report.zig").callPrefixMatchesParam;
const exitRegisterSettled = @import("clear_borrow_ctx.zig").exitRegisterSettled;
const constTrap = @import("const_trap.zig").constTrap;
const consumeReturnValue = @import("collect_metadata.zig").consumeReturnValue;
const consumeSourceValue = @import("collect_metadata.zig").consumeSourceValue;
const hasInteriorTree = @import("const_trap.zig").hasInteriorTree;
const isIdentLike = @import("reg_state_change.zig").isIdentLike;
const isImmutableConst = @import("reg_state_change.zig").isImmutableConst;
const maskOf = @import("reg_state_change.zig").maskOf;
const packageGrantAllowsEntry = @import("sax_trap_report.zig").packageGrantAllowsEntry;
const packageGrantEntry = @import("sax_trap_report.zig").packageGrantEntry;
const panicMsgAllowsRawArg = @import("sax_trap_report.zig").panicMsgAllowsRawArg;
const parseInstructionCallForLocalizedVerifier = @import("sax_trap_report.zig").parseInstructionCallForLocalizedVerifier;
const readCheck = @import("collect_metadata.zig").readCheck;
const readCheckAllowRaw = @import("sax_trap_report.zig").readCheckAllowRaw;
const regFlagEphemeralScalar = @import("reg_state_change.zig").regFlagEphemeralScalar;
const regFlagRawPointer = @import("reg_state_change.zig").regFlagRawPointer;
const resolveScopedRegId = @import("sax_trap_report.zig").resolveScopedRegId;
const saxReport = @import("sax_trap_report.zig").saxReport;
const trapReport = @import("snapshot_merge_state_in_scope.zig").trapReport;
const VerifyBodyCtx = @import("verify_body_ctx.zig").VerifyBodyCtx;

const effects = @import("text_effects.zig");
const is_test = @import("builtin").is_test;
var counted_arguments: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};

/// Use the same resolved slots and checked prefix as the typed call. An
/// unresolved destination is not equivalent to having no destination.
fn ownedArgument(vb: *const VerifyBodyCtx, item: *const inst.Instruction, parsed: *const @import("../referee/call.zig").ParsedCall, resolved: ?*const sig.FunctionSig, argument: u32, destination: ?u32) ?effects.ArgumentSite {
    if (!vb.isOrdinaryTextBody() or item.kind != .call or !effects.ArgumentSite.direct(parsed)) return null;
    if (parsed.dest != null and destination == null) return null;
    const decl = resolved orelse return null;
    return effects.ArgumentSite.resolved(vb, @import("clear_borrow_ctx.zig").liveBinding(vb, argument), decl, destination);
}

/// Bound the exception to a normal direct call, the verified source
/// declaration and the *immediately following* unwrapping instruction.
fn scalarPair(vb: *const VerifyBodyCtx, item: *const inst.Instruction, parsed: *const @import("../referee/call.zig").ParsedCall, resolved: ?*const sig.FunctionSig, destination: ?u32, next: *const inst.Instruction) ?effects.ScalarPair {
    if (vb.local_owners.incomplete or !vb.isOrdinaryTextBody() or item.kind != .call or effects.rule(next.kind) != .success_or_early_exit) return null;
    if (!effects.ScalarPair.direct(parsed)) return null;
    const receivers = vb.metadata.checked_receivers orelse return null;
    const scope = if (vb.current_scope) |*s| s else return null;
    if (!isIdentLike(parsed.args[0].text)) return null;
    const input = resolveScopedRegId(scope, &vb.metadata.symbols, parsed.args[0].text) orelse return null;
    if (vb.state[input] != maskOf(.active) or vb.flags[input] != regFlagEphemeralScalar) return null;
    if (next.operands[1] != .reg or next.operands[0] != .reg) return null;
    const source = destination orelse return null;
    if (scope.slotOf(next.operands[1].reg) != source) return null;
    const payload = scope.slotOf(next.operands[0].reg) orelse return null;
    for ([_]u32{ input, source, payload }) |id| {
        if (vb.local_owners.current(id) != null or vb.origins[id] != null or vb.locks[id] != 0) return null;
        if (vb.interior_parent[id] != null or vb.interior_root[id] != null or vb.interior_first_child[id] != null) return null;
        if (id != input and (vb.state[id] != 0 or vb.flags[id] != 0)) return null;
    }
    return effects.ScalarPair.capture(&vb.current_sig.?, input, receivers, resolved orelse return null, source, payload);
}

pub fn armCall(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine, next: ?*const inst.Instruction, checked: *?effects.ScalarPair, returned: *?effects.ReturnedInput, visit: ?effects.ReadVisit, plain: ?*effects.PlainCall) !?VerifyBodyResult {
    return armCallWithReadArgument(vb, item, classified, next, checked, returned, visit, plain, null, null, null, null);
}

const schedule = @import("text_schedule.zig");
const ReadArgument = schedule.ReadTrail.Argument;
const RegStateChange = @import("reg_state_change.zig").RegStateChange;

// This temporary write set belongs to the call just checked by the worker.
// The existing dependency graph still has to resolve the recipient's body.
pub const DirectWriteSet = struct {
    source: u32,
    result: u32,

    pub fn require(self: DirectWriteSet, vb: *const VerifyBodyCtx, item: *const inst.Instruction, before: []const u16, edits: []const RegStateChange) !void {
        if (item.kind != .call or item.operands[0] != .reg or item.operands[0].reg != self.result or
            self.source == self.result or self.source >= before.len or self.result >= before.len or edits.len != 2 or
            !schedule.independentScalar(vb, self.result, .value)) return error.WrongTextSender;
        const prior = before[self.source];
        if ((prior & ~maskOf(.immutable)) != maskOf(.active) or before[self.result] != 0)
            return error.WrongTextSender;
        // diffState records the checked instruction in register order.
        const source_index: usize = if (self.source < self.result) 0 else 1;
        const source = edits[source_index];
        const result = edits[1 - source_index];
        if (source.reg != self.source or source.before != prior or source.after != maskOf(.consumed) or
            result.reg != self.result or result.before != 0 or result.after != maskOf(.active))
            return error.WrongTextSender;
    }
};

/// Bind the selected direct consuming edge while the typed argument and
/// the canonical callee signature are both live. This is a precondition
/// of the existing receipt, not a second authority or a proof of drop.
const DirectDelivery = struct {
    const ledger = @import("ownership_ledger.zig");
    place: u32,
    formal: ledger.Formal,
    origin: ledger.Origin = .heap,
    exact_writes: bool = false,

    fn releaseSink(vb: *const VerifyBodyCtx, formal: ledger.Formal) bool {
        const plans = vb.metadata.exit_plans;
        if (formal.declaration >= plans.len) return false;
        const sink = &plans[formal.declaration];
        const receiver = if (sink.receive) |*edge| edge else return false;
        const input = sink.scope.input;
        return sink.receivesParameter() and !sink.readOnly() and sink.send == null and receiver.relay == null and
            std.meta.eql(receiver.target, formal) and input.len == 3 and input[0].kind == .func_decl and
            input[1].kind == .release and input[1].operands[0] == .reg and input[1].operands[0].reg == formal.symbol and
            input[2].kind == .return_;
    }

    fn select(vb: *const VerifyBodyCtx, raw: ?*const inst.Instruction, resolved: ?*const sig.FunctionSig) !?DirectDelivery {
        const plans = vb.metadata.exit_plans;
        if (plans.len == 0) return null;
        const caller = if (vb.current_sig) |*s| s else return error.MissingTextSender;
        if (caller.id >= plans.len) return error.WrongTextSender;
        const plan = &plans[caller.id];
        if (plan.readOnly()) return null;
        const input = plan.scope.input;
        const forwarding = plan.receivesParameter();
        const direct = if (plan.send) |*edge| edge else null;
        if (forwarding) {
            // Check only the already selected transparent body. This is
            // not a new plan or evidence for the outer caller's heap.
            if (input.len != 3 or input[0].kind != .func_decl or input[1].kind != .call or input[2].kind != .return_ or
                caller.kind != .normal or caller.params.len != 1 or caller.param_ids.len != 1 or
                caller.params[0].cap != .move or caller.params[0].ty != .ptr or caller.params[0].nominal != null or
                caller.return_fallible or caller.return_nominal != null or
                (caller.return_cap orelse .by_value) != .by_value) return null;
        } else if (direct == null or direct.?.relay != null) return null;
        const target = resolved orelse {
            if (forwarding) return null;
            return error.MissingTextReceiver;
        };
        // Do not interpret result ownership, forwarding or a fallible call
        // as a by-value return from a direct receiving leaf.
        if (target.return_fallible or target.return_nominal != null or
            (target.return_cap orelse .by_value) != .by_value or !sig.isScalarPrimType(target.return_ty)) return null;
        if (target.id >= vb.metadata.sigs.items.len or &vb.metadata.sigs.items[target.id] != target or
            target.params.len != 1 or target.param_ids.len != 1 or
            target.params[0].cap != .move or target.params[0].ty != .ptr)
        {
            if (forwarding) return null;
            return error.WrongTextReceiver;
        }
        const site = raw orelse return error.MissingTextSender;
        if (site.kind != .call or input.len == 0 or &input[0] != &vb.instructions[vb.current_function_start])
            return error.WrongTextSender;

        if (forwarding) {
            // Select the additional check only for a positively identified
            // local hop. Otherwise the existing plan must still resolve;
            // nothing here certifies that edge. After selection a failure
            // of the typed handoff or write set cannot fall back.
            if (site != &input[1] or target.id == caller.id or target.id >= plans.len or
                target.kind != .normal or target.return_ty != caller.return_ty) return null;
            const formal = ledger.Formal{ .declaration = target.id, .symbol = target.param_ids[0] };
            if (!releaseSink(vb, formal)) return null;
            const scope = if (vb.current_scope) |*value| value else return error.MissingTextSender;
            const place = scope.slotOf(caller.param_ids[0]) orelse return error.MissingTextSender;
            return .{ .place = place, .formal = formal, .origin = .owned_parameter, .exact_writes = true };
        }

        const first = direct orelse return error.MissingTextSender;
        var selected: ?DirectDelivery = null;
        const second = if (plan.following) |*edge| edge else null;
        for ([2]?@TypeOf(first){ first, second }, 0..) |candidate, ordinal| {
            const edge = candidate orelse continue;
            const point = edge.point orelse return error.MissingTextSender;
            if (point.call >= input.len) return error.WrongTextSender;
            if (&input[point.call] != site) continue;
            if (selected != null or edge.caller != caller.id or edge.ordinal != ordinal or
                edge.relay != null or edge.target.declaration != target.id or
                edge.target.symbol != target.param_ids[0]) return error.WrongTextSender;
            // Keep the older handoff contract when this actual receiver
            // forwards. The exact-write guard needs a checked release leaf,
            // not the absence of a marker on the outgoing edge.
            selected = .{ .place = point.root, .formal = edge.target, .exact_writes = releaseSink(vb, edge.target) };
        }
        if (selected == null) return error.MissingTextSender;
        return selected;
    }

    fn takeSource(self: DirectDelivery, vb: *const VerifyBodyCtx, actual: u32) !ledger.Ledger.Single {
        const scope = if (vb.current_scope) |*s| s else return error.MissingTextSender;
        const decl = if (vb.current_sig) |*s| s else return error.MissingTextSender;
        if (actual != self.place or actual >= decl.reg_ids.len or scope.slotOf(decl.reg_ids[actual]) != actual)
            return error.WrongTextSender;
        return ledger.Ledger.Single.captureAt(&vb.local_owners, self.origin, actual) orelse return error.MissingTextSender;
    }
};

pub fn armCallWithReadArgument(
    vb: *VerifyBodyCtx,
    item: inst.Instruction,
    classified: classifier.ClassifiedLine,
    next: ?*const inst.Instruction,
    checked: *?effects.ScalarPair,
    returned: *?effects.ReturnedInput,
    visit: ?effects.ReadVisit,
    plain: ?*effects.PlainCall,
    argument_out: ?*?ReadArgument,
    pending_input: ?*schedule.PendingReadExits.Attempt,
    raw_site: ?*const inst.Instruction,
    write_set: ?*?DirectWriteSet,
) !?VerifyBodyResult {
    _ = classified;
    var parsed = parseInstructionCallForLocalizedVerifier(vb.allocator, &vb.metadata.symbols, if (vb.current_scope) |*scope| scope else null, item) catch {
        return trapReport(.forbidden_syntax, item, vb.current_function_text, vb.current_is_ffi_wrapper, null, null, null, "invalid call syntax", null);
    };
    defer parsed.deinit(vb.allocator);

    if (vb.sax_context) |ctx| {
        if (std.mem.eql(u8, parsed.callee, "render") and !vb.current_is_ffi_wrapper) {
            return saxReport(ctx, .sax_render_outside_handler, item, parsed.dest, null, null, "call @render() is only legal inside @handler", null);
        }
    }

    const sig_match: ?*const sig.FunctionSig = if (vb.metadata.sig_index_by_name.get(parsed.callee)) |sig_idx| &vb.metadata.sigs.items[sig_idx] else null;
    const builtin_spec = builtinArgSpec(parsed.callee);

    if (!parsed.is_indirect and sig_match == null and builtin_spec == null and !std.mem.startsWith(u8, parsed.callee, "sys_")) {
        return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "callee is not declared", null);
    }

    if (!parsed.is_indirect and builtin_spec == null and std.mem.startsWith(u8, parsed.callee, "sys_")) {
        return trapReport(.unsupported_sys_intrinsic, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "target runtime does not support this @sys_* intrinsic", null);
    }

    if (!parsed.is_indirect) {
        if (builtinGrantRequirement(parsed.callee)) |required_grant| {
            if (item.package_identity) |identity| {
                const grant_entry = packageGrantEntry(identity, vb.package_grants) orelse {
                    return trapReport(.unauthorized_primitive, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "package grants do not allow this @sys_* intrinsic", null);
                };
                if (!packageGrantAllowsEntry(grant_entry, required_grant)) {
                    return trapReport(.unauthorized_primitive, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "package grants do not allow this @sys_* intrinsic", null);
                }
                const package_hash = item.package_source_sha256 orelse {
                    return trapReport(.upstream_sha_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "package source hash does not match the granted requirement", null);
                };
                if (!std.mem.eql(u8, grant_entry.source_sha256[0..], package_hash[0..])) {
                    return trapReport(.upstream_sha_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "package source hash does not match the granted requirement", null);
                }
            }
        }
    }

    if (!parsed.is_indirect) {
        if (sig_match) |resolved| {
            // Extern variadic batch: a variadic callee takes
            // at least its fixed parameters; trailing
            // arguments carry no ParamSpec contract and are
            // not prefix-checked (their discipline is the
            // language checker's promotion rules).
            if (resolved.is_variadic) {
                if (parsed.args.len < resolved.params.len) {
                    return trapReport(.capability_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "call-site capability prefix does not match the callee contract", null);
                }
            } else if (resolved.params.len != parsed.args.len) {
                return trapReport(.capability_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "call-site capability prefix does not match the callee contract", null);
            }
            for (parsed.args[0..resolved.params.len], resolved.params) |arg, param| {
                if (!callPrefixMatchesParam(param, arg.prefix)) {
                    return trapReport(.capability_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "call-site capability prefix does not match the callee contract", null);
                }
            }
        } else if (builtin_spec) |spec| {
            if (spec.len != parsed.args.len) {
                return trapReport(.capability_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "call-site capability prefix does not match the callee contract", null);
            }
            for (parsed.args, spec) |arg, expected| {
                if (arg.prefix != expected) {
                    return trapReport(.capability_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, parsed.dest, null, null, "call-site capability prefix does not match the callee contract", null);
                }
            }
        }
    }

    const destination = if (parsed.dest) |name| slot: {
        if (!isIdentLike(name)) break :slot null;
        const scope = if (vb.current_scope) |*s| s else break :slot null;
        break :slot resolveScopedRegId(scope, &vb.metadata.symbols, name);
    } else null;

    if (plain) |site| {
        if (parsed.is_indirect or builtin_spec != null or site.target != sig_match or
            destination != site.result.at or parsed.args.len != site.target.params.len)
            return error.WrongTextSender;
    }
    const delivery = if (item.kind == .call) try DirectDelivery.select(vb, raw_site, sig_match) else null;
    if (delivery != null and (parsed.is_indirect or builtin_spec != null or parsed.args.len != 1 or
        parsed.args[0].prefix != .move)) return error.WrongTextSender;
    var delivered = false;
    var read_argument: ?u32 = null;
    for (parsed.args, 0..) |arg, arg_idx| {
        if (isIdentLike(arg.text)) {
            if (vb.current_scope) |scope| {
                if (resolveScopedRegId(&scope, &vb.metadata.symbols, arg.text)) |arg_id| {
                    const arg_reg_idx: usize = @intCast(arg_id);
                    if (vb.metadata.sig_index_by_name.contains(arg.text)) {
                        if (sig_match) |resolved| {
                            if (arg_idx < resolved.params.len and resolved.params[arg_idx].ty == .ptr) {
                                continue;
                            }
                        }
                    }
                    if (sig_match) |resolved| {
                        if (arg.prefix != .borrow and (resolved.kind == .external or resolved.kind == .ffi_wrapper) and hasInteriorTree(vb.state, vb.interior_first_child, arg_id)) {
                            return trapReport(.interior_ptr_escape, item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, maskOf(.interior_ptr), vb.state[arg_reg_idx], "interior pointers cannot cross FFI boundaries", null);
                        }
                    }
                    switch (arg.prefix) {
                        .borrow => {
                            if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, arg_id, vb.state, vb.flags)) |tr| return tr;
                            read_argument = arg_id;
                        },
                        .by_value => {
                            if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, arg_id, vb.state, vb.flags)) |tr| return tr;
                            if (plain) |site| try site.argument(vb, arg_idx, arg_id);
                            if (vb.metadata.check_read_bodies.len != 0 and item.kind == .call and
                                !parsed.is_indirect and builtin_spec == null and parsed.args.len == 1)
                                @import("text_schedule.zig").CheckReadBody.scalarArgument(vb, raw_site, sig_match, arg_id, destination);
                            if (is_test) if (vb.observed_frame) |*frame| {
                                if (item.kind == .call and !parsed.is_indirect and builtin_spec == null and parsed.args.len == 2)
                                    frame.argument(vb, sig_match, arg_idx, arg_id, destination);
                            };
                            // R14: the callee may release this by-value
                            // pointer parameter, so the plain argument is
                            // moved into the call (param_release.zig).
                            if (calleeReleasesParam(vb, &parsed, sig_match, arg_idx)) {
                                const md = @import("collect_metadata.zig");
                                const l: ?@import("verify_body_ctx.zig").Laundered = if (vb.laundered.get(arg_id)) |x|
                                    x
                                else if (vb.state[arg_reg_idx] & maskOf(.untracked) == 0 and
                                    vb.flags[arg_reg_idx] & (regFlagRawPointer | regFlagEphemeralScalar) == 0)
                                    .{ .root = arg_id, .zero = true }
                                else
                                    null;
                                if (l) |root| if (md.releaseThroughCall(vb, item, arg.text, root)) |tr| return tr;
                            }
                        },
                        .raw => if (panicMsgAllowsRawArg(parsed.callee, parsed.args.len, arg_idx)) {
                            if (readCheckAllowRaw(item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, arg_id, vb.state, vb.flags)) |tr| return tr;
                        } else {
                            if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, arg_id, vb.state, vb.flags)) |tr| return tr;
                        },
                        .move => {
                            // R14: `^a` where `a` holds a laundered copy of a
                            // tracked pointer releases that pointer's block.
                            if (vb.laundered.get(arg_id)) |root| {
                                if (@import("collect_metadata.zig").releaseThroughCall(vb, item, arg.text, root)) |tr| return tr;
                            }
                            const argument = ownedArgument(vb, &item, &parsed, sig_match, arg_id, destination);
                            const evidence = effects.LocalEvidence{
                                .argument = argument,
                                .scope = if (vb.current_sig) |*decl| decl.id else null,
                            };
                            const plan = if (argument != null)
                                effects.planLocal(&vb.local_owners, &item, vb.state, vb.flags, evidence) catch
                                    return trapReport(.forbidden_syntax, item, vb.current_function_text, false, arg.text, null, null, "cannot prove the call receiver", null)
                            else
                                null;
                            const opening = if (delivery) |edge| try edge.takeSource(vb, arg_id) else null;
                            if (consumeSourceValue(vb, item, arg.text, arg_id, .argument)) |tr| return tr;
                            // A proved direct return waits for its destination
                            // check; otherwise confirm only the argument here.
                            if (plan) |step| {
                                const fresh = if (destination) |id|
                                    if (id >= vb.current_sig.?.params.len and id < vb.current_sig.?.reg_ids.len)
                                        @import("clear_borrow_ctx.zig").liveBinding(vb, id)
                                    else
                                        null
                                else
                                    null;
                                returned.* = step.commitArgument(evidence, &vb.local_owners, vb.state, fresh) catch |err| {
                                    if (err == error.OutOfMemory) return err;
                                    return trapReport(.forbidden_syntax, item, vb.current_function_text, false, arg.text, null, null, "call ownership transfer lacks matching evidence", null);
                                };
                                if (delivery) |edge| {
                                    const owner = opening orelse return error.MissingTextSender;
                                    if (delivered or returned.* != null or !owner.handedTo(&vb.local_owners, edge.formal) or
                                        (edge.exact_writes and vb.state[arg_reg_idx] != maskOf(.consumed)))
                                        return error.WrongTextSender;
                                    delivered = true;
                                }
                                if (is_test) _ = counted_arguments.fetchAdd(1, .monotonic);
                            }
                        },
                    }
                } else if (sig_match) |resolved| {
                    if (arg_idx < resolved.params.len and resolved.params[arg_idx].ty == .ptr) {
                        continue;
                    }
                    return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, null, null, "register is not declared in the current scope", null);
                } else {
                    return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, null, null, "register is not declared in the current scope", null);
                }
            } else if (sig_match) |resolved| {
                if (arg_idx < resolved.params.len and resolved.params[arg_idx].ty == .ptr) {
                    continue;
                }
                return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, arg.text, null, null, "register is not declared in the current scope", null);
            }
        }
    }

    // The destination has not yet been written. A result or a later
    // terminal state cannot substitute for consumption at this site.
    if (delivery != null and !delivered) return error.MissingTextSender;
    if (visit) |read| {
        if (!read.matchesCall(&parsed, sig_match, read_argument, destination)) return error.WrongTextReceiver;
        // Capture the actual typed slot only after both the argument read
        // and the selected receiver contract have succeeded.
        if (argument_out) |out| out.* = try ReadArgument.resolved(vb, sig_match, read_argument, destination);
    }

    // Available only to a pending local observation. Never set checked,
    // returned, visit or a receiver's signed effect from this candidate.
    if (pending_input) |out| {
        if (item.kind == .call and !parsed.is_indirect and builtin_spec == null and
            parsed.args.len == 1 and parsed.args[0].prefix == .borrow)
        {
            const candidate = @import("text_schedule.zig").PendingReadExits.Input.capture(vb, sig_match, read_argument, destination, parsed.args[0].prefix);
            out.* = if (candidate) |input| .{ .bound = input } else .{ .unbound = read_argument };
        }
    }

    // A pair can refine a call boundary only after its actual argument
    // passed the typed checks, and only for two proved fresh destinations.
    if (next) |following| checked.* = scalarPair(vb, &item, &parsed, sig_match, destination, following);
    if (parsed.dest) |dest| {
        if (isIdentLike(dest)) {
            if (vb.current_scope) |scope| {
                if (destination) |dest_id| {
                    const idx: usize = @intCast(dest_id);
                    // The stdlib VEC_PUSH macro expands to:
                    //   %vec_reg = call @sa_vec_push(^%vec_reg, %value, %elem_size)
                    // In SA IR, `^` is the .move prefix (not .borrow; `&` is .borrow).
                    // This "update via move" pattern is legal SA: the dest is moved
                    // into the call via ^, then reassigned with the (mutated) result.
                    // SA-text verifies the EXPAND directive and never sees the expanded
                    // form; SAB contains the expanded instructions, so the SAB verifier
                    // must allow the pattern here to maintain SAB/SA-text parity.
                    // Note: if the moved arg has regFlagRawPointer, the shared move gate
                    // copies it without marking it consumed, so the dest
                    // check below would falsely report redefinition without this allowance.
                    var dest_is_moved_arg = false;
                    for (parsed.args) |arg| {
                        if (arg.prefix != .move) continue;
                        if (!isIdentLike(arg.text)) continue;
                        if (resolveScopedRegId(&scope, &vb.metadata.symbols, arg.text)) |arg_id| {
                            if (arg_id == dest_id) {
                                dest_is_moved_arg = true;
                                break;
                            }
                        }
                    }
                    if (!dest_is_moved_arg and vb.state[idx] != 0 and (vb.state[idx] & maskOf(.consumed)) == 0 and (vb.state[idx] & maskOf(.untracked)) == 0 and (vb.flags[idx] & regFlagEphemeralScalar) == 0) {
                        return trapReport(.register_redefinition, item, vb.current_function_text, vb.current_is_ffi_wrapper, dest, null, null, "register is already live", null);
                    }
                    if (isImmutableConst(vb.state, vb.flags, dest_id)) {
                        return constTrap(item, vb.current_function_text, vb.current_is_ffi_wrapper, dest, vb.state[idx], "immutable registers cannot be overwritten");
                    }
                    const ret_cap = if (parsed.is_indirect) null else if (sig_match) |resolved| resolved.return_cap else builtinReturnCap(parsed.callee);
                    const ret_state = if (!parsed.is_indirect) blk: {
                        if (sig_match) |resolved| {
                            if (resolved.return_fallible) break :blk maskOf(.fallible);
                        }
                        break :blk switch (ret_cap orelse .move) {
                            .raw => maskOf(.untracked),
                            .borrow => maskOf(.active) | maskOf(.borrow_view),
                            .move, .by_value => maskOf(.active),
                        };
                    } else blk: {
                        break :blk switch (ret_cap orelse .move) {
                            .raw => maskOf(.untracked),
                            .borrow => maskOf(.active) | maskOf(.borrow_view),
                            .move, .by_value => maskOf(.active),
                        };
                    };
                    // R9: a callee that may hand back one of its own
                    // non-owning pointer parameters does not produce a
                    // fresh owner. The result is a view of that argument:
                    // releasing it ends the view (no native free), it
                    // cannot join an owner on another path, and a view of
                    // a frame address keeps the frame flag (no return).
                    // R10: a fallible callee may hand back an argument too;
                    // remember it on the fallible register so `? r` yields
                    // the view (armTry), not a fresh owner.
                    _ = vb.fallible_alias.remove(dest_id);
                    _ = vb.pass_views.remove(dest_id);
                    _ = vb.dead_views.remove(dest_id);
                    _ = vb.laundered.remove(dest_id);
                    _ = vb.released_roots.remove(dest_id);
                    if (!parsed.is_indirect and (ret_state & maskOf(.fallible)) != 0) fa: {
                        const si = vb.metadata.sig_index_by_name.get(parsed.callee) orelse break :fa;
                        if (si >= vb.metadata.param_alias_returns.len) break :fa;
                        const bits = vb.metadata.param_alias_returns[si];
                        if (bits == 0) break :fa;
                        var fa_origin: ?u32 = null;
                        var fa_count: usize = 0;
                        var fa_frame = false;
                        var fa_locks = AliasLocks{};
                        for (parsed.args, 0..) |arg, ai| {
                            if (ai >= 64 or (bits >> @intCast(ai)) & 1 == 0) continue;
                            fa_count += 1;
                            if (!isIdentLike(arg.text)) continue;
                            const aid = resolveScopedRegId(&scope, &vb.metadata.symbols, arg.text) orelse continue;
                            fa_origin = aid;
                            fa_locks.add(passThroughOrigin(vb, aid, dest_id));
                            if (@import("collect_metadata.zig").isFrameBound(vb.flags, vb.origins, vb.state, aid)) fa_frame = true;
                        }
                        if (fa_count == 1 and fa_origin != null and handsOffArgument(vb, &scope, next, fa_origin.?)) break :fa;
                        if (fa_locks.ambiguous) return ambiguousAliasTrap(vb, item, dest);
                        try vb.fallible_alias.put(dest_id, .{ .origin = fa_locks.lock, .frame = fa_frame });
                    }
                    const alias_bits: u64 = if (!parsed.is_indirect and (ret_state & maskOf(.fallible)) == 0) blk: {
                        const si = vb.metadata.sig_index_by_name.get(parsed.callee) orelse break :blk 0;
                        if (si >= vb.metadata.param_alias_returns.len) break :blk 0;
                        break :blk vb.metadata.param_alias_returns[si];
                    } else 0;
                    var alias_frame = false;
                    var alias_origin: ?u32 = null;
                    var alias_count: usize = 0;
                    var alias_locks = AliasLocks{};
                    const final_state = if (alias_bits != 0 and (ret_state & maskOf(.borrow_view)) == 0) blk: {
                        for (parsed.args, 0..) |arg, ai| {
                            if (ai >= 64 or (alias_bits >> @intCast(ai)) & 1 == 0) continue;
                            alias_count += 1;
                            if (!isIdentLike(arg.text)) continue;
                            const aid = resolveScopedRegId(&scope, &vb.metadata.symbols, arg.text) orelse continue;
                            alias_origin = aid;
                            alias_locks.add(passThroughOrigin(vb, aid, dest_id));
                            if (@import("collect_metadata.zig").isFrameBound(vb.flags, vb.origins, vb.state, aid)) alias_frame = true;
                        }
                        break :blk maskOf(.active) | maskOf(.borrow_view);
                    } else ret_state;
                    // R10: `r = call @f(x); ^x` hands the plain owner `x` to
                    // the call (the SLA by-value idiom: the callee returns
                    // the buffer it was given). The result is then the one
                    // owner, as before R9, and `x` is consumed next; making
                    // it a view that borrows `x` rejected the hand-off and
                    // leaked natively (neither register freed).
                    const handoff = alias_count == 1 and alias_origin != null and
                        handsOffArgument(vb, &scope, next, alias_origin.?);
                    // R12: a view that may alias two or more distinct
                    // lockable owners cannot borrow all of them (one origin
                    // per view); left unlocked, releasing either owner while
                    // the view lives was a read after free. Reject it.
                    if (!handoff and alias_locks.ambiguous) return ambiguousAliasTrap(vb, item, dest);
                    vb.state[idx] = if (handoff) ret_state else final_state;
                    if (handoff) alias_frame = false;
                    // R10: the view borrows the one argument it may alias,
                    // so that argument cannot be released while the view
                    // lives (`h = alloc; a = call @mk(h); !h; load a` was a
                    // read after free). A view argument lends its own root.
                    // R12: also when several arguments may be aliased but
                    // only one of them (or one root) has a lifetime to lock.
                    if (!handoff) if (alias_locks.lock) |o| {
                        @import("collect_metadata.zig").setBorrowState(vb.state, vb.flags, vb.origins, vb.locks, dest_id, o, false, false);
                        try vb.pass_views.put(dest_id, o);
                    };
                    // VERIFIER-BFULL (G2): a call returning a scalar
                    // type (per the callee's SA signature, no nominal
                    // wrapper) yields a freely droppable value. Borrow
                    // returns stay borrow-tracked; indirect calls and
                    // builtins have no known return type, so their
                    // results stay owning (rule 3: unknown => owning).
                    vb.flags[idx] = 0;
                    if (!parsed.is_indirect) {
                        if (sig_match) |resolved| {
                            if (resolved.return_nominal == null and
                                (final_state & maskOf(.borrow_view)) == 0 and
                                (ret_state & (maskOf(.active) | maskOf(.fallible))) != 0 and
                                sig.isScalarPrimType(resolved.return_ty))
                            {
                                vb.flags[idx] = regFlagEphemeralScalar;
                            }
                        }
                    }
                    if (alias_frame) vb.flags[idx] |= @import("reg_state_change.zig").regFlagFrameAddress;
                }
            }
        }
    }

    if (delivery) |edge| {
        if (edge.exact_writes) {
            const result = destination orelse return error.MissingTextSender;
            const out = write_set orelse return error.MissingTextSender;
            out.* = .{ .source = edge.place, .result = result };
        }
    }

    if (item.kind == .panic or item.kind == .panic_msg) {
        vb.terminated = true;
        vb.fatal_terminated = true;
    }
    return null;
}

/// R10: `next` is `^arg` and `arg` is a plain heap owner: the call
/// consumes it and its result is the one owner.
fn handsOffArgument(vb: *const VerifyBodyCtx, scope: anytype, next: ?*const inst.Instruction, arg: u32) bool {
    const n = next orelse return false;
    if (n.kind != .move_ or n.operands[0] != .reg) return false;
    const nid = scope.slotOf(n.operands[0].reg) orelse return false;
    if (nid != arg or arg >= vb.state.len) return false;
    const st = vb.state[arg];
    if ((st & maskOf(.active)) == 0) return false;
    if ((st & (maskOf(.borrow_view) | maskOf(.ffi_borrow) | maskOf(.untracked) | maskOf(.interior_ptr) | maskOf(.consumed) | maskOf(.locked_read) | maskOf(.locked_mut))) != 0) return false;
    const rs = @import("reg_state_change.zig");
    if ((vb.flags[arg] & (rs.regFlagStackAlloc | rs.regFlagFrameAddress | regFlagRawPointer | regFlagEphemeralScalar)) != 0) return false;
    return true;
}

/// R12: the distinct lockable origins of the arguments a call result may
/// alias. One origin per view: two different ones are ambiguous.
const AliasLocks = struct {
    lock: ?u32 = null,
    ambiguous: bool = false,

    fn add(self: *AliasLocks, o: ?u32) void {
        const origin = o orelse return;
        if (self.lock) |have| {
            if (have != origin) self.ambiguous = true;
        } else self.lock = origin;
    }
};

fn ambiguousAliasTrap(vb: *VerifyBodyCtx, item: inst.Instruction, dest: []const u8) ?VerifyBodyResult {
    return trapReport(.borrow_conflict, item, vb.current_function_text, vb.current_is_ffi_wrapper, dest, null, null, "call result may alias more than one owned argument; a view can borrow only one owner (hand one off or copy)", null);
}

/// R10: the register a pass-through view borrows: the aliased argument,
/// or the root a view argument already borrows. Scalars, raw pointers
/// and untracked values carry no lifetime to lock.
fn passThroughOrigin(vb: *VerifyBodyCtx, start: ?u32, dest_id: u32) ?u32 {
    var o = start orelse return null;
    var hops: usize = 0;
    while (hops < 64) : (hops += 1) {
        if (o >= vb.state.len) return null;
        if ((vb.state[o] & maskOf(.borrow_view)) == 0) break;
        o = vb.origins[o] orelse return null;
    }
    if (o == dest_id or o >= vb.locks.len) return null;
    const st = vb.state[o];
    if ((st & (maskOf(.untracked) | maskOf(.consumed) | maskOf(.borrow_view))) != 0) return null;
    if ((st & (maskOf(.active) | maskOf(.locked_read) | maskOf(.locked_mut))) == 0) return null;
    if ((vb.flags[o] & (regFlagRawPointer | regFlagEphemeralScalar)) != 0) return null;
    return o;
}

var counted_early: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};

pub fn armTry(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine, pair: ?effects.ScalarPair, exits: ?*effects.ExitCoverage, raw: *const inst.Instruction) !?VerifyBodyResult {
    return armTryWithReadExits(vb, item, classified, pair, exits, raw, null);
}

pub fn armTryWithReadExits(
    vb: *VerifyBodyCtx,
    item: inst.Instruction,
    classified: classifier.ClassifiedLine,
    pair: ?effects.ScalarPair,
    exits: ?*effects.ExitCoverage,
    raw: *const inst.Instruction,
    read_exits: ?*@import("text_schedule.zig").PendingReadExits,
) !?VerifyBodyResult {
    const src_id = item.operands[1].reg;
    const dst_id = item.operands[0].reg;
    const src_idx: usize = @intCast(src_id);
    const src_mask = vb.state[src_idx];
    if ((src_mask & maskOf(.fallible)) == 0) {
        const src_name = vb.current_scope.?.nameOf(&vb.metadata.symbols, src_id) orelse vb.metadata.symbols.lookupName(vb.current_scope.?.globalId(src_id)) orelse "";
        return trapReport(.fallible_contract_mismatch, item, vb.current_function_text, vb.current_is_ffi_wrapper, src_name, maskOf(.fallible), src_mask, "? can only be applied to fallible return values", null);
    }

    if (pair) |checked| {
        if (effects.rule(item.kind) != .success_or_early_exit or checked.source != src_id or checked.payload != dst_id or checked.scope != vb.current_sig.?.id)
            return trapReport(.forbidden_syntax, item, vb.current_function_text, false, null, null, null, "scalar question differs from the checked call", null);
        // Observe the failure successor now, before assigning the payload.
        // The success successor retains the ledger, not a settled copy.
        switch (localValueExit(vb, src_id, .early)) {
            .owed => |ref| {
                const name = vb.current_scope.?.nameOf(&vb.metadata.symbols, ref.place);
                return trapReport(.early_return_leak, item, vb.current_function_text, false, name, null, vb.state[ref.place], "local ownership remains at a scalar early return", null);
            },
            .unverified => return trapReport(.forbidden_syntax, item, vb.current_function_text, false, null, null, null, "missing checked scalar exit evidence", null),
            .settled => if (is_test) {
                _ = counted_early.fetchAdd(1, .monotonic);
            },
        }
    }

    for (0..vb.state.len) |idx| {
        if (idx == src_idx or exitRegisterSettled(vb, idx, .early)) continue;
        const src_name = vb.current_scope.?.nameOf(&vb.metadata.symbols, src_id) orelse vb.metadata.symbols.lookupName(vb.current_scope.?.globalId(src_id)) orelse "";
        return trapReport(.early_return_leak, item, vb.current_function_text, vb.current_is_ffi_wrapper, src_name, maskOf(.fallible), src_mask, "early return would leak live registers", null);
    }

    // Both the early ledger and the full register scan succeeded. Seal
    // this successor before assignment can clear destination metadata.
    if (exits) |gate| {
        const checked = pair orelse return error.MissingTextQuestion;
        if (!schedule.independentScalar(vb, src_id, .fallible) or
            !schedule.independentScalar(vb, dst_id, .vacant)) return error.WrongTextQuestionScalar;
        try gate.question(vb, raw, checked, .early);
    }
    // The existing early-exit register scan already succeeded. Capture
    // only what was observed here, before assignValue creates the payload.
    if (read_exits) |record| record.beforePayload(vb, raw, src_id, dst_id);
    const src_is_scalar = (vb.flags[src_idx] & regFlagEphemeralScalar) != 0;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], dst_id, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    // VERIFIER-BFULL (G3): unwrapping a fallible scalar yields a scalar.
    vb.flags[@intCast(dst_id)] = if (src_is_scalar) regFlagEphemeralScalar else 0;
    // R10: the payload of a pass-through fallible call is a view of the
    // argument it may alias, exactly like the infallible call result.
    if (vb.fallible_alias.fetchRemove(src_id)) |kv| if (!src_is_scalar) {
        vb.state[@intCast(dst_id)] = maskOf(.active) | maskOf(.borrow_view);
        if (kv.value.origin) |o| if (o != dst_id and o < vb.state.len and (vb.state[o] & (maskOf(.consumed) | maskOf(.untracked))) == 0) {
            @import("collect_metadata.zig").setBorrowState(vb.state, vb.flags, vb.origins, vb.locks, dst_id, o, false, false);
            vb.pass_views.put(dst_id, o) catch {};
        };
        if (kv.value.frame) vb.flags[@intCast(dst_id)] |= @import("reg_state_change.zig").regFlagFrameAddress;
    };
    return null;
}

/// One resolution for the typed return and the local ownership plan.
/// Preserve the original operand encoding (including the const policy).
pub const ReturnOperand = union(enum) {
    literal,
    unknown: []const u8,
    binding: struct { id: u32, name: []const u8 },
};

pub fn resolveReturn(vb: *const VerifyBodyCtx, item: *const inst.Instruction) ReturnOperand {
    const operand = item.operands[0];
    if (operand != .reg and !(operand == .text and isIdentLike(operand.text))) return .literal;
    const supplied = if (operand == .text) operand.text else "";
    const scope = if (vb.current_scope) |*s| s else return .{ .unknown = supplied };
    const symbols = &vb.metadata.symbols;
    const id = if (operand == .reg) operand.reg else resolveScopedRegId(scope, symbols, supplied) orelse return .{ .unknown = supplied };
    return .{ .binding = .{ .id = id, .name = scope.nameOf(symbols, id) orelse supplied } };
}

const localValueExit = @import("clear_borrow_ctx.zig").localValueExit;
var counted_values: if (is_test) std.atomic.Value(usize) else void = if (is_test) .init(0) else {};

pub fn armReturn(vb: *VerifyBodyCtx, item: inst.Instruction, operand: ReturnOperand, account: effects.ScalarResult.Observation) ?VerifyBodyResult {
    switch (operand) {
        .unknown => |name| return unknownReturn(vb, item, name),
        .binding => |value| if (consumeReturnValue(vb, item, value.name, value.id)) |tr| return tr,
        .literal => {},
    }
    switch (account) {
        .unverified => {},
        .settled => |result| if (is_test and result.source == .binding) {
            _ = counted_values.fetchAdd(1, .monotonic);
        },
        .owed => |ref| {
            // Neither a binding nor an immediate can carry another duty.
            // Preserve the existing exit diagnostic ordering.
            if (vb.deferred_exit_leak == null) {
                const name = vb.current_scope.?.nameOf(&vb.metadata.symbols, ref.place);
                vb.deferred_exit_leak = trapReport(.memory_leak, item, vb.current_function_text, false, name, null, vb.state[ref.place], "local ownership remains at a scalar return", null).trap;
            }
        },
    }
    vb.terminated = true;
    return null;
}

fn unknownReturn(vb: *const VerifyBodyCtx, item: inst.Instruction, name: []const u8) VerifyBodyResult {
    return trapReport(.unknown_register, item, vb.current_function_text, vb.current_is_ffi_wrapper, name, null, null, "register is not declared in the current scope", null);
}

pub fn armVaStart(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    // Extern variadic batch: the destination receives a
    // fresh raw pointer to this function's va_list object
    // (host-managed storage, no ownership payload), mirroring
    // the load-of-pointer state shape.
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    vb.flags[@intCast(item.operands[0].reg)] = regFlagRawPointer;
    return null;
}

pub fn armVaArg(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[1], item.operands[1].reg, vb.state, vb.flags)) |tr| return tr;
    if (assignValue(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags, maskOf(.active), &vb.interior)) |tr| return tr;
    const read_ty: sig.PrimType = if (item.operands[2] == .ty) (sig.primTypeFromTag(item.operands[2].ty) orelse .i64) else .i64;
    // VERIFIER-BFULL (suggestion 3): like armLoad - a va_arg of a
    // non-scalar type (e.g. blob_handle) is owning, not ephemeral.
    vb.flags[@intCast(item.operands[0].reg)] = if (read_ty == .ptr)
        regFlagRawPointer
    else if (sig.isScalarPrimType(read_ty))
        regFlagEphemeralScalar
    else
        0;
    return null;
}

pub fn armVaEnd(vb: *VerifyBodyCtx, item: inst.Instruction, classified: classifier.ClassifiedLine) !?VerifyBodyResult {
    if (readCheck(item, vb.current_function_text, vb.current_is_ffi_wrapper, classified.parts[0], item.operands[0].reg, vb.state, vb.flags)) |tr| return tr;
    return null;
}

test "text dispatch: an independently checked receiver gets exactly one local argument before the result" {
    const a = std.testing.allocator;
    const keep =
        \\@keep(^book: ptr) -> ^ptr:
        \\    return book
    ;
    const route =
        \\@export route_by_call(weight: u64) -> ^ptr:
        \\    book = alloc 8
        \\    store book+0, weight as u64
        \\    label = &book
        \\    measured = load label+0 as u64
        \\    !label
        \\    !measured
        \\    result = call @keep(^book)
        \\    return result
    ;
    const check = @import("free_annotated_slice.zig");
    for ([_][]const u8{ keep ++ "\n\n" ++ route, route ++ "\n\n" ++ keep }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            counted_arguments.store(0, .monotonic);
            const result = try check.verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            switch (result) {
                .ok => |ok| {
                    var owned = ok;
                    defer owned.deinit(a);
                    try std.testing.expectEqual(1, counted_arguments.load(.monotonic));
                    var calls: usize = 0;
                    for (owned.annotated) |step| {
                        if (step.base.kind != .call) continue;
                        calls += 1;
                        try std.testing.expectEqual(2, step.delta.changes.len);
                        try std.testing.expectEqual(maskOf(.consumed), step.delta.changes[0].after);
                        try std.testing.expectEqual(maskOf(.active), step.delta.changes[1].after);
                    }
                    try std.testing.expectEqual(1, calls);
                },
                .trap => return error.TestUnexpectedResult,
            }
        }
    }
}

test "text dispatch: a checked direct return preserves the actual and another independent duty" {
    const a = std.testing.allocator;
    const keep =
        \\@keep(^book: ptr) -> ^ptr:
        \\    return book
    ;
    const quote =
        \\@export route_by_receipt(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    book = alloc 8
        \\    ticket = call @keep(^book)
        \\    !ticket
        \\    !parcel
        \\    return weight
    ;
    for ([_][]const u8{ keep ++ "\n\n" ++ quote, quote ++ "\n\n" ++ keep }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            counted_arguments.store(0, .monotonic);
            counted_values.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            try std.testing.expectEqual(1, counted_arguments.load(.monotonic));
            // A normal opaque call would invalidate this exit proof.
            try std.testing.expectEqual(1, counted_values.load(.monotonic));
        }
    }
}

test "text dispatch: typed integer copies and local store sources keep an independent duty" {
    const a = std.testing.allocator;
    const source =
        \\@export route_by_copy(weight: u64) -> u64:
        \\    copy = weight
        \\    parcel = alloc 8
        \\    store parcel+0, copy as u64
        \\    quote = load parcel+0 as u64
        \\    total = quote
        \\    !parcel
        \\    return total
        \\
        \\@export route_by_post(weight: i32) -> i32:
        \\    source = alloc 8
        \\    result = alloc 8
        \\    copy = weight
        \\    store source+4, copy as i32
        \\    amount = load source+4 as i32
        \\    !source
        \\    store result+0, amount as i32
        \\    total = load result+0 as i32
        \\    !result
        \\    return total
    ;
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    for ([_]usize{ 1, 2 }) |jobs| {
        counted_values.store(0, .monotonic);
        const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        var owned = switch (result) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer owned.deinit(a);
        var counts = [4]usize{ 0, 0, 0, 0 };
        for (owned.annotated) |step| switch (step.base.kind) {
            .assign, .load => {
                const delta = step.delta.changes;
                try std.testing.expectEqual(1, delta.len);
                try std.testing.expectEqual(step.base.operands[0].reg, delta[0].reg);
                try std.testing.expectEqual(0, delta[0].before);
                try std.testing.expectEqual(maskOf(.active), delta[0].after);
                counts[@intFromBool(step.base.kind == .load)] += 1;
            },
            .store => {
                try std.testing.expectEqual(0, step.delta.changes.len);
                counts[2] += 1;
            },
            .release => {
                try std.testing.expectEqual(1, step.delta.changes.len);
                try std.testing.expectEqual(maskOf(.consumed), step.delta.changes[0].after);
                counts[3] += 1;
            },
            else => {},
        };
        try std.testing.expectEqual([_]usize{ 3, 3, 3, 3 }, counts);
        try std.testing.expectEqual(2, counted_values.load(.monotonic));
    }
}

test "text dispatch: adjacent initialized integer accesses keep the local exit proof" {
    const a = std.testing.allocator;
    const source =
        \\@export route_by_measure(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, weight as u64
        \\    quote = load parcel+0 as u64
        \\    !parcel
        \\    return quote
        \\
        \\@export route_by_pack(weight: i32) -> i32:
        \\    parcel = alloc 8
        \\    store parcel+4, weight as i32
        \\    quote = load parcel+4 as i32
        \\    !parcel
        \\    return quote
    ;
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    for ([_]usize{ 1, 2 }) |jobs| {
        counted_values.store(0, .monotonic);
        const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        var owned = switch (result) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer owned.deinit(a);
        var releases: usize = 0;
        for (owned.annotated) |step| switch (step.base.kind) {
            .store => try std.testing.expectEqual(0, step.delta.changes.len),
            .load => {
                try std.testing.expectEqual(1, step.delta.changes.len);
                try std.testing.expectEqual(step.base.operands[0].reg, step.delta.changes[0].reg);
                try std.testing.expectEqual(maskOf(.active), step.delta.changes[0].after);
            },
            .release => {
                try std.testing.expectEqual(1, step.delta.changes.len);
                try std.testing.expectEqual(maskOf(.consumed), step.delta.changes[0].after);
                releases += 1;
            },
            else => {},
        };
        try std.testing.expectEqual(2, releases);
        try std.testing.expectEqual(2, counted_values.load(.monotonic));
    }
}

test "text dispatch: scalar returns account for straight-line and both explicit paths" {
    const a = std.testing.allocator;
    const source =
        \\@export route_by_basic(weight: u64) -> u64:
        \\    parcel = alloc 8
        \\    ticket = &parcel
        \\    !ticket
        \\    !parcel
        \\    return weight
        \\
        \\@export route_by_priority(fast: u8) -> u8:
        \\    parcel = alloc 8
        \\    ticket = &parcel
        \\    br fast -> L_EXPRESS, L_BASIC
        \\L_BASIC:
        \\    !ticket
        \\    !parcel
        \\    return fast
        \\L_EXPRESS:
        \\    !ticket
        \\    !parcel
        \\    return fast
    ;
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    for ([_]usize{ 1, 2 }) |jobs| {
        counted_values.store(0, .monotonic);
        const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
        var owned = switch (result) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer owned.deinit(a);
        try std.testing.expectEqual(3, counted_values.load(.monotonic));
    }
}

test "text dispatch: a checked fallible scalar leaf preserves both independent exits" {
    const a = std.testing.allocator;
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
    for ([_][]const u8{ leaf ++ "\n\n" ++ caller, caller ++ "\n\n" ++ leaf }) |source| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            counted_early.store(0, .monotonic);
            counted_values.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            try std.testing.expectEqual(1, counted_early.load(.monotonic));
            // One prechecked leaf plus two ordinary scalar returns,
            // including the caller after it settles its own new local.
            try std.testing.expectEqual(3, counted_values.load(.monotonic));
        }
    }
}

test "text dispatch: both loop branch orders carry one owner through a complete invariant" {
    const a = std.testing.allocator;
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
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            counted_values.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            // No complete receipt at L_DONE means the local projection
            // remains unverified and cannot contribute to this counter.
            try std.testing.expectEqual(1, counted_values.load(.monotonic));
        }
    }
}

test "text dispatch: the two explicit arms discharge separate duties at one checked release" {
    const a = std.testing.allocator;
    const header =
        \\@export route_by_case(express: u8, weight: u64) -> u64:
        \\    br express -> L_EXPRESS, L_REGULAR
        \\
    ;
    const express =
        \\L_EXPRESS:
        \\    parcel = alloc 8
        \\    jmp L_READY
        \\
    ;
    const regular =
        \\L_REGULAR:
        \\    fence seq_cst
        \\    parcel = alloc 8
        \\    jmp L_READY
        \\
    ;
    const done =
        \\L_READY:
        \\    !parcel
        \\    return weight
    ;
    for ([_][]const u8{ express ++ regular, regular ++ express }) |arms| {
        const source = try std.mem.concat(a, u8, &.{ header, arms, done });
        defer a.free(source);
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            counted_values.store(0, .monotonic);
            const result = try @import("free_annotated_slice.zig").verifyInput(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, true);
            var owned = switch (result) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer owned.deinit(a);
            var drops: usize = 0;
            for (owned.annotated) |step| {
                if (step.base.kind != .release) continue;
                try std.testing.expectEqual(1, step.delta.changes.len);
                try std.testing.expectEqual(maskOf(.consumed), step.delta.changes[0].after);
                drops += 1;
            }
            try std.testing.expectEqual(1, drops);
            try std.testing.expectEqual(1, counted_values.load(.monotonic));
        }
    }
}

/// R14: `parsed` calls a body whose by-value pointer parameter `idx` may
/// be released there (directly or through a laundered copy).
fn calleeReleasesParam(vb: *const VerifyBodyCtx, parsed: anytype, sig_match: ?*const sig.FunctionSig, idx: usize) bool {
    if (parsed.is_indirect) return false;
    const resolved = sig_match orelse return false;
    if (idx >= resolved.params.len or idx >= 64) return false;
    if (!@import("param_release.zig").isPlainPointer(resolved.params[idx])) return false;
    const si = vb.metadata.sig_index_by_name.get(parsed.callee) orelse return false;
    if (si >= vb.metadata.param_releases.len) return false;
    return (vb.metadata.param_releases[si] >> @intCast(idx)) & 1 != 0;
}
