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

const AnnotatedInstruction = @import("reg_state_change.zig").AnnotatedInstruction;
const CollectResult = @import("reg_state_change.zig").CollectResult;
const ParallelFunctionChunk = @import("reg_state_change.zig").ParallelFunctionChunk;
const ParallelVerifyContext = @import("reg_state_change.zig").ParallelVerifyContext;
const ParallelVerifyJob = @import("reg_state_change.zig").ParallelVerifyJob;
const ParallelVerifyWorker = @import("reg_state_change.zig").ParallelVerifyWorker;
const RegStateChange = @import("reg_state_change.zig").RegStateChange;
const SaxValidationContext = @import("reg_state_change.zig").SaxValidationContext;
const schedule = @import("text_schedule.zig");
const VerifyBodyResult = @import("reg_state_change.zig").VerifyBodyResult;
const VerifyOptions = @import("reg_state_change.zig").VerifyOptions;
const VerifyResult = @import("reg_state_change.zig").VerifyResult;
const VerifyStageReporter = @import("reg_state_change.zig").VerifyStageReporter;
const classifyInstructions = @import("reg_state_change.zig").classifyInstructions;
const cleanupParallelJobResults = @import("reg_state_change.zig").cleanupParallelJobResults;
const collectMetadata = @import("collect_metadata.zig").collectMetadata;
const collectPredecodedMetadata = @import("collect_metadata.zig").collectPredecodedMetadata;
const emptyRegStateDelta = @import("reg_state_change.zig").emptyRegStateDelta;
const freeAnnotated = @import("clear_borrow_ctx.zig").freeAnnotated;
const freeConstVtables = @import("clear_borrow_ctx.zig").freeConstVtables;
const freeFunctionStarts = @import("clear_borrow_ctx.zig").freeFunctionStarts;
const freeSigs = @import("clear_borrow_ctx.zig").freeSigs;
const isDecl = @import("const_trap.zig").isDecl;
const isExitLeakReport = @import("clear_borrow_ctx.zig").isExitLeakReport;
const metadataTrapHint = @import("collect_metadata.zig").metadataTrapHint;
const metadataTrapKind = @import("collect_metadata.zig").metadataTrapKind;
const metadataTrapMessage = @import("collect_metadata.zig").metadataTrapMessage;
const trapReportFromText = @import("sax_trap_report.zig").trapReportFromText;
const verifyBody = @import("verify_body.zig").verifyBody;

pub fn freeAnnotatedSlice(allocator: std.mem.Allocator, annotated: []AnnotatedInstruction) void {
    for (annotated) |item| {
        var owned = item;
        owned.deinit(allocator);
    }
    allocator.free(annotated);
}

pub fn buildVerifyChunks(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
) ![]ParallelFunctionChunk {
    if (instructions.len == 0) {
        return try allocator.alloc(ParallelFunctionChunk, 0);
    }

    var chunks = std.array_list.Managed(ParallelFunctionChunk).init(allocator);
    errdefer chunks.deinit();

    var current_start: ?usize = null;
    var current_sig_index: usize = 0;
    var next_sig_index: usize = 0;
    var saw_decl = false;

    for (instructions, 0..) |item, idx| {
        if (isDecl(item.kind)) {
            saw_decl = true;
            if (current_start) |start| {
                try chunks.append(.{
                    .start = start,
                    .end = idx,
                    .sig_index = current_sig_index,
                });
            }
            current_start = idx;
            current_sig_index = next_sig_index;
            next_sig_index += 1;
            continue;
        }

        if (!saw_decl) {
            return try allocator.alloc(ParallelFunctionChunk, 0);
        }
    }

    if (current_start) |start| {
        try chunks.append(.{
            .start = start,
            .end = instructions.len,
            .sig_index = current_sig_index,
        });
    }

    return try chunks.toOwnedSlice();
}

/// Adaptive serial dispatch (LINE-VERIFY-MERGE-REDISPATCH): the parallel
/// path pays a fixed per-chunk cost of ~0.22-0.34 ms (worker job setup
/// through the thread-safe DebugAllocator plus stream-merge bookkeeping,
/// measured on the function-size sweep, InstaBox main, 4 workers), so on
/// modules made of many small functions it loses to the serial path at
/// every tier (2.0-2.8x at mean chunk size <= ~410 instructions). The
/// parallel path only wins once chunks are large (measured crossover
/// band: mean chunk size ~800-1,100 instructions) or there are too few
/// chunks for the fixed cost to accumulate. Force serial in the proven
/// loss zone only: many chunks AND small mean chunk size. Everywhere
/// else the requested worker count stands. This can only ever downgrade
/// to serial, never upgrade past the requested count.
// SEG-89 re-measurement on this box (ReleaseFast, isolated HOME, 8 CPUs,
// verdict cache cleared): for 964_multipart_checksum (21 chunks, ~20
// instructions/chunk) serial verify is ~6 ms vs ~26 ms parallel; for a
// JSON sa_dom driver (173 chunks, ~22 instructions/chunk) serial is
// ~55 ms vs ~107 ms parallel. The fixed per-chunk cost dominates even
// with far fewer than 256 chunks. Lower the chunk-count gate to 8 and
// use the measured loss-zone mean (<= 410). Large chunks stay on the
// parallel path; this can only downgrade to serial, never upgrade.
pub const adaptive_serial_min_chunks: usize = 8;
pub const adaptive_serial_max_mean_chunk_inst: usize = 410;

pub fn chooseVerifyWorkerCount(requested_jobs: ?usize, chunk_count: usize, total_instructions: usize) usize {
    if (chunk_count < 2) return 1;
    if (chunk_count >= adaptive_serial_min_chunks and
        total_instructions / chunk_count < adaptive_serial_max_mean_chunk_inst)
    {
        return 1;
    }
    if (requested_jobs) |jobs| {
        return if (jobs <= 1) 1 else @min(jobs, chunk_count);
    }
    const cpu_count = std.Thread.getCpuCount() catch 1;
    return if (cpu_count <= 1) 1 else @min(cpu_count, chunk_count);
}

pub fn verifyWorker(context: *ParallelVerifyContext, worker_index: usize) void {
    defer _ = context.workers_done.fetchAdd(1, .release);
    const worker_allocator = context.workers[worker_index].allocator();
    while (true) {
        const chunk_index = context.next_chunk.fetchAdd(1, .monotonic);
        if (chunk_index >= context.chunks.len) return;

        const chunk = context.chunks[chunk_index];
        const job = &context.jobs[chunk_index];
        job.worker_index = worker_index;
        const result = verifyBody(
            worker_allocator,
            context.instructions[chunk.start..chunk.end],
            context.classified_lines[chunk.start..chunk.end],
            context.const_decls,
            context.metadata,
            chunk.sig_index,
            context.check_exit_leaks,
            context.package_grants,
            context.sax_context,
            context.default_immutable,
        ) catch |err| {
            job.err = err;
            job.state.store(3, .release);
            return;
        };
        job.result = result;
        job.state.store(switch (result) {
            .ok => 1,
            .trap => 2,
        }, .release);
    }
}

/// Merge one published chunk result into the final annotated list,
/// dup'ing per-instruction delta changes into `allocator`; the worker
/// copy is freed with the owning worker's allocator and the job is
/// marked consumed (state 4). Only called for .ok results.
pub fn mergeJobIntoList(
    allocator: std.mem.Allocator,
    workers: []ParallelVerifyWorker,
    job: *ParallelVerifyJob,
    annotated: *std.array_list.Managed(AnnotatedInstruction),
) !void {
    const ok = job.result.?.ok;
    defer {
        freeAnnotatedSlice(workers[job.worker_index].allocator(), ok.annotated);
        job.result = null;
        job.state.store(4, .release);
    }
    try appendVerifiedRows(allocator, annotated, ok.annotated);
}

// Only the row copy is shared. The streaming and post-join callers keep
// their own worker lifetime, job state, gas and schedule bookkeeping.
fn appendVerifiedRows(
    allocator: std.mem.Allocator,
    annotated: *std.array_list.Managed(AnnotatedInstruction),
    rows: []const AnnotatedInstruction,
) !void {
    for (rows) |item| {
        const delta_changes = if (item.delta.changes.len == 0)
            emptyRegStateDelta().changes
        else
            try allocator.dupe(RegStateChange, item.delta.changes);
        var delta_owned = false;
        defer if (!delta_owned and delta_changes.len != 0) allocator.free(delta_changes);
        try annotated.append(.{
            .base = item.base,
            .delta = .{ .changes = delta_changes },
            .gas_step_cost = item.gas_step_cost,
        });
        delta_owned = true;
    }
}

test "text dispatch: merged slices preserve ordered rows and own nonempty edits" {
    const a = std.testing.allocator;
    var edits = [_]RegStateChange{
        .{ .reg = 0, .before = 1, .after = 2 },
        .{ .reg = 1, .before = 0, .after = 1 },
    };
    const rows: []const AnnotatedInstruction = &.{
        .{ .base = inst.makeInstruction(.func_decl, 1, 1, null, "quote"), .delta = emptyRegStateDelta(), .gas_step_cost = 0 },
        .{ .base = inst.makeInstruction(.assign, 2, 2, null, "fee"), .delta = .{ .changes = &edits }, .gas_step_cost = 1 },
        .{ .base = inst.makeInstruction(.return_, 3, 3, null, "total"), .delta = emptyRegStateDelta(), .gas_step_cost = 1 },
    };
    for (0..rows.len + 1) |split| {
        var merged = std.array_list.Managed(AnnotatedInstruction).init(a);
        defer freeAnnotated(a, &merged);
        try appendVerifiedRows(a, &merged, rows[0..split]);
        try appendVerifiedRows(a, &merged, rows[split..]);
        try std.testing.expectEqualDeep(rows, @as([]const AnnotatedInstruction, merged.items));
        try std.testing.expect(merged.items[1].delta.changes.ptr != rows[1].delta.changes.ptr);
    }
}

pub fn verifyParallel(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    classified_lines: []const classifier.ClassifiedLine,
    const_decls: []const const_decl.ConstDecl,
    metadata: *const CollectResult,
    package_grants: []const pkg_manifest.RequireEntry,
    sax_context: ?SaxValidationContext,
    chunks: []const ParallelFunctionChunk,
    requested_jobs: ?usize,
    check_exit_leaks: bool,
    stage_reporter: ?VerifyStageReporter,
    default_immutable: bool,
) !VerifyBodyResult {
    const worker_count = chooseVerifyWorkerCount(requested_jobs, chunks.len, instructions.len);
    if (worker_count <= 1) {
        return verifyBody(allocator, instructions, classified_lines, const_decls, metadata, 0, check_exit_leaks, package_grants, sax_context, default_immutable);
    }

    if (stage_reporter) |reporter| reporter.report("parallel_start", worker_count, chunks.len);

    const jobs = try allocator.alloc(ParallelVerifyJob, chunks.len);
    for (jobs) |*job| {
        job.* = .{};
    }
    defer {
        allocator.free(jobs);
    }

    const workers = try allocator.alloc(ParallelVerifyWorker, worker_count);
    for (workers) |*worker| worker.* = .{};
    defer {
        for (workers) |*worker| worker.deinit();
        allocator.free(workers);
    }
    defer cleanupParallelJobResults(jobs, workers);
    if (stage_reporter) |reporter| reporter.report("parallel_after_worker_allocators", worker_count, chunks.len);

    var context = ParallelVerifyContext{
        .allocator = allocator,
        .instructions = instructions,
        .classified_lines = classified_lines,
        .const_decls = const_decls,
        .metadata = metadata,
        .package_grants = package_grants,
        .sax_context = sax_context,
        .chunks = chunks,
        .jobs = jobs,
        .workers = workers,
        .requested_jobs = requested_jobs,
        .check_exit_leaks = check_exit_leaks,
        .default_immutable = default_immutable,
        .next_chunk = std.atomic.Value(usize).init(0),
    };
    _ = context.allocator;
    _ = context.requested_jobs;

    const spawned_count = worker_count;
    var threads = try allocator.alloc(std.Thread, spawned_count);
    defer allocator.free(threads);
    var started_threads: usize = 0;
    errdefer {
        while (started_threads > 0) {
            started_threads -= 1;
            threads[started_threads].join();
        }
    }

    while (started_threads < spawned_count) : (started_threads += 1) {
        threads[started_threads] = try std.Thread.spawn(.{}, verifyWorker, .{ &context, started_threads });
    }

    var annotated = std.array_list.Managed(AnnotatedInstruction).init(allocator);
    errdefer freeAnnotated(allocator, &annotated);
    var gas_alloc_bytes: u64 = 0;
    var gas_steps: u64 = 0;
    var has_unbounded_loop = false;

    // STREAM-MERGE (LINE-OPT-VERIFY-STREAMMERGE): the calling thread
    // merges chunk results into the final annotated list in chunk
    // order at a watermark, freeing each worker-side copy as soon as
    // its chunk is consumed. Previously every chunk result stayed
    // resident in the workers' allocators until all bodies had
    // finished, and the merged copy was built only after the join, so
    // the verify in-body peak carried the full result payload plus
    // per-worker retained transients. Trap and error results are
    // never consumed here: the watermark stops at them, the workers
    // are joined, and the precedence scan below decides them exactly
    // as before; any chunk the stream did not reach is merged by the
    // tail loop after the join.
    var walk = schedule.Walk.start(metadata, instructions);
    var merged_count: usize = 0;
    stream: while (merged_count < jobs.len) {
        const job = &jobs[merged_count];
        switch (job.state.load(.acquire)) {
            1 => {
                const ok = job.result.?.ok;
                gas_alloc_bytes += ok.gas.max_alloc_bytes;
                switch (ok.gas.max_instruction_steps) {
                    .bounded => |steps| gas_steps += steps,
                    .unbounded => |unbounded| {
                        gas_steps += unbounded.bounded_prefix;
                        has_unbounded_loop = true;
                    },
                }
                if (ok.has_unbounded_loop) has_unbounded_loop = true;
                const chunk = chunks[merged_count];
                try mergeJobIntoList(allocator, workers, job, &annotated);
                if (metadata.text_borrow_params)
                    walk.merge(instructions[chunk.start..chunk.end], ok.schedule);
                merged_count += 1;
                if (stage_reporter) |reporter| {
                    if (merged_count == jobs.len or merged_count % 128 == 0) {
                        reporter.report("parallel_merge", merged_count, jobs.len);
                    }
                }
            },
            2, 3 => break :stream,
            else => {
                if (context.workers_done.load(.acquire) >= started_threads) break :stream;
                std.Thread.yield() catch {};
            },
        }
    }

    while (started_threads > 0) {
        started_threads -= 1;
        threads[started_threads].join();
    }
    if (stage_reporter) |reporter| reporter.report("parallel_after_body", chunks.len, chunks.len);

    // TRAP-PRECEDENCE (parallel path): chunks are single functions in
    // declaration order, so a plain first-trap merge lets an exit leak
    // in an early-declared callee pre-empt a trap that precedes it in
    // execution order (e.g. the call-site trap in its caller, verified
    // as a later chunk). Scan all chunk results first: the first
    // non-exit-leak trap wins; an exit leak is reported only when no
    // chunk raised anything else.
    {
        var deferred_leak: ?trap.TrapReport = null;
        for (jobs) |*job| {
            if (job.err) |err| return err;
            if (job.result == null) continue; // already consumed by the stream merge (was .ok)
            const result = job.result.?;
            switch (result) {
                .trap => |report| {
                    if (isExitLeakReport(report)) {
                        if (deferred_leak == null) deferred_leak = report;
                    } else {
                        freeAnnotated(allocator, &annotated);
                        return .{ .trap = report };
                    }
                },
                .ok => {},
            }
        }
        if (deferred_leak) |report| {
            freeAnnotated(allocator, &annotated);
            return .{ .trap = report };
        }
    }

    for (jobs, 0..) |*job, job_index| {
        if (job.err) |err| return err;
        const result = job.result orelse continue; // already consumed by the stream merge
        switch (result) {
            .trap => |report| {
                freeAnnotated(allocator, &annotated);
                return .{ .trap = report };
            },
            .ok => |ok| {
                defer {
                    freeAnnotatedSlice(workers[job.worker_index].allocator(), ok.annotated);
                    job.result = null;
                }
                try appendVerifiedRows(allocator, &annotated, ok.annotated);
                gas_alloc_bytes += ok.gas.max_alloc_bytes;
                switch (ok.gas.max_instruction_steps) {
                    .bounded => |steps| gas_steps += steps,
                    .unbounded => |unbounded| {
                        gas_steps += unbounded.bounded_prefix;
                        has_unbounded_loop = true;
                    },
                }
                if (ok.has_unbounded_loop) {
                    has_unbounded_loop = true;
                }
                const chunk = chunks[job_index];
                if (metadata.text_borrow_params)
                    walk.merge(instructions[chunk.start..chunk.end], ok.schedule);
            },
        }

        if (stage_reporter) |reporter| {
            const completed = job_index + 1;
            if (completed == jobs.len or completed % 128 == 0) {
                reporter.report("parallel_merge", completed, jobs.len);
            }
        }
    }

    const annotated_slice = try annotated.toOwnedSlice();
    return .{ .ok = .{
        .annotated = annotated_slice,
        .schedule = if (metadata.text_borrow_params) walk.finish() else null,
        .gas = .{
            .max_alloc_bytes = gas_alloc_bytes,
            .max_instruction_steps = if (has_unbounded_loop) .{ .unbounded = .{ .bounded_prefix = gas_steps } } else .{ .bounded = gas_steps },
            .call_depth = 0,
            .has_unbounded_loop = has_unbounded_loop,
        },
        .has_unbounded_loop = has_unbounded_loop,
    } };
}

/// GPU subset check (v1, spike): a function declared with kind `.gpu`
/// (@gpu) must stay inside the device-safe instruction subset. The rule
/// is a denylist; everything not listed is permitted (arithmetic/logic,
/// frame-local alloc/load/store, borrow/move/release, br/jmp, and calls
/// to other `.gpu` functions included):
///   - `call` to a function whose kind is not `.gpu` (host function,
///     @extern, @ffi_wrapper, plain @-function) — host calls cannot run
///     on a device;
///   - `call_indirect` — the target is not statically provable;
///   - `raw_cast` — the `*` raw-pointer downgrade leaves the verified
///     pointer model the device subset relies on;
///   - `native` — the $...$ native escape is host machine code by
///     definition;
///   - `panic` / `panic_msg` — the host trap path.
/// A callee that cannot be resolved to a declared signature is treated
/// as a host call (not provably a GPU function). Violations are
/// rejected with the named diagnostic GpuSubsetViolation (trap code
/// 1059). The check runs on the flattened instruction stream, so it
/// covers both the .sa text path and the SAB path (SAB decode
/// synthesizes call raw_text, see sab.zig synthesizeRawText).
pub fn checkGpuSubset(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    metadata: *const CollectResult,
) !?trap.TrapReport {
    const starts = metadata.function_starts.items;
    for (metadata.sigs.items, 0..) |gpu_sig, sig_idx| {
        if (gpu_sig.kind != .gpu) continue;
        const start = starts[sig_idx];
        const end = if (sig_idx + 1 < starts.len) starts[sig_idx + 1] else instructions.len;
        for (instructions[start..end]) |item| {
            const reason: ?[]const u8 = switch (item.kind) {
                .call_indirect => "indirect call target is not statically provable",
                .raw_cast => "raw pointer downgrade (*) leaves the GPU subset",
                .native => "native escape ($...$) is host-only",
                .panic, .panic_msg => "panic is a host trap path",
                .call => blk: {
                    // Structured form (same-module calls, and everything
                    // after a SAB round trip): operands[3] carries the
                    // callee as a .func symbol id. Text form: the callee
                    // is parsed out of the raw line.
                    var structured_name: ?[]const u8 = null;
                    if (item.operands[3] == .func) {
                        structured_name = metadata.symbols.lookupName(item.operands[3].func);
                    }
                    // SAB-decoded calls carry the call body as an operand
                    // text ("@pow2(m)"); the host check path does not
                    // synthesize raw_text for them, so read the callee
                    // straight from the body operand.
                    if (structured_name == null) {
                        for ([_]usize{ 1, 0 }) |op_idx| {
                            if (item.operands[op_idx] == .text) {
                                const body = std.mem.trim(u8, item.operands[op_idx].text, " \t");
                                if (body.len > 1 and body[0] == '@') {
                                    const open = std.mem.indexOfScalar(u8, body, '(') orelse body.len;
                                    structured_name = std.mem.trim(u8, body[1..open], " \t");
                                }
                            }
                            if (structured_name) |name| {
                                if (name.len != 0) break;
                                structured_name = null;
                            }
                        }
                    }
                    var parsed: ?call.ParsedCall = null;
                    defer if (parsed) |*p| p.deinit(allocator);
                    const callee_name: []const u8 = if (structured_name) |name|
                        name
                    else if (call.parseCall(allocator, item.raw_text)) |p| blk2: {
                        parsed = p;
                        break :blk2 p.callee;
                    } else |_| {
                        break :blk "call target could not be resolved to a @gpu function";
                    };
                    const callee_idx = metadata.sig_index_by_name.get(callee_name) orelse
                        break :blk "call target is not a declared @gpu function";
                    if (metadata.sigs.items[callee_idx].kind != .gpu)
                        break :blk "call target is not a @gpu function";
                    break :blk null;
                },
                else => null,
            };
            if (reason) |why| {
                return trapReportFromText(
                    .gpu_subset_violation,
                    item.expanded_line + 1,
                    item.source_line,
                    item.raw_text,
                    why,
                    "keep @gpu bodies to arithmetic, frame-local memory, branches, and calls to other @gpu functions",
                );
            }
        }
    }
    return null;
}

const Receivers = @import("text_effects.zig").Receivers;

/// Prove each requested straight-line receiver before callers (including
/// parallel workers) get the immutable table. Use the actual typed checker,
/// not its declaration alone, with no incoming callee proofs. No recursion
/// or joins are assumed. The regular verification pass remains authoritative
/// for all diagnostics, annotations and gas accounting.
const ReceiverPass = struct {
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    classified: []const classifier.ClassifiedLine,
    const_decls: []const const_decl.ConstDecl,
    metadata: *const CollectResult,
    options: VerifyOptions,

    // Frozen coordinates for the strict preflight only. Do NOT install
    // these as worker exit plans: this pass cannot sign a final body.
    coordinates: ?[]const @import("text_effects.zig").ExitPlan = null,
    // Optional diagnostic sink, never installed on a selected strict plan.
    scalar_returns: ?*schedule.CheckReadBody.ScalarReturns = null,

    fn directSink(self: ReceiverPass, decl: *const sig.FunctionSig, i: usize, start: usize, end: usize) !bool {
        const plans = self.coordinates orelse return false;
        if (decl.return_fallible or decl.return_nominal != null or
            (decl.return_cap orelse .by_value) != .by_value or !sig.isScalarPrimType(decl.return_ty)) return false;
        if (i >= plans.len) return error.WrongTextReceiver;
        const goal = &plans[i];
        if (!goal.receivesParameter() or goal.readOnly() or goal.send != null) return false;
        const receiver = if (goal.receive) |*edge| edge else return error.MissingTextReceiver;
        if (receiver.relay != null) return false;
        const starts = self.metadata.function_starts.items;
        const issuer: *const anyopaque = self.metadata;
        if (starts.len != plans.len or decl.id != i or receiver.target.declaration != i or
            decl.param_ids.len != 1 or receiver.target.symbol != decl.param_ids[0] or
            start != starts[i] or start >= end or end > self.instructions.len or
            end != (if (i + 1 < starts.len) starts[i + 1] else self.instructions.len) or
            goal.scope.issuer != issuer or !std.meta.eql(goal.scope.input, self.instructions[start..end]))
            return error.WrongTextReceiver;
        return true;
    }

    fn compatibility(self: ReceiverPass, receivers: *Receivers) !void {
        try receivers.compatibility(self.allocator);
        if (receivers.entries.count() == 0) return;
        const starts = self.metadata.function_starts.items;
        for (self.metadata.sigs.items, 0..) |*decl, i| {
            const proof = receivers.entries.getPtr(decl.name) orelse continue;
            const first = self.metadata.sig_index_by_name.get(decl.name) orelse continue;
            if (first != i) {
                proof.* = null; // Ambiguous declarations cannot certify a target.
                continue;
            }
            if (i != decl.id or i >= starts.len) continue;
            const end = if (i + 1 < starts.len) starts[i + 1] else self.instructions.len;
            proof.* = try self.check(i, starts[i], end);
        }
    }

    pub fn check(self: ReceiverPass, i: usize, start: usize, end: usize) !?Receivers.Proof {
        const decl = &self.metadata.sigs.items[i];
        const owner = Receivers.formal(decl);
        const bound_sink = owner != null and try self.directSink(decl, i, start, end);
        const scalar = if (owner == null) Receivers.scalar(decl) else null;
        const read = owner == null and scalar == null and decl.params.len == 1 and decl.params[0].cap == .borrow;
        if (owner == null and scalar == null and !read) return null;
        const body = self.instructions[start..end];
        if ((scalar != null and body.len != 2) or (read and (body.len != 3 or body[1].kind != .load))) return null;
        if (!Receivers.leaf(body)) return null;
        const result = try verifyBody(self.allocator, body, self.classified[start..end], self.const_decls, self.metadata, i, true, self.options.package_grants, null, self.options.default_immutable);
        switch (result) {
            .trap => return null,
            .ok => |checked| {
                defer freeAnnotatedSlice(self.allocator, checked.annotated);
                if (checked.annotated.len != body.len) return null;
                if (bound_sink) {
                    for (body, checked.annotated, 0..) |*raw, *row, index|
                        try schedule.requireTypedSite(decl, raw, row, index == 0);
                }
                if (owner) |target| return Receivers.ownedProof(decl, target, checked.annotated);
                if (read) return Receivers.readProof(decl, checked.annotated);
                if (Receivers.scalarResult(checked.annotated)) {
                    if (self.scalar_returns) |notes| notes.capture(decl, start, body, checked.annotated);
                    return .{ .scalar = scalar.? };
                }
                return null;
            },
        }
    }
};

pub fn verifyWithOptions(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
) !VerifyResult {
    return verifyInput(allocator, instructions, const_decls, options, false);
}

// Internal to the text CLI. Keep the generic verifier and its public
// VerifyOptions contract unchanged for other callers.
pub fn verifyInput(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
    ordinary_text: bool,
) !VerifyResult {
    return verifyCore(allocator, instructions, const_decls, options, ordinary_text, false, no_samples, null);
}

const VerifyOk = @import("reg_state_change.zig").VerifyOk;
const NativeResult = union(enum) {
    ok: struct { checked: VerifyOk, admission: schedule.Admission },
    trap: trap.TrapReport,
};

/// Both ordinary entry points select once before the typed body walk.
/// Check consumes the admission immediately: no job, no emit capability,
/// and no retry through the generic verifier if proof is missing.
pub fn verifyForCheck(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
) !VerifyResult {
    return verifyForCheckRequest(allocator, instructions, const_decls, options, null);
}

pub fn verifyForCheckRequest(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
    request: ?*schedule.StrictRequest,
) !VerifyResult {
    switch (try verifyPlannedRequest(allocator, instructions, const_decls, options, no_samples, request)) {
        .trap => |report| return .{ .trap = report },
        .ok => |current| {
            var checked = current.checked;
            errdefer checked.deinit(allocator);
            try current.admission.requireFor(instructions, &checked, request);
            return .{ .ok = checked };
        },
    }
}

/// Only a native job can take an admission past the verifier.
pub fn verifyForEmission(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
) !NativeResult {
    return verifyPlanned(allocator, instructions, const_decls, options, no_samples);
}

// A test can ask about selected positions in its own invocation. No global
// observer, public option, new admission field or production storage.
const Samples = if (builtin.is_test) []DispositionSample else void;
const no_samples: Samples = if (builtin.is_test) &.{} else {};

fn verifyPlanned(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
    samples: Samples,
) !NativeResult {
    return verifyPlannedRequest(allocator, instructions, const_decls, options, samples, null);
}

// One planned verifier. Only the existing explicit check request can
// supply a non-null observer key; emission and implicit checks cannot.
fn verifyPlannedRequest(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
    samples: Samples,
    request: ?*const schedule.StrictRequest,
) !NativeResult {
    if (builtin.is_test) for (samples) |*sample| {
        // Only the query survives reuse, never a previous batch's answers.
        sample.* = .{ .declaration = sample.declaration, .offset = sample.offset, .observe_call = sample.observe_call };
    };
    if (!options.check_exit_leaks or options.sax_context != null or
        options.predecoded_symbol_names.len != 0 or options.predecoded_function_sigs.len != 0)
        return error.WrongTextVerificationMode;
    return verifyCore(allocator, instructions, const_decls, options, true, true, samples, request);
}

fn verifyCore(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
    options: VerifyOptions,
    ordinary_text: bool,
    comptime planned: bool,
    samples: Samples,
    request: ?*const schedule.StrictRequest,
) !if (planned) NativeResult else VerifyResult {
    if (options.stage_reporter) |reporter| reporter.report("start", 0, instructions.len);

    if (instructions.len == 0) {
        const symbols = symbol.SymbolTable.init(allocator);
        if (options.stage_reporter) |reporter| reporter.report("empty", 0, 0);
        const empty: VerifyOk = .{
            .annotated = &.{},
            .function_sigs = &.{},
            .symbols = symbols,
            .const_decls = const_decls,
            .gas = .{
                .max_alloc_bytes = 0,
                .max_instruction_steps = .{ .bounded = 0 },
                .call_depth = 0,
                .has_unbounded_loop = false,
            },
        };
        if (planned) {
            const admission = try schedule.Admission.empty(instructions, &empty);
            if (options.stage_reporter) |reporter| admission.reportGap(reporter);
            return .{ .ok = .{ .checked = empty, .admission = admission } };
        }
        return .{ .ok = empty };
    }

    const classified_lines = try classifyInstructions(allocator, instructions, options.predecoded_symbol_names);
    defer allocator.free(classified_lines);
    if (options.stage_reporter) |reporter| reporter.report("after_classify", classified_lines.len, instructions.len);

    const has_predecoded_metadata = options.predecoded_symbol_names.len != 0 or options.predecoded_function_sigs.len != 0;
    const text_body = ordinary_text and !has_predecoded_metadata and options.sax_context == null;
    var receivers: Receivers = .{ .undecided = if (planned) .empty else null };
    defer receivers.deinit(allocator);
    var metadata = (if (has_predecoded_metadata)
        collectPredecodedMetadata(allocator, options.predecoded_symbol_names, options.predecoded_function_sigs, const_decls)
    else
        collectMetadata(allocator, instructions, classified_lines, const_decls, if (text_body and options.check_exit_leaks) &receivers else null)) catch |err| {
        return .{ .trap = trapReportFromText(
            metadataTrapKind(err),
            1,
            1,
            instructions[0].raw_text,
            metadataTrapMessage(err),
            metadataTrapHint(err),
        ) };
    };
    metadata.text_borrow_params = text_body;
    defer freeSigs(allocator, &metadata.sigs);
    defer metadata.sig_index_by_name.deinit();
    defer freeConstVtables(allocator, &metadata.const_vtables);
    defer freeFunctionStarts(&metadata.function_starts);
    var symbols_moved = false;
    defer if (!symbols_moved) metadata.symbols.deinit();
    defer metadata.const_ids.deinit();
    const alias_masks = try @import("return_alias.zig").compute(allocator, instructions, metadata.sigs.items, &metadata.sig_index_by_name, metadata.function_starts.items);
    defer allocator.free(alias_masks);
    metadata.param_alias_returns = alias_masks;
    const release_masks = try @import("param_release.zig").compute(allocator, instructions, metadata.sigs.items, &metadata.sig_index_by_name, metadata.function_starts.items);
    defer allocator.free(release_masks);
    metadata.param_releases = release_masks;
    if (options.stage_reporter) |reporter| reporter.report("after_metadata", metadata.sigs.items.len, instructions.len);

    if (try checkGpuSubset(allocator, instructions, &metadata)) |report| {
        return .{ .trap = report };
    }

    const selection = if (planned) try schedule.Selection.choose(&metadata, instructions, const_decls, options.default_immutable) else {};
    defer if (planned) selection.deinit(allocator);
    defer allocator.free(metadata.read_trails);
    var scalar_returns: schedule.CheckReadBody.ScalarReturns = .{};
    const pass = ReceiverPass{
        .allocator = allocator,
        .instructions = instructions,
        .classified = classified_lines,
        .const_decls = const_decls,
        .metadata = &metadata,
        .options = options,
        .scalar_returns = if (planned and request != null and selection == .compatibility and options.stage_reporter != null)
            &scalar_returns
        else
            null,
    };
    if (planned and selection == .strict) {
        receivers.discard(allocator);
        const selected = selection.strict;
        var preflight = pass;
        preflight.coordinates = selected.plans;
        try selected.calls.preflight(selected.plans, preflight, &receivers);
        if (selected.calls.slots.len != 0) metadata.checked_receivers = &receivers;
        // Preflight cannot discharge a single final body obligation.
        metadata.exit_plans = selected.plans;
        metadata.read_trails = try schedule.ReadTrail.allocate(allocator, selected.plans);
    } else {
        try pass.compatibility(&receivers);
        if (receivers.entries.count() != 0) metadata.checked_receivers = &receivers;
    }
    // Receiver notes contain no worker body. Install read-body rows
    // only after preflight, for the ordinary declaration workers.
    const read_observation: schedule.CheckReadBody.Observation = if (planned and request != null and selection == .compatibility)
        schedule.CheckReadBody.reserve(allocator, &metadata, instructions)
    else
        .{};
    metadata.check_read_bodies = read_observation.rows;
    defer if (metadata.check_read_bodies.len != 0) allocator.free(metadata.check_read_bodies);
    // Never attach a sample during receiver preflight or strict signing.
    // Only a test may ask for coordinates within this one compatible call.
    if (comptime builtin.is_test and planned) {
        if (selection == .compatibility and samples.len == 1 and
            samples[0].observe_call and samples[0].offset == 1 and samples[0].declaration < 2 and
            const_decls.len == 0 and metadata.sigs.items.len == 2 and metadata.exit_plans.len == 0)
        {
            samples[0].batch = .{ .issuer = &metadata, .input = instructions, .caller = samples[0].declaration };
            metadata.observed_call = &samples[0].batch.?;
        }
    }
    defer if (comptime builtin.is_test and planned) {
        for (samples) |*sample| sample.batch = null;
    };
    const chunks = try buildVerifyChunks(allocator, instructions);
    defer allocator.free(chunks);
    if (options.stage_reporter) |reporter| reporter.report("after_chunks", chunks.len, instructions.len);
    const worker_count = chooseVerifyWorkerCount(options.jobs, chunks.len, instructions.len);

    const body_result = if (worker_count > 1 and chunks.len > 0) blk: {
        const parallel = try verifyParallel(allocator, instructions, classified_lines, const_decls, &metadata, options.package_grants, options.sax_context, chunks, options.jobs, options.check_exit_leaks, options.stage_reporter, options.default_immutable);
        break :blk parallel;
    } else blk: {
        const serial = try verifyBody(allocator, instructions, classified_lines, const_decls, &metadata, 0, options.check_exit_leaks, options.package_grants, options.sax_context, options.default_immutable);
        if (options.stage_reporter) |reporter| reporter.report("after_body", instructions.len, instructions.len);
        break :blk serial;
    };

    switch (body_result) {
        .trap => |report| return .{ .trap = report },
        .ok => |body| {
            const owned_body = body;
            var finalized = false;
            defer if (!finalized) freeAnnotatedSlice(allocator, owned_body.annotated);
            const sigs_slice = try metadata.sigs.toOwnedSlice();
            errdefer {
                for (sigs_slice) |*item| item.deinit(allocator);
                allocator.free(sigs_slice);
            }

            const checked: VerifyOk = .{
                .annotated = owned_body.annotated,
                .function_sigs = sigs_slice,
                .symbols = metadata.symbols,
                .const_decls = const_decls,
                .gas = body.gas,
            };
            const admission = if (planned) try selection.finish(body.schedule, &checked) else {};
            // Read only *after* the real decision and dependency resolution,
            // while the receipt arrays still exist. Never affect that decision.
            if (builtin.is_test and planned) for (samples) |*sample| {
                sample.verdict = sample.read(&selection, &admission) orelse .unproved;
                sample.projection = sample.readInput(&selection, &admission);
                if (admission == .strict and sample.declaration < selection.strict.plans.len and sample.offset != 0) {
                    if (selection.strict.plans[sample.declaration].plain) |group| {
                        if (sample.offset <= group.slots.len) {
                            const slot = &group.slots[sample.offset - 1];
                            const signed = slot.final;
                            if (signed == .value) {
                                sample.signed_input = signed.value.formal;
                                sample.retained = slot.finished.?.value.use == .retained;
                            }
                        }
                    }
                }
                if (metadata.observed_call) |batch| {
                    if (admission == .compatibility)
                        sample.observed_input = batch.read(&metadata, instructions, &checked);
                }
            };
            symbols_moved = true;
            finalized = true;
            if (options.stage_reporter) |reporter| {
                if (planned) reporter.report(switch (admission) {
                    .strict => "text_route_strict",
                    .compatibility => "text_route_compatibility",
                }, owned_body.annotated.len, instructions.len);
                if (planned) admission.reportGap(reporter);
                if (text_body) {
                    // Schedule telemetry is independent of native admission.
                    const status: schedule.Status = if (body.schedule) |proof| proof.status(&metadata, instructions) else .pending;
                    reporter.report(switch (status) {
                        .complete => "text_schedule_complete",
                        .pending => "text_schedule_pending",
                        .boundary => "text_schedule_boundary",
                    }, owned_body.annotated.len, instructions.len);
                }
                // A schedule status describes the ordinary verifier walk,
                // not observation coverage or a borrowed-call permit.
                if (planned and request != null) {
                    switch (admission) {
                        .compatibility => {
                            read_observation.report(reporter, instructions.len);
                            scalar_returns.report(read_observation.rows, reporter, instructions, &checked);
                        },
                        .strict => selection.reportScalarExits(&admission, reporter),
                    }
                }
                reporter.report("after_finalize", owned_body.annotated.len, instructions.len);
            }
            if (planned) return .{ .ok = .{ .checked = checked, .admission = admission } };
            return .{ .ok = checked };
        },
    }
}

pub fn verify(
    allocator: std.mem.Allocator,
    instructions: []const inst.Instruction,
    const_decls: []const const_decl.ConstDecl,
) !VerifyResult {
    return verifyWithOptions(allocator, instructions, const_decls, .{});
}

// Static expectations, never executed drops. The snapshot owns no pointers:
// its coordinates have meaning only within this one batch. Missing evidence
// and an explicit decision to retain a particular owner are distinct.
const DispositionSample = struct {
    const ledger = @import("ownership_ledger.zig");
    const Generation = @TypeOf(@as(ledger.Ref, undefined).generation);
    const Effect = union(enum) {
        release: ?u32, // path label for an independently checked branch
        end_view: struct { view: u32, generation: Generation },
        handoff: struct { target: ledger.Formal, ordinal: u1 },
    };
    const Expected = struct {
        annotation: usize,
        holder: struct { declaration: u32, root: ledger.ResourceId, place: u32, generation: Generation },
        effect: Effect,
        ordered: ?struct {
            target: ledger.Formal,
            ordinal: u1,
            call: usize,
            terminal: usize,
        } = null,
        question: ?struct {
            target: ledger.Formal,
            cutoff: usize,
            terminal: usize,
            segment: enum { shared_prefix, success_only },
        } = null,
    };

    const Verdict = union(enum) {
        unproved,
        expected: Expected,
        // Only for an actual signed read of this root at this exact call.
        // The later release stays owed; it is NOT a disposition at the read.
        no_disposition: struct { annotation: usize, later_release: Expected },
    };

    declaration: u32,
    offset: usize, // relative to the declaration, including its header
    verdict: Verdict = .unproved,
    projection: ?Projection = null,
    observe_call: bool = false,
    batch: ?@import("text_effects.zig").TestValueEdge = null,
    observed_input: ?u32 = null,
    signed_input: ?u32 = null,
    retained: ?bool = null,

    // An independent numeric observation, not a disposition. Borrow the
    // current transferred signature, never the worker's old header.
    const Projection = @import("text_effects.zig").ExitPlan.LocalDeclaration.Projection;

    fn readInput(self: DispositionSample, selected: *const schedule.Selection, admission: *const schedule.Admission) ?Projection {
        if (selected.* != .strict or admission.* != .strict) return null;
        const batch = &selected.strict;
        const permit = &admission.strict;
        const id = self.declaration;
        if (id >= batch.plans.len or id >= permit.signatures.len or !std.meta.eql(batch.input, permit.input)) return null;
        const local = batch.plans[id].local_declaration orelse return null;
        const starts = batch.issuer.function_starts.items;
        const end = if (id + 1 < starts.len) starts[id + 1] else permit.input.len;
        return local.projectedInput(.{
            .issuer = batch.issuer,
            .input = permit.input[starts[id]..end],
            .decl = &permit.signatures[id],
        }, self.offset);
    }

    fn disposition(self: DispositionSample) !Expected {
        return switch (self.verdict) {
            .expected => |row| row,
            .unproved => error.UnprovedDisposition,
            .no_disposition => error.NoDispositionAtSite,
        };
    }

    // A known suffix is absent on early return. A position without a
    // receipt has no such proof, even if its instruction follows the cut.
    fn onQuestion(self: DispositionSample, exit: enum { early, success }) enum { unproved, outside_path, expected } {
        const item = self.disposition() catch return .unproved;
        const q = item.question orelse return .unproved;
        return if (exit == .early and q.segment == .success_only) .outside_path else .expected;
    }

    fn at(self: DispositionSample, index: usize, owner: anytype, effect: Effect) Expected {
        return .{
            .annotation = index,
            .holder = .{ .declaration = self.declaration, .root = owner.root, .place = owner.at, .generation = owner.generation },
            .effect = effect,
        };
    }

    // Selection.finish has already joined both worker traces to their
    // respective calls, typed edits and signed leaf. Project a proven
    // non-disposition only when the read and later release are both bound.
    fn readOrdered(self: DispositionSample, plan: *const @import("text_effects.zig").ExitPlan, start: usize) ?Verdict {
        const first = if (plan.send) |*e| e else return null;
        const last = if (plan.following) |*e| e else return null;
        const input = plan.scope.input;
        var found: ?Verdict = null;
        for ([2]@TypeOf(first){ first, last }, 0..) |edge, i| {
            const point = edge.point orelse return null;
            const proof = edge.proof orelse return null;
            if (edge.caller != self.declaration or edge.ordinal != i or proof.final != .claimed or
                proof.projection != .ordered or point.call >= point.end or point.end >= input.len) return null;
            const claim = &proof.final.claimed;
            const ordered = &proof.projection.ordered;
            const opening = ordered.opened orelse return null;
            const receipt = if (proof.finished) |*row| row else return null;
            if (receipt.* != .resource or claim.via != null or opening.owner.edge != edge or
                !std.meta.eql(opening.owner, claim.actual) or
                (if (i == 0) ordered.phase != .retained else ordered.phase != .returned)) return null;
            const end = &receipt.resource;
            if (end.edge != edge or end.role != opening.role or end.terminal != &input[input.len - 1] or
                !std.meta.eql(opening.owner, end.actual orelse return null)) return null;
            const effect: Effect = switch (opening.role) {
                .delivered => if (claim.source.effect == .consumes)
                    .{ .handoff = .{ .target = edge.target, .ordinal = edge.ordinal } }
                else
                    return null,
                .lent => if (claim.source.effect == .observes) .{ .release = null } else return null,
                .read, .disposed => return null,
            };
            const site = if (effect == .handoff) point.call else point.end - 1;
            if (effect == .release and site <= point.call) return null;
            const retained_read = opening.role == .lent and self.offset == point.call;
            if (self.offset != site and !retained_read) continue;
            if (found != null) return null;
            var due = self.at(start + site, .{
                .root = opening.owner.root,
                .generation = opening.owner.generation,
                .at = point.root,
            }, effect);
            due.ordered = .{
                .target = edge.target,
                .ordinal = edge.ordinal,
                .call = start + point.call,
                .terminal = start + input.len - 1,
            };
            found = if (retained_read)
                .{ .no_disposition = .{ .annotation = start + point.call, .later_release = due } }
            else
                .{ .expected = due };
        }
        return found;
    }

    fn read(self: DispositionSample, selected: *const schedule.Selection, admission: *const schedule.Admission) ?Verdict {
        if (selected.* != .strict or admission.* != .strict) return null;
        const batch = &selected.strict;
        if (self.declaration >= batch.plans.len) return null;
        const plan = &batch.plans[self.declaration];
        if (self.offset >= plan.scope.input.len) return null;
        const raw = &plan.scope.input[self.offset];
        const start = batch.issuer.function_starts.items[self.declaration];
        const index = start + self.offset;
        if (index >= admission.strict.annotated.len or raw != &admission.strict.input[index]) return null;

        // The worker's early receipt captured two windows. The second was
        // only reserved then; it is readable after the terminal, merge and
        // leaf resolution. Membership comes from the windows, not the PC.
        if (plan.adjacent != null) {
            const proof = plan.scalar_proof orelse return null;
            if (proof.final != .question or proof.final.question.final != .scalar_leaf) return null;
            const receipt = if (proof.finished) |*row| row else return null;
            if (receipt.* != .scalar) return null;
            const end = &receipt.scalar;
            const site = end.window orelse return null;
            const locals = end.locals orelse return null;
            const cutoff = site.at + 1;
            if (!std.meta.eql(end.input, plan.scope.input) or cutoff >= end.input.len or
                end.crossed != &end.input[cutoff] or end.terminal != &end.input[end.input.len - 1]) return null;
            inline for (.{ locals.before, locals.after }, 0..) |segment, side| {
                for (segment) |*saved| {
                    if (saved.source != raw) continue;
                    if (saved.role != .release or self.offset == cutoff or
                        (self.offset < cutoff) != (side == 0)) return null;
                    var result = self.at(index, saved.role.release, .{ .release = null });
                    result.question = .{
                        .target = site.pair.target,
                        .cutoff = start + cutoff,
                        .terminal = start + end.input.len - 1,
                        .segment = if (side == 0) .shared_prefix else .success_only,
                    };
                    return .{ .expected = result };
                }
            }
            return null;
        }

        if (plan.direct) |direct| {
            if (direct.values == null and !plan.separateExits()) return null;
            for (direct.slots) |*saved| {
                if (saved.source != raw) continue;
                const due = switch (saved.role) {
                    .release => |key| self.at(index, key, .{ .release = null }),
                    .returned => |exit| self.at(index, exit.key, .{ .release = exit.label }),
                    .end_view => |loan| self.at(index, loan.parent, .{ .end_view = .{ .view = loan.view, .generation = loan.view_generation } }),
                    .acquire, .move, .open_view => return null,
                };
                return .{ .expected = due };
            }
            return null;
        }

        if (plan.following != null) return self.readOrdered(plan, start);

        // Only a direct signed consuming leaf and its single-edge callers.
        // The sender claim and receiver authority have different holders.
        const edge = if (plan.send) |*sender| sender else if (plan.receive) |*receiver| receiver else return null;
        const proof = edge.proof orelse return null;
        if (edge.relay != null or proof.projection != .transfer) return null;
        const transfer = &proof.projection.transfer;
        switch (transfer.result orelse return null) {
            .delivered => {
                const point = edge.point orelse return null;
                if (proof.final != .claimed or proof.final.claimed.via != null or
                    proof.final.claimed.source.effect != .consumes or point.call != self.offset) return null;
                return .{ .expected = self.at(index, transfer.opened, .{ .handoff = .{ .target = edge.target, .ordinal = edge.ordinal } }) };
            },
            .disposed => |drop| {
                // The signed receiver's trace covers exactly its disposal
                // and scalar return. No source-name or annotation inference.
                if (proof.final != .signed or proof.final.signed.effect != .consumes or
                    proof.trace.steps != 2 or plan.scope.input.len - self.offset != proof.trace.steps) return null;
                return .{ .expected = self.at(index, drop.holder, .{ .release = null }) };
            },
        }
    }
};

test "text dispatch: direct numeric calls bind the actual input without a compatibility observation" {
    const a = std.testing.allocator;
    const expect = std.testing.expect;
    const leaf =
        \\@base_price(base: i32, tax: i32) -> i32:
        \\    return base
    ;
    const copied =
        \\@base_price(base: i32, tax: i32) -> i32:
        \\    quoted = base
        \\    return quoted
    ;
    const caller =
        \\@export invoice(fee: i32, price: i32) -> i32:
        \\    amount = call @base_price(price, fee)
        \\    return amount
    ;
    const caller_copy =
        \\@export invoice(fee: i32, price: i32) -> i32:
        \\    amount = call @base_price(price, fee)
        \\    billed = amount
        \\    return billed
    ;
    const quote =
        \\@export quote(price: i32, fee: i32) -> i32:
        \\    amount = call @base_price(price, fee)
        \\    return amount
    ;
    const ordered =
        \\@export invoice(fee: i32, price: i32) -> i32:
        \\    quoted = call @base_price(price, fee)
        \\    amount = call @base_price(fee, price)
        \\    return amount
    ;
    const units =
        \\@export quantity(units: u32) -> u32:
        \\    count = call @shipped(units)
        \\    return count
        \\
        \\@shipped(items: u32) -> u32:
        \\    return items
    ;
    for ([_][]const u8{
        caller ++ "\n\n" ++ leaf,      leaf ++ "\n\n" ++ caller,
        caller ++ "\n\n" ++ copied,    copied ++ "\n\n" ++ caller,
        caller_copy ++ "\n\n" ++ leaf,
    }, 0..) |source, id| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var samples = [_]DispositionSample{
                .{ .declaration = @intCast(id % 2), .offset = 1, .observe_call = true },
            };
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, &samples)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            try expect(samples[0].batch == null and samples[0].verdict == .unproved and samples[0].projection == null);
            try expect(samples[0].observed_input == null);
            try std.testing.expectEqual(@as(?u32, 1), samples[0].signed_input);
        }
    }

    // The two callers share one dependency, not one inverse mapping.
    // Arrange a second, shorter mapping between them in the other order.
    for ([_][]const u8{
        caller ++ "\n\n" ++ leaf ++ "\n\n" ++ quote,
        copied ++ "\n\n" ++ quote ++ "\n\n" ++ units ++ "\n\n" ++ caller,
    }, 0..) |source, id| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var samples = [_]DispositionSample{
                .{ .declaration = if (id == 0) 0 else 4, .offset = 1 },
                .{ .declaration = if (id == 0) 2 else 1, .offset = 1 },
                .{ .declaration = 2, .offset = 1 },
            };
            const actual = samples[0 .. 2 + id];
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, actual)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            for (actual, 0..) |sample, i| {
                try expect(sample.observed_input == null);
                try std.testing.expectEqual(@as(?u32, @intFromBool(i == 0)), sample.signed_input);
            }
        }
    }

    // At the sole terminal the first receipt has been signed, but only
    // the second result is consumed. Inspect both after graph settlement.
    for ([_][]const u8{ ordered ++ "\n\n" ++ leaf, copied ++ "\n\n" ++ ordered ++ "\n\n" ++ quote }, 0..) |source, id| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var samples = [_]DispositionSample{
                .{ .declaration = @intCast(id), .offset = 1 },
                .{ .declaration = @intCast(id), .offset = 2 },
            };
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, &samples)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            for (samples, 0..) |sample, i| {
                try expect(sample.observed_input == null);
                try std.testing.expectEqual(@as(?u32, @intFromBool(i == 0)), sample.signed_input);
                try std.testing.expectEqual(@as(?bool, i == 0), sample.retained);
            }
        }
    }
}

test "text dispatch: signed leaf samples distinguish the original formal from a copy" {
    const a = std.testing.allocator;
    const expect = std.testing.expect;
    const source =
        \\@export base_price(base: i32, tax: i32) -> i32:
        \\    return base
        \\@export pick_quantity(packed: u32, shipped: u32, due: u32) -> u32:
        \\    amount = shipped
        \\    return amount
        \\@export item_fee(total: u64, fee: i32, units: u32) -> i32:
        \\    amount = fee
        \\    return amount
        \\
    ;
    var flat = try @import("../flattener.zig").flatten(a, source);
    defer flat.deinit(a);
    for ([_]usize{ 1, 2 }) |jobs| {
        var samples = [_]DispositionSample{
            .{ .declaration = 2, .offset = 2 },
            .{ .declaration = 0, .offset = 1 },
            .{ .declaration = 1, .offset = 2 },
            .{ .declaration = 1, .offset = 1 },
        };
        var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, &samples)) {
            .ok => |ok| ok,
            .trap => return error.TestUnexpectedResult,
        };
        defer out.checked.deinit(a);
        try out.admission.requireStrict(flat.instructions, &out.checked);
        for (samples[0..3], [_]u32{ 1, 0, 1 }, [_]u32{ 3, 0, 3 }) |sample, formal, dest| {
            const actual = sample.projection orelse return error.TestUnexpectedResult;
            const decl = out.checked.function_sigs[sample.declaration];
            try expect(sample.verdict == .unproved and actual.declaration == decl.id);
            try expect(actual.formal == formal and actual.symbol == decl.param_ids[formal]);
            try expect(actual.ty == decl.params[formal].ty and actual.ty == decl.return_ty);
            try expect(actual.result_slot == dest and actual.result_symbol == decl.reg_ids[dest]);
            try expect(if (dest == formal) actual.copied_at == null else actual.copied_at == 1);
        }
        try expect(samples[3].projection == null);
    }
}

test "text dispatch: observe only signed dispositions before releasing batch evidence" {
    const expect = std.testing.expect;
    const Q = DispositionSample;
    const Control = struct {
        fn observe(source: []const u8, jobs: usize, samples: []Q, strict: bool) !void {
            const a = std.testing.allocator;
            var flat = try @import("../flattener.zig").flatten(a, source);
            defer flat.deinit(a);
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, samples)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            if (!strict) {
                try expect(out.admission == .compatibility);
                try out.admission.require(flat.instructions, &out.checked);
                // Same first body and same release opcodes, but neither
                // annotation can issue (or inherit) a signed expectation.
                for (samples) |sample| {
                    try expect(sample.declaration == 0 and sample.verdict == .unproved);
                    try expect(out.checked.annotated[sample.offset].base.kind == .release);
                }
                return;
            }
            try out.admission.requireStrict(flat.instructions, &out.checked);
            // Only now look at the returned annotations. The two distinct
            // cleanup expectations deliberately correspond to the same opcode.
            for (samples) |sample| if (sample.verdict == .expected) {
                const row = sample.verdict.expected;
                const actual = out.checked.annotated[row.annotation];
                try expect(actual.base.kind == (if (row.effect == .handoff) inst.InstKind.call else inst.InstKind.release));
                const subject = if (row.effect == .end_view) row.effect.end_view.view else row.holder.place;
                var matches: usize = 0;
                for (actual.delta.changes) |edit| matches += @intFromBool(edit.reg == subject);
                try expect(matches == 1);
            };
        }
    };
    for ([_]usize{ 1, 2 }) |jobs| {
        var direct = [_]Q{ .{ .declaration = 0, .offset = 3 }, .{ .declaration = 0, .offset = 4 }, .{ .declaration = 0, .offset = 5 } };
        const basic =
            \\@export route_by_basic(weight: u64) -> u64:
            \\    parcel = alloc 8
            \\    ticket = &parcel
            \\    !ticket
            \\    !parcel
            \\    return weight
        ;
        try Control.observe(basic, jobs, &direct, true);
        const end = try direct[0].disposition();
        const drop = try direct[1].disposition();
        try expect(end.effect == .end_view and drop.effect == .release and drop.effect.release == null);
        try expect(std.meta.eql(end.holder, drop.holder) and end.effect.end_view.generation != drop.holder.generation);
        try expect(direct[2].verdict == .unproved); // no disposition witness at the scalar return
        try Control.observe(basic ++ "\n\n@export flat_fee(value: i64) -> i64:\n    return 7\n", jobs, direct[0..2], false);

        var arms = [_]Q{ .{ .declaration = 0, .offset = 4 }, .{ .declaration = 0, .offset = 7 } };
        try Control.observe(
            \\@export service_fee(priority: u8) -> u16:
            \\    parcel = alloc 8
            \\    br priority -> L_EXPRESS, L_BASIC
            \\L_BASIC:
            \\    !parcel
            \\    return 3
            \\L_EXPRESS:
            \\    !parcel
            \\    return 7
        , jobs, &arms, true);
        const left = try arms[0].disposition();
        const right = try arms[1].disposition();
        try expect(std.meta.eql(left.holder, right.holder) and left.annotation != right.annotation);
        try expect(left.effect == .release and right.effect == .release);
        try expect(left.effect.release != null and right.effect.release != null and left.effect.release != right.effect.release);

        var call_sites = [_]Q{ .{ .declaration = 1, .offset = 2 }, .{ .declaration = 0, .offset = 1 } };
        try Control.observe(
            \\@credit(^voucher: ptr) -> u32:
            \\    !voucher
            \\    return 3
            \\
            \\@export deposit() -> u32:
            \\    parcel = alloc 8
            \\    balance = call @credit(^parcel)
            \\    return balance
        , jobs, &call_sites, true);
        const send = try call_sites[0].disposition();
        const leaf = try call_sites[1].disposition();
        try expect(send.effect == .handoff and leaf.effect == .release);
        try expect(send.holder.declaration != leaf.holder.declaration and send.effect.handoff.ordinal == 0);
        try expect(send.effect.handoff.target.declaration == leaf.holder.declaration);
    }
}

test "text dispatch: ordered calls project two handoffs or two caller releases, never the reads" {
    const a = std.testing.allocator;
    const expect = std.testing.expect;
    const transfers =
        \\@credit(^voucher: ptr) -> u32:
        \\    !voucher
        \\    return 3
        \\
        \\@export deposit_pair() -> u32:
        \\    parcel = alloc 8
        \\    balance = call @credit(^parcel)
        \\    payment_slip = alloc 8
        \\    charged = call @credit(^payment_slip)
        \\    return charged
    ;
    const visits =
        \\@inspect_fee(&tag: ptr) -> u64:
        \\    fee = load tag+0 as u64
        \\    return fee
        \\
        \\@export price_pair(value: u64) -> u64:
        \\    parcel = alloc 8
        \\    store parcel+0, value as u64
        \\    quoted = call @inspect_fee(&parcel)
        \\    !parcel
        \\    invoice = alloc 8
        \\    store invoice+0, value as u64
        \\    charge = call @inspect_fee(&invoice)
        \\    !invoice
        \\    return charge
    ;
    for ([_][]const u8{ transfers, visits }, [_]bool{ true, false }) |source, moved| {
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            var samples = [_]DispositionSample{
                .{ .declaration = 1, .offset = if (moved) 4 else 8 },
                .{ .declaration = 1, .offset = if (moved) 2 else 4 },
                .{ .declaration = 1, .offset = if (moved) 1 else 3 },
                .{ .declaration = 1, .offset = if (moved) 3 else 7 },
                .{ .declaration = 1, .offset = if (moved) 5 else 9 },
                .{ .declaration = 0, .offset = 1 },
            };
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, &samples)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            const first = try samples[1].disposition();
            const second = try samples[0].disposition();
            try expect(first.holder.root != second.holder.root and first.holder.generation != second.holder.generation);
            try expect(first.holder.place != second.holder.place and first.annotation < second.annotation);
            const body = out.checked.annotated;
            for ([_]DispositionSample.Expected{ first, second }, 0..) |row, i| {
                const link = row.ordered orelse return error.TestUnexpectedResult;
                try expect(row.holder.declaration == 1 and link.ordinal == i and link.target.declaration == 0);
                try expect(link.target.symbol == out.checked.function_sigs[0].param_ids[0]);
                try expect(body[link.call].base.kind == .call and link.terminal == body.len - 1);
                const actual = body[row.annotation];
                if (moved) {
                    try expect(row.effect == .handoff and row.annotation == link.call);
                    try expect(row.effect.handoff.ordinal == i and std.meta.eql(row.effect.handoff.target, link.target));
                    try expect(actual.delta.changes.len == 2);
                    try expect(samples[2 + i].verdict == .unproved); // no sample for acquisition
                } else {
                    try expect(row.effect == .release and row.effect.release == null and row.annotation == link.call + 1);
                    try expect(actual.base.kind == .release and actual.delta.changes.len == 1);
                    const read = samples[2 + i];
                    try expect(read.verdict == .no_disposition);
                    const kept = read.verdict.no_disposition;
                    try expect(kept.annotation == link.call and kept.annotation < row.annotation);
                    const read_edits = body[kept.annotation].delta.changes;
                    try expect(read_edits.len == 1 and read_edits[0].reg != row.holder.place);
                    try expect(std.meta.eql(kept.later_release, row));
                    try expect(!std.meta.eql(kept.later_release, if (i == 0) second else first));
                    try std.testing.expectError(error.NoDispositionAtSite, read.disposition());
                    try expect(read.onQuestion(.early) == .unproved);
                }
                try expect(actual.delta.changes[0].reg == row.holder.place);
            }
            // Unobserved sites cannot inherit the signed read decision.
            try std.testing.expectError(error.UnprovedDisposition, samples[4].disposition());
            if (moved) {
                const leaf = try samples[5].disposition();
                try expect(leaf.holder.declaration == 0 and leaf.effect == .release and leaf.ordered == null);
            } else try expect(samples[5].verdict == .unproved);
        }
    }
}

test "text dispatch: a sealed question projects only the settled prefix onto early return" {
    const expect = std.testing.expect;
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
    for ([_][]const u8{ caller ++ "\n\n" ++ leaf, leaf ++ "\n\n" ++ caller }, 0..) |source, index| {
        const id: u32 = @intCast(index);
        var flat = try @import("../flattener.zig").flatten(a, source);
        defer flat.deinit(a);
        for ([_]usize{ 1, 2 }) |jobs| {
            // Ask out of order, including two non-disposition positions.
            var samples = [_]DispositionSample{
                .{ .declaration = id, .offset = 6 },
                .{ .declaration = id, .offset = 4 },
                .{ .declaration = id, .offset = 2 },
                .{ .declaration = id, .offset = 7 },
            };
            var out = switch (try verifyPlanned(a, flat.instructions, flat.const_decls, .{ .jobs = jobs }, &samples)) {
                .ok => |ok| ok,
                .trap => return error.TestUnexpectedResult,
            };
            defer out.checked.deinit(a);
            try out.admission.requireStrict(flat.instructions, &out.checked);
            const first = try samples[2].disposition();
            const last = try samples[0].disposition();
            const prefix = first.question orelse return error.TestUnexpectedResult;
            const suffix = last.question orelse return error.TestUnexpectedResult;
            try expect(prefix.segment == .shared_prefix and suffix.segment == .success_only);
            try expect(prefix.target.declaration == 1 - id and std.meta.eql(prefix.target, suffix.target));
            try expect(prefix.cutoff == suffix.cutoff and prefix.terminal == suffix.terminal);
            try expect(first.annotation < prefix.cutoff and prefix.cutoff < last.annotation and last.annotation < prefix.terminal);
            try expect(first.holder.root != last.holder.root and first.holder.generation != last.holder.generation);
            for ([_]DispositionSample.Expected{ first, last }) |row| {
                try expect(row.holder.declaration == id and row.effect == .release);
                const actual = out.checked.annotated[row.annotation];
                try expect(actual.base.kind == .release and actual.delta.changes.len == 1);
                try expect(actual.delta.changes[0].reg == row.holder.place);
            }
            try expect(samples[2].onQuestion(.early) == .expected and samples[2].onQuestion(.success) == .expected);
            try expect(samples[0].onQuestion(.early) == .outside_path and samples[0].onQuestion(.success) == .expected);
            for ([_]usize{ 1, 3 }) |i| {
                try expect(samples[i].onQuestion(.early) == .unproved and samples[i].onQuestion(.success) == .unproved);
            }
        }
    }
}
