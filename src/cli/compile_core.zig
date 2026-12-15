const std = @import("std");
const CompileOptions = @import("types.zig").CompileOptions;
const CompileResult = @import("types.zig").CompileResult;
const CompileMemoryMetrics = @import("types.zig").CompileMemoryMetrics;
const MemoryStageReporterContext = @import("types.zig").MemoryStageReporterContext;
const flattener = @import("../flattener.zig");
const fn_size_guard = @import("../fn_size_guard.zig");
const incr_verify = @import("../incr_verify.zig");
const manifest = @import("../pkg/manifest.zig");
const pkg_resolver = @import("../pkg/resolver.zig");
const pkg_workspace = @import("../pkg/workspace.zig");
const pruneSabFlatToSelectedTests = @import("cache.zig").pruneSabFlatToSelectedTests;
const referee = @import("../referee.zig");
const sab = @import("../sab.zig");
const setFile = @import("trap_errors.zig").setFile;
const sio = @import("sio");
const stdRootFromEnv = @import("cache.zig").stdRootFromEnv;
const trap = @import("../common/trap.zig");
const trapFromFlattenError = @import("trap_errors.zig").trapFromFlattenError;
const trapFromPackagePreflightError = @import("trap_errors.zig").trapFromPackagePreflightError;
const verifyProjectPackageState = @import("package.zig").verifyProjectPackageState;
const computeCompileMetrics = @import("compile.zig").computeCompileMetrics;
const defaultStableImportRoots = @import("compile.zig").defaultStableImportRoots;
const elapsedNs = @import("compile.zig").elapsedNs;
const freeOwnedStringSlice = @import("compile.zig").freeOwnedStringSlice;
const loadSabFlat = @import("compile.zig").loadSabFlat;
const loadSource = @import("compile.zig").loadSource;
const manifestDependencies = @import("compile.zig").manifestDependencies;
const manifestPluginImportRoots = @import("compile.zig").manifestPluginImportRoots;
const reportPluginImportDiagnostic = @import("compile.zig").reportPluginImportDiagnostic;
const reportVerifierMemoryStage = @import("compile.zig").reportVerifierMemoryStage;
const resolveProjectFromSourcePath = @import("compile.zig").resolveProjectFromSourcePath;
const trustedSabVerifyOk = @import("compile.zig").trustedSabVerifyOk;
const proof_elim = @import("../proof_elim/pass.zig");
const verifyModeByte = @import("compile.zig").verifyModeByte;
const writeMemoryStageSampleForOptions = @import("compile.zig").writeMemoryStageSampleForOptions;

const CompileOk = @import("types.zig").CompileOk;
const Source = struct { source_path: []const u8, options: CompileOptions };

const NativeSource = @import("text_unit.zig").NativeSource;
const EmitKind = @import("text_unit.zig").Product(@import("types.zig").LibContract, @import("types.zig").LibKind, @import("../test_meta.zig").TestSelection);
const NativeRequest = struct {
    kind: EmitKind,
    source: Source,
    debug: bool,
    optimization: @import("../driver/zigcc.zig").Optimization,
    incremental: bool,
};

// A distinct result type prevents using compileSource or a check-only
// producer here. The text route can only return .ok after verify succeeds.
const NativeModule = struct {
    product: CompileOk,
    admission: @import("../verifier/text_schedule.zig").Admission,

    fn borrow(self: *const NativeModule, options: *const CompileOptions) !*const CompileOk {
        try self.admission.requireFor(self.product.flat.instructions, &self.product.verified, options.strict_text);
        return &self.product;
    }
};
const VerifiedNative = union(enum) { ok: NativeModule, trap: trap.TrapReport };
fn verifyNative(allocator: std.mem.Allocator, request: NativeRequest) !VerifiedNative {
    return compileFor(allocator, .text_native, request.source);
}

pub const NativeJob = @import("text_unit.zig").Job(NativeRequest, VerifiedNative, verifyNative);

// Keep the existing binary route disjoint. Neither a plain CompileResult
// nor a verdict-shell VerifyOk can be passed to the text lowering seam.
const NativeInput = union(enum) {
    text: NativeJob.Unit,
    binary: CompileOk,

    // Consume once per module, before any sharding. All emit workers
    // borrow the same checked result, never a separate receipt or flat.
    pub fn take(self: *NativeInput, allocator: std.mem.Allocator, job: *NativeJob, comptime kind: std.meta.Tag(EmitKind), stderr: anytype) !?*const CompileOk {
        if (std.meta.activeTag(job.request.kind) != kind) return error.WrongCompilation;
        const binary = NativeSource.classify(job.request.source.source_path) == .binary;
        const result: *const CompileOk = switch (self.*) {
            .text => |*unit| if (!binary) try (try unit.take(job)).borrow(&job.request.source.options) else return error.WrongCompilation,
            .binary => |*other| if (binary and job.request.source.options.strict_text == null) other else return error.WrongCompilation,
        };
        // First-emission credential, minted while the flat input is live:
        // a strict request yields a seal only from this module's permit.
        switch (self.*) {
            .text => |*unit| {
                const product = &unit.payload.product;
                product.emit_credential = try @import("types.zig").EmitCredential.mint(unit.payload.admission, product.flat.instructions, &product.verified, job.request.source.options.strict_text);
            },
            .binary => |*other| other.emit_credential = @import("types.zig").EmitCredential.defaultMode(&other.verified),
        }
        const cmd = switch (kind) {
            .object => "sa build-obj",
            .executable => "sa build-exe",
            .library => "sa build-lib",
            .test_inspection => "sa test",
        };
        @import("compile.zig").rejectNpmBindsUnlessJs(cmd, &result.flat, stderr) catch return null;

        // Keep the original executable memory seam: after the last flat
        // inspection, drop only the redundant instruction store. Shared
        // base fields live until all emit workers are joined and deinit
        // releases them through the checked annotations.
        if (kind == .executable) switch (self.*) {
            .text => |*unit| unit.payload.product.releaseFlatInstructions(allocator),
            .binary => |*other| other.releaseFlatInstructions(allocator),
        };
        return result;
    }

    pub fn deinit(self: *NativeInput, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .text => |*unit| unit.payload.product.deinit(allocator),
            .binary => |*result| result.deinit(allocator),
        }
    }
};

const NativeResult = union(enum) { ok: NativeInput, trap: trap.TrapReport };

pub fn compileNative(allocator: std.mem.Allocator, job: *NativeJob) !NativeResult {
    const source = job.request.source;
    if (NativeSource.classify(source.source_path) == .binary) {
        return switch (try compileSource(allocator, source.source_path, source.options)) {
            .ok => |ok| .{ .ok = .{ .binary = ok } },
            .trap => |report| .{ .trap = report },
        };
    }
    return switch (try job.run(allocator)) {
        .ok => |unit| .{ .ok = .{ .text = unit } },
        .trap => |report| .{ .trap = report },
    };
}

// A caller chooses its route before consulting project metadata. Keep
// compatibility products out of NativeInput and never retry a failed
// inspection via compileSource. Both routes own exactly one result.
pub const TestCompilation = union(enum) {
    inspection: NativeJob,
    existing: Source,

    const Input = union(enum) {
        inspection: NativeInput,
        existing: CompileOk,

        pub fn deinit(self: *Input, allocator: std.mem.Allocator) void {
            switch (self.*) {
                inline else => |*module| module.deinit(allocator),
            }
        }

        pub fn take(self: *Input, allocator: std.mem.Allocator, request: *TestCompilation, stderr: anytype) !?*const CompileOk {
            switch (self.*) {
                .inspection => |*unit| {
                    if (request.* != .inspection) return error.WrongCompilation;
                    return unit.take(allocator, &request.inspection, .test_inspection, stderr);
                },
                .existing => |*product| {
                    if (request.* != .existing) return error.WrongCompilation;
                    @import("compile.zig").rejectNpmBindsUnlessJs("sa test", &product.flat, stderr) catch return null;
                    return product;
                },
            }
        }
    };

    const Result = union(enum) { ok: Input, trap: trap.TrapReport };

    pub fn run(self: *TestCompilation, allocator: std.mem.Allocator) !Result {
        switch (self.*) {
            .inspection => |*job| {
                if (job.request.kind != .test_inspection or NativeSource.classify(job.request.source.source_path) != .text)
                    return error.WrongCompilation;
                return switch (try compileNative(allocator, job)) {
                    .ok => |unit| .{ .ok = .{ .inspection = unit } },
                    .trap => |report| .{ .trap = report },
                };
            },
            .existing => |source| return switch (try compileSource(allocator, source.source_path, source.options)) {
                .ok => |product| .{ .ok = .{ .existing = product } },
                .trap => |report| .{ .trap = report },
            },
        }
    }
};

pub fn compileSource(allocator: std.mem.Allocator, source_path: []const u8, options: CompileOptions) !CompileResult {
    return compileFor(allocator, .general, .{ .source_path = source_path, .options = options });
}

const Consumer = enum { general, text_native };

fn compileFor(
    allocator: std.mem.Allocator,
    comptime consumer: Consumer,
    source_request: Source,
) !if (consumer == .text_native) VerifiedNative else CompileResult {
    const source_path = source_request.source_path;
    const options = source_request.options;
    if (consumer != .text_native and options.strict_text != null) return error.UnsupportedStrictTextMode;
    var memory_metrics: ?CompileMemoryMetrics = if (options.mem_report) .{} else null;
    if (memory_metrics) |*memory| {
        memory.recordStart();
        try writeMemoryStageSampleForOptions(options, "start", memory.start_rss_bytes, null);
    }

    const total_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    if (consumer == .general and std.mem.endsWith(u8, source_path, ".sab")) {
        const load_flat_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
        var flat = try loadSabFlat(allocator, source_path);
        errdefer flat.deinit(allocator);
        const load_flat_ns = if (load_flat_start) |start| elapsedNs(start) else null;
        const prune_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
        try pruneSabFlatToSelectedTests(allocator, &flat, options.sab_selected_test_names);
        const prune_ns = if (prune_start) |start| elapsedNs(start) else null;
        if (try fn_size_guard.check(allocator, &flat, source_path, options.fn_size, options.diagnostic_writer)) |size_trap| {
            flat.deinit(allocator);
            return .{ .trap = size_trap };
        }
        const verify_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
        if (options.sab_skip_verify and options.sab_selected_test_names.len != 0) {
            const trusted = try trustedSabVerifyOk(allocator, &flat);
            const verify_ns = if (verify_start) |start| elapsedNs(start) else null;
            if (options.profile) {
                var null_buf: [64]u8 = undefined;
                var null_discarding: std.Io.Writer.Discarding = .init(&null_buf);
                const writer = options.diagnostic_writer orelse &null_discarding.writer;
                try writer.print(
                    "profile sab load_flat={d:.3}ms prune={d:.3}ms verify={d:.3}ms trusted=1\n",
                    .{
                        @as(f64, @floatFromInt(load_flat_ns orelse 0)) / 1_000_000.0,
                        @as(f64, @floatFromInt(prune_ns orelse 0)) / 1_000_000.0,
                        @as(f64, @floatFromInt(verify_ns orelse 0)) / 1_000_000.0,
                    },
                );
            }
            return .{ .ok = .{ .flat = flat, .verified = trusted, .metrics = computeCompileMetrics(&flat, &trusted, if (options.profile) .{ .load_ns = load_flat_ns orelse 0, .setup_ns = 0, .flatten_ns = prune_ns orelse 0, .verify_ns = verify_ns orelse 0, .total_ns = if (total_start) |start| elapsedNs(start) else null } else null, memory_metrics) } };
        }
        const verified = try referee.verifyWithOptions(allocator, flat.instructions, flat.const_decls, .{
            .jobs = options.jobs,
            .stage_reporter = null,
            .predecoded_symbol_names = flat.symbols.names.items,
            .predecoded_function_sigs = flat.function_sigs,
            .check_exit_leaks = options.sab_selected_test_names.len == 0,
            .default_immutable = options.default_immutable,
        });
        const verify_ns = if (verify_start) |start| elapsedNs(start) else null;
        if (options.profile) {
            var null_buf: [64]u8 = undefined;
            var null_discarding: std.Io.Writer.Discarding = .init(&null_buf);
            const writer = options.diagnostic_writer orelse &null_discarding.writer;
            try writer.print(
                "profile sab load_flat={d:.3}ms prune={d:.3}ms verify={d:.3}ms\n",
                .{
                    @as(f64, @floatFromInt(load_flat_ns orelse 0)) / 1_000_000.0,
                    @as(f64, @floatFromInt(prune_ns orelse 0)) / 1_000_000.0,
                    @as(f64, @floatFromInt(verify_ns orelse 0)) / 1_000_000.0,
                },
            );
        }
        return switch (verified) {
            .ok => |ok| blk: {
                const digest = incr_verify.hashInstructionsMode(flat.instructions, verifyModeByte(options.default_immutable));
                incr_verify.recordVerified(digest, "build-exe");
                break :blk .{ .ok = .{ .flat = flat, .verified = ok, .metrics = computeCompileMetrics(&flat, &ok, if (options.profile) .{ .load_ns = 0, .setup_ns = 0, .flatten_ns = 0, .verify_ns = 0, .total_ns = if (total_start) |start| elapsedNs(start) else null } else null, memory_metrics) } };
            },
            .trap => |report| {
                var r = report;
                if (r.file == null) setFile(&r, source_path);
                flat.deinit(allocator);
                return .{ .trap = r };
            },
        };
    }
    const load_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    const source = try loadSource(allocator, source_path);
    defer allocator.free(source);
    const load_ns = if (load_start) |start| elapsedNs(start) else 0;
    if (memory_metrics) |*memory| {
        memory.recordAfterLoad();
        try writeMemoryStageSampleForOptions(options, "after_load", memory.after_load_rss_bytes, memory.start_rss_bytes);
    }

    const setup_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    var resolution = if (options.project_root) |project_root|
        try pkg_workspace.resolveFromRootPath(allocator, project_root, .{ .request = options.package_name })
    else
        try resolveProjectFromSourcePath(allocator, source_path, options.package_name);
    defer resolution.deinit(allocator);

    const project_root = resolution.workspace_root;
    const member_root = resolution.member_root;
    const std_root = try stdRootFromEnv(allocator);
    defer allocator.free(std_root);

    const project_manifest = resolution.effective_manifest;

    var dependency_slice: []pkg_resolver.Dependency = &.{};
    defer if (dependency_slice.len != 0) allocator.free(dependency_slice);

    var plugin_import_roots: []const []const u8 = &.{};
    defer if (plugin_import_roots.len != 0) freeOwnedStringSlice(allocator, plugin_import_roots);
    const stable_import_roots = try defaultStableImportRoots(allocator, member_root);
    defer freeOwnedStringSlice(allocator, stable_import_roots);

    if (project_manifest) |*m| {
        verifyProjectPackageState(allocator, project_root, m.*, options) catch |err| {
            if (trapFromPackagePreflightError(err)) |report| {
                return .{ .trap = report };
            }
            return err;
        };
        dependency_slice = try manifestDependencies(m, allocator);
        plugin_import_roots = try manifestPluginImportRoots(m, allocator);
    }

    const package_grants: []const manifest.RequireEntry = if (project_manifest) |*m| m.requires else &.{};

    var error_ctx: flattener.ErrorContext = .{};
    const resolve_ctx = flattener.ResolveContext{
        .dependencies = dependency_slice,
        .options = .{
            .project_root = project_root,
            .std_root = std_root,
            .offline = options.offline,
            .plugin_import_roots = plugin_import_roots,
            .stable_import_roots = stable_import_roots,
            .diagnostics = &reportPluginImportDiagnostic,
        },
    };
    const setup_ns = if (setup_start) |start| elapsedNs(start) else 0;
    if (memory_metrics) |*memory| {
        memory.recordAfterSetup();
        try writeMemoryStageSampleForOptions(options, "after_setup", memory.after_setup_rss_bytes, memory.after_load_rss_bytes);
    }

    const flatten_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    var flat = flattener.flattenFileWithContextAndPackages(allocator, source_path, source, &error_ctx, resolve_ctx) catch |err| {
        return .{ .trap = trapFromFlattenError(source_path, source, err, flattener.errorReport(&error_ctx)) };
    };
    errdefer flat.deinit(allocator);
    const flatten_ns = if (flatten_start) |start| elapsedNs(start) else 0;
    if (memory_metrics) |*memory| {
        memory.recordAfterFlatten();
        try writeMemoryStageSampleForOptions(options, "after_flatten", memory.after_flatten_rss_bytes, memory.after_setup_rss_bytes);
    }

    // Loud rejection before hashing/verification/emission (51d).
    if (try fn_size_guard.check(allocator, &flat, source_path, options.fn_size, options.diagnostic_writer)) |size_trap| {
        flat.deinit(allocator);
        return .{ .trap = size_trap };
    }

    var null_buf: [64]u8 = undefined;
    var null_discarding: std.Io.Writer.Discarding = .init(&null_buf);
    var verifier_stage_context = MemoryStageReporterContext{
        .writer = options.diagnostic_writer orelse &null_discarding.writer,
        .memory = if (memory_metrics) |*memory| memory else null,
        .previous_rss_bytes = if (memory_metrics) |memory| memory.after_flatten_rss_bytes else null,
        .peak_rss_bytes = if (memory_metrics) |memory| memory.peak_rss_bytes else null,
        .live = options.mem_report_live,
        .timing_live = options.profile,
        .timing_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null,
    };
    const verifier_stage_reporter: ?referee.VerifyStageReporter = if (options.mem_report or options.profile)
        .{ .context = &verifier_stage_context, .report_fn = reportVerifierMemoryStage }
    else
        null;

    const verify_start = if (options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    // Proof elimination (jihoo 01 prototype): remove bounds checks proved
    // from loop-head conditions. Runs after flattening and before the
    // content hash and verification, so the referee backstops it. Kill
    // switch: PROOF_ELIM=0. PROOF_ELIM_REPORT=<path> writes a
    // per-function report. The .sab path is out of scope.
    if (proof_elim.isEnabled(allocator)) {
        const elim_report = try proof_elim.runProofElim(allocator, flat.instructions, flat.function_sigs, flat.test_sigs, &flat.symbols);
        defer allocator.free(elim_report.funcs);
        if (elim_report.removed > 0) {
            const elim_writer = options.diagnostic_writer orelse &null_discarding.writer;
            elim_writer.print("proof-elim: removed {d} bounds checks ({d} proven of {d} target-class, {d} checks in {d} functions)\n", .{ elim_report.removed, elim_report.proven, elim_report.target, elim_report.checks, elim_report.functions }) catch {};
        }
        if (sio.getEnvVarOwned(allocator, "PROOF_ELIM_REPORT") catch null) |report_path| {
            defer allocator.free(report_path);
            if (report_path.len > 0) {
                const text = proof_elim.reportText(allocator, &elim_report) catch null;
                if (text) |t| {
                    defer allocator.free(t);
                    const f = sio.cwd().createFile(report_path, .{ .truncate = true }) catch null;
                    if (f) |file| {
                        defer file.close();
                        file.writeAll(t) catch {};
                    }
                }
            }
        }
    }

    const verifier = @import("compile.zig").SourceVerifier.text;
    const content_hash = verifier.digest(&flat, options.default_immutable);
    // All ordinary text consumers need this request's real verification
    // result. A marker carries neither the current obligations nor their
    // annotations; use it for metrics and to avoid rewriting the marker.
    const verdict_hit = incr_verify.isVerified(content_hash, "build-exe");
    const verify_options: referee.VerifyOptions = .{ .jobs = options.jobs, .package_grants = package_grants, .stage_reporter = verifier_stage_reporter, .default_immutable = options.default_immutable };
    const verified = if (consumer == .text_native)
        try @import("../verifier/free_annotated_slice.zig").verifyForEmission(allocator, flat.instructions, flat.const_decls, verify_options)
    else
        try verifier.verify(allocator, &flat, verify_options);
    const verify_ns = if (verify_start) |start| elapsedNs(start) else 0;
    if (memory_metrics) |*memory| {
        memory.updatePeak(verifier_stage_context.peak_rss_bytes);
        memory.recordAfterVerify();
        try writeMemoryStageSampleForOptions(options, "after_verify", memory.after_verify_rss_bytes, memory.after_flatten_rss_bytes);
        memory.recordEnd();
    }

    return switch (verified) {
        .ok => |output| blk: {
            var ok = if (consumer == .text_native) output.checked else output;
            // Refuse a missing permit before recording a verdict or
            // making the job ready. The exact job rechecks the binding
            // at take(), before releasing any instruction storage.
            if (consumer == .text_native and options.strict_text != null) {
                errdefer ok.deinit(allocator);
                try output.admission.requireFor(flat.instructions, &ok, options.strict_text);
            }
            if (!verdict_hit) incr_verify.recordVerified(content_hash, "build-exe");
            var metrics = computeCompileMetrics(&flat, &ok, if (options.profile) .{ .load_ns = load_ns, .setup_ns = setup_ns, .flatten_ns = flatten_ns, .verify_ns = verify_ns, .total_ns = if (total_start) |start| elapsedNs(start) else null } else null, memory_metrics);
            metrics.cache = .{ .kind = "verdict", .hit = verdict_hit };
            const product: CompileOk = .{ .flat = flat, .verified = ok, .metrics = metrics };
            if (consumer == .text_native) break :blk .{ .ok = .{ .product = product, .admission = output.admission } };
            break :blk .{ .ok = product };
        },
        .trap => |report| {
            var r = report;
            if (r.file == null) {
                setFile(&r, source_path);
            }
            flat.deinit(allocator);
            return .{ .trap = r };
        },
    };
}
