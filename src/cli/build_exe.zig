const std = @import("std");
const recordMetricMemoryEnd = @import("compile.zig").recordMetricMemoryEnd;
const CompileMetrics = @import("types.zig").CompileMetrics;
const NativeSource = @import("text_unit.zig").NativeSource;
const projectCacheHit = @import("compile.zig").projectCacheHit;
const writeMemoryStageSampleForOptions = @import("compile.zig").writeMemoryStageSampleForOptions;
const intermediateArtifactPath = @import("build_lib.zig").intermediateArtifactPath;
const recordMetricMemoryAfterEmit = @import("compile.zig").recordMetricMemoryAfterEmit;
const computeProjectBuildKey = @import("compile.zig").computeProjectBuildKey;
const elapsedNs = @import("compile.zig").elapsedNs;
const ProjectCacheKey = @import("types.zig").ProjectCacheKey;
const sizeBitsForTriple = @import("compile.zig").sizeBitsForTriple;
const loadProjectContext = @import("compile.zig").loadProjectContext;
const ensureParentDir = @import("compile.zig").ensureParentDir;
const stageTimingEnabled = @import("compile.zig").stageTimingEnabled;
const projectRootFromSourcePath = @import("compile.zig").projectRootFromSourcePath;
const printTrapReport = @import("errors.zig").printTrapReport;
const compileSource = @import("compile.zig").compileSource;
const CompileOptions = @import("types.zig").CompileOptions;
const WasmTarget = @import("types.zig").WasmTarget;
const builtin = @import("builtin");
const sio = @import("sio");
const build_options = @import("build_options");
const flattener = @import("../flattener.zig");
const emit_js = @import("../emit_js.zig");
const emit_c = @import("../emit_c.zig");
const emit_x86 = @import("../emit_x86/mod.zig");
const build_asm_link = @import("build_asm_link.zig");
const emit_llvm_llvmc = @import("../emit_llvm_llvmc.zig");
const emit_options = @import("../emit_options.zig");
const driver = @import("../driver/zigcc.zig");
const bc2sa = @import("../llvm2sa.zig");
const layout = @import("../layout.zig");
const sab = @import("../sab.zig");
const plugins = @import("../plugins.zig");
const DiagnosticsMode = @import("types.zig").DiagnosticsMode;
const BuildCacheKind = @import("types.zig").BuildCacheKind;
const CompileMemoryMetrics = @import("types.zig").CompileMemoryMetrics;
const memoryEndPrevious = @import("types.zig").memoryEndPrevious;
const finishProfileMetrics = @import("types.zig").finishProfileMetrics;
const printStageTiming = @import("types.zig").printStageTiming;
const writeSuccessDiagnostics = @import("errors.zig").writeSuccessDiagnostics;
const rejectNpmBindsUnlessJs = @import("compile.zig").rejectNpmBindsUnlessJs;
const stdRootFromEnv = @import("cache.zig").stdRootFromEnv;
const saStdArchivePathForTarget = @import("compile.zig").saStdArchivePathForTarget;
const attachBackendIrMetrics = @import("compile.zig").attachBackendIrMetrics;
const cguSeqShardCount = @import("compile.zig").cguSeqShardCount;
const recordMetricMemoryAfterLink = @import("compile.zig").recordMetricMemoryAfterLink;
const printLlvmcEmitError = @import("errors.zig").printLlvmcEmitError;
const CompileOk = @import("types.zig").CompileOk;
const cguForceParallel = @import("compile.zig").cguForceParallel;
const projectCacheStore = @import("cache.zig").projectCacheStore;
const computeFunctionObjectKey = @import("cache.zig").computeFunctionObjectKey;
const cgu_seq_fn_threshold = @import("compile.zig").cgu_seq_fn_threshold;
const DceMode = @import("../emit_options.zig").DceMode;
const projectFunctionCachePath = @import("cache.zig").projectFunctionCachePath;
const projectPathExists = @import("cache.zig").projectPathExists;
const referee = @import("../referee.zig");
const nativeSizeBits = @import("compile.zig").nativeSizeBits;
const projectFunctionCacheManifestPath = @import("cache.zig").projectFunctionCacheManifestPath;
const writeJsonString = @import("json.zig").writeJsonString;

pub fn executeBuildExe(allocator: std.mem.Allocator, source_path: []const u8, out_path: []const u8, debug: bool, optimization: driver.Optimization, incremental: bool, compile_options_in: CompileOptions, stderr: anytype, diagnostics_mode: DiagnosticsMode) !u8 {
    try compile_options_in.requireNativeTextMode(source_path, null);
    var compile_options = compile_options_in;
    if (stageTimingEnabled()) compile_options.profile = true;
    const total_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    const project_root_owned = compile_options.project_root == null;
    const project_root = compile_options.project_root orelse try projectRootFromSourcePath(allocator, source_path);
    defer if (project_root_owned) allocator.free(project_root);
    var project_context = try loadProjectContext(allocator, project_root, compile_options.package_name);
    defer project_context.deinit(allocator);
    const cache_key: ?ProjectCacheKey = if (compile_options.incremental_cache)
        try computeProjectBuildKey(allocator, &project_context, project_root, source_path, "exe", compile_options.target_triple orelse "", .build_exe, debug, optimization, false, null, true, compile_options.offline, compile_options.dce, compile_options.default_immutable, compile_options.fast_math)
    else
        null;
    const artifact_path = try intermediateArtifactPath(allocator, out_path);
    defer allocator.free(artifact_path);

    if (NativeSource.classify(source_path).wholeLookup(ProjectCacheKey, cache_key)) |key| {
        if (try projectCacheHit(allocator, project_root, .build_exe, key, artifact_path, out_path)) {
            try makeExecutable(out_path);
            if (diagnostics_mode == .json or compile_options.mem_report) {
                const metrics = CompileMetrics{ .compile_tokens = 0, .instruction_count = 0, .phases = if (compile_options.profile) .{ .load_ns = 0, .setup_ns = 0, .flatten_ns = 0, .verify_ns = 0, .emit_ns = 0, .link_ns = 0, .total_ns = if (total_start) |start| elapsedNs(start) else null } else null, .memory = cacheHitMemoryMetrics(compile_options.mem_report), .cache = .{ .kind = BuildCacheKind.build_exe.dirName(), .hit = true } };
                if (stageTimingEnabled()) printStageTiming(stderr, &metrics);
                try writeSuccessDiagnostics(stderr, metrics, diagnostics_mode);
            }
            return 0;
        }
    }

    const core = @import("compile_core.zig");
    var job = core.NativeJob{ .request = .{
        .kind = .executable,
        .source = .{ .source_path = source_path, .options = compile_options },
        .debug = debug,
        .optimization = optimization,
        .incremental = incremental,
    } };
    var compiled = try core.compileNative(allocator, &job);
    switch (compiled) {
        .trap => |report| {
            try printTrapReport(stderr, report, diagnostics_mode);
            return 1;
        },
        .ok => |*unit| {
            defer unit.deinit(allocator);
            const owned = try unit.take(allocator, &job, .executable, stderr) orelse return 1;
            var metrics = owned.metrics;
            const emit_std_root = try stdRootFromEnv(allocator);
            defer allocator.free(emit_std_root);
            const std_archive_path = saStdArchivePathForTarget(allocator, compile_options.target_triple) catch |err| {
                if (err == error.ArchiveNotFoundForTarget) {
                    try stderr.print("error: no sa_std archive for target '{s}'. Build it with:\n", .{compile_options.target_triple.?});
                    try stderr.writeAll("  zig build -Dtarget=<triple> sa-std-static\n");
                    try stderr.writeAll("then copy zig-out/lib/<libsa_std.a|sa_std.lib> to $SA_STD_DIR/<triple>/\n");
                    return 1;
                }
                return err;
            };
            defer allocator.free(std_archive_path);
            const size_bits = sizeBitsForTriple(compile_options.target_triple);

            // --incremental shares build-obj's per-function lowering.
            // Native text links this invocation's objects, even when the
            // v1 manifest already names all functions. As in the CGU path
            // we store the product without a whole-module bitcode file.
            // --target is rejected, like build-obj --incremental.
            if (incremental) {
                if (compile_options.target_triple != null) {
                    try stderr.writeAll("error: --target cannot be combined with --incremental yet\n");
                    return 1;
                }
                const incremental_key = try computeProjectBuildKey(allocator, &project_context, project_root, source_path, "obj", "", .build_obj_incremental, debug, optimization, true, null, false, compile_options.offline, compile_options.dce, compile_options.default_immutable, compile_options.fast_math);
                const incr_obj_path = try std.fmt.allocPrint(allocator, "{s}.incr.o", .{out_path});
                defer allocator.free(incr_obj_path);
                const emit_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                buildIncrementalObject(allocator, project_root, incremental_key, owned, source_path, incr_obj_path, debug, optimization, compile_options, stderr) catch |err| {
                    try printLlvmcEmitError(stderr, err, diagnostics_mode);
                    return 1;
                };
                const emit_ns = if (emit_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterEmit(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_emit", memory.after_emit_rss_bytes, memory.after_verify_rss_bytes);

                var link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer link_inputs.deinit();
                var owned_link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer {
                    for (owned_link_inputs.items) |arg| allocator.free(arg);
                    owned_link_inputs.deinit();
                }
                if (!try appendNativePluginLinkInputs(allocator, &link_inputs, &owned_link_inputs, &owned.verified, stderr)) return 1;
                const link_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                driver.compileExe(allocator, incr_obj_path, out_path, optimization, std_archive_path, link_inputs.items, debug, stderr, compile_options.target_triple) catch |err| switch (err) {
                    error.ChildProcessFailed => return 1,
                    else => return err,
                };
                const link_ns = if (link_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterLink(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_link", memory.after_link_rss_bytes, memory.after_emit_rss_bytes);
                recordMetricMemoryEnd(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "end", memory.end_rss_bytes, memoryEndPrevious(memory));
                finishProfileMetrics(&metrics, emit_ns, link_ns, if (total_start) |start| elapsedNs(start) else null);
                if (cache_key) |key| try projectCacheStore(allocator, project_root, .build_exe, key, out_path, out_path);
                attachBackendIrMetrics(&metrics, &owned.verified, debug);
                if (cache_key != null) metrics.cache = .{ .kind = BuildCacheKind.build_exe.dirName(), .hit = false };

                if (stageTimingEnabled()) printStageTiming(stderr, &metrics);
                try writeSuccessDiagnostics(stderr, metrics, diagnostics_mode);
                return 0;
            }

            const worker_count = blk: {
                if (compile_options.jobs) |j| {
                    break :blk j;
                }
                break :blk std.Thread.getCpuCount() catch 1;
            };
            const emission_workers = @max(@min(worker_count, 4), 1);
            const seq_shards = cguSeqShardCount();
            const use_cgu = seq_shards != null or (emission_workers > 1 and owned.verified.function_sigs.len >= 100);
            // LINE-PEAK50-EMIT Form 1: sequential shards when explicitly
            // requested (SA_CGU_SEQ_SHARDS wins over the parallel opt-in)
            // or, by default, for large modules (fn count above the gate).
            // SA_CGU_PARALLEL=1 opts back into the old parallel path for
            // large modules.
            const sequential_cgu = seq_shards != null or (!cguForceParallel() and owned.verified.function_sigs.len > cgu_seq_fn_threshold);

            if (use_cgu) {
                const cgu_count = if (seq_shards) |n| n else @min(@max(emission_workers, 2), 4);

                const cgu_obj_paths = try allocator.alloc([]const u8, cgu_count);
                defer {
                    for (cgu_obj_paths) |p| allocator.free(p);
                    allocator.free(cgu_obj_paths);
                }
                for (0..cgu_count) |i| {
                    cgu_obj_paths[i] = try std.fmt.allocPrint(allocator, "{s}_cgu_{d}.o", .{ out_path, i });
                }

                // Ensure parent directory exists for all of them
                for (cgu_obj_paths) |p| {
                    try ensureParentDir(p);
                }

                // Parallel emit CGU bitcode files
                const VerifiedType = @TypeOf(owned.verified);
                const CguEmitWorker = struct {
                    alloc_val: std.mem.Allocator,
                    verified_ptr: *const VerifiedType,
                    credential_val: emit_llvm_llvmc.EmitCredential,
                    strict_val: bool,
                    def_dict_ptr: ?*const flattener.DefDict,
                    loc_table_val: @TypeOf(owned.flat.loc_table),
                    source_path_val: []const u8,
                    size_bits_val: u16,
                    debug_val: bool,
                    jobs_val: ?usize,
                    dce_val: DceMode,
                    fast_math_val: bool,
                    cgu_idx_val: usize,
                    cgu_count_val: usize,
                    object_path_val: []const u8,
                    opt_level_val: u8,
                    std_root_val: []const u8,
                    target_triple_val: ?[]const u8,
                    err: ?anyerror = null,

                    pub fn run(self: *@This()) void {
                        emit_llvm_llvmc.emitLlvmcToObject(
                            self.alloc_val,
                            self.credential_val,
                            self.verified_ptr.*,
                            self.def_dict_ptr,
                            self.loc_table_val,
                            self.source_path_val,
                            self.size_bits_val,
                            .{
                                .debug = self.debug_val,
                                .jobs = self.jobs_val,
                                .opt_level = self.opt_level_val,
                                .codegen_unit_index = self.cgu_idx_val,
                                .codegen_unit_count = self.cgu_count_val,
                                .dce = self.dce_val,
                                .fast_math = self.fast_math_val,
                                .std_root = self.std_root_val,
                                .target_triple = self.target_triple_val,
                                .strict_text = self.strict_val,
                            },
                            self.object_path_val,
                            self.opt_level_val,
                        ) catch |err| {
                            self.err = err;
                        };
                    }
                };

                var cgu_emit_workers = try allocator.alloc(CguEmitWorker, cgu_count);
                defer allocator.free(cgu_emit_workers);

                for (0..cgu_count) |i| {
                    cgu_emit_workers[i] = .{
                        .alloc_val = allocator,
                        .verified_ptr = &owned.verified,
                        .credential_val = owned.emitCredential(),
                        .strict_val = compile_options.strict_text != null,
                        .def_dict_ptr = &owned.flat.def_dict,
                        .loc_table_val = owned.flat.loc_table,
                        .source_path_val = source_path,
                        .size_bits_val = size_bits,
                        .debug_val = debug,
                        // LINE-PEAK50-EMIT Form 1: a sequential shard may
                        // use the full worker pool for its internal
                        // ParallelEmitJob codegen (same CModule output, less
                        // wall time); parallel shards keep jobs=1 to avoid
                        // oversubscription (4 shards x N workers).
                        .jobs_val = if (sequential_cgu) emission_workers else if (compile_options.jobs) |j| if (j > 1) 1 else j else 1,
                        .dce_val = compile_options.dce,
                        .fast_math_val = compile_options.fast_math,
                        .cgu_idx_val = i,
                        .cgu_count_val = cgu_count,
                        .object_path_val = cgu_obj_paths[i],
                        .opt_level_val = emitOptLevel(debug, optimization),
                        .std_root_val = emit_std_root,
                        .target_triple_val = compile_options.target_triple,
                    };
                }

                // DEF-SCI-BUILDEXE-LLVM-TARGET-HANG (xxxv): TargetRegistry
                // first use is not thread-safe; concurrent first use by
                // the CGU workers spins in lookupTarget. Initialize the
                // native target once on this (main) thread before any
                // worker is spawned / cgu_0 runs, so every worker's
                // lookupTarget is a plain lookup on an initialized
                // registry. Sequential shards run on this thread too,
                // so the call is harmless there.
                {
                    var init_err: ?[*:0]u8 = null;
                    if (emit_llvm_llvmc.sa_llvmc_init_native_target(&init_err) != 0) {
                        if (init_err) |msg| {
                            emit_llvm_llvmc.recordLlvmcError("llvm target preinit", msg);
                            emit_llvm_llvmc.sa_llvmc_free(msg);
                        }
                        try printLlvmcEmitError(stderr, error.Failed, diagnostics_mode);
                        return 1;
                    }
                }

                const emit_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                if (sequential_cgu) {
                    // Sequential shard emission (LINE-OPT-CGU-SHARD
                    // prototype, now the Form 1 default for large modules).
                    // Each shard's emit call builds and deinits its own
                    // arenas, so shard i's C fragments and LLVM module are
                    // released before shard i+1 starts; peak emit residency
                    // is one shard's working set.
                    for (cgu_emit_workers) |*w| w.run();
                } else {
                    var cgu_emit_threads = try allocator.alloc(std.Thread, cgu_count - 1);
                    defer allocator.free(cgu_emit_threads);

                    var started_cgu_emit: usize = 0;
                    errdefer {
                        while (started_cgu_emit > 0) {
                            started_cgu_emit -= 1;
                            cgu_emit_threads[started_cgu_emit].join();
                        }
                    }

                    while (started_cgu_emit < cgu_count - 1) : (started_cgu_emit += 1) {
                        cgu_emit_threads[started_cgu_emit] = try std.Thread.spawn(.{}, CguEmitWorker.run, .{&cgu_emit_workers[started_cgu_emit + 1]});
                    }

                    cgu_emit_workers[0].run();

                    while (started_cgu_emit > 0) {
                        started_cgu_emit -= 1;
                        cgu_emit_threads[started_cgu_emit].join();
                    }
                }

                for (cgu_emit_workers) |w| {
                    if (w.err) |err| {
                        // SEG-100 (xcix)(C): the worker recorded the real
                        // LLVM diagnostic on its own thread; route it through
                        // the same printer as the single-module path instead
                        // of returning bare (which only prints "error: Failed").
                        try printLlvmcEmitError(stderr, err, diagnostics_mode);
                        return 1;
                    }
                }
                const emit_ns = if (emit_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterEmit(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_emit", memory.after_emit_rss_bytes, memory.after_verify_rss_bytes);

                var link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer link_inputs.deinit();
                var owned_link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer {
                    for (owned_link_inputs.items) |arg| allocator.free(arg);
                    owned_link_inputs.deinit();
                }

                for (1..cgu_count) |i| {
                    try link_inputs.append(cgu_obj_paths[i]);
                }
                if (compile_options.target_triple) |triple| {
                    const extern_names = try collectExternalSymbolNames(allocator, &owned.verified);
                    defer allocator.free(extern_names);
                    if (extern_names.len != 0) {
                        try stderr.print("error: --target {s} does not support native plugins yet (program uses extern symbol '{s}')\n", .{ triple, extern_names[0] });
                        return 1;
                    }
                } else {
                    if (!try appendNativePluginLinkInputs(allocator, &link_inputs, &owned_link_inputs, &owned.verified, stderr)) return 1;
                }

                const link_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                driver.compileExe(allocator, cgu_obj_paths[0], out_path, optimization, std_archive_path, link_inputs.items, debug, stderr, compile_options.target_triple) catch |err| switch (err) {
                    error.ChildProcessFailed => return 1,
                    else => return err,
                };
                const link_ns = if (link_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterLink(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_link", memory.after_link_rss_bytes, memory.after_emit_rss_bytes);
                recordMetricMemoryEnd(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "end", memory.end_rss_bytes, memoryEndPrevious(memory));
                finishProfileMetrics(&metrics, emit_ns, link_ns, if (total_start) |start| elapsedNs(start) else null);
                // Keep the CGU store layout: no whole-module bitcode is
                // produced, so both stored entries carry the linked image.
                // This is not a reason to restore a previous text build.
                if (cache_key) |key| try projectCacheStore(allocator, project_root, .build_exe, key, out_path, out_path);
            } else {
                try ensureParentDir(artifact_path);
                const emit_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                emit_llvm_llvmc.emitLlvmcToFile(allocator, owned.emitCredential(), owned.verified, &owned.flat.def_dict, owned.flat.loc_table, source_path, size_bits, .{ .debug = debug, .jobs = compile_options.jobs, .opt_level = emitOptLevel(debug, optimization), .dce = compile_options.dce, .fast_math = compile_options.fast_math, .std_root = emit_std_root, .target_triple = compile_options.target_triple, .strict_text = compile_options.strict_text != null }, artifact_path) catch |err| {
                    try printLlvmcEmitError(stderr, err, diagnostics_mode);
                    return 1;
                };
                const emit_ns = if (emit_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterEmit(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_emit", memory.after_emit_rss_bytes, memory.after_verify_rss_bytes);

                const link_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
                var link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer link_inputs.deinit();
                var owned_link_inputs = std.array_list.Managed([]const u8).init(allocator);
                defer {
                    for (owned_link_inputs.items) |arg| allocator.free(arg);
                    owned_link_inputs.deinit();
                }
                if (compile_options.target_triple) |triple| {
                    const extern_names = try collectExternalSymbolNames(allocator, &owned.verified);
                    defer allocator.free(extern_names);
                    if (extern_names.len != 0) {
                        try stderr.print("error: --target {s} does not support native plugins yet (program uses extern symbol '{s}')\n", .{ triple, extern_names[0] });
                        return 1;
                    }
                } else {
                    if (!try appendNativePluginLinkInputs(allocator, &link_inputs, &owned_link_inputs, &owned.verified, stderr)) return 1;
                }
                driver.compileExe(allocator, artifact_path, out_path, optimization, std_archive_path, link_inputs.items, debug, stderr, compile_options.target_triple) catch |err| switch (err) {
                    error.ChildProcessFailed => return 1,
                    else => return err,
                };
                const link_ns = if (link_start) |start| elapsedNs(start) else null;
                recordMetricMemoryAfterLink(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_link", memory.after_link_rss_bytes, memory.after_emit_rss_bytes);
                recordMetricMemoryEnd(&metrics);
                if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "end", memory.end_rss_bytes, memoryEndPrevious(memory));
                finishProfileMetrics(&metrics, emit_ns, link_ns, if (total_start) |start| elapsedNs(start) else null);
                if (cache_key) |key| try projectCacheStore(allocator, project_root, .build_exe, key, artifact_path, out_path);
            }
            attachBackendIrMetrics(&metrics, &owned.verified, debug);
            if (cache_key != null) metrics.cache = .{ .kind = BuildCacheKind.build_exe.dirName(), .hit = false };

            if (stageTimingEnabled()) printStageTiming(stderr, &metrics);
            try writeSuccessDiagnostics(stderr, metrics, diagnostics_mode);
            return 0;
        },
    }
}

pub fn executeBuildObj(allocator: std.mem.Allocator, source_path: []const u8, out_path: []const u8, debug: bool, optimization: driver.Optimization, incremental: bool, compile_options: CompileOptions, stderr: anytype, diagnostics_mode: DiagnosticsMode) !u8 {
    try compile_options.requireNativeTextMode(source_path, null);
    const total_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    const project_root_owned = compile_options.project_root == null;
    const project_root = compile_options.project_root orelse try projectRootFromSourcePath(allocator, source_path);
    defer if (project_root_owned) allocator.free(project_root);
    var project_context = try loadProjectContext(allocator, project_root, compile_options.package_name);
    defer project_context.deinit(allocator);
    const cache_key: ?ProjectCacheKey = if (compile_options.incremental_cache)
        try computeProjectBuildKey(allocator, &project_context, project_root, source_path, "obj", compile_options.target_triple orelse "", .build_obj, debug, optimization, incremental, null, true, compile_options.offline, compile_options.dce, compile_options.default_immutable, compile_options.fast_math)
    else
        null;
    const artifact_path = try intermediateArtifactPath(allocator, out_path);
    defer allocator.free(artifact_path);

    if (NativeSource.classify(source_path).wholeLookup(ProjectCacheKey, cache_key)) |key| {
        if (try projectCacheHit(allocator, project_root, .build_obj, key, artifact_path, out_path)) {
            if (diagnostics_mode == .json or compile_options.mem_report) {
                const metrics = CompileMetrics{ .compile_tokens = 0, .instruction_count = 0, .phases = if (compile_options.profile) .{ .load_ns = 0, .setup_ns = 0, .flatten_ns = 0, .verify_ns = 0, .emit_ns = 0, .link_ns = 0, .total_ns = if (total_start) |start| elapsedNs(start) else null } else null, .memory = cacheHitMemoryMetrics(compile_options.mem_report), .cache = .{ .kind = BuildCacheKind.build_obj.dirName(), .hit = true } };
                try writeSuccessDiagnostics(stderr, metrics, diagnostics_mode);
            }
            return 0;
        }
    }

    const core = @import("compile_core.zig");
    var job = core.NativeJob{ .request = .{
        .kind = .object,
        .source = .{ .source_path = source_path, .options = compile_options },
        .debug = debug,
        .optimization = optimization,
        .incremental = incremental,
    } };
    var compiled = try core.compileNative(allocator, &job);
    switch (compiled) {
        .trap => |report| {
            try printTrapReport(stderr, report, diagnostics_mode);
            return 1;
        },
        .ok => |*unit| {
            defer unit.deinit(allocator);
            const owned = try unit.take(allocator, &job, .object, stderr) orelse return 1;
            var metrics = owned.metrics;
            const emit_std_root = try stdRootFromEnv(allocator);
            defer allocator.free(emit_std_root);
            try ensureParentDir(artifact_path);
            const emit_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
            const opt_level = emitOptLevel(debug, optimization);
            if (compile_options.target_triple != null and incremental) {
                try stderr.writeAll("error: --target cannot be combined with --incremental yet\n");
                return 1;
            }
            const size_bits = sizeBitsForTriple(compile_options.target_triple);
            if (incremental) {
                const incremental_key = try computeProjectBuildKey(allocator, &project_context, project_root, source_path, "obj", "", .build_obj_incremental, debug, optimization, true, null, false, compile_options.offline, compile_options.dce, compile_options.default_immutable, compile_options.fast_math);
                try buildIncrementalObject(allocator, project_root, incremental_key, owned, source_path, out_path, debug, optimization, compile_options, stderr);
                emit_llvm_llvmc.emitLlvmcToFile(allocator, owned.emitCredential(), owned.verified, &owned.flat.def_dict, owned.flat.loc_table, source_path, size_bits, .{ .debug = debug, .jobs = compile_options.jobs, .opt_level = opt_level, .dce = compile_options.dce, .fast_math = compile_options.fast_math, .std_root = emit_std_root, .target_triple = compile_options.target_triple, .strict_text = compile_options.strict_text != null }, artifact_path) catch |err| {
                    try printLlvmcEmitError(stderr, err, diagnostics_mode);
                    return 1;
                };
            } else {
                emit_llvm_llvmc.emitLlvmcToArtifacts(allocator, owned.emitCredential(), owned.verified, &owned.flat.def_dict, owned.flat.loc_table, source_path, size_bits, .{ .debug = debug, .jobs = compile_options.jobs, .opt_level = opt_level, .dce = compile_options.dce, .fast_math = compile_options.fast_math, .std_root = emit_std_root, .target_triple = compile_options.target_triple, .strict_text = compile_options.strict_text != null }, artifact_path, out_path, opt_level) catch |err| {
                    try printLlvmcEmitError(stderr, err, diagnostics_mode);
                    return 1;
                };
            }
            recordMetricMemoryAfterEmit(&metrics);
            if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_emit", memory.after_emit_rss_bytes, memory.after_verify_rss_bytes);
            recordMetricMemoryEnd(&metrics);
            if (metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "end", memory.end_rss_bytes, memoryEndPrevious(memory));
            finishProfileMetrics(&metrics, if (emit_start) |start| elapsedNs(start) else null, null, if (total_start) |start| elapsedNs(start) else null);
            attachBackendIrMetrics(&metrics, &owned.verified, debug);
            if (cache_key) |key| try projectCacheStore(allocator, project_root, .build_obj, key, artifact_path, out_path);
            if (cache_key != null) metrics.cache = .{ .kind = BuildCacheKind.build_obj.dirName(), .hit = false };
            try writeSuccessDiagnostics(stderr, metrics, diagnostics_mode);
            return 0;
        },
    }
}

pub const executeBuildWasm = @import("build_wasm.zig").executeBuildWasm;

pub fn executeBuildC(allocator: std.mem.Allocator, source_path: []const u8, out_path: []const u8, debug: bool, compile_options: CompileOptions, stderr: anytype, diagnostics_mode: DiagnosticsMode) !u8 {
    const total_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
    const compiled = try compileSource(allocator, source_path, compile_options);
    switch (compiled) {
        .trap => |report| {
            try printTrapReport(stderr, report, diagnostics_mode);
            return 1;
        },
        .ok => |ok| {
            var owned = ok;
            defer owned.deinit(allocator);
            try ensureParentDir(out_path);
            const emit_start = if (compile_options.profile) std.Io.Clock.awake.now(sio.io()) else null;
            const size_bits = sizeBitsForTriple(compile_options.target_triple);
            emit_c.emitCToFile(allocator, owned.verified, source_path, size_bits, .{ .debug_comments = debug }, out_path) catch |err| {
                try stderr.print("error: C backend emit failed: {s}", .{@errorName(err)});
                if (emit_c.last_c_func.len != 0) try stderr.print(" in {s}", .{emit_c.last_c_func});
                if (emit_c.last_c_inst.len != 0) try stderr.print(": {s}", .{std.mem.trim(u8, emit_c.last_c_inst, " \t\r\n")});
                try stderr.writeAll("\n");
                return 1;
            };
            const emit_ns = if (emit_start) |start| elapsedNs(start) else null;
            recordMetricMemoryAfterEmit(&owned.metrics);
            if (owned.metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "after_emit", memory.after_emit_rss_bytes, memory.after_verify_rss_bytes);
            recordMetricMemoryEnd(&owned.metrics);
            if (owned.metrics.memory) |memory| try writeMemoryStageSampleForOptions(compile_options, "end", memory.end_rss_bytes, memoryEndPrevious(memory));
            finishProfileMetrics(&owned.metrics, emit_ns, null, if (total_start) |start| elapsedNs(start) else null);
            attachBackendIrMetrics(&owned.metrics, &owned.verified, debug);
            try writeSuccessDiagnostics(stderr, owned.metrics, diagnostics_mode);
            return 0;
        },
    }
}

/// x86-64 asm backend entry point. emit_x86 consumes the .sa source
/// text itself (macros, #def, @const) and emits GNU as AT&T assembly;
/// no LLVM is involved. Program mode still runs compileSource first so
/// the referee ownership checks (MemoryLeak, UseAfterMove,
/// BorrowConflict, ...) reject exactly what the LLVM/C/JS/WASM routes
/// reject (muse 48662). --lib module fragments skip the gate: the
/// sa_std archive prep emits one module at a time, and a lone module
/// is not a whole program for the referee.
pub fn executeBuildAsm(
    allocator: std.mem.Allocator,
    source_path: []const u8,
    out_path: []const u8,
    lib_mode: bool,
    hosted_module: bool,
    asm_driver: ?build_asm_link.AsmDriver,
    compile_options: CompileOptions,
    stderr: anytype,
    diagnostics_mode: DiagnosticsMode,
) !u8 {
    const asm_opt = compile_options.asm_opt;
    const asm_retpoline = compile_options.asm_retpoline;
    const asm_cet = compile_options.asm_cet_endbr64;
    if (hosted_module and !lib_mode) {
        try stderr.writeAll("error: --asm-hosted-module requires --lib; select --asm-driver=hosted to link a program\n");
        return 1;
    }
    if (lib_mode and asm_driver != null) {
        try stderr.writeAll("error: --asm-driver cannot be combined with --lib (a module object has no entry point to link)\n");
        return 1;
    }
    if (!lib_mode) {
        // Ownership gate (muse 48662): verify before emitting, with the
        // same trap report the other backends print. The verified form
        // is discarded; emit_x86 re-reads the source text below.
        const compiled = try compileSource(allocator, source_path, compile_options);
        switch (compiled) {
            .trap => |report| {
                try printTrapReport(stderr, report, diagnostics_mode);
                return 1;
            },
            .ok => |ok| {
                var owned = ok;
                owned.deinit(allocator);
            },
        }
    }
    // When a末段 driver is selected, `out_path` is the executable and the
    // emitted assembly goes to a sibling intermediate file. Without it the
    // command keeps its original behaviour: emit `.s` and stop.
    const asm_path: []const u8 = if (asm_driver != null)
        try std.fmt.allocPrint(allocator, "{s}.s", .{out_path})
    else
        out_path;
    defer if (asm_driver != null) allocator.free(asm_path);
    // emit_x86 allocates arena-style (macros, defs, per-function tables).
    // Keep those allocations in a local arena so the CLI's GPA stays clean.
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Generated corpora can be tens of MB (e.g. 100k functions ~44 MB); 16 MB
    // was an arbitrary cap that rejected valid input. Use a generous 1 GB ceiling.
    const max_source_bytes: usize = 1024 * 1024 * 1024;
    const source = sio.cwd().readFileAlloc(a, source_path, max_source_bytes) catch |err| {
        try stderr.print("error: cannot read {s}: {s}\n", .{ source_path, @errorName(err) });
        return 1;
    };
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    // Hosted applications must see the same transitive modules, extern
    // signatures and declaration/macro definitions as the frontend. Do
    // not guess application layout values in the machine emitter.
    var imports: ?@import("../flattener/importexpansion.zig").ImportExpansion = null;
    defer if (imports) |*expanded| expanded.deinit(a);
    if (asm_driver == .hosted) {
        // The resolver cache embeds source identities. A null context may
        // replay a fragment from a different checkout even when this hosted
        // build has an explicitly staged SDK. Use the actual CLI std root.
        const std_root = try stdRootFromEnv(a);
        const project_dir = std.fs.path.dirname(source_path) orelse ".";
        const resolve_ctx = flattener.ResolveContext{ .options = .{ .project_root = project_dir, .std_root = std_root } };
        imports = flattener.expandImports(a, source, source_path, null, resolve_ctx) catch |err| {
            try stderr.print("error: hosted asm cannot resolve imports for {s}: {s}\n", .{ source_path, @errorName(err) });
            return 1;
        };
    }
    const asm_source = if (imports) |expanded| expanded.source else source;
    emit_x86.emitSourceWithOpts(a, asm_source, &aw.writer, !lib_mode and asm_driver != .hosted, .{
        // SEG70: the default `roundtrip` mode runs only the two stack
        // round-trip rules; the remaining seg-57 passes stay available via
        // `--asm-opt=basic` and `off` keeps the byte-identical baseline.
        // SEG94 step (a): `off` stays byte-identical; `roundtrip` (the
        // default) now runs the CB 57 passes on the MIR-backed buffered
        // path; `basic` additionally installs the streaming text filter.
        .enabled = asm_opt == .basic,
        .hosted_heap = hosted_module or asm_driver == .hosted,
        .mir_basic_passes = asm_opt != .off,
        .redundant_mov = asm_opt != .off,
        .store_load = asm_opt != .off,
        .dead_jmp = asm_opt != .off,
        .reload = asm_opt != .off,
        .const_fold = asm_opt != .off,
        // `roundtrip` (default) and `basic` both run the buffered emitter
        // passes; only `basic` installs the streaming peephole writer.
        .emitter_roundtrip = asm_opt != .off,
        .retpoline = asm_retpoline.enabled(),
        .cet_endbr64 = asm_cet.enabled(),
    }) catch |err| {
        try stderr.print("error: asm backend emit failed: {s}", .{@errorName(err)});
        if (emit_x86.last_asm_func.len != 0) try stderr.print(" in {s}", .{emit_x86.last_asm_func});
        if (emit_x86.last_asm_inst.len != 0) try stderr.print(": {s}", .{std.mem.trim(u8, emit_x86.last_asm_inst, " \t\r\n")});
        try stderr.writeAll("\n");
        return 1;
    };
    try ensureParentDir(asm_path);
    const file = sio.cwd().createFile(asm_path, .{ .truncate = true }) catch |err| {
        try stderr.print("error: cannot create {s}: {s}\n", .{ asm_path, @errorName(err) });
        return 1;
    };
    defer file.close();
    file.writeAll(aw.writer.buffered()) catch |err| {
        try stderr.print("error: cannot write {s}: {s}\n", .{ asm_path, @errorName(err) });
        return 1;
    };
    if (asm_driver) |selected| {
        const linked = build_asm_link.linkAsmExe(allocator, asm_path, out_path, selected, stderr) catch |err| {
            try stderr.print("error: asm link failed: {s}\n", .{@errorName(err)});
            return 1;
        };
        if (!linked) return 1;
        try makeExecutable(out_path);
    }
    return 0;
}

pub fn makeExecutable(path: []const u8) !void {
    if (builtin.os.tag == .windows) return;
    var file = try sio.cwd().openFile(path, .{ .mode = .read_write });
    defer file.close();
    try file.chmod(0o755);
}

pub fn cacheHitMemoryMetrics(enabled: bool) ?CompileMemoryMetrics {
    if (!enabled) return null;
    var memory = CompileMemoryMetrics{};
    memory.recordStart();
    memory.recordEnd();
    return memory;
}

/// Resolve the sa_std archive for a wasm build. A module with an
/// entry point always references the runtime from its generated main
/// wrapper (DEF-R7), so a missing archive there is a hard error with
/// the build remedy -- never a silent no-archive link that explodes
/// later as an undefined symbol. No-entry (library) modules may
/// legitimately link without the runtime, so for them a missing
/// archive stays optional and yields null.
pub fn wasmStdArchivePath(allocator: std.mem.Allocator, target: WasmTarget, stderr: anytype) !?[]u8 {
    return saStdArchivePathForTarget(allocator, target.triple) catch |err| {
        if (err == error.ArchiveNotFoundForTarget) {
            if (target.no_entry) return null;
            try stderr.print("error: no sa_std archive for target '{s}'. Build it with:\n", .{target.triple});
            try stderr.writeAll("  zig build -Dtarget=<triple> sa-std-static\n");
            try stderr.writeAll("then copy zig-out/lib/<libsa_std.a|sa_std.lib> to $SA_STD_DIR/<triple>/\n");
            return error.ArchiveNotFoundForTarget;
        }
        return err;
    };
}

pub fn emitOptLevel(debug: bool, optimization: driver.Optimization) u8 {
    // DWARF and optimization are orthogonal: -g alone keeps the O0
    // debugging experience, an explicit --release-* level still
    // applies (and debug info is emitted alongside it).
    if (debug and optimization == .none) return 0;
    return switch (optimization) {
        .none => 0,
        .release_small => 1,
        .release_fast => 3,
    };
}

/// Only an exclusively created sibling belongs to this invocation.
/// Keep these inputs separate from the shared v1 paths through ld -r:
/// re-emitting straight into those paths could still mix two builds.
const CurrentObjects = struct {
    allocator: std.mem.Allocator,
    paths: std.ArrayList([]const u8) = .empty,
    published: usize = 0,

    fn reserve(self: *CurrentObjects, slot: []const u8) ![]const u8 {
        try self.paths.ensureUnusedCapacity(self.allocator, 1);
        const parent = std.fs.path.dirname(slot) orelse return error.MissingCacheDirectory;
        var random: [16]u8 = undefined;
        sio.io().random(&random);
        const name = ".sa-current-" ++ std.fmt.bytesToHex(random, .lower) ++ ".o";
        const path = try std.fs.path.join(self.allocator, &.{ parent, name });
        errdefer self.allocator.free(path);
        const reserved = try sio.cwd().createFile(path, .{ .exclusive = true });
        reserved.close();
        self.paths.appendAssumeCapacity(path);
        return path;
    }

    fn publish(self: *CurrentObjects, slots: []const []const u8) !void {
        for (self.paths.items, slots) |path, slot| {
            if (std.fs.path.isAbsolute(slot)) {
                try sio.renameAbsolute(path, slot);
            } else {
                try sio.cwd().rename(path, sio.cwd(), slot);
            }
            self.published += 1;
        }
    }

    fn deinit(self: *CurrentObjects) void {
        for (self.paths.items[self.published..]) |path| sio.cwd().deleteFile(path) catch {};
        for (self.paths.items) |path| self.allocator.free(path);
        self.paths.deinit(self.allocator);
    }
};

pub fn buildIncrementalObject(
    allocator: std.mem.Allocator,
    project_root: []const u8,
    cache_key: ProjectCacheKey,
    compiled: *const CompileOk,
    source_path: []const u8,
    out_path: []const u8,
    debug: bool,
    optimization: driver.Optimization,
    compile_options: CompileOptions,
    stderr: anytype,
) !void {
    const opt_level = emitOptLevel(debug, optimization);
    const emit_std_root = try stdRootFromEnv(allocator);
    defer allocator.free(emit_std_root);
    const policy = NativeSource.classify(source_path).artifacts();
    var current = CurrentObjects{ .allocator = allocator };
    defer current.deinit();
    var object_paths = std.array_list.Managed([]const u8).init(allocator);
    defer {
        for (object_paths.items) |path| allocator.free(path);
        object_paths.deinit();
    }
    var function_keys = std.array_list.Managed([]const u8).init(allocator);
    defer {
        for (function_keys.items) |key| allocator.free(key);
        function_keys.deinit();
    }

    var sig_index: usize = 0;
    var idx: usize = 0;
    var task_idx: usize = 0;
    while (idx < compiled.verified.annotated.len) : (idx += 1) {
        const item = compiled.verified.annotated[idx].base;
        switch (item.kind) {
            .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => {
                if (sig_index >= compiled.verified.function_sigs.len) return error.UnknownFunction;
                const current_sig_index = sig_index;
                sig_index += 1;

                var end = idx + 1;
                while (end < compiled.verified.annotated.len and switch (compiled.verified.annotated[end].base.kind) {
                    .func_decl, .ffi_wrapper_decl, .extern_decl, .export_decl, .test_decl, .gpu_decl => false,
                    else => true,
                }) : (end += 1) {}

                if (item.kind != .extern_decl) {
                    const function_key = try computeFunctionObjectKey(allocator, source_path, &compiled.verified, current_sig_index, idx, end);
                    var function_key_owned = true;
                    errdefer if (function_key_owned) allocator.free(function_key);
                    const object_path = try projectFunctionCachePath(allocator, project_root, cache_key, function_key);
                    var object_path_owned = true;
                    errdefer if (object_path_owned) allocator.free(object_path);
                    if (policy == .current_only or !projectPathExists(object_path)) {
                        try ensureParentDir(object_path);
                        const destination = switch (policy) {
                            .current_only => try current.reserve(object_path),
                            .allow_lookup => object_path,
                        };
                        try emit_llvm_llvmc.emitLlvmcToObject(
                            allocator,
                            compiled.emitCredential(),
                            compiled.verified,
                            &compiled.flat.def_dict,
                            compiled.flat.loc_table,
                            source_path,
                            nativeSizeBits(),
                            .{
                                .debug = debug,
                                .jobs = 1,
                                .opt_level = opt_level,
                                .function_task_index = task_idx,
                                .dce = compile_options.dce,
                                .fast_math = compile_options.fast_math,
                                .std_root = emit_std_root,
                                .strict_text = compile_options.strict_text != null,
                            },
                            destination,
                            opt_level,
                        );
                        if (policy == .current_only and (try sio.cwd().statFile(destination)).size == 0)
                            return error.MissingCurrentObject;
                    }
                    try function_keys.append(function_key);
                    function_key_owned = false;
                    try object_paths.append(object_path);
                    object_path_owned = false;
                }

                task_idx += 1;
                idx = end - 1;
            },
            else => {},
        }
    }

    if (object_paths.items.len == 0) {
        return error.UnknownFunction;
    }

    try ensureParentDir(out_path);
    const inputs = try policy.mergeInputs(object_paths.items, current.paths.items);
    driver.compileRelocatableObj(allocator, inputs, out_path, stderr) catch |err| switch (err) {
        error.ChildProcessFailed => return error.ChildProcessFailed,
        else => return err,
    };

    if (policy == .current_only) try current.publish(object_paths.items);
    const manifest_path = try projectFunctionCacheManifestPath(allocator, project_root, cache_key);
    defer allocator.free(manifest_path);
    try ensureParentDir(manifest_path);
    var manifest_file = try sio.cwd().createFile(manifest_path, .{ .truncate = true });
    defer manifest_file.close();
    var mfbuf: [8192]u8 = undefined;
    var mfw = manifest_file.writer(&mfbuf);
    const writer = &mfw.interface;
    try writer.writeAll("{\"version\":1,\"kind\":\"build-obj-incremental\",\"source\":");
    try writeJsonString(writer, source_path);
    try writer.writeAll(",\"cache_key\":");
    try writeJsonString(writer, cache_key.slice());
    try writer.writeAll(",\"functions\":[");
    for (function_keys.items, object_paths.items, 0..) |function_key, object_path, i| {
        if (i != 0) try writer.writeByte(',');
        try writer.writeAll("{\"key\":");
        try writeJsonString(writer, function_key);
        try writer.writeAll(",\"object\":");
        try writeJsonString(writer, object_path);
        try writer.writeByte('}');
    }
    try writer.writeAll("]}\n");
    try mfw.interface.flush();
}

pub fn collectExternalSymbolNames(allocator: std.mem.Allocator, verified: *const referee.VerifyOk) ![]const []const u8 {
    var names = std.array_list.Managed([]const u8).init(allocator);
    errdefer names.deinit();
    for (verified.function_sigs) |fsig| {
        if (fsig.kind == .external) try names.append(fsig.name);
    }
    return try names.toOwnedSlice();
}

/// Collects native link inputs for a program's extern symbols:
/// plugin libraries matched by symbol probing, plus the real
/// libraries those plugins declare via permissions.native_link
/// (ZOZI-4). Returns false when a native_link declaration is denied
/// (unconfirmed declaration or missing declared library); the denial
/// is printed to stderr and the caller fails the build.
pub fn appendNativePluginLinkInputs(
    allocator: std.mem.Allocator,
    link_inputs: *std.array_list.Managed([]const u8),
    owned_link_inputs: *std.array_list.Managed([]const u8),
    verified: *const referee.VerifyOk,
    stderr: anytype,
) !bool {
    const extern_names = try collectExternalSymbolNames(allocator, verified);
    defer allocator.free(extern_names);
    if (extern_names.len == 0) return true;

    // Native linking only needs plugin metadata and exported symbols. Do not
    // apply runtime sandbox gating here, or privileged plugins such as HTTP
    // client/server are silently skipped and their externs fail at link time.
    var plugin_runtime = try plugins.Runtime.initFromEnvWithAuthorization(allocator, .{
        .dev_mode = true,
    });
    defer plugin_runtime.deinit();

    if (try plugin_runtime.appendNativeLinkInputsForExterns(link_inputs, owned_link_inputs, extern_names)) |denial| {
        defer allocator.free(denial);
        try stderr.print("error: {s}\n", .{denial});
        return false;
    }
    return true;
}
