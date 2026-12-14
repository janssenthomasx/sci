const std = @import("std");
const builtin = @import("builtin");
const sio = @import("sio");

pub const Optimization = enum {
    none,
    release_small,
    release_fast,
};

pub const Target = struct {
    triple: []const u8,
    no_entry: bool = false,
};

pub const CompileError = error{
    ChildProcessFailed,
    InvalidTarget,
    MissingTarget,
};

pub const Argv = struct {
    items: std.array_list.Managed([]const u8),

    pub fn slice(self: *const Argv) []const []const u8 {
        return self.items.items;
    }

    pub fn deinit(self: *Argv) void {
        self.items.deinit();
        self.* = undefined;
    }
};

/// ISA cap for every x86_64 codegen/link this driver hands to zig cc.
///
/// Without an explicit CPU, zig cc probes the build host: on an
/// AVX512VL host its compiler_rt memset is compiled with EVEX
/// instructions (vpbroadcastb %ymm), and the resulting binary dies
/// with SIGILL on AVX2-only machines (EPYC 7B12, muse 47888/47937)
/// even though every SA object and the sa_std archive are clean.
/// Pinning x86_64_v3 (the AVX2/BMI2/FMA level the shipped sa_std
/// archive already assumes) makes the support libraries zig cc
/// compiles itself obey the same ceiling. Non-x86_64 targets get
/// no cap: the flag is meaningless there and zig cc rejects it.
pub const x86_64_cpu_cap = "-mcpu=x86_64_v3";

fn appendCpuCap(argv: *Argv, target_triple: ?[]const u8) !void {
    const is_x86_64 = if (target_triple) |triple|
        std.mem.startsWith(u8, triple, "x86_64")
    else
        builtin.cpu.arch == .x86_64;
    if (is_x86_64) try argv.items.append(x86_64_cpu_cap);
}

var zig_exe_cache: ?[]const u8 = null;
var zig_exe_mu: std.atomic.Mutex = .unlocked;

/// Absolute path of the `zig` driver, resolved once against the live PATH.
/// See `sio.resolveHostExe`: Zig 0.17 child spawning ignores the live PATH,
/// so a bare "zig" only resolves inside /usr/local/bin:/bin:/usr/bin.
pub fn zigExe() []const u8 {
    while (!zig_exe_mu.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer zig_exe_mu.unlock();
    if (zig_exe_cache) |p| return p;
    if (sio.resolveHostExe(std.heap.page_allocator, "zig") catch null) |p| {
        zig_exe_cache = p;
        return p;
    }
    return "zig";
}

var zig_cache_dir_resolved: bool = false;
var zig_cache_dir_cache: ?[]const u8 = null;

/// Directory holding the toolchain's prewarmed zig global cache, when
/// the toolchain ships one ('zig build sa-runtime-bundle' produces it
/// under <prefix>/share/sa/zig-cache, next to bin/sa).
///
/// 'zig cc' compiles its own support libraries (compiler_rt, the libc
/// stubs, ubsan) from Zig source on first use and caches them in the
/// per-user global cache: a single hello-world link writes ~45 MB
/// under ~/.cache/zig. That cache is content-keyed, so a copy prewarmed
/// at toolchain build time hits on any machine running the same zig
/// version; pointing the child 'zig cc' at the shipped copy keeps first
/// use from compiling — or writing — any of it under the user's HOME.
///
/// Resolution order:
/// 1. ZIG_GLOBAL_CACHE_DIR already set in our own environment: the
///    user's setting flows to the child untouched (return null).
/// 2. SA_ZIG_GLOBAL_CACHE_DIR: explicit override (packaging / prewarm).
/// 3. <dir of the sa executable>/../share/sa/zig-cache, when that
///    directory exists and is writable (a read-only install falls back
///    to the default per-user cache instead of failing links).
fn toolchainZigCacheDir() ?[]const u8 {
    while (!zig_exe_mu.tryLock()) {
        std.Thread.yield() catch {};
    }
    defer zig_exe_mu.unlock();
    if (zig_cache_dir_resolved) return zig_cache_dir_cache;
    zig_cache_dir_resolved = true;
    zig_cache_dir_cache = resolveToolchainZigCacheDir();
    return zig_cache_dir_cache;
}

fn resolveToolchainZigCacheDir() ?[]const u8 {
    const alloc = std.heap.page_allocator;
    if (sio.getEnvVarOwned(alloc, "ZIG_GLOBAL_CACHE_DIR")) |v| {
        alloc.free(v);
        return null;
    } else |_| {}
    if (sio.getEnvVarOwned(alloc, "SA_ZIG_GLOBAL_CACHE_DIR")) |dir| {
        if (dir.len > 0) return dir;
        alloc.free(dir);
    } else |_| {}
    const exe_path = sio.selfExePathAlloc(alloc) catch return null;
    defer alloc.free(exe_path);
    const exe_dir = std.fs.path.dirname(exe_path) orelse return null;
    const candidate = std.fs.path.join(alloc, &.{ exe_dir, "..", "share", "sa", "zig-cache" }) catch return null;
    // Only redirect when the shipped cache is actually usable: zig must
    // be able to write the program's own objects into it.
    sio.cwd().access(candidate, .{ .read = true, .write = true }) catch {
        alloc.free(candidate);
        return null;
    };
    return candidate;
}

/// Environment for a 'zig cc' child: the live environment, plus
/// ZIG_GLOBAL_CACHE_DIR pointing at the toolchain's prewarmed cache
/// when one resolves (see toolchainZigCacheDir). Returns null when no
/// override applies, so the child inherits the live environment as-is.
fn zigChildEnvMap(allocator: std.mem.Allocator) !?sio.EnvMap {
    const dir = toolchainZigCacheDir() orelse return null;
    var env = try sio.getEnvMap(allocator);
    errdefer env.deinit();
    try env.put("ZIG_GLOBAL_CACHE_DIR", dir);
    return env;
}


/// True when any input artifact references sa_unicode_normalize, so
/// the link must pull the ICU chain. The runtime's ICU externs are
/// weak, so omitting -licuuc/-licudata for other programs drops the
/// whole libicuuc/libicudata/libstdc++ DT_NEEDED chain (startup).
/// Symbol names sit plain in ELF/COFF string tables; a substring
/// scan is enough, and any unreadable input falls back to linking
/// ICU (old behavior) rather than risking a null weak call.
fn inputsUseUnicodeNormalize(allocator: std.mem.Allocator, paths: []const []const u8) bool {
    for (paths) |path| {
        // extra_inputs also carries linker flags from plugin link-input
        // collection (-Wl,-rpath,<dir>, -L<dir>, -l<name>); those are
        // not files, and treating their read failure as "unreadable
        // input" linked the ICU chain into every program using plugin
        // externs. Skip flag entries; a genuinely unreadable file
        // still falls back to linking ICU below.
        if (path.len > 0 and path[0] == '-') continue;
        const bytes = sio.cwd().readFileAlloc(allocator, path, 512 * 1024 * 1024) catch return true;
        defer allocator.free(bytes);
        if (std.mem.indexOf(u8, bytes, "sa_unicode_normalize") != null) return true;
    }
    return false;
}

pub fn argvForExe(
    allocator: std.mem.Allocator,
    artifact_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    sa_std_archive_path: []const u8,
    extra_inputs: []const []const u8,
    debug: bool,
    target_triple: ?[]const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("cc");
    // NOTE(Zig 0.17): the driver's default UBSan set is much larger than
    // 0.14's; instrumented objects need a ubsan runtime that native glibc
    // links do not provide (undefined __ubsan_handle_*). Disable sanitizers
    // to restore 0.14 link behavior (and remove checking overhead).
    try argv.items.append("-fno-sanitize=all");
    if (target_triple) |triple| {
        try argv.items.append("-target");
        try argv.items.append(triple);
        if (std.mem.indexOf(u8, triple, "windows") != null) {
            // sa_std_windows.zig needs Winsock plus the usual base system libs
            for ([_][]const u8{ "ws2_32", "kernel32", "ntdll", "advapi32", "user32", "bcrypt", "iphlpapi" }) |lib| {
                try argv.items.append("-l");
                try argv.items.append(lib);
            }
        }
        if (std.mem.indexOf(u8, triple, "linux") != null and
            inputsUseUnicodeNormalize(allocator, &.{artifact_path}))
        {
            // sa_unicode_normalize (ICU) needs icuuc + icudata on Linux.
            try argv.items.append("-Wl,--no-as-needed");
            for ([_][]const u8{ "icuuc", "icudata" }) |lib| {
                try argv.items.append("-l");
                try argv.items.append(lib);
            }
            try argv.items.append("-Wl,--as-needed");
        }
    }
    try appendCpuCap(&argv, target_triple);
    if (debug) {
        try argv.items.append("-g");
    }
    try argv.items.append(if (debug and optimization == .none) "-O0" else switch (optimization) {
        .none => "-O0",
        .release_small => "-O1",
        .release_fast => "-O3",
    });
    if (!debug) {
        try argv.items.append("-Wl,--strip-debug");
        // The sa_std runtime archive is one compilation unit; it is built
        // with function/data sections (see build.zig) so the linker can
        // garbage-collect the runtime sections a given program never
        // reaches instead of pulling the whole runtime object in through
        // the startup anchor reference. ELF link drivers only: the COFF
        // and Mach-O drivers reject --gc-sections. Reachability roots are
        // the usual ones (entry point, .init_array/.fini_array, dynamic
        // exports), so startup constructors such as the policy bootstrap
        // stay linked.
        const elf_target = target_triple == null or
            std.mem.indexOf(u8, target_triple.?, "linux") != null;
        if (elf_target) {
            try argv.items.append("-Wl,--gc-sections");
        }
    }
    try argv.items.append(artifact_path);
    try argv.items.append(sa_std_archive_path);
    if (builtin.os.tag == .windows) {
        // The Windows bootstrap runtime's Winsock-backed UDP/TCP slices use these system libraries.
        try argv.items.append("-lws2_32");
        try argv.items.append("-liphlpapi");
    }
    if (builtin.os.tag == .linux and
        (inputsUseUnicodeNormalize(allocator, &.{artifact_path}) or
            inputsUseUnicodeNormalize(allocator, extra_inputs)))
    {
        // sa_unicode_normalize (ICU) needs icuuc + icudata on Linux.
        // --no-as-needed: runtime ICU refs are weak, so the linker
        // would otherwise drop DT_NEEDED even when normalize is used.
        try argv.items.append("-Wl,--no-as-needed");
        try argv.items.append("-licuuc");
        try argv.items.append("-licudata");
        try argv.items.append("-Wl,--as-needed");
    }
    for (extra_inputs) |input| {
        try argv.items.append(input);
    }
    try argv.items.append("-Wl,-rpath,$ORIGIN");
    try argv.items.append("-o");
    try argv.items.append(out_path);
    return argv;
}

pub fn argvForObj(
    allocator: std.mem.Allocator,
    artifact_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    debug: bool,
    target_triple: ?[]const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("cc");
    // NOTE(Zig 0.17): see argvForExe — disable the driver's default UBSan set.
    try argv.items.append("-fno-sanitize=all");
    if (target_triple) |triple| {
        try argv.items.append("-target");
        try argv.items.append(triple);
        if (std.mem.indexOf(u8, triple, "windows") != null) {
            // sa_std_windows.zig needs Winsock plus the usual base system libs
            for ([_][]const u8{ "ws2_32", "kernel32", "ntdll", "advapi32", "user32", "bcrypt", "iphlpapi" }) |lib| {
                try argv.items.append("-l");
                try argv.items.append(lib);
            }
        }
    }
    try appendCpuCap(&argv, target_triple);
    if (debug) {
        try argv.items.append("-g");
    }
    try argv.items.append(if (debug and optimization == .none) "-O0" else switch (optimization) {
        .none => "-O0",
        .release_small => "-O1",
        .release_fast => "-O3",
    });
    try argv.items.append("-c");
    try argv.items.append(artifact_path);
    try argv.items.append("-o");
    try argv.items.append(out_path);
    return argv;
}

/// TASK 52 — argv for the asm route's final stage (assemble + link).
///
/// `zig cc` accepts GNU as AT&T `.s` inputs directly and drives both the
/// assembler and the linker from one command, so the emitted `.s` plus the
/// entry/runtime stubs go in as `asm_inputs` and no separate `as` step is
/// needed. This deliberately reuses this module's existing facilities
/// (`zigExe`, `Argv`, `Optimization`, and the same cc preamble as
/// `argvForExe`); it is not a second driver implementation.
pub fn argvForAsmExe(
    allocator: std.mem.Allocator,
    asm_inputs: []const []const u8,
    out_path: []const u8,
    optimization: Optimization,
    debug: bool,
    extra_inputs: []const []const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("cc");
    // NOTE(Zig 0.17): same rationale as argvForExe — the driver's default
    // UBSan set needs a runtime native glibc links do not provide.
    try argv.items.append("-fno-sanitize=all");
    try appendCpuCap(&argv, null);
    if (debug) {
        try argv.items.append("-g");
    }
    try argv.items.append(if (debug and optimization == .none) "-O0" else switch (optimization) {
        .none => "-O0",
        .release_small => "-O1",
        .release_fast => "-O3",
    });
    // The emitted .s already defines `_start` and the host stubs are
    // self-contained (raw syscalls + hand-written symbols), so the driver's
    // default crt1.o must not be pulled in: it defines `_start` a second
    // time and ld.lld rejects the duplicate.
    try argv.items.append("-nostdlib");
    for (asm_inputs) |input| try argv.items.append(input);
    for (extra_inputs) |input| try argv.items.append(input);
    try argv.items.append("-o");
    try argv.items.append(out_path);
    return argv;
}

/// argv for the asm route's direct `ld.lld` link stage.
///
/// `zig cc -v` prints the exact command line the cc driver gives to its
/// bundled LLD (LLD 22.1.8 on this toolchain):
///
///   ld.lld --error-limit=0 -mllvm -float-abi=hard --entry _start
///     -z stack-size=16777216 --build-id=none --image-base=16777216
///     --eh-frame-hdr -znow -m elf_x86_64 -static -no-pie -o <out>
///     <objects...> --as-needed -L/
///
/// `zig ld.lld` runs that same linker without starting the `zig cc` driver.
/// Callers pass the assembled objects in the same order argvForAsmExe
/// receives its inputs, followed by the optional sa_std archive.
pub fn argvForLldExe(
    allocator: std.mem.Allocator,
    input_objects: []const []const u8,
    out_path: []const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("ld.lld");
    for ([_][]const u8{
        "--error-limit=0",     "-mllvm",          "-float-abi=hard",
        "--entry",             "_start",          "-z",
        "stack-size=16777216", "--build-id=none", "--image-base=16777216",
        "--eh-frame-hdr",      "-znow",           "-m",
        "elf_x86_64",          "-static",         "-no-pie",
        "-o",                  out_path,
    }) |arg| try argv.items.append(arg);
    for (input_objects) |input| try argv.items.append(input);
    try argv.items.append("--as-needed");
    try argv.items.append("-L/");
    return argv;
}

pub fn argvForRelocatableObj(
    allocator: std.mem.Allocator,
    out_path: []const u8,
    input_objects: []const []const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("cc");
    try argv.items.append("-r");
    for (input_objects) |input| {
        try argv.items.append(input);
    }
    try argv.items.append("-o");
    try argv.items.append(out_path);
    return argv;
}

pub const argvForWasm = @import("zigcc_wasm.zig").argvForWasm;

pub fn runProcess(allocator: std.mem.Allocator, argv: []const []const u8) !sio.Child.RunResult {
    var env_map = try zigChildEnvMap(allocator);
    defer if (env_map) |*m| m.deinit();
    return try sio.Child.run(.{
        .allocator = allocator,
        .argv = argv,
        .env_map = if (env_map) |*m| m else null,
    });
}

pub fn runProcessFast(allocator: std.mem.Allocator, argv: []const []const u8) !sio.Child.Term {
    var child = sio.Child.init(argv, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;
    var env_map = try zigChildEnvMap(allocator);
    defer if (env_map) |*m| m.deinit();
    if (env_map) |*m| child.env_map = m;
    try child.spawn();
    try child.waitForSpawn();
    return try child.wait();
}

fn printCommandLine(writer: anytype, argv: []const []const u8) !void {
    try writer.writeAll("  command:");
    for (argv) |arg| {
        try writer.print(" {s}", .{arg});
    }
    try writer.writeByte('\n');
}

fn printOutputSection(writer: anytype, label: []const u8, bytes: []const u8) !void {
    if (bytes.len == 0) return;
    try writer.print("  {s}:\n", .{label});
    try writer.writeAll(bytes);
    if (bytes[bytes.len - 1] != '\n') try writer.writeByte('\n');
}

pub fn printCompilerLaunchFailure(writer: anytype, argv: []const []const u8, action: []const u8, input_path: []const u8, out_path: []const u8, err: anyerror) !void {
    try writer.print("error[ExternalCompiler]: failed to launch zig cc while {s} {s} -> {s}: {s}\n", .{ action, input_path, out_path, @errorName(err) });
    try printCommandLine(writer, argv);
}

pub fn printCompilerFailure(writer: anytype, argv: []const []const u8, action: []const u8, input_path: []const u8, out_path: []const u8, result: sio.Child.RunResult) !void {
    switch (result.term) {
        .exited => |code| try writer.print("error[ExternalCompiler]: zig cc exited with code {d} while {s} {s} -> {s}\n", .{ code, action, input_path, out_path }),
        else => try writer.print("error[ExternalCompiler]: zig cc terminated unexpectedly while {s} {s} -> {s}\n", .{ action, input_path, out_path }),
    }
    try printCommandLine(writer, argv);
    try printOutputSection(writer, "stdout", result.stdout);
    try printOutputSection(writer, "stderr", result.stderr);
}

pub fn compileExe(
    allocator: std.mem.Allocator,
    artifact_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    sa_std_archive_path: []const u8,
    extra_inputs: []const []const u8,
    debug: bool,
    stderr: anytype,
    target_triple: ?[]const u8,
) !void {
    var argv = try argvForExe(allocator, artifact_path, out_path, optimization, sa_std_archive_path, extra_inputs, debug, target_triple);
    defer argv.deinit();
    const argv_slice = argv.slice();
    const term = runProcessFast(allocator, argv_slice) catch |err| {
        try printCompilerLaunchFailure(stderr, argv_slice, "linking", artifact_path, out_path, err);
        return CompileError.ChildProcessFailed;
    };

    const failed = switch (term) {
        .exited => |code| code != 0,
        else => true,
    };
    if (failed) {
        const result = runProcess(allocator, argv_slice) catch |err| {
            try printCompilerLaunchFailure(stderr, argv_slice, "linking", artifact_path, out_path, err);
            return CompileError.ChildProcessFailed;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        try printCompilerFailure(stderr, argv_slice, "linking", artifact_path, out_path, result);
        return CompileError.ChildProcessFailed;
    }
}

pub fn compileObj(
    allocator: std.mem.Allocator,
    artifact_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    debug: bool,
    stderr: anytype,
    target_triple: ?[]const u8,
) !void {
    var argv = try argvForObj(allocator, artifact_path, out_path, optimization, debug, target_triple);
    defer argv.deinit();
    const argv_slice = argv.slice();
    const term = runProcessFast(allocator, argv_slice) catch |err| {
        try printCompilerLaunchFailure(stderr, argv_slice, "compiling object", artifact_path, out_path, err);
        return CompileError.ChildProcessFailed;
    };

    const failed = switch (term) {
        .exited => |code| code != 0,
        else => true,
    };
    if (failed) {
        const result = runProcess(allocator, argv_slice) catch |err| {
            try printCompilerLaunchFailure(stderr, argv_slice, "compiling object", artifact_path, out_path, err);
            return CompileError.ChildProcessFailed;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        try printCompilerFailure(stderr, argv_slice, "compiling object", artifact_path, out_path, result);
        return CompileError.ChildProcessFailed;
    }
}

pub fn compileRelocatableObj(
    allocator: std.mem.Allocator,
    input_objects: []const []const u8,
    out_path: []const u8,
    stderr: anytype,
) !void {
    var argv = try argvForRelocatableObj(allocator, out_path, input_objects);
    defer argv.deinit();
    const argv_slice = argv.slice();
    const term = runProcessFast(allocator, argv_slice) catch |err| {
        try printCompilerLaunchFailure(stderr, argv_slice, "linking relocatable object", input_objects[0], out_path, err);
        return CompileError.ChildProcessFailed;
    };

    const failed = switch (term) {
        .exited => |code| code != 0,
        else => true,
    };
    if (failed) {
        const result = runProcess(allocator, argv_slice) catch |err| {
            try printCompilerLaunchFailure(stderr, argv_slice, "linking relocatable object", input_objects[0], out_path, err);
            return CompileError.ChildProcessFailed;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        try printCompilerFailure(stderr, argv_slice, "linking relocatable object", input_objects[0], out_path, result);
        return CompileError.ChildProcessFailed;
    }
}

/// Export-surface control for a shared library link. Exactly one of the
/// three mechanisms is used per target family: ELF version script, Mach-O
/// exported symbols list, or a PE module-definition (.def) file. The -Wl
/// argument strings are pre-formatted and owned by the caller (the driver
/// only borrows the slices, like every other argv builder in this file);
/// the import library argument only applies to PE targets.
pub const SharedExportControl = struct {
    soname_arg: ?[]const u8 = null,
    version_script_arg: ?[]const u8 = null,
    exported_symbols_list_arg: ?[]const u8 = null,
    def_file_path: ?[]const u8 = null,
    implib_arg: ?[]const u8 = null,
};

pub fn argvForShared(
    allocator: std.mem.Allocator,
    object_path: []const u8,
    api_source_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    sa_std_archive_path: []const u8,
    debug: bool,
    target_triple: ?[]const u8,
    export_control: SharedExportControl,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("cc");
    // NOTE(Zig 0.17): see argvForExe — disable the driver's default UBSan set.
    try argv.items.append("-fno-sanitize=all");
    if (target_triple) |triple| {
        try argv.items.append("-target");
        try argv.items.append(triple);
        if (std.mem.indexOf(u8, triple, "windows") != null) {
            // sa_std_windows.zig needs Winsock plus the usual base system libs
            for ([_][]const u8{ "ws2_32", "kernel32", "ntdll", "advapi32", "user32", "bcrypt", "iphlpapi" }) |lib| {
                try argv.items.append("-l");
                try argv.items.append(lib);
            }
        }
        if (std.mem.indexOf(u8, triple, "linux") != null and
            inputsUseUnicodeNormalize(allocator, &.{ object_path, api_source_path }))
        {
            // sa_unicode_normalize (ICU) needs icuuc + icudata on Linux.
            try argv.items.append("-Wl,--no-as-needed");
            for ([_][]const u8{ "icuuc", "icudata" }) |lib| {
                try argv.items.append("-l");
                try argv.items.append(lib);
            }
            try argv.items.append("-Wl,--as-needed");
        }
    }
    try appendCpuCap(&argv, target_triple);
    if (debug) {
        try argv.items.append("-g");
    }
    try argv.items.append(if (debug and optimization == .none) "-O0" else switch (optimization) {
        .none => "-O0",
        .release_small => "-O1",
        .release_fast => "-O3",
    });
    if (!debug) {
        try argv.items.append("-Wl,--strip-debug");
    }
    try argv.items.append("-shared");
    try argv.items.append("-fPIC");
    try argv.items.append(object_path);
    try argv.items.append(api_source_path);
    try argv.items.append(sa_std_archive_path);
    if (builtin.os.tag == .windows) {
        try argv.items.append("-lws2_32");
        try argv.items.append("-liphlpapi");
    }
    if (builtin.os.tag == .linux and
        inputsUseUnicodeNormalize(allocator, &.{ object_path, api_source_path }))
    {
        // sa_unicode_normalize (ICU) needs icuuc + icudata on Linux.
        try argv.items.append("-Wl,--no-as-needed");
        try argv.items.append("-licuuc");
        try argv.items.append("-licudata");
        try argv.items.append("-Wl,--as-needed");
    }
    if (export_control.soname_arg) |arg| {
        try argv.items.append(arg);
    }
    if (export_control.version_script_arg) |arg| {
        try argv.items.append(arg);
    }
    if (export_control.exported_symbols_list_arg) |arg| {
        try argv.items.append(arg);
    }
    if (export_control.def_file_path) |def_path| {
        try argv.items.append(def_path);
    }
    if (export_control.implib_arg) |arg| {
        try argv.items.append(arg);
    }
    try argv.items.append("-o");
    try argv.items.append(out_path);
    return argv;
}

pub fn argvForArchive(
    allocator: std.mem.Allocator,
    out_path: []const u8,
    input_objects: []const []const u8,
) !Argv {
    var argv = Argv{ .items = std.array_list.Managed([]const u8).init(allocator) };
    errdefer argv.deinit();
    try argv.items.append(zigExe());
    try argv.items.append("ar");
    try argv.items.append("rcs");
    try argv.items.append(out_path);
    for (input_objects) |input| {
        try argv.items.append(input);
    }
    return argv;
}

pub fn compileShared(
    allocator: std.mem.Allocator,
    object_path: []const u8,
    api_source_path: []const u8,
    out_path: []const u8,
    optimization: Optimization,
    sa_std_archive_path: []const u8,
    debug: bool,
    stderr: anytype,
    target_triple: ?[]const u8,
    export_control: SharedExportControl,
) !void {
    var argv = try argvForShared(allocator, object_path, api_source_path, out_path, optimization, sa_std_archive_path, debug, target_triple, export_control);
    defer argv.deinit();
    const argv_slice = argv.slice();
    const term = runProcessFast(allocator, argv_slice) catch |err| {
        try printCompilerLaunchFailure(stderr, argv_slice, "linking shared library", object_path, out_path, err);
        return CompileError.ChildProcessFailed;
    };

    const failed = switch (term) {
        .exited => |code| code != 0,
        else => true,
    };
    if (failed) {
        const result = runProcess(allocator, argv_slice) catch |err| {
            try printCompilerLaunchFailure(stderr, argv_slice, "linking shared library", object_path, out_path, err);
            return CompileError.ChildProcessFailed;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        try printCompilerFailure(stderr, argv_slice, "linking shared library", object_path, out_path, result);
        return CompileError.ChildProcessFailed;
    }
}

pub fn compileArchive(
    allocator: std.mem.Allocator,
    out_path: []const u8,
    input_objects: []const []const u8,
    stderr: anytype,
) !void {
    var argv = try argvForArchive(allocator, out_path, input_objects);
    defer argv.deinit();
    const argv_slice = argv.slice();
    const term = runProcessFast(allocator, argv_slice) catch |err| {
        try printCompilerLaunchFailure(stderr, argv_slice, "archiving static library", input_objects[0], out_path, err);
        return CompileError.ChildProcessFailed;
    };

    const failed = switch (term) {
        .exited => |code| code != 0,
        else => true,
    };
    if (failed) {
        const result = runProcess(allocator, argv_slice) catch |err| {
            try printCompilerLaunchFailure(stderr, argv_slice, "archiving static library", input_objects[0], out_path, err);
            return CompileError.ChildProcessFailed;
        };
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        try printCompilerFailure(stderr, argv_slice, "archiving static library", input_objects[0], out_path, result);
        return CompileError.ChildProcessFailed;
    }
}

pub const compileWasm = @import("zigcc_wasm.zig").compileWasm;

test "unicode normalize scan skips linker flag inputs" {
    const alloc = std.testing.allocator;
    // Flag entries only: not files, must not trigger the ICU fallback.
    try std.testing.expect(!inputsUseUnicodeNormalize(alloc, &.{
        "-Wl,-rpath,/opt/plugins/sla/current",
        "-L/opt/plugins/sla/current",
        "-lsla",
    }));
    try std.testing.expect(!inputsUseUnicodeNormalize(alloc, &.{}));
    // A genuinely unreadable file keeps the conservative fallback.
    try std.testing.expect(inputsUseUnicodeNormalize(alloc, &.{"definitely/missing/input.o"}));
}

test "argv helpers choose the requested optimization" {
    var exe_small = try argvForExe(std.testing.allocator, "input.bc", "out.exe", .release_small, "/repo/artifacts/sa_std/libsa_std.a", &.{}, false, null);
    defer exe_small.deinit();
    try std.testing.expectEqualStrings(x86_64_cpu_cap, exe_small.slice()[3]);
    try std.testing.expectEqualStrings("-O1", exe_small.slice()[4]);
    try std.testing.expectEqualStrings("-Wl,--strip-debug", exe_small.slice()[5]);
    try std.testing.expectEqualStrings("-Wl,--gc-sections", exe_small.slice()[6]);
    try std.testing.expectEqualStrings("/repo/artifacts/sa_std/libsa_std.a", exe_small.slice()[8]);
    var exe_fast = try argvForExe(std.testing.allocator, "input.bc", "out.exe", .release_fast, "/repo/artifacts/sa_std/libsa_std.a", &.{}, false, null);
    defer exe_fast.deinit();
    try std.testing.expectEqualStrings("-O3", exe_fast.slice()[4]);
    try std.testing.expectEqualStrings("-Wl,--strip-debug", exe_fast.slice()[5]);

    var exe_debug = try argvForExe(std.testing.allocator, "input.bc", "out.exe", .release_fast, "/repo/artifacts/sa_std/libsa_std.a", &.{}, true, null);
    defer exe_debug.deinit();
    try std.testing.expectEqualStrings("-g", exe_debug.slice()[4]);
    try std.testing.expectEqualStrings("-O3", exe_debug.slice()[5]);
    var exe_debug_default = try argvForExe(std.testing.allocator, "input.bc", "out.exe", .none, "/repo/artifacts/sa_std/libsa_std.a", &.{}, true, null);
    defer exe_debug_default.deinit();
    try std.testing.expectEqualStrings("-O0", exe_debug_default.slice()[5]);
    for (exe_debug.slice()) |arg| {
        try std.testing.expect(!std.mem.eql(u8, arg, "-Wl,--strip-debug"));
        try std.testing.expect(!std.mem.eql(u8, arg, "-Wl,--gc-sections"));
    }

    var wasm_small = try argvForWasm(std.testing.allocator, "input.bc", "out.wasm", .{ .triple = "wasm32-wasi" }, .release_small, false, null);
    defer wasm_small.deinit();
    try std.testing.expectEqualStrings("-O1", wasm_small.slice()[5]);
    var wasm_fast = try argvForWasm(std.testing.allocator, "input.bc", "out.wasm", .{ .triple = "wasm32-wasi", .no_entry = true }, .release_fast, false, null);
    defer wasm_fast.deinit();
    try std.testing.expectEqualStrings("-O3", wasm_fast.slice()[6]);
    var wasm_std = try argvForWasm(std.testing.allocator, "input.bc", "out.wasm", .{ .triple = "wasm32-wasi" }, .release_fast, false, "/repo/libsa_std.a");
    defer wasm_std.deinit();
    try std.testing.expectEqualStrings("/repo/libsa_std.a", wasm_std.slice()[wasm_std.slice().len - 3]);
}

test "argv helpers for library targets carry the export control" {
    const alloc = std.testing.allocator;
    var shared = try argvForShared(alloc, "prog.o", "api.c", "out/libdemo.so", .release_fast, "/repo/libsa_std.a", false, null, .{
        .soname_arg = "-Wl,-soname,libdemo.so",
        .version_script_arg = "-Wl,--version-script,exports.map",
    });
    defer shared.deinit();
    var saw_shared = false;
    var saw_pic = false;
    var saw_script = false;
    for (shared.slice()) |arg| {
        if (std.mem.eql(u8, arg, "-shared")) saw_shared = true;
        if (std.mem.eql(u8, arg, "-fPIC")) saw_pic = true;
        if (std.mem.eql(u8, arg, "-Wl,--version-script,exports.map")) saw_script = true;
    }
    try std.testing.expect(saw_shared);
    try std.testing.expect(saw_pic);
    try std.testing.expect(saw_script);
    try std.testing.expectEqualStrings("out/libdemo.so", shared.slice()[shared.slice().len - 1]);

    var shared_pe = try argvForShared(alloc, "prog.o", "api.c", "demo.dll", .none, "/repo/sa_std.lib", false, "x86_64-windows-gnu", .{
        .def_file_path = "demo.def",
        .implib_arg = "-Wl,--out-implib,demo.lib",
    });
    defer shared_pe.deinit();
    var saw_def = false;
    var saw_implib = false;
    for (shared_pe.slice()) |arg| {
        if (std.mem.eql(u8, arg, "demo.def")) saw_def = true;
        if (std.mem.eql(u8, arg, "-Wl,--out-implib,demo.lib")) saw_implib = true;
    }
    try std.testing.expect(saw_def);
    try std.testing.expect(saw_implib);

    var archive = try argvForArchive(alloc, "libdemo.a", &.{ "combined.o", "extra.o" });
    defer archive.deinit();
    try std.testing.expectEqualStrings("ar", archive.slice()[1]);
    try std.testing.expectEqualStrings("rcs", archive.slice()[2]);
    try std.testing.expectEqualStrings("libdemo.a", archive.slice()[3]);
    try std.testing.expectEqualStrings("extra.o", archive.slice()[archive.slice().len - 1]);
}

test "argv helpers cap x86_64 at v3 and leave other targets alone" {
    const alloc = std.testing.allocator;
    const hasCap = struct {
        fn f(argv: *const Argv) bool {
            for (argv.slice()) |arg| {
                if (std.mem.eql(u8, arg, x86_64_cpu_cap)) return true;
            }
            return false;
        }
    }.f;

    var exe_win = try argvForExe(alloc, "input.o", "out.exe", .release_fast, "/repo/libsa_std.a", &.{}, false, "x86_64-windows-gnu");
    defer exe_win.deinit();
    try std.testing.expect(hasCap(&exe_win));

    var exe_arm = try argvForExe(alloc, "input.o", "out", .release_fast, "/repo/libsa_std.a", &.{}, false, "aarch64-linux-gnu");
    defer exe_arm.deinit();
    try std.testing.expect(!hasCap(&exe_arm));

    var obj = try argvForObj(alloc, "api.c", "api.o", .release_fast, false, "x86_64-linux-gnu");
    defer obj.deinit();
    try std.testing.expect(hasCap(&obj));

    var obj_arm = try argvForObj(alloc, "api.c", "api.o", .release_fast, false, "aarch64-linux-gnu");
    defer obj_arm.deinit();
    try std.testing.expect(!hasCap(&obj_arm));

    var shared = try argvForShared(alloc, "prog.o", "api.c", "out/libdemo.so", .release_fast, "/repo/libsa_std.a", false, null, .{});
    defer shared.deinit();
    try std.testing.expectEqual(builtin.cpu.arch == .x86_64, hasCap(&shared));

    var asm_exe = try argvForAsmExe(alloc, &.{"prog.s"}, "prog", .none, false, &.{});
    defer asm_exe.deinit();
    try std.testing.expectEqual(builtin.cpu.arch == .x86_64, hasCap(&asm_exe));

    // Relocatable merge compiles nothing; no cap belongs there.
    var reloc = try argvForRelocatableObj(alloc, "merged.o", &.{"a.o"});
    defer reloc.deinit();
    try std.testing.expect(!hasCap(&reloc));
}
