const std = @import("std");
const sio = @import("sio");
const build_options = @import("build_options");
const driver = @import("../driver/zigcc.zig");

/// TASK 52 — the asm route's final stage (assemble + link) driver selection.
///
/// `system` reproduces the existing link model in
/// experiments/asm_exp/link_model.py verbatim: `as --64` produces the objects
/// and `ld -static` links them with the runtime stubs, the optional sa_std
/// archive, -lc and libgcc. `zigcc` feeds the emitted `.s` straight to
/// `zig cc` (one invocation assembles and links), with argv built by
/// src/driver/zigcc.zig:argvForAsmExe and executed by driver.runProcess.
/// `lld` assembles the same three `.s` inputs with `as --64` and links the
/// objects with `zig ld.lld`, using the exact linker flags the cc driver
/// passes internally; it keeps the same inputs and archive but avoids the
/// `zig cc` driver startup. The zigcc path remains available.
///
/// The entry/runtime stubs are invariant text, so the `system` and `lld`
/// drivers pre-assemble them once and cache the objects on disk (see
/// resolveStubObject): a cache hit spawns `as` only for the program itself.
/// Merging all three sources into one `as` run is not an option — the entry
/// stub's weak `main` collides with the program's strong `main` in a single
/// assembly ("symbol `main' is already defined", measured 2026-12-11), and
/// local labels that are file-scoped across objects would collide too.
pub const AsmDriver = enum { system, zigcc, lld, hosted };

pub fn parseAsmDriver(value: []const u8) !AsmDriver {
    if (std.mem.eql(u8, value, "system")) return .system;
    if (std.mem.eql(u8, value, "zigcc")) return .zigcc;
    if (std.mem.eql(u8, value, "lld")) return .lld;
    if (std.mem.eql(u8, value, "hosted")) return .hosted;
    return error.InvalidAsmDriver;
}

pub fn asmDriverName(value: AsmDriver) []const u8 {
    return switch (value) {
        .system => "system",
        .zigcc => "zigcc",
        .lld => "lld",
        .hosted => "hosted",
    };
}

// Mirrors link_model.py:ENTRY_STUB. `main` is weak so the emitted program's
// global `main` overrides it; the emitter's `_start` calls main and exits.
const entry_stub =
    \\.text
    \\.weak main
    \\main:
    \\    xor %eax, %eax
    \\    ret
    \\
    \\.section .note.GNU-stack,"",@progbits
    \\
;

// The subset of link_model.py:RUNTIME_STUB that the emitter's host calls
// need. A full 600-line copy lives in link_model.py; SA_ASM_RUNTIME_STUB can
// point at that exact file when byte-for-byte parity is required.
const runtime_stub =
    \\.text
    \\.global sa_mem_copy
    \\.global sa_mem_copy_nonoverlapping
    \\.global sa_mem_set
    \\.global sa_mem_free
    \\.global sa_mem_realloc
    \\sa_mem_copy:
    \\sa_mem_copy_nonoverlapping:
    \\    movq %rdi, %rax
    \\    testq %rdx, %rdx
    \\    jz 1f
    \\    pushq %rdi
    \\    movq %rdi, %rcx
    \\0:  movb (%rsi), %r8b
    \\    movb %r8b, (%rcx)
    \\    incq %rsi
    \\    incq %rcx
    \\    decq %rdx
    \\    jnz 0b
    \\    popq %rdi
    \\1:  ret
    \\sa_mem_set:
    \\    movq %rdi, %rax
    \\    movq %rsi, %rcx
    \\1:  testq %rdx, %rdx
    \\    jz 2f
    \\    movb %cl, (%rdi)
    \\    incq %rdi
    \\    decq %rdx
    \\    jmp 1b
    \\2:  ret
    \\sa_mem_free:
    \\    ret
    \\// The freestanding asm allocator must not pass bump-heap pointers
    \\// to libc realloc. Keep realloc-owned blocks in a bounded separate arena.
    \\// The shim never returns NULL to generated Vec code on allocation failure.
    \\.p2align 4
    \\sa_mem_realloc:
    \\    movq %rdi, %r8
    \\    movq %rsi, %r11
    \\    testq %r11, %r11
    \\    jnz .Lsa_ra_nonzero
    \\    movq $1, %r11
    \\.Lsa_ra_nonzero:
    \\    cmpq $8388600, %r11
    \\    ja .Lsa_ra_fail
    \\    leaq __sa_realloc_storage(%rip), %r9
    \\    xorq %rcx, %rcx
    \\    testq %r8, %r8
    \\    jz .Lsa_ra_reserve
    \\    leaq 8(%r9), %rax
    \\    cmpq %rax, %r8
    \\    jb .Lsa_ra_fail
    \\    leaq 8388608(%r9), %rax
    \\    cmpq %rax, %r8
    \\    jae .Lsa_ra_fail
    \\    testq $7, %r8
    \\    jnz .Lsa_ra_fail
    \\    movq -8(%r8), %rcx
    \\    movq %rcx, %rax
    \\    shrq $32, %rax
    \\    cmpq $0x53415241, %rax
    \\    jne .Lsa_ra_fail
    \\    movl %ecx, %ecx
    \\    leaq (%r8,%rcx), %rax
    \\    leaq 8388608(%r9), %rdx
    \\    cmpq %rdx, %rax
    \\    ja .Lsa_ra_fail
    \\    cmpq %r11, %rcx
    \\    cmovaq %r11, %rcx
    \\.Lsa_ra_reserve:
    \\    leaq 15(%r11), %rsi
    \\    andq $-8, %rsi
    \\    movq __sa_realloc_used(%rip), %rax
    \\.Lsa_ra_retry:
    \\    leaq (%rax,%rsi), %rdx
    \\    cmpq $8388608, %rdx
    \\    ja .Lsa_ra_fail
    \\    lock cmpxchgq %rdx, __sa_realloc_used(%rip)
    \\    jne .Lsa_ra_retry
    \\    movabsq $0x5341524100000000, %rdx
    \\    orq %r11, %rdx
    \\    movq %rdx, (%r9,%rax)
    \\    leaq 8(%r9,%rax), %r10
    \\    movq %r10, %rdi
    \\    movq %r8, %rsi
    \\    cld
    \\    rep movsb
    \\    movq %r10, %rax
    \\    ret
    \\.Lsa_ra_fail:
    \\    movl $168, %edi
    \\    movl $231, %eax
    \\    syscall
    \\    ud2
    \\.lcomm __sa_realloc_storage, 8388608
    \\.lcomm __sa_realloc_used, 8
    \\
    \\// seg-63: minimal native I/O + monotonic clock for SA-source bench
    \\// drivers on the asm route. These are infrastructure only: the timed
    \\// region calls the SLA-emitted parser, never a Zig JSON export.
    \\// Files up to 64 MiB use the static buffer, exactly as before. A
    \\// larger file is fstat-sized, mmap'd and read in a loop until it is
    \\// fully in memory, so no file is ever silently truncated; a file
    \\// larger than the caller's max_bytes fails loudly with -1, matching
    \\// the Zig runtime's readToEndAlloc StreamTooLong behaviour. The
    \\// path is copied by path_len into a NUL-terminated scratch buffer:
    \\// emitted string constants are .ascii with no terminator, so using
    \\// the caller's pointer directly makes open() depend on whatever
    \\// byte happens to follow the path in .rodata.
    \\.lcomm bench_file_buf, 67108864
    \\.lcomm bench_file_meta, 16
    \\.lcomm bench_path_buf, 4096
    \\.lcomm bench_ts, 16
    \\.global sa_std_fs_read_file
    \\sa_std_fs_read_file:
    \\    pushq %r12
    \\    pushq %r13
    \\    pushq %r14
    \\    pushq %r15
    \\    pushq %rbx
    \\    pushq %rbp
    \\    movq %rcx, %r12
    \\    movq %rdx, %r13
    \\    cmpq $4096, %rsi
    \\    jae 9f
    \\    leaq bench_path_buf(%rip), %r10
    \\    xorl %ecx, %ecx
    \\5:
    \\    cmpq %rsi, %rcx
    \\    jae 6f
    \\    movb (%rdi,%rcx), %al
    \\    movb %al, (%r10,%rcx)
    \\    incq %rcx
    \\    jmp 5b
    \\6:
    \\    movb $0, (%r10,%rcx)
    \\    movq %r10, %rdi
    \\    movq $2, %rax
    \\    xorl %esi, %esi
    \\    syscall
    \\    testq %rax, %rax
    \\    js 9f
    \\    movq %rax, %r14
    \\    subq $152, %rsp
    \\    movq %rax, %rdi
    \\    movq %rsp, %rsi
    \\    movq $5, %rax
    \\    syscall
    \\    testq %rax, %rax
    \\    js 8f
    \\    movq 48(%rsp), %r15
    \\    cmpq $67108864, %r15
    \\    ja 2f
    \\    movq %r14, %rdi
    \\    leaq bench_file_buf(%rip), %rsi
    \\    movq $67108864, %rdx
    \\    xorl %eax, %eax
    \\    syscall
    \\    movq %rax, %rbp
    \\    leaq bench_file_buf(%rip), %rbx
    \\    jmp 3f
    \\2:
    \\    cmpq %r13, %r15
    \\    ja 8f
    \\    xorl %edi, %edi
    \\    movq %r15, %rsi
    \\    movq $3, %rdx
    \\    movq $34, %r10
    \\    movq $-1, %r8
    \\    xorl %r9d, %r9d
    \\    movq $9, %rax
    \\    syscall
    \\    testq %rax, %rax
    \\    js 8f
    \\    movq %rax, %rbx
    \\    xorl %ebp, %ebp
    \\4:
    \\    cmpq %r15, %rbp
    \\    jae 3f
    \\    movq %r14, %rdi
    \\    leaq (%rbx,%rbp), %rsi
    \\    movq %r15, %rdx
    \\    subq %rbp, %rdx
    \\    xorl %eax, %eax
    \\    syscall
    \\    testq %rax, %rax
    \\    jle 8f
    \\    addq %rax, %rbp
    \\    jmp 4b
    \\3:
    \\    leaq bench_file_meta(%rip), %r9
    \\    movq %rbx, 0(%r9)
    \\    movq %rbp, 8(%r9)
    \\    movq %r9, (%r12)
    \\    addq $152, %rsp
    \\    popq %rbp
    \\    popq %rbx
    \\    popq %r15
    \\    popq %r14
    \\    popq %r13
    \\    popq %r12
    \\    xorl %eax, %eax
    \\    ret
    \\8:
    \\    addq $152, %rsp
    \\9:
    \\    popq %rbp
    \\    popq %rbx
    \\    popq %r15
    \\    popq %r14
    \\    popq %r13
    \\    popq %r12
    \\    movq $-1, %rax
    \\    ret
    \\.global sa_fs_read_buffer_data
    \\sa_fs_read_buffer_data:
    \\    movq (%rdi), %rax
    \\    ret
    \\.global sa_fs_read_buffer_len
    \\sa_fs_read_buffer_len:
    \\    movq 8(%rdi), %rax
    \\    ret
    \\.global sa_fs_read_buffer_free
    \\sa_fs_read_buffer_free:
    \\    xorl %eax, %eax
    \\    ret
    \\// ---- sa_env_current_exe/current_dir (DEF-ASM-STUB-TRIO (3)) ----
    \\# ---- sa_env_current_exe/current_dir (DEF-ASM-STUB-TRIO (3)) ----
    \\# Zig side (src/runtime/sa_std/env.zig): sa_env_current_exe/current_dir
    \\# return an owned env-buffer handle (nonzero); sa_env_buffer_data/len read
    \\# it back, sa_env_buffer_free releases it. The asm route has no resource
    \\# registry, so handles are fixed ids over static buffers: 1 = exe path
    \\# (readlink /proc/self/exe), 2 = cwd (getcwd). Unknown handle -> 0/NULL.
    \\.section .rodata
    \\.Lsa_env_exe_path: .asciz "/proc/self/exe"
    \\.section .bss
    \\.align 8
    \\__sa_env_exe_buf: .zero 4096
    \\__sa_env_dir_buf: .zero 4096
    \\.section .data
    \\.align 8
    \\__sa_env_exe_len: .quad 0
    \\__sa_env_dir_len: .quad 0
    \\.text
    \\.global sa_env_current_exe
    \\sa_env_current_exe:
    \\    leaq .Lsa_env_exe_path(%rip), %rdi
    \\    leaq __sa_env_exe_buf(%rip), %rsi
    \\    movq $4095, %rdx
    \\    movq $89, %rax
    \\    syscall
    \\    testq %rax, %rax
    \\    jle .Lsa_env_exe_fail
    \\    movq %rax, __sa_env_exe_len(%rip)
    \\    leaq __sa_env_exe_buf(%rip), %rsi
    \\    movb $0, (%rsi,%rax)
    \\    movq $1, %rax
    \\    ret
    \\.Lsa_env_exe_fail:
    \\    xorl %eax, %eax
    \\    ret
    \\.global sa_env_current_dir
    \\sa_env_current_dir:
    \\    leaq __sa_env_dir_buf(%rip), %rdi
    \\    movq $4096, %rsi
    \\    movq $79, %rax
    \\    syscall
    \\    testq %rax, %rax
    \\    jle .Lsa_env_dir_fail
    \\    leaq __sa_env_dir_buf(%rip), %rsi
    \\    xorl %ecx, %ecx
    \\.Lsa_env_dir_scan:
    \\    cmpb $0, (%rsi,%rcx)
    \\    je .Lsa_env_dir_done
    \\    incq %rcx
    \\    cmpq $4096, %rcx
    \\    jae .Lsa_env_dir_fail
    \\    jmp .Lsa_env_dir_scan
    \\.Lsa_env_dir_done:
    \\    movq %rcx, __sa_env_dir_len(%rip)
    \\    movq $2, %rax
    \\    ret
    \\.Lsa_env_dir_fail:
    \\    xorl %eax, %eax
    \\    ret
    \\.global sa_env_buffer_data
    \\sa_env_buffer_data:
    \\    cmpq $1, %rdi
    \\    je .Lsa_env_data_exe
    \\    cmpq $2, %rdi
    \\    je .Lsa_env_data_dir
    \\    xorl %eax, %eax
    \\    ret
    \\.Lsa_env_data_exe:
    \\    leaq __sa_env_exe_buf(%rip), %rax
    \\    ret
    \\.Lsa_env_data_dir:
    \\    leaq __sa_env_dir_buf(%rip), %rax
    \\    ret
    \\.global sa_env_buffer_len
    \\sa_env_buffer_len:
    \\    cmpq $1, %rdi
    \\    je .Lsa_env_len_exe
    \\    cmpq $2, %rdi
    \\    je .Lsa_env_len_dir
    \\    xorl %eax, %eax
    \\    ret
    \\.Lsa_env_len_exe:
    \\    movq __sa_env_exe_len(%rip), %rax
    \\    ret
    \\.Lsa_env_len_dir:
    \\    movq __sa_env_dir_len(%rip), %rax
    \\    ret
    \\.global sa_env_buffer_free
    \\sa_env_buffer_free:
    \\    xorl %eax, %eax
    \\    ret
    \\
    \\.global sa_time_instant_ns
    \\sa_time_instant_ns:
    \\    movq $228, %rax
    \\    movq $1, %rdi
    \\    leaq bench_ts(%rip), %rsi
    \\    syscall
    \\    movq bench_ts(%rip), %rax
    \\    imulq $1000000000, %rax
    \\    addq bench_ts+8(%rip), %rax
    \\    ret
    \\
    \\.section .data
    \\.align 8
    \\__sa_next_thr: .quad 1
    \\.text
    \\.global pthread_spawn
    \\pthread_spawn:
    \\    movq %rdi, %r11
    \\    movq %rsi, %rdi
    \\    subq $8, %rsp
    \\    call *%r11
    \\    addq $8, %rsp
    \\    movq __sa_next_thr(%rip), %rax
    \\    incq %rax
    \\    movq %rax, __sa_next_thr(%rip)
    \\    ret
    \\.global sa_pthread_join
    \\sa_pthread_join:
    \\    xorl %eax, %eax
    \\    ret
    \\.global pthread_drop
    \\pthread_drop:
    \\    xorl %eax, %eax
    \\    ret
    \\
    \\// seg-72: formatting host symbols for the asm route. The LLVM route
    \\// resolves these from libsa_std.a (src/runtime/sa_std/fmt.zig); the
    \\// embedded asm runtime is self-contained and needs its own copy. One
    \\// static buffer is enough for the single owned handle a fmt call
    \\// produces: sa_fmt_i64 writes decimal digits backwards into it and
    \\// returns handle 1, data/len read back the same bytes, free releases
    \\// the static handle.
    \\.section .bss
    \\.align 8
    \\__sa_fmt_buf: .zero 64
    \\
    \\.section .data
    \\.align 8
    \\__sa_fmt_len: .quad 0
    \\.text
    \\.global sa_fmt_i64
    \\sa_fmt_i64:
    \\    testq %rsi, %rsi
    \\    jnz .Lsa_fmt_base_ok
    \\    movq $10, %rsi
    \\.Lsa_fmt_base_ok:
    \\    movq %rdi, %rax
    \\    xorl %r11d, %r11d
    \\    testq %rax, %rax
    \\    jns .Lsa_fmt_digits
    \\    negq %rax
    \\    movl $1, %r11d
    \\.Lsa_fmt_digits:
    \\    leaq __sa_fmt_buf+63(%rip), %r8
    \\    xorl %r10d, %r10d
    \\.Lsa_fmt_loop:
    \\    xorl %edx, %edx
    \\    divq %rsi
    \\    addl $48, %edx
    \\    movb %dl, (%r8)
    \\    decq %r8
    \\    incq %r10
    \\    testq %rax, %rax
    \\    jnz .Lsa_fmt_loop
    \\    testl %r11d, %r11d
    \\    jz .Lsa_fmt_done
    \\    decq %r8
    \\    movb $45, (%r8)
    \\    incq %r10
    \\.Lsa_fmt_done:
    \\    incq %r8
    \\    movq %r10, __sa_fmt_len(%rip)
    \\    movq $1, %rax
    \\    ret
    \\.global sa_fmt_buffer_data
    \\sa_fmt_buffer_data:
    \\    cmpq $1, %rdi
    \\    jne .Lsa_fmt_data_bad
    \\    leaq __sa_fmt_buf+64(%rip), %rax
    \\    subq __sa_fmt_len(%rip), %rax
    \\    ret
    \\.Lsa_fmt_data_bad:
    \\    xorl %eax, %eax
    \\    ret
    \\.global sa_fmt_buffer_len
    \\sa_fmt_buffer_len:
    \\    cmpq $1, %rdi
    \\    jne .Lsa_fmt_len_bad
    \\    movq __sa_fmt_len(%rip), %rax
    \\    ret
    \\.Lsa_fmt_len_bad:
    \\    xorl %eax, %eax
    \\    ret
    \\.global sa_fmt_buffer_free
    \\sa_fmt_buffer_free:
    \\    xorl %eax, %eax
    \\    ret
    \\
    \\// 964 (DEF-ASM-MULTIPART): the asm std archive's C runtime
    \\// (experiments/asm_exp/sa_rtrest.c, sa_chan_select) calls
    \\// sa_chan_recv/sa_chan_send. They were only in link_model.py's
    \\// full RUNTIME_STUB, so pulling sa_rtrest.o for multipart left
    \\// them undefined. Single-slot value register, verbatim from
    \\// link_model.py: send stores the value, recv reads it back and
    \\// reports not-closed; make/close stay in the full stub only.
    \\.section .data
    \\.align 8
    \\__sa_chan_value: .quad 0
    \\.text
    \\.global sa_chan_send
    \\sa_chan_send:
    \\    # rdi=handle, rsi=value
    \\    movq %rsi, __sa_chan_value(%rip)
    \\    xorl %eax, %eax
    \\    ret
    \\.global sa_chan_recv
    \\sa_chan_recv:
    \\    # rdi=handle, rsi=out_value, rdx=out_closed
    \\    movq __sa_chan_value(%rip), %rax
    \\    cmpq $0, %rsi
    \\    je 1f
    \\    movq %rax, (%rsi)
    \\1:  cmpq $0, %rdx
    \\    je 2f
    \\    movq $0, (%rdx)
    \\2:  xorl %eax, %eax
    \\    ret
    \\
    \\.section .note.GNU-stack,"",@progbits
    \\
;

fn ensureParent(path: []const u8) !void {
    const dir = std.fs.path.dirname(path) orelse return;
    try sio.cwd().makePath(dir);
}

fn writeStub(path: []const u8, text: []const u8) !void {
    try ensureParent(path);
    var file = try sio.cwd().createFile(path, .{ .truncate = true });
    defer file.close();
    try file.writeAll(text);
}

fn stubPath(allocator: std.mem.Allocator, out_path: []const u8, name: []const u8) ![]const u8 {
    const dir = std.fs.path.dirname(out_path) orelse ".";
    return std.fmt.allocPrint(allocator, "{s}/{s}.{s}", .{ dir, name, std.fs.path.basename(out_path) });
}

/// `zig cc` dispatches on the final extension of each input, so its stub
/// sources must end in `.s`; the `system` driver hands them to `as`, which
/// is extension-agnostic, so that path keeps the original names verbatim.
fn zigccStubPath(allocator: std.mem.Allocator, out_path: []const u8, name: []const u8) ![]const u8 {
    const base = try stubPath(allocator, out_path, name);
    defer allocator.free(base);
    return std.fmt.allocPrint(allocator, "{s}.s", .{base});
}

fn externalStub(allocator: std.mem.Allocator, name: []const u8, fallback: []const u8) ![]const u8 {
    const env_name = if (std.mem.eql(u8, name, "entry")) "SA_ASM_ENTRY_STUB" else "SA_ASM_RUNTIME_STUB";
    if (sio.getEnvVarOwned(allocator, env_name)) |path| {
        defer allocator.free(path);
        if (path.len > 0) {
            // The env var points AT a stub file (see runtime_stub note);
            // return its contents. Returning the path itself would write
            // the path text into the stub source and silently assemble
            // that instead of the intended stub.
            return sio.cwd().readFileAlloc(allocator, path, 16 * 1024 * 1024);
        }
    } else |_| {}
    return allocator.dupe(u8, fallback);
}

fn envOr(allocator: std.mem.Allocator, key: []const u8, fallback: []const u8) []const u8 {
    if (sio.getEnvVarOwned(allocator, key)) |p| {
        if (p.len > 0) return p;
        allocator.free(p);
    } else |_| {}
    return allocator.dupe(u8, fallback) catch fallback;
}

/// The asm route's std archive (libsa_std_asm.a): SA_ASM_STD_ARCHIVE
/// wins; otherwise the archive `zig build` installs next to libsa_std.a
/// (build option sa_std_asm_archive_path), when that file exists. When
/// neither is present the link proceeds exactly as before (no archive),
/// so programs that only need the embedded runtime stub are unaffected.
/// Callers own the returned slice when non-empty.
fn asmStdArchive(allocator: std.mem.Allocator) []const u8 {
    if (sio.getEnvVarOwned(allocator, "SA_ASM_STD_ARCHIVE")) |p| {
        if (p.len > 0) return p;
        allocator.free(p);
    } else |_| {}
    const baked = build_options.sa_std_asm_archive_path;
    if (baked.len == 0) return "";
    sio.cwd().access(baked, .{}) catch return "";
    return allocator.dupe(u8, baked) catch "";
}

/// True when the emitted asm makes a direct call to sa_sys_exit (the
/// @extern declared in sa_std/os/process.sai). The emitter writes exactly
/// `call sa_sys_exit`; scanning the emitted text keeps the check in the
/// link stage without re-parsing the .sa source.
fn asmTextRefersToSysExit(text: []const u8) bool {
    return std.mem.indexOf(u8, text, "call sa_sys_exit") != null;
}

fn libgccPath(allocator: std.mem.Allocator) ?[]const u8 {
    const p = envOr(allocator, "SA_ASM_LIBGCC", "");
    if (p.len > 0) return p;
    allocator.free(p);
    // Same discovery as link_model.py:find_libgcc (highest version wins).
    const gcc_root = "/usr/lib/gcc/x86_64-linux-gnu";
    var dir = sio.cwd().openDir(gcc_root, .{ .iterate = true }) catch return null;
    defer dir.close();
    var it = dir.iterate();
    var best: ?[]const u8 = null;
    while (it.next() catch null) |entry| {
        if (entry.kind != .directory or entry.name.len == 0) continue;
        if (best) |old| {
            if (std.mem.order(u8, entry.name, old) != .gt) continue;
            allocator.free(old);
            best = null;
        }
        const candidate = std.fmt.allocPrint(allocator, "{s}/{s}/libgcc.a", .{ gcc_root, entry.name }) catch continue;
        sio.cwd().access(candidate, .{}) catch {
            allocator.free(candidate);
            continue;
        };
        allocator.free(candidate);
        best = allocator.dupe(u8, entry.name) catch null;
    }
    if (best) |v| {
        defer allocator.free(v);
        return std.fmt.allocPrint(allocator, "{s}/{s}/libgcc.a", .{ gcc_root, v }) catch null;
    }
    return null;
}

fn childOk(result: sio.Child.RunResult) bool {
    return switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn reportChildFailure(writer: anytype, label: []const u8, argv: []const []const u8, result: sio.Child.RunResult) !void {
    try writer.print("error[asm-link]: {s} failed", .{label});
    for (argv) |arg| try writer.print(" {s}", .{arg});
    try writer.writeByte('\n');
    if (result.stderr.len > 0) try writer.writeAll(result.stderr);
}

fn assemble(allocator: std.mem.Allocator, as: []const u8, source: []const u8, object: []const u8, stderr: anytype) !bool {
    const argv = [_][]const u8{ as, "--64", "-o", object, source };
    const result = driver.runProcess(allocator, &argv) catch |err| {
        try stderr.print("error[asm-link]: cannot launch {s}: {s}\n", .{ as, @errorName(err) });
        return false;
    };
    if (!childOk(result)) {
        try reportChildFailure(stderr, as, &argv, result);
        return false;
    }
    return true;
}

/// Directory holding pre-assembled stub objects, or null when the cache is
/// disabled/unavailable. SA_ASM_STUB_CACHE_DIR wins; setting it empty
/// disables the cache entirely (escape hatch and A/B bench knob). Otherwise
/// the same roots as the frontend/std-flatten caches, under sa/asm-stubs/v1.
fn stubCacheDir(allocator: std.mem.Allocator) ?[]u8 {
    if (sio.getEnvVarOwned(allocator, "SA_ASM_STUB_CACHE_DIR")) |dir| {
        if (dir.len == 0) {
            allocator.free(dir);
            return null;
        }
        return dir;
    } else |_| {}
    if (sio.getEnvVarOwned(allocator, "XDG_CACHE_HOME")) |base| {
        defer allocator.free(base);
        if (base.len != 0) {
            return std.fs.path.join(allocator, &.{ base, "sa", "asm-stubs", "v1" }) catch null;
        }
    } else |_| {}
    if (sio.getEnvVarOwned(allocator, "HOME")) |home| {
        defer allocator.free(home);
        if (home.len != 0) {
            return std.fs.path.join(allocator, &.{ home, ".cache", "sa", "asm-stubs", "v1" }) catch null;
        }
    } else |_| {}
    return null;
}

/// Cache key for one stub object: sha256 over a domain literal, the stub
/// name, the assembler identity (AS_BIN spelling) and the exact stub source
/// text. Content-keying means an edited embedded stub or a changed
/// SA_ASM_ENTRY_STUB/SA_ASM_RUNTIME_STUB file can never revive a stale
/// object; the worst case is a miss. Stack-only, zero allocation.
fn stubObjectKeyHex(name: []const u8, src_text: []const u8, as_bin: []const u8) [64]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("sa-asm-stub-v1");
    hasher.update(&.{0});
    hasher.update(name);
    hasher.update(&.{0});
    hasher.update(as_bin);
    hasher.update(&.{0});
    hasher.update(src_text);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

/// True when `bytes` starts with a 64-bit little-endian x86-64 relocatable
/// ELF header — the only shape `as --64` produces for these stubs. Guards
/// the cache against truncated/corrupted entries: damage is a miss (the
/// stub is re-assembled and the entry overwritten), never a link input.
fn elfRelocatableHeaderOk(bytes: []const u8) bool {
    if (bytes.len < 64) return false;
    if (!std.mem.eql(u8, bytes[0..4], "\x7fELF")) return false;
    if (bytes[4] != 2 or bytes[5] != 1) return false; // ELFCLASS64, ELFDATA2LSB
    const e_type = std.mem.readInt(u16, bytes[16..18], .little);
    const e_machine = std.mem.readInt(u16, bytes[18..20], .little);
    return e_type == 1 and e_machine == 0x3e; // ET_REL, EM_X86_64
}

fn cachedStubObjectValid(allocator: std.mem.Allocator, path: []const u8) bool {
    const bytes = sio.cwd().readFileAlloc(allocator, path, 4 * 1024 * 1024) catch return false;
    defer allocator.free(bytes);
    return elfRelocatableHeaderOk(bytes);
}

/// Best-effort atomic store (tmp file + rename, random suffix so concurrent
/// writers never share a tmp name; mirrors cli/cache.zig:writeFileAtomic).
/// Every failure is silent: the cache must never turn a good build bad.
fn storeStubObjectCache(allocator: std.mem.Allocator, cache_path: []const u8, object_path: []const u8) void {
    const bytes = sio.cwd().readFileAlloc(allocator, object_path, 4 * 1024 * 1024) catch return;
    defer allocator.free(bytes);
    if (!elfRelocatableHeaderOk(bytes)) return;
    ensureParent(cache_path) catch return;
    var random: [8]u8 = undefined;
    sio.io().random(&random);
    const suffix = std.fmt.bytesToHex(random, .lower);
    const tmp = std.fmt.allocPrint(allocator, "{s}.tmp.{s}", .{ cache_path, suffix[0..] }) catch return;
    defer allocator.free(tmp);
    var file = sio.cwd().createFile(tmp, .{ .truncate = true }) catch return;
    file.writeAll(bytes) catch {
        file.close();
        sio.cwd().deleteFile(tmp) catch {};
        return;
    };
    file.sync() catch {};
    file.close();
    if (std.fs.path.isAbsolute(cache_path)) {
        sio.renameAbsolute(tmp, cache_path) catch {
            sio.cwd().deleteFile(tmp) catch {};
        };
    } else {
        sio.cwd().rename(tmp, sio.cwd(), cache_path) catch {
            sio.cwd().deleteFile(tmp) catch {};
        };
    }
}

/// Resolve one stub to a linkable object path, assembling it only on a
/// cache miss. On a hit the cached object is linked directly and no `as`
/// process is spawned for this stub. On a miss the stub is assembled to
/// `fallback_o` exactly as before (same failure reporting) and a copy is
/// stored for later builds. Returns null only when assembly itself failed.
fn resolveStubObject(
    allocator: std.mem.Allocator,
    as: []const u8,
    name: []const u8,
    stub_s: []const u8,
    stub_src: []const u8,
    fallback_o: []const u8,
    stderr: anytype,
) !?[]const u8 {
    const dir = stubCacheDir(allocator) orelse {
        if (!try assemble(allocator, as, stub_s, fallback_o, stderr)) return null;
        return fallback_o;
    };
    defer allocator.free(dir);
    const key = stubObjectKeyHex(name, stub_src, as);
    const cache_path = try std.fmt.allocPrint(allocator, "{s}/{s}-{s}.o", .{ dir, name, key[0..] });
    if (cachedStubObjectValid(allocator, cache_path)) {
        // Copy the hit back to the per-build object path so the linker
        // sees the same input name as a cache-disabled build; linking
        // the cache path directly would change FILE symbols in the exe
        // symtab and break byte-identity with the disabled arm.
        if (sio.cwd().readFileAlloc(allocator, cache_path, 4 * 1024 * 1024)) |bytes| {
            defer allocator.free(bytes);
            if (sio.cwd().createFile(fallback_o, .{ .truncate = true })) |file| {
                var f = file;
                defer f.close();
                if (f.writeAll(bytes)) |_| return fallback_o else |_| {}
            } else |_| {}
        } else |_| {}
        return cache_path;
    }
    if (!try assemble(allocator, as, stub_s, fallback_o, stderr)) return null;
    storeStubObjectCache(allocator, cache_path, fallback_o);
    return fallback_o;
}

/// Assemble + link the emitted `.s`. Returns true on success.
pub fn linkAsmExe(
    allocator: std.mem.Allocator,
    asm_path: []const u8,
    out_path: []const u8,
    selected: AsmDriver,
    stderr: anytype,
) !bool {
    // The link stage allocates argv strings, env lookups, libgcc paths and
    // child stdout/stderr buffers that are only needed until the linker
    // returns. Keep them in one arena: the CLI's DebugAllocator would
    // otherwise report every one of them as a leak at process exit, and
    // symbolize each report's stack through DWARF (~0.2 s per report).
    var link_arena = std.heap.ArenaAllocator.init(allocator);
    defer link_arena.deinit();
    const la = link_arena.allocator();

    // Hosted startup belongs to the platform C runtime. An independently
    // implemented stub for even one member of a handle family breaks ABI.
    if (selected == .hosted) return linkHosted(la, asm_path, out_path, stderr);
    const entry_s = if (selected == .zigcc)
        try zigccStubPath(la, out_path, "entry_stub.s")
    else
        try stubPath(la, out_path, "entry_stub.s");
    defer la.free(entry_s);
    const entry_src = try externalStub(la, "entry", entry_stub);
    defer la.free(entry_src);
    try writeStub(entry_s, entry_src);

    const runtime_s = if (selected == .zigcc)
        try zigccStubPath(la, out_path, "sa_std_runtime.s")
    else
        try stubPath(la, out_path, "sa_std_runtime.s");
    defer la.free(runtime_s);
    const runtime_src = try externalStub(la, "runtime", runtime_stub);
    defer la.free(runtime_src);
    try writeStub(runtime_s, runtime_src);

    // sa_sys_exit is provided by libsa_std_asm.a (the asm route's std
    // archive, built for host linux x86-64 only). Without the archive a
    // call to it would die in ld as a bare undefined reference. Reject
    // loudly with a named diagnostic on any target/condition where the
    // archive (and therefore the symbol) is unavailable.
    const asm_text = sio.cwd().readFileAlloc(la, asm_path, 64 * 1024 * 1024) catch "";
    if (asmTextRefersToSysExit(asm_text)) {
        const archive = asmStdArchive(la);
        defer if (archive.len != 0) la.free(archive);
        if (archive.len == 0) {
            try stderr.writeAll("error[asm-link]: UnsupportedSysExitSymbol: sa_sys_exit needs libsa_std_asm.a (host linux-x86-64 only); rebuild with `zig build` or use the LLVM route\n");
            return false;
        }
    }

    return switch (selected) {
        .hosted => unreachable,
        .system => try linkSystem(la, asm_path, out_path, entry_s, entry_src, runtime_s, runtime_src, stderr),
        .zigcc => try linkZigcc(la, asm_path, out_path, entry_s, runtime_s, stderr),
        .lld => try linkLld(la, asm_path, out_path, entry_s, entry_src, runtime_s, runtime_src, stderr),
    };
}

// Keep module implementations, native host services and platform startup
// separate. Unlike the freestanding link route, no substitutes for host
// functions, custom _start, symbol rewriting or duplicate symbols are used.
fn linkHosted(allocator: std.mem.Allocator, asm_path: []const u8, out_path: []const u8, stderr: anytype) !bool {
    if (comptime @import("builtin").os.tag != .linux or @import("builtin").cpu.arch != .x86_64) {
        try stderr.writeAll("error[asm-link]: hosted asm currently supports Linux x86-64 only\n");
        return false;
    }
    const host = try @import("compile.zig").saStdArchivePath(allocator);
    const fallback = try std.fs.path.join(allocator, &.{ std.fs.path.dirname(build_options.sa_std_asm_archive_path) orelse ".", "libsa_std_asm_modules.a" });
    const sibling = try std.fs.path.join(allocator, &.{ std.fs.path.dirname(host) orelse ".", "libsa_std_asm_modules.a" });
    const preferred = if (sio.cwd().access(sibling, .{})) |_| sibling else |_| fallback;
    const modules = envOr(allocator, "SA_ASM_MODULES_ARCHIVE", preferred);
    for ([_][]const u8{ host, modules }) |path| {
        sio.cwd().access(path, .{}) catch {
            try stderr.print("error[asm-link]: missing hosted archive '{s}'; build sa-std-static and asm-std-archive\n", .{path});
            return false;
        };
    }
    // ICU chain only when the asm references sa_unicode_normalize
    // (runtime ICU externs are weak; see zigcc.zig startup note).
    const asm_bytes = sio.cwd().readFileAlloc(allocator, asm_path, 512 * 1024 * 1024) catch null;
    const need_icu = if (asm_bytes) |b| std.mem.indexOf(u8, b, "sa_unicode_normalize") != null else true;
    var argv_list = std.array_list.Managed([]const u8).init(allocator);
    defer argv_list.deinit();
    try argv_list.appendSlice(&.{ envOr(allocator, "CC", "cc"), "-no-pie", "-Wl,--gc-sections,-z,noexecstack", asm_path, "-Wl,--start-group", host, modules, "-Wl,--end-group", "-lpthread", "-lm", "-ldl" });
    if (need_icu) try argv_list.appendSlice(&.{ "-Wl,--no-as-needed", "-licuuc", "-licudata", "-Wl,--as-needed" });
    try argv_list.appendSlice(&.{ "-o", out_path });
    const argv: []const []const u8 = argv_list.items;
    const result = driver.runProcess(allocator, argv) catch |err| {
        try stderr.print("error[asm-link]: cannot launch {s}: {s}\n", .{ argv[0], @errorName(err) });
        return false;
    };
    if (!childOk(result)) try reportChildFailure(stderr, "hosted cc", argv, result);
    return childOk(result);
}

fn linkSystem(
    allocator: std.mem.Allocator,
    asm_path: []const u8,
    out_path: []const u8,
    entry_s: []const u8,
    entry_src: []const u8,
    runtime_s: []const u8,
    runtime_src: []const u8,
    stderr: anytype,
) !bool {
    const as = envOr(allocator, "AS_BIN", "as");
    const asm_o = try std.fmt.allocPrint(allocator, "{s}.o", .{asm_path});
    defer allocator.free(asm_o);
    const entry_fallback_o = try std.fmt.allocPrint(allocator, "{s}.o", .{entry_s});
    defer allocator.free(entry_fallback_o);
    const runtime_fallback_o = try std.fmt.allocPrint(allocator, "{s}.o", .{runtime_s});
    defer allocator.free(runtime_fallback_o);

    if (!try assemble(allocator, as, asm_path, asm_o, stderr)) return false;
    const entry_o = (try resolveStubObject(allocator, as, "entry", entry_s, entry_src, entry_fallback_o, stderr)) orelse return false;
    const runtime_o = (try resolveStubObject(allocator, as, "runtime", runtime_s, runtime_src, runtime_fallback_o, stderr)) orelse return false;

    var argv = std.array_list.Managed([]const u8).init(allocator);
    defer argv.deinit();
    try argv.append(envOr(allocator, "LD_BIN", "ld"));
    try argv.append("-static");
    try argv.append("-o");
    try argv.append(out_path);
    try argv.append(entry_o);
    try argv.append(runtime_o);
    try argv.append(asm_o);
    const archive = asmStdArchive(allocator);
    if (archive.len > 0) try argv.append(archive);
    try argv.append("-lc");
    if (libgccPath(allocator)) |libgcc| try argv.append(libgcc);
    const result = driver.runProcess(allocator, argv.items) catch |err| {
        try stderr.print("error[asm-link]: cannot launch ld: {s}\n", .{@errorName(err)});
        return false;
    };
    if (!childOk(result)) {
        try reportChildFailure(stderr, "ld", argv.items, result);
        return false;
    }
    return true;
}

fn linkZigcc(
    allocator: std.mem.Allocator,
    asm_path: []const u8,
    out_path: []const u8,
    entry_s: []const u8,
    runtime_s: []const u8,
    stderr: anytype,
) !bool {
    var extra = std.array_list.Managed([]const u8).init(allocator);
    defer extra.deinit();
    const archive = asmStdArchive(allocator);
    if (archive.len > 0) try extra.append(archive);

    // One zig cc invocation assembles all three .s inputs and links them.
    // argv construction lives in src/driver/zigcc.zig, not here.
    const asm_inputs = [_][]const u8{ asm_path, entry_s, runtime_s };
    var argv = try driver.argvForAsmExe(allocator, &asm_inputs, out_path, .none, false, extra.items);
    defer argv.deinit();
    const result = driver.runProcess(allocator, argv.slice()) catch |err| {
        try stderr.print("error[asm-link]: cannot launch zig cc: {s}\n", .{@errorName(err)});
        return false;
    };
    if (!childOk(result)) {
        try reportChildFailure(stderr, "zig cc", argv.slice(), result);
        return false;
    }
    return true;
}

/// Direct link path: assemble the same three sources with `as --64` (the
/// system driver's assembler) and invoke `zig ld.lld` with the flags the
/// `zig cc` driver hands to its bundled LLD. No `zig cc` driver is started.
fn linkLld(
    allocator: std.mem.Allocator,
    asm_path: []const u8,
    out_path: []const u8,
    entry_s: []const u8,
    entry_src: []const u8,
    runtime_s: []const u8,
    runtime_src: []const u8,
    stderr: anytype,
) !bool {
    const as = envOr(allocator, "AS_BIN", "as");
    const asm_o = try std.fmt.allocPrint(allocator, "{s}.o", .{asm_path});
    defer allocator.free(asm_o);
    const entry_fallback_o = try std.fmt.allocPrint(allocator, "{s}.o", .{entry_s});
    defer allocator.free(entry_fallback_o);
    const runtime_fallback_o = try std.fmt.allocPrint(allocator, "{s}.o", .{runtime_s});
    defer allocator.free(runtime_fallback_o);

    if (!try assemble(allocator, as, asm_path, asm_o, stderr)) return false;
    const entry_o = (try resolveStubObject(allocator, as, "entry", entry_s, entry_src, entry_fallback_o, stderr)) orelse return false;
    const runtime_o = (try resolveStubObject(allocator, as, "runtime", runtime_s, runtime_src, runtime_fallback_o, stderr)) orelse return false;

    var inputs = std.array_list.Managed([]const u8).init(allocator);
    defer inputs.deinit();
    try inputs.append(asm_o);
    try inputs.append(entry_o);
    try inputs.append(runtime_o);
    const archive = asmStdArchive(allocator);
    if (archive.len > 0) try inputs.append(archive);

    var argv = try driver.argvForLldExe(allocator, inputs.items, out_path);
    defer argv.deinit();
    const result = driver.runProcess(allocator, argv.slice()) catch |err| {
        try stderr.print("error[asm-link]: cannot launch ld.lld: {s}\n", .{@errorName(err)});
        return false;
    };
    if (!childOk(result)) {
        try reportChildFailure(stderr, "ld.lld", argv.slice(), result);
        return false;
    }
    return true;
}

test "asm driver parsing accepts four explicit modes and rejects everything else" {
    try std.testing.expectEqual(AsmDriver.hosted, try parseAsmDriver("hosted"));
    try std.testing.expectEqualStrings("hosted", asmDriverName(.hosted));
    try std.testing.expectEqual(AsmDriver.system, try parseAsmDriver("system"));
    try std.testing.expectEqual(AsmDriver.zigcc, try parseAsmDriver("zigcc"));
    try std.testing.expectEqual(AsmDriver.lld, try parseAsmDriver("lld"));
    try std.testing.expectError(error.InvalidAsmDriver, parseAsmDriver(""));
    try std.testing.expectError(error.InvalidAsmDriver, parseAsmDriver("SYSTEM"));
    try std.testing.expectError(error.InvalidAsmDriver, parseAsmDriver("ld"));
    try std.testing.expectEqualStrings("system", asmDriverName(.system));
    try std.testing.expectEqualStrings("zigcc", asmDriverName(.zigcc));
    try std.testing.expectEqualStrings("lld", asmDriverName(.lld));
}

test "zigcc argv reuses the zig cc driver and keeps .s inputs in order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inputs = [_][]const u8{ "prog.s", "entry.s", "runtime.s" };
    const extra = [_][]const u8{"lib.a"};
    var argv = try driver.argvForAsmExe(a, &inputs, "prog.exe", .none, false, &extra);
    defer argv.deinit();
    const slice = argv.slice();
    try std.testing.expectEqualStrings("cc", slice[1]);
    try std.testing.expectEqualStrings("-fno-sanitize=all", slice[2]);
    try std.testing.expectEqualStrings(driver.x86_64_cpu_cap, slice[3]);
    try std.testing.expectEqualStrings("-O0", slice[4]);
    try std.testing.expectEqualStrings("-nostdlib", slice[5]);
    try std.testing.expectEqualStrings("prog.s", slice[6]);
    try std.testing.expectEqualStrings("entry.s", slice[7]);
    try std.testing.expectEqualStrings("runtime.s", slice[8]);
    try std.testing.expectEqualStrings("lib.a", slice[9]);
    try std.testing.expectEqualStrings("-o", slice[10]);
    try std.testing.expectEqualStrings("prog.exe", slice[11]);
}

test "ld.lld argv mirrors the zig cc linker flags and keeps object order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inputs = [_][]const u8{ "prog.s.o", "entry.s.o", "runtime.s.o", "lib.a" };
    var argv = try driver.argvForLldExe(a, &inputs, "prog.exe");
    defer argv.deinit();
    const s = argv.slice();
    try std.testing.expectEqualStrings("ld.lld", s[1]);
    try std.testing.expectEqualStrings("--error-limit=0", s[2]);
    try std.testing.expectEqualStrings("-mllvm", s[3]);
    try std.testing.expectEqualStrings("-float-abi=hard", s[4]);
    try std.testing.expectEqualStrings("--entry", s[5]);
    try std.testing.expectEqualStrings("_start", s[6]);
    try std.testing.expectEqualStrings("-z", s[7]);
    try std.testing.expectEqualStrings("stack-size=16777216", s[8]);
    try std.testing.expectEqualStrings("--build-id=none", s[9]);
    try std.testing.expectEqualStrings("--image-base=16777216", s[10]);
    try std.testing.expectEqualStrings("--eh-frame-hdr", s[11]);
    try std.testing.expectEqualStrings("-znow", s[12]);
    try std.testing.expectEqualStrings("-m", s[13]);
    try std.testing.expectEqualStrings("elf_x86_64", s[14]);
    try std.testing.expectEqualStrings("-static", s[15]);
    try std.testing.expectEqualStrings("-no-pie", s[16]);
    try std.testing.expectEqualStrings("-o", s[17]);
    try std.testing.expectEqualStrings("prog.exe", s[18]);
    try std.testing.expectEqualStrings("prog.s.o", s[19]);
    try std.testing.expectEqualStrings("entry.s.o", s[20]);
    try std.testing.expectEqualStrings("runtime.s.o", s[21]);
    try std.testing.expectEqualStrings("lib.a", s[22]);
    try std.testing.expectEqualStrings("--as-needed", s[23]);
    try std.testing.expectEqualStrings("-L/", s[24]);
    try std.testing.expectEqual(@as(usize, 25), s.len);
}

test "zigcc stub inputs carry a trailing .s; system names stay unchanged" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sys_entry = try stubPath(a, "prog.exe", "entry_stub.s");
    try std.testing.expectEqualStrings("./entry_stub.s.prog.exe", sys_entry);
    const zig_entry = try zigccStubPath(a, "prog.exe", "entry_stub.s");
    try std.testing.expectEqualStrings("./entry_stub.s.prog.exe.s", zig_entry);
    const zig_runtime = try zigccStubPath(a, "prog.exe", "sa_std_runtime.s");
    try std.testing.expectEqualStrings("./sa_std_runtime.s.prog.exe.s", zig_runtime);
}

test "embedded runtime stub provides sa_chan_recv/send for the multipart archive" {
    // 964: sa_rtrest.o (sa_chan_select) needs both; without them the
    // archive link fails after multipart itself resolves.
    try std.testing.expect(std.mem.indexOf(u8, runtime_stub, ".global sa_chan_recv") != null);
    try std.testing.expect(std.mem.indexOf(u8, runtime_stub, ".global sa_chan_send") != null);
    try std.testing.expect(std.mem.indexOf(u8, runtime_stub, "__sa_chan_value") != null);
}

test "asm sys_exit reference scan detects direct calls only" {
    try std.testing.expect(asmTextRefersToSysExit("    call sa_sys_exit\n"));
    try std.testing.expect(!asmTextRefersToSysExit("    call probe\n"));
    try std.testing.expect(!asmTextRefersToSysExit(".global sa_sys_exit\n"));
}

test "stub cache key is sensitive to name, source text and assembler" {
    const base = stubObjectKeyHex("entry", entry_stub, "as");
    try std.testing.expectEqualStrings(&base, &stubObjectKeyHex("entry", entry_stub, "as"));
    try std.testing.expect(!std.mem.eql(u8, &base, &stubObjectKeyHex("runtime", entry_stub, "as")));
    try std.testing.expect(!std.mem.eql(u8, &base, &stubObjectKeyHex("entry", runtime_stub, "as")));
    try std.testing.expect(!std.mem.eql(u8, &base, &stubObjectKeyHex("entry", entry_stub, "/usr/bin/as")));
    // A one-byte stub edit must mint a different object, never revive stale.
    var edited = entry_stub[0..].*;
    edited[0] = '#';
    try std.testing.expect(!std.mem.eql(u8, &base, &stubObjectKeyHex("entry", &edited, "as")));
}

test "cached stub object header check accepts only x86-64 relocatables" {
    var header: [64]u8 = @splat(0);
    header[0] = 0x7f;
    header[1] = 'E';
    header[2] = 'L';
    header[3] = 'F';
    header[4] = 2; // ELFCLASS64
    header[5] = 1; // ELFDATA2LSB
    std.mem.writeInt(u16, header[16..18], 1, .little); // ET_REL
    std.mem.writeInt(u16, header[18..20], 0x3e, .little); // EM_X86_64
    try std.testing.expect(elfRelocatableHeaderOk(&header));
    try std.testing.expect(!elfRelocatableHeaderOk(header[0..32])); // truncated
    try std.testing.expect(!elfRelocatableHeaderOk("not an object at all, padded to sixty-four bytes........"));
    var exe = header;
    std.mem.writeInt(u16, exe[16..18], 2, .little); // ET_EXEC is not a stub object
    try std.testing.expect(!elfRelocatableHeaderOk(&exe));
    var arm = header;
    std.mem.writeInt(u16, arm[18..20], 0xb7, .little); // EM_AARCH64
    try std.testing.expect(!elfRelocatableHeaderOk(&arm));
}
