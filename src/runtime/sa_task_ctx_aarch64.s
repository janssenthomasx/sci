// sa_std goroutine runtime: aarch64 (AAPCS64) context primitives.
//
// The aarch64 counterpart of sa_task_ctx.s (x86_64), same three entry
// points and the same contracts; see that file for why these live in a
// real assembler file. Added by hark stage2 (2026-12-16): before this,
// sa_task reported ERR_UNSUPPORTED on aarch64 and every Chan::new in a
// SLA program panicked with code 60911.
//
// AAPCS64 callee-saved state: x19-x28, x29 (fp), x30 (lr) and the low
// 64 bits of v8-v15 (d8-d15). sp stays 16-byte aligned throughout.
//
// Frame layout expected by sa_task_ctx_switch (saved sp points here):
//   [sp+0]=x19 [sp+8]=x20 ... [sp+72]=x28 [sp+80]=x29 [sp+88]=x30
//   [sp+96..152]=d8..d15                              (160 bytes)
// A fresh goroutine frame (initStackFrame) stores x30 =
// sa_task_ctx_boot, x19 = entry, x20 = the address `entry` must return
// to; boot makes that the link register and branches to entry.
//
// sa_task_ctx_arm(frame) captures the CALLER's sp, return address and
// callee-saved registers into RescueFrame (t01.zig):
//   [frame+0]=sp [frame+8]=lr [frame+16..96]=x19..x29 [frame+104..160]=d8..d15
// It returns 0 when arming; sa_task_ctx_resume(frame, val) restores the
// frame and makes the arm call re-emerge returning val.

    .text

    .globl sa_task_ctx_switch
    .type sa_task_ctx_switch, %function
    .p2align 2
sa_task_ctx_switch:
    sub sp, sp, #160
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    mov x9, sp
    str x9, [x0]
    mov sp, x1
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    add sp, sp, #160
    ret
    .size sa_task_ctx_switch, .-sa_task_ctx_switch

    .globl sa_task_ctx_boot
    .type sa_task_ctx_boot, %function
    .p2align 2
sa_task_ctx_boot:
    mov x30, x20
    br x19
    .size sa_task_ctx_boot, .-sa_task_ctx_boot

    .globl sa_task_ctx_arm
    .type sa_task_ctx_arm, %function
    .p2align 2
sa_task_ctx_arm:
    mov x9, sp
    stp x9, x30, [x0, #0]
    stp x19, x20, [x0, #16]
    stp x21, x22, [x0, #32]
    stp x23, x24, [x0, #48]
    stp x25, x26, [x0, #64]
    stp x27, x28, [x0, #80]
    str x29, [x0, #96]
    stp d8, d9, [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mov x0, #0
    ret
    .size sa_task_ctx_arm, .-sa_task_ctx_arm

    .globl sa_task_ctx_resume
    .type sa_task_ctx_resume, %function
    .p2align 2
sa_task_ctx_resume:
    ldp x9, x30, [x0, #0]
    ldp x19, x20, [x0, #16]
    ldp x21, x22, [x0, #32]
    ldp x23, x24, [x0, #48]
    ldp x25, x26, [x0, #64]
    ldp x27, x28, [x0, #80]
    ldr x29, [x0, #96]
    ldp d8, d9, [x0, #104]
    ldp d10, d11, [x0, #120]
    ldp d12, d13, [x0, #136]
    ldp d14, d15, [x0, #152]
    mov sp, x9
    mov x0, x1
    ret
    .size sa_task_ctx_resume, .-sa_task_ctx_resume

    .section .note.GNU-stack,"",%progbits
