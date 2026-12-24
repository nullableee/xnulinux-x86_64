/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * A cooperative BSP descriptor/world switch. This text is mapped in both
 * address spaces; do not call instrumented C while guest GS/CR3 are active.
 * Interrupts are masked by enter_prep / the guest upcall gate. An NMI in the
 * transition is not contained; enable only in an isolated experimental VM.
 */
#include "fki_x86_layout.h"
	.text

	.macro WRMSR_FIELD msr, off
	movl	$\msr, %ecx
	movl	\off(%rdi), %eax
	movl	(\off + 4)(%rdi), %edx
	wrmsr
	.endm

	.macro RDMSR_FIELD msr, off
	movl	$\msr, %ecx
	rdmsr
	movl	%eax, \off(%rdi)
	movl	%edx, (\off + 4)(%rdi)
	.endm

/* Raw scalar capture, without following any descriptor pointers or
 * invoking C. This is safe on the mapped Linux stack before leaving guest
 * CR3. The captured selectors are NOT proof of hidden descriptor bases. */
	.globl fki_x86_capture_state_asm
	.type  fki_x86_capture_state_asm, @function
fki_x86_capture_state_asm:
	endbr64
	subq	$32, %rsp
	movq	%cr3, %rax
	movq	%rax, FS_CR3(%rdi)
	sidt	0(%rsp)
	sgdt	16(%rsp)
	movzwq	0(%rsp), %rax
	movq	%rax, FS_IDT_LIMIT(%rdi)
	movq	2(%rsp), %rax
	movq	%rax, FS_IDT_BASE(%rdi)
	movzwq	16(%rsp), %rax
	movq	%rax, FS_GDT_LIMIT(%rdi)
	movq	18(%rsp), %rax
	movq	%rax, FS_GDT_BASE(%rdi)
	xorl	%eax, %eax
	str	%ax
	movq	%rax, FS_TR(%rdi)
	xorl	%eax, %eax
	sldt	%ax
	movq	%rax, FS_LDTR(%rdi)
	xorl	%eax, %eax
	movw	%cs, %ax
	movq	%rax, FS_CS(%rdi)
	movw	%ss, %ax
	movq	%rax, FS_SS(%rdi)
	movw	%ds, %ax
	movq	%rax, FS_DS(%rdi)
	movw	%es, %ax
	movq	%rax, FS_ES(%rdi)
	movw	%fs, %ax
	movq	%rax, FS_FS_SEL(%rdi)
	movw	%gs, %ax
	movq	%rax, FS_GS_SEL(%rdi)
	/* A new observation invalidates the previously validated reload plan. */
	movq	$0, FS_GDT_RW_BASE(%rdi)
	movq	$0, FS_TSS_ACCESS(%rdi)
	movq	%cr0, %rax
	movq	%rax, FS_CR0(%rdi)
	movq	%cr4, %rax
	movq	%rax, FS_CR4(%rdi)
	movq	$0, FS_XCR0(%rdi)
	btq	$18, %rax		/* CR4.OSXSAVE */
	jnc	1f
	xorl	%ecx, %ecx
	xgetbv
	movl	%eax, FS_XCR0(%rdi)
	movl	%edx, (FS_XCR0 + 4)(%rdi)
1:
	RDMSR_FIELD 0xc0000100, FS_FS_BASE
	RDMSR_FIELD 0xc0000101, FS_GS_BASE
	RDMSR_FIELD 0xc0000102, FS_KERNEL_GS_BASE
	RDMSR_FIELD 0xc0000081, FS_STAR
	RDMSR_FIELD 0xc0000082, FS_LSTAR
	RDMSR_FIELD 0xc0000083, FS_CSTAR
	RDMSR_FIELD 0xc0000084, FS_SFMASK
	RDMSR_FIELD 0x174, FS_SYSENTER_CS
	RDMSR_FIELD 0x175, FS_SYSENTER_ESP
	RDMSR_FIELD 0x176, FS_SYSENTER_EIP
	addq	$32, %rsp
	ret
	.size fki_x86_capture_state_asm, . - fki_x86_capture_state_asm

/* void fki_x86_load_state_asm(const struct fki_x86_state *s);
 * PRECONDITION: Linux-side preparation verified target table addresses,
 * selector types and exact writable GDT alias. CR0.WP is never disabled.
 * CR0/CR4/XCR0 and FP state are separately sequenced by the prep/finish C
 * paths; none of these reload instructions consumes FP state. */
	.globl fki_x86_load_state_asm
	.type  fki_x86_load_state_asm, @function
fki_x86_load_state_asm:
	endbr64
	subq	$32, %rsp
	movw	FS_IDT_LIMIT(%rdi), %ax
	movw	%ax, 0(%rsp)
	movq	FS_IDT_BASE(%rdi), %rax
	movq	%rax, 2(%rsp)
	movw	FS_GDT_LIMIT(%rdi), %ax
	movw	%ax, 16(%rsp)
	movq	FS_GDT_RW_BASE(%rdi), %rax
	movq	%rax, 18(%rsp)

	movq	FS_CR3(%rdi), %rax
	movq	$5, fki_x86_phase(%rip)
	movq	%rax, %cr3
	movq	$6, fki_x86_phase(%rip)
	movq	%rax, fki_x86_phase_arg(%rip)

	/* Use the validated RW alias for descriptor accesses, including
	 * hardware's writes of accessed/busy bits. STR equality is irrelevant:
	 * Linux and XNU use the same numerical TSS selector, with other bases. */
	lgdt	16(%rsp)
	pushq	FS_CS(%rdi)
	leaq	.Ltarget_cs(%rip), %rax
	pushq	%rax
	lretq
.Ltarget_cs:
	movw	FS_SS(%rdi), %ax
	movw	%ax, %ss
	movq	FS_TR(%rdi), %rax
	movq	FS_GDT_RW_BASE(%rdi), %rcx
	movb	FS_TSS_ACCESS(%rdi), %dl
	movb	%dl, 5(%rcx,%rax)	/* verified available 64-bit TSS access */
	ltr	%ax
	movw	FS_LDTR(%rdi), %ax
	lldt	%ax			/* zero explicitly invalidates the LDTR cache */
	movw	FS_DS(%rdi), %ax
	movw	%ax, %ds
	movw	FS_ES(%rdi), %ax
	movw	%ax, %es
	movw	FS_FS_SEL(%rdi), %ax
	movw	%ax, %fs
	movw	FS_GS_SEL(%rdi), %ax
	movw	%ax, %gs
	movq	FS_GDT_BASE(%rdi), %rax
	movq	%rax, 18(%rsp)
	lgdt	16(%rsp)

	/* Segment-selector loads can change FS/GS bases. Restore MSRs last. */
	WRMSR_FIELD 0xc0000100, FS_FS_BASE
	WRMSR_FIELD 0xc0000102, FS_KERNEL_GS_BASE
	WRMSR_FIELD 0xc0000101, FS_GS_BASE
	WRMSR_FIELD 0xc0000081, FS_STAR
	WRMSR_FIELD 0xc0000082, FS_LSTAR
	WRMSR_FIELD 0xc0000083, FS_CSTAR
	WRMSR_FIELD 0xc0000084, FS_SFMASK
	WRMSR_FIELD 0x174, FS_SYSENTER_CS
	WRMSR_FIELD 0x175, FS_SYSENTER_ESP
	WRMSR_FIELD 0x176, FS_SYSENTER_EIP
	lidt	0(%rsp)
	movq	$7, fki_x86_phase(%rip)
	addq	$32, %rsp
	ret
	.size fki_x86_load_state_asm, . - fki_x86_load_state_asm

/* unsigned long fki_x86_enter(struct fki_x86_state *foreign,
 *                             struct fki_x86_state *saved);
 * C prep is called only with Linux ownership intact and either validates the
 * transition or returns ~0UL with its IRQ/preempt state already restored. */
	.globl fki_x86_enter
	.type  fki_x86_enter, @function
fki_x86_enter:
	endbr64
	pushq	%rdi
	call	fki_x86_enter_prep
	popq	%rdi
	cmpq	$-1, %rax
	je	1f
	pushq	%rax
	call	fki_x86_load_state_asm
	popq	%rax
1:
	ret
	.size fki_x86_enter, . - fki_x86_enter

/* int fki_x86_leave(cookie, saved, foreign);
 * world_x86 has already parked the guest RSP and selected the mapped Linux
 * stack. Capture guest ownership while its CR3 is still active, then switch
 * using the bridge's saved Linux CR3. Only after that transition is the
 * validated Linux-only descriptor snapshot accessible. No general C code
 * runs until host FS/GS, descriptors and IDT have been restored. */
	.globl fki_x86_leave
	.type  fki_x86_leave, @function
fki_x86_leave:
	endbr64
	pushq	%r12
	pushq	%r13
	pushq	%r14
	movq	%rdi, %r12
	movq	%rsi, %r13
	movq	%rdx, %r14
	movq	%r14, %rdi
	call	fki_x86_capture_state_asm
	movq	FS_CR3(%r13), %rax
	movq	%rax, fki_x86_phase_arg(%rip)
	movq	$20, fki_x86_phase(%rip)
	movq	%rax, %cr3
	leaq	fki_desc_host_state(%rip), %rdi
	call	fki_x86_load_state_asm
	movq	%r12, %rdi
	movq	%r13, %rsi
	movq	%r14, %rdx
	call	fki_x86_leave_finish
	popq	%r14
	popq	%r13
	popq	%r12
	ret
	.size fki_x86_leave, . - fki_x86_leave

	.section .note.GNU-stack,"",@progbits
