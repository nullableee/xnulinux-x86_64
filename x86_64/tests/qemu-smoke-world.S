/* SPDX-License-Identifier: GPL-2.0-only */
/* Original synthetic foreign guest entry, not Apple's vstart. Only run
 * inside the disposable Linux QEMU smoke guest. Raw payload contains no
 * external relocations; offsets match make-smoke-world.py. */
#include "smoke-pt-layout.h"
	.text
	.code64
#ifdef SMOKE_PRIVATE_STACK
/* The synthetic __HIB occupies 0xffffff8000100000..0xffffff8000200000.
 * Its last page is the cloned PML4. Use the preceding page for a stack:
 * it is in the guest image mapping, not in the host's shared vmalloc stack.
 * This high half VA is in Linux's unused x86_64 four-level address range.
 * The old gate switched to Linux CR3 before pushing the guest GPRs, so
 * its first push on this stack would fault before dispatching the hook.
 */
	.macro CHECK_PRIVATE_STACK
	movq %rsp, %r11
	call .Lcheck_private_stack
	.endm
#endif
/* All bootstrap descriptor registers must belong to this synthetic guest,
 * not merely retain equal STR/SLDT selector integers from Linux. The loader
 * initializes and loads the canonical bootstrap GDT/TSS and real boot IDT. */
	.macro CHECK_BOOT_DESCRIPTORS
	call .Lcheck_boot_descriptors
	.endm
	.macro CHECK_COOPERATIVE_RETURN
	call .Lcheck_cooperative_return
	.endm
	.globl smoke_entry
smoke_entry:
	endbr64
	pushq %r12
	pushq %r13
	pushq %r15
	pushq %r14
	pushq %rbx
	CHECK_BOOT_DESCRIPTORS
	/* Rebuild the boot PML4 in one page owned by this fixture: the
	 * last unused page of its 1 MiB zero-filled __HIB, immediately below
	 * __TEXT. The original boot root is loader-owned memory OUTSIDE the
	 * guest arena. Its PA may be used for page-table link arithmetic,
	 * but must never be treated as a dereferenceable guest VA. Reuse
	 * the existing lower-level tables without reading the original root.
	 * The distinct actual CR3 detects a stale-root restoration. */
	movq %rdi, %r10
	movq %cr3, %rsi
	movl SMOKE_BA_KADDR_OFFSET(%r10), %r12d
	cmpq $SMOKE_PT_PAGE_SIZE, %r12
	jbe failed
	subq $SMOKE_PT_PAGE_SIZE, %r12
	cmpq %rsi, %r12
	je failed
	testq $(SMOKE_PT_PAGE_SIZE - 1), %r12
	jnz failed
	movabsq $0xffffff80001ff000, %rdi
	leaq SMOKE_BA_HOST_MAP_OFFSET(%r10), %rdx
	call .Lsmoke_build_root
	testl %eax, %eax
	jnz failed
	movq %r12, %cr3
	movabsq $0x1234fedc5678abba, %r13
	movabsq $0xcafe0123456789ab, %r15
#ifndef SMOKE_PRIVATE_STACK
	movq %rsp, %rbx	/* shared-stack exact RSP for cooperative checks */
#endif
#ifdef SMOKE_PRIVATE_STACK
	/* A control upcall on the original shared stack first. The same
	 * binary must subsequently exercise a genuinely different %rsp. */
	movl $1001, %edi
	movl $0x585300, %esi
	xorl %edx, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
	CHECK_BOOT_DESCRIPTORS
	movq %rsp, %r14
	movabsq $0xffffff80001fefe0, %rbx
	movq %rbx, %rsp
	movabsq $0xfeedface00c0ffee, %rax
	movq %rax, 0(%rsp)
	movabsq $0x55aa0a0a87654321, %rax
	movq %rax, 8(%rsp)
	movq %r14, 16(%rsp)
#endif
	movl $1001, %edi	/* LINUX64_CALL_SITE_TAG */
	movl $0x585301, %esi
	xorl %edx, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	CHECK_PRIVATE_STACK
#endif
	movabsq $0x1234fedc5678abba, %rax
	cmpq %r13, %rax
	jne failed
	movabsq $0xcafe0123456789ab, %rax
	cmpq %r15, %rax
	jne failed
	/* Cooperative BSP host wait and yield, with no guest pointer or
	 * fabricated interrupt injection. Check the world and stack after
	 * each return; actual wake latency is deliberately not asserted. */
	movl $810, %edi		/* LINUX64_CALL_IDLE */
	movl $1000000, %esi	/* relative 1 ms */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	movl $811, %edi		/* LINUX64_CALL_PREEMPTED */
	movl $1, %esi		/* from guest kernel */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	movl $1001, %edi
	movl $0x585304, %esi	/* cooperative IDLE/yield returned intact */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
#ifdef SMOKE_SYSCALL_MSRS
	call .Lwrite_syscall_msrs
	call .Lcheck_syscall_msrs
	movl $810, %edi
	movl $1000000, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_syscall_msrs
	movl $811, %edi
	movl $1, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_syscall_msrs
	movl $1001, %edi
	movl $0x58530c, %esi
	xorl %edx, %edx
	call *hook(%rip)
#endif
	/* Exercise both actual CR0.TS states across world entry/leave,
	 * while restoring the exact original guest CR0. No FPU instruction
	 * executes while TS=1; the host must manage TS around its own XSAVE. */
	movq %cr0, %rax
	movq %rax, original_cr0(%rip)
	andq $-9, %rax
	movq %rax, %cr0
	movl $1001, %edi
	movl $0x585306, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	movq %cr0, %rax
	movq original_cr0(%rip), %r11
	andq $-9, %r11
	cmpq %r11, %rax
	jne failed
	orq $8, %rax
	movq %rax, %cr0
	movl $1001, %edi
	movl $0x585307, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	movq %cr0, %rax
	movq original_cr0(%rip), %r11
	orq $8, %r11
	cmpq %r11, %rax
	jne failed
	movq original_cr0(%rip), %rax
	movq %rax, %cr0
	movl $1001, %edi
	movl $0x585305, %esi /* bootstrap descriptors/TS checked */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	movq %cr0, %rax
	cmpq original_cr0(%rip), %rax
	jne failed
	/* Dedicated guest-owned bounce page, scalar requests only. Test
	 * completion token, exact payload bounds, adjacent owned canaries,
	 * and clearing payload/token before requesting the next response. */
	movabsq $0xffffff8000202000, %rdi
	movabsq $0x1122334455667788, %rax
	movq %rax, -8(%rdi)
	movabsq $0x8877665544332211, %rax
	movq %rax, 4096(%rdi)
	call .Lfill_reply_sentinel
	movl $822, %edi /* LINUX64_CALL_RANDOM */
	movl $1, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movabsq $0x33600000001, %rax /* (822<<32)|1 */
	cmpq %rax, (%rdi)
	jne failed
	movb $0, 8(%rdi) /* first byte may genuinely equal sentinel */
	movq $0, (%rdi)
	addq $9, %rdi
	movl $4087, %ecx
	movb $0xa5, %al
	cld
	repe scasb
	jne failed
	call .Lfill_reply_sentinel
	movl $822, %edi
	movl $4088, %esi /* entire payload, not the token */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movabsq $0x33600000ff8, %rax
	cmpq %rax, (%rdi)
	jne failed
	addq $8, %rdi
	movl $511, %ecx
	movabsq $0xa5a5a5a5a5a5a5a5, %r11
.Lcheck_reply_full:
	movq (%rdi), %rax
	/* Neither an untouched 8-byte chunk nor a fake zero-filled
	 * response passes (probability for genuine random data negligible). */
	cmpq %rax, %r11
	je failed
	testq %rax, %rax
	jz failed
	movq $0, (%rdi)
	addq $8, %rdi
	decl %ecx
	jnz .Lcheck_reply_full
	movq $0, -4096(%rdi) /* token, after all payload bytes cleared */
	call .Lfill_reply_sentinel
	movl $812, %edi /* LINUX64_CALL_WALLCLOCK */
	movl $16, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movabsq $0x32c00000010, %rax
	cmpq %rax, (%rdi)
	jne failed
	cmpq $946684800, 8(%rdi) /* Unix seconds >= year 2000 */
	jb failed
	cmpq $1000000000, 16(%rdi) /* nanoseconds range */
	jae failed
	movq $0, 8(%rdi)
	movq $0, 16(%rdi)
	movq $0, (%rdi)
	addq $24, %rdi
	movl $4072, %ecx
	movb $0xa5, %al
	cld
	repe scasb
	jne failed
	movl $1001, %edi
	movl $0x585308, %esi /* both bounded payload protocols passed */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	/* Public FIPS-197/SP800-38A KATs through the REAL Linux AES
	 * provider, not an XNU-side substitute. Run each CBC vector in
	 * both directions, including one-block zero-IV ECB (TCP TFO).
	 * The mailbox is the only shared data; no key bytes enter scalar
	 * hook arguments or trace records. */
	leaq .Laes_kats(%rip), %rax
	movq %rax, kat_cursor(%rip)
	movl $0, kat_direction(%rip)
.Laes_next:
	call .Lfill_reply_sentinel
	call .Lcheck_reply_canaries
	addq $8, %rdi
	movq kat_cursor(%rip), %r8
	leaq 8(%r8), %rsi
	movl $6, %ecx /* key[32], padded zeros; IV[16] */
	cld
	rep movsq
	cmpl $0, kat_direction(%rip)
	je .Laes_input
	addq $64, %rsi /* decrypt input is ciphertext */
.Laes_input:
	movl 4(%r8), %ecx
	shll $1, %ecx /* 2 qwords per AES block */
	rep movsq
	movl $845, %edi /* LINUX64_CALL_AES_CBC */
	movl (%r8), %esi
	movl kat_direction(%rip), %eax
	shll $8, %eax
	orl %eax, %esi
	movl 4(%r8), %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movq kat_cursor(%rip), %r8
	movl 4(%r8), %ecx
	shll $4, %ecx
	movabsq $0x34d00000000, %rax /* (845<<32) | response bytes */
	orq %rcx, %rax
	cmpq %rax, (%rdi)
	jne failed
	addq $8, %rdi
	xorl %eax, %eax
	movl $6, %ecx
	cld
	repe scasq /* host MUST wipe request key and IV before completion */
	jne failed
	leaq 56(%r8), %rsi
	cmpl $0, kat_direction(%rip)
	jne .Laes_expected
	addq $64, %rsi /* encrypt expected is ciphertext */
.Laes_expected:
	movl 4(%r8), %ecx
	shll $4, %ecx
	repe cmpsb
	jne failed
	/* Preserve the entire unused mailbox tail and adjacent canaries. */
	movl 4(%r8), %edx
	shll $4, %edx
	movl $4040, %ecx
	subl %edx, %ecx
	movb $0xa5, %al
	repe scasb
	jne failed
	movabsq $0xffffff8000202038, %rdi /* bounce+56 */
	xorl %eax, %eax
	movl 4(%r8), %ecx
	shll $1, %ecx
	rep stosq /* consume and erase exact response */
	movabsq $0xffffff8000202000, %rdi
	movq $0, (%rdi)
	xorl $1, kat_direction(%rip)
	jne .Laes_next
	addq $184, %r8
	leaq .Laes_kats_end(%rip), %rax
	cmpq %rax, %r8
	je .Laes_done
	movq %r8, kat_cursor(%rip)
	jmp .Laes_next
.Laes_done:
	movl $1001, %edi
	movl $0x58530a, %esi /* all real AES KATs and wipe checks passed */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
#ifdef SMOKE_DISK_TEST
	/* Request the immutable generated media's real size, or exact absence.
	 * Never provide any pointer to the host. The completion token covers
	 * the entire response (status plus data for reads). */
	call .Lfill_reply_sentinel
	movl $995, %edi
	movl $8, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movabsq $0x3e300000008, %rax
	cmpq %rax, (%rdi)
	jne failed
#ifdef SMOKE_DISK_PRESENT
	cmpq $65536, 8(%rdi)
#else
	cmpq $0, 8(%rdi)
#endif
	jne failed
	movq $0, 8(%rdi)
	movq $0, (%rdi)
	addq $16, %rdi
	movl $4080, %ecx
	movb $0xa5, %al
	cld
	repe scasb
	jne failed
	leaq .Ldisk_cases(%rip), %rax
	movq %rax, kat_cursor(%rip) /* AES finished; reuse private cursor */
.Ldisk_next:
	call .Lfill_reply_sentinel
	movq kat_cursor(%rip), %r8
	movq (%r8), %rsi
	movl 8(%r8), %edx
	movl $994, %edi
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
	call .Lcheck_reply_canaries
	movq kat_cursor(%rip), %r8
	movl 8(%r8), %ecx
	movabsq $0x3e200000000, %rax
	leaq 8(%rcx), %rdx
	orq %rdx, %rax
	cmpq %rax, (%rdi)
	jne failed
	movslq 12(%r8), %r10
	cmpq %r10, 8(%rdi)
	jne failed
	movq (%r8), %r9
	addq $16, %rdi
.Ldisk_compare:
	xorl %eax, %eax
	testq %r10, %r10
	jnz .Ldisk_compare_byte /* error response data must be zero */
	/* Compute the known public pattern for every actual read byte,
	 * including the last sector and a crossing of a sector boundary. */
	imull $37, %r9d, %eax
	movl %r9d, %edx
	shrl $9, %edx
	imull $11, %edx, %edx
	leal 0x5a(%rax,%rdx), %eax
.Ldisk_compare_byte:
	cmpb %al, (%rdi)
	jne failed
	movb $0, (%rdi)
	incq %rdi
	incq %r9
	decl %ecx
	jnz .Ldisk_compare
	movl $4080, %ecx
	subl 8(%r8), %ecx
	movb $0xa5, %al
	repe scasb /* exact untouched unused tail */
	jne failed
	movabsq $0xffffff8000202000, %rdi
	movq $0, 8(%rdi)
	movq $0, (%rdi)
	addq $16, %r8
	leaq .Ldisk_cases_end(%rip), %rax
	cmpq %rax, %r8
	je .Ldisk_done
	movq %r8, kat_cursor(%rip)
	jmp .Ldisk_next
.Ldisk_done:
	movl $1001, %edi
	movl $0x58530b, %esi /* exact synthetic disk size, data/status and guards */
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
#endif
	/* Scalar LOG_WORD framing: pack bytes in little-endian order, pass
	 * exact byte count, then explicitly FLUSH the partial line. No
	 * guest string pointer; each call must restore the cloned CR3. */
	movl $1002, %edi
	movabsq $0x454b4f4d53554e58, %rsi     /* "XNUSMOKE" */
	movl $8, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	CHECK_PRIVATE_STACK
#endif
	movl $1002, %edi
	movabsq $0x004b4f20474f4c20, %rsi     /* " LOG OK" */
	movl $7, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	CHECK_PRIVATE_STACK
#endif
	movl $1002, %edi
	xorl %esi, %esi
	movl $0x100, %edx                  /* LINUX64_LOG_WORD_FLUSH */
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	CHECK_PRIVATE_STACK
#endif
	movabsq $0x1234fedc5678abba, %rax
	cmpq %r13, %rax
	jne failed
	movabsq $0xcafe0123456789ab, %rax
	cmpq %r15, %rax
	jne failed
	/* This second tag requires the first upcall actually to return. */
	movl $1001, %edi
	movl $0x585302, %esi
	xorl %edx, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	CHECK_PRIVATE_STACK
#endif
#ifdef SMOKE_PRIVATE_STACK
	/* This tag certifies that multiple hook/flush round trips resumed
	 * on the private guest stack with both canaries intact. */
	movl $1001, %edi
	movl $0x585303, %esi
	xorl %edx, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
	CHECK_PRIVATE_STACK
#endif
	CHECK_BOOT_DESCRIPTORS
#if defined(SMOKE_RNG_INVALID) || defined(SMOKE_CLOCK_INVALID) || defined(SMOKE_AES_INVALID) || defined(SMOKE_DISK_INVALID)
	/* Rejected requests must abort this foreign world before resuming.
	 * Run this only after all positive checks. A return is a failure. */
	movl $1001, %edi
	movl $0x585309, %esi
	xorl %edx, %edx
	call *hook(%rip)
	CHECK_COOPERATIVE_RETURN
#ifdef SMOKE_RNG_INVALID
	movl $822, %edi
	movl $4089, %esi /* one byte too large */
	xorl %edx, %edx
#elif defined(SMOKE_CLOCK_INVALID)
	movl $812, %edi
	movl $15, %esi /* malformed timespec length */
	xorl %edx, %edx
#elif defined(SMOKE_DISK_INVALID)
	movl $994, %edi
	xorl %esi, %esi
	movl $513, %edx /* one byte beyond the bounded read */
#else
	movl $845, %edi
	movl $16, %esi
	movl $33, %edx /* one block beyond the bounded AES mailbox */
#endif
	call *hook(%rip)
	jmp failed
#elif defined(SMOKE_NORMAL_RETURN)
#ifdef SMOKE_PRIVATE_STACK
	/* Return via the loader-provided stack's original call frame. */
	movq %r14, %rsp
#endif
	popq %rbx
	popq %r14
	popq %r15
	popq %r13
	popq %r12
	ret
#else
	/* PANIC is a graceful *foreign* abort through FKI, not Linux panic. */
	movl $999, %edi
	leaq success_text(%rip), %rsi
	xorl %edx, %edx
	call *hook(%rip)
	ud2
#endif
#ifdef SMOKE_SYSCALL_MSRS
/* Exercise only the register file. The entry targets point to the
 * fixture's fail-stop trap, and SYSCALL/SYSENTER are never executed. */
.Lwrite_syscall_msrs:
	leaq .Lsyscall_msrs(%rip), %r8
	leaq .Lsyscall_msrs_end(%rip), %r9
1:
	movl 0(%r8), %ecx
	movl 4(%r8), %eax
	movl 8(%r8), %edx
	wrmsr
	addq $12, %r8
	cmpq %r9, %r8
	jne 1b
	ret

.Lcheck_syscall_msrs:
	leaq .Lsyscall_msrs(%rip), %r8
	leaq .Lsyscall_msrs_end(%rip), %r9
1:
	movl 0(%r8), %ecx
	rdmsr
	cmpl 4(%r8), %eax
	jne failed
	cmpl 8(%r8), %edx
	jne failed
	addq $12, %r8
	cmpq %r9, %r8
	jne 1b
	ret

.Lsyscall_msrs:
	.long 0xc0000081, 0, 0x001b0008
	.long 0xc0000082, 0x00200fe0, 0xffffff80
	.long 0xc0000083, 0x00200fe0, 0xffffff80
	.long 0xc0000084, 0x00044700, 0
	.long 0x174, 8, 0
	.long 0x175, 0x001fefe0, 0xffffff80
	.long 0x176, 0x00200fe0, 0xffffff80
.Lsyscall_msrs_end:
#endif
failed:
	movl $999, %edi
	leaq failure_text(%rip), %rsi
	xorl %edx, %edx
	call *hook(%rip)
	ud2

#ifdef SMOKE_PRIVATE_STACK
.Lcheck_private_stack:
	cmpq %rbx, %r11
	jne failed
	movabsq $0xffffff80001fefe0, %rax
	cmpq %rax, %r11
	jne failed
	movabsq $0xfeedface00c0ffee, %rax
	cmpq %rax, 0(%r11)
	jne failed
	movabsq $0x55aa0a0a87654321, %rax
	cmpq %rax, 8(%r11)
	jne failed
	cmpq %r14, 16(%r11)
	jne failed
	ret
#endif
.Lcheck_cooperative_return:
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
	leaq 8(%rsp), %r11
	cmpq %rbx, %r11
	jne failed
#ifdef SMOKE_PRIVATE_STACK
	call .Lcheck_private_stack
#endif
	movabsq $0x1234fedc5678abba, %rax
	cmpq %r13, %rax
	jne failed
	movabsq $0xcafe0123456789ab, %rax
	cmpq %r15, %rax
	jne failed
	CHECK_BOOT_DESCRIPTORS
	ret

.Lcheck_boot_descriptors:
	movw %cs, %ax
	cmpw $0x08, %ax
	jne failed
	movw %ss, %ax
	cmpw $0x10, %ax
	jne failed
	str %ax
	cmpw $0x40, %ax
	jne failed
	sldt %ax
	testw %ax, %ax
	jnz failed
	subq $16, %rsp
	sgdt 0(%rsp)
	cmpw $151, 0(%rsp)
	jne failed
	movabsq $0xffffff8000100000, %rax /* _master_gdt */
	cmpq %rax, 2(%rsp)
	jne failed
	cmpb $0x8b, 0x45(%rax) /* LTR made the real guest TSS busy */
	jne failed
	sidt 0(%rsp)
	cmpw $4095, 0(%rsp)
	jne failed
	movabsq $0xffffff8000102000, %rax /* _master_boot_idt64 */
	cmpq %rax, 2(%rsp)
	jne failed
	addq $16, %rsp
	movq %cr0, %rax
	testq $0x10000, %rax /* never turn off write protection */
	jz failed
	pushfq
	popq %rax
	testq $0x200, %rax /* real IRQ delivery remains masked */
	jnz failed
	ret

.Lcheck_reply_canaries:
	movabsq $0xffffff8000202000, %rdi
	movabsq $0x1122334455667788, %rax
	cmpq %rax, -8(%rdi)
	jne failed
	movabsq $0x8877665544332211, %rax
	cmpq %rax, 4096(%rdi)
	jne failed
	ret
.Lfill_reply_sentinel:
	call .Lcheck_reply_canaries
	cmpq $0, (%rdi) /* no stale completion permitted */
	jne failed
	addq $8, %rdi
	movabsq $0xa5a5a5a5a5a5a5a5, %rax
	movl $511, %ecx
	cld
	rep stosq
	ret

/*
 * int smoke_build_root(uint64_t *out, uint64_t old_cr3,
 *                      const struct linux64_host_map *map);
 * A fixture-only, unprivileged-testable page-table constructor. Input
 * old_cr3 is a number, NOT a pointer. build_init_pt() preinstalls only
 * PML4[0] and [511]; other PML4 slots are populated from its bounded
 * host PDPT pool, in the order of the first successful host_map entry.
 * The trusted fixture records those entries in precisely that order.
 * No physical mappings are added; only a new root page links the
 * very same loader-owned subtrees. Abandon the root if this returns
 * nonzero, never load a partial page table.
 */
	.globl smoke_build_root
	.type smoke_build_root, @function
smoke_build_root:
.Lsmoke_build_root:
	testq %rdi, %rdi
	jz .Lroot_bad
	testq $(SMOKE_PT_PAGE_SIZE - 1), %rdi
	jnz .Lroot_bad
	testq %rsi, %rsi
	jz .Lroot_bad
	testq $(SMOKE_PT_PAGE_SIZE - 1), %rsi
	jnz .Lroot_bad
	movabsq $(0x100000000 - (SMOKE_PT_HOST_PDPT_FIRST + SMOKE_PT_HOST_PDPT_COUNT) * SMOKE_PT_PAGE_SIZE), %rax
	cmpq %rax, %rsi		/* original contiguous PT region is DMA32 */
	ja .Lroot_bad
	testq %rdx, %rdx
	jz .Lroot_bad
	movl (%rdx), %ecx
	testl %ecx, %ecx
	jz .Lroot_bad
	cmpl $SMOKE_HOST_MAP_MAX, %ecx
	ja .Lroot_bad
	movq %rdi, %r8		/* output root */
	movq %rdx, %r9		/* host_map */
	movl $SMOKE_PT_ENTRIES, %ecx
	xorl %eax, %eax
	cld
	rep stosq
	leaq (SMOKE_PT_PDPT_ID * SMOKE_PT_PAGE_SIZE)(%rsi), %rax
	orq $3, %rax
	movq %rax, (%r8)
	leaq (SMOKE_PT_PDPT_K * SMOKE_PT_PAGE_SIZE)(%rsi), %rax
	orq $3, %rax
	movq %rax, (SMOKE_PT_KERNEL_SLOT * 8)(%r8)
	movl (%r9), %ecx
	addq $SMOKE_HOST_MAP_VA_OFFSET, %r9
	leaq (SMOKE_PT_HOST_PDPT_FIRST * SMOKE_PT_PAGE_SIZE)(%rsi), %r10
	leaq ((SMOKE_PT_HOST_PDPT_FIRST + SMOKE_PT_HOST_PDPT_COUNT) * SMOKE_PT_PAGE_SIZE)(%rsi), %r11
.Lroot_next:
	movq (%r9), %rax
	testq $(SMOKE_PT_PAGE_SIZE - 1), %rax
	jnz .Lroot_bad
	movq %rax, %rdx
	shrq $47, %rdx
	cmpq $0x1ffff, %rdx	/* only canonical high-half shared VAs */
	jne .Lroot_bad
	shrq $39, %rax
	andl $511, %eax
	cmpq $0, (%r8,%rax,8)
	jne .Lroot_existing
	cmpq %r11, %r10		/* match the loader's 8-page pool bound */
	jae .Lroot_full
	movq %r10, %rdx
	orq $3, %rdx
	movq %rdx, (%r8,%rax,8)
	addq $SMOKE_PT_PAGE_SIZE, %r10
.Lroot_existing:
	addq $8, %r9
	decl %ecx
	jnz .Lroot_next
	xorl %eax, %eax
	ret
.Lroot_bad:
	movl $-22, %eax		/* -EINVAL */
	ret
.Lroot_full:
	movl $-28, %eax		/* -ENOSPC */
	ret
	.size smoke_build_root, . - smoke_build_root

#ifdef SMOKE_DISK_TEST
	/* Offset, request bytes, signed expected status. No paths or host
	 * pointers. On errors a verified token with data zeros is required. */
.Ldisk_cases:
#ifdef SMOKE_DISK_PRESENT
	.quad 0
	.long 512, 0
	.quad 65024
	.long 512, 0
	.quad 511
	.long 3, 0
	.quad 65536
	.long 1, -22
	.quad 65535
	.long 2, -22
	.quad -1
	.long 1, -22
#else
	.quad 0
	.long 512, -6
	.quad -1
	.long 1, -6
#endif
.Ldisk_cases_end:
#endif
success_text:
	.asciz "XNUSMOKE synthetic abort after two tags"
failure_text:
	.asciz "XNUSMOKE synthetic register check FAILED"
	/* Real, executable trap target for the bootstrap IDT gates. Any
	 * unexpected trap is a hard failure, never return to broken state. */
	.org 0xce0 /* TEXT+0xfe0, entry is at TEXT+0x300 */
smoke_trap_handler:
	cli
1:	hlt
	jmp 1b
	.org 0xd00 /* __DATA begins at next page */
hook:
	.quad 0
slide:
	.quad 0
original_cr0:
	.quad 0
kat_cursor:
	.quad 0
kat_direction:
	.quad 0
/* Fixed public NIST SP800-38A F.2/FIPS197 vectors.
 * Record is len, nblocks, key[32], IV[16], plaintext[64], ciphertext[64].
 * All bytes outside the selected key/block extent are zero. */
.Laes_kats:
	.long 16, 4
	.byte 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
	.byte 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
	.byte 0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51
	.byte 0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef
	.byte 0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
	.byte 0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d
	.byte 0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2
	.byte 0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16
	.byte 0x3f,0xf1,0xca,0xa1,0x68,0x1f,0xac,0x09,0x12,0x0e,0xca,0x30,0x75,0x86,0xe1,0xa7
	.long 24, 4
	.byte 0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5
	.byte 0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
	.byte 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
	.byte 0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51
	.byte 0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef
	.byte 0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
	.byte 0x4f,0x02,0x1d,0xb2,0x43,0xbc,0x63,0x3d,0x71,0x78,0x18,0x3a,0x9f,0xa0,0x71,0xe8
	.byte 0xb4,0xd9,0xad,0xa9,0xad,0x7d,0xed,0xf4,0xe5,0xe7,0x38,0x76,0x3f,0x69,0x14,0x5a
	.byte 0x57,0x1b,0x24,0x20,0x12,0xfb,0x7a,0xe0,0x7f,0xa9,0xba,0xac,0x3d,0xf1,0x02,0xe0
	.byte 0x08,0xb0,0xe2,0x79,0x88,0x59,0x88,0x81,0xd9,0x20,0xa9,0xe6,0x4f,0x56,0x15,0xcd
	.long 32, 4
	.byte 0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81
	.byte 0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
	.byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
	.byte 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
	.byte 0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51
	.byte 0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef
	.byte 0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
	.byte 0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6
	.byte 0x9c,0xfc,0x4e,0x96,0x7e,0xdb,0x80,0x8d,0x67,0x9f,0x77,0x7b,0xc6,0x70,0x2c,0x7d
	.byte 0x39,0xf2,0x33,0x69,0xa9,0xd9,0xba,0xcf,0xa5,0x30,0xe2,0x63,0x04,0x23,0x14,0x61
	.byte 0xb2,0xeb,0x05,0xe2,0xc3,0x9b,0xe9,0xfc,0xda,0x6c,0x19,0x07,0x8c,0x6a,0x9d,0x1b
	.long 16, 1
	.byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
	.byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
.Laes_kats_end:
	.section .note.GNU-stack,"",@progbits
