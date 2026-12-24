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
#if defined(SMOKE_RNG_INVALID) || defined(SMOKE_CLOCK_INVALID)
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
#else
	movl $812, %edi
	movl $15, %esi /* malformed timespec length */
#endif
	xorl %edx, %edx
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
	.section .note.GNU-stack,"",@progbits
