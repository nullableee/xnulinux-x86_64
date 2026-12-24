/* SPDX-License-Identifier: GPL-2.0-only */
/* Original synthetic foreign guest entry, not Apple's vstart. Only run
 * inside the disposable Linux QEMU smoke guest. Raw payload contains no
 * external relocations; offsets match make-smoke-world.py. */
	.text
	.code64
	.globl smoke_entry
smoke_entry:
	endbr64
	pushq %r12
	pushq %r13
	pushq %r15
	/* Clone the boot PML4 into one page owned by this fixture: the
	 * last unused page of its 1 MiB zero-filled __HIB, immediately below
	 * __TEXT. boot_args.kaddr (offset 1080) is __TEXT's physical base.
	 * The booter's low identity mapping covers both in this QEMU guest.
	 * Same translations, distinct actual CR3: restoring the stale root
	 * would otherwise go undetected by a same-CR3 round trip. */
	movq %cr3, %rsi
	andq $-4096, %rsi
	movl 1080(%rdi), %edi
	subq $4096, %rdi
	movq %rdi, %r12
	cmpq %rsi, %r12
	je failed
	movl $512, %ecx
	cld
	rep movsq
	movq %r12, %cr3
	movabsq $0x1234fedc5678abba, %r13
	movabsq $0xcafe0123456789ab, %r15
	movl $1001, %edi	/* LINUX64_CALL_SITE_TAG */
	movl $0x585301, %esi
	xorl %edx, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
	movabsq $0x1234fedc5678abba, %rax
	cmpq %r13, %rax
	jne failed
	movabsq $0xcafe0123456789ab, %rax
	cmpq %r15, %rax
	jne failed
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
	movl $1002, %edi
	movabsq $0x004b4f20474f4c20, %rsi     /* " LOG OK" */
	movl $7, %edx
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
	movl $1002, %edi
	xorl %esi, %esi
	movl $0x100, %edx                  /* LINUX64_LOG_WORD_FLUSH */
	call *hook(%rip)
	movq %cr3, %rax
	cmpq %r12, %rax
	jne failed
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
#ifdef SMOKE_NORMAL_RETURN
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
success_text:
	.asciz "XNUSMOKE synthetic abort after two tags"
failure_text:
	.asciz "XNUSMOKE synthetic register check FAILED"
	.org 0xe00 /* __DATA begins at next page (entry is at +0x200) */
hook:
	.quad 0
slide:
	.quad 0
	.section .note.GNU-stack,"",@progbits
