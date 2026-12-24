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
	movq %cr3, %r12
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
	.org 0x600
hook:
	.quad 0
slide:
	.quad 0
	.section .note.GNU-stack,"",@progbits
