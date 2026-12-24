/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Linux-world handler for XNU's upcalls (x86_64 path).
 *
 * world_x86.S switches to Linux's CR3/IDT/stack before calling xnu_hook_x86().
 * A non-zero return ends the hosted run; zero resumes XNU. This file is the
 * x86 counterpart of xnu-ko/xnu_main.c's xnu_hook_body().
 */
#include "fki.h"
#include "fki_internal.h"

#include "../include/linux64_abi_x86_64.h"
#include "fki_log_word.h"
#include "fki_rng_bounce.h"
#include "fki_aes_bounce.h"
#include "fki_disk_bounce.h"
#include "fki_smoke_exec.h"
#include <crypto/aes.h>
#include <crypto/sha2.h>

#include <linux/kernel.h>
#include <linux/minmax.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/hardirq.h>
#include <linux/irqflags.h>
#include <linux/preempt.h>
#include <linux/percpu.h>
#include <linux/cpumask.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/firmware.h>
#include <linux/device.h>
#include <linux/err.h>

MODULE_LICENSE("GPL");

/*
 * A source-level KPRINTF breadcrumb crosses as a translated constant string.  A
 * boot-time kprintf loop can otherwise do thousands of file writes per
 * second and bury insmod under writeback/reclaim pressure.  Cap the log
 * rate while still returning from every upcall normally.
 */
#define KPRINTF_LOG_INTERVAL	(HZ / 20)	/* at most 20 log lines/sec */
#define UPCALL_TRACE_MAX	400

static unsigned long n_fault, n_user_enter, n_panic, n_assert;
static unsigned long last_kprintf_log, n_upcall_trace;
static xnu_hook_translate_fn hook_translate;
/* Separate this host-only registration page from the explicitly shared
 * fki_x86_phase globals. FKI allocates the context after the loader has
 * built the guest VA map, and never hands its VA to XNU. This is not a
 * malicious-ring-0 isolation boundary (physical mappings remain shared). */
static union {
	struct {
		xnu_hook_kernel_tables_fn verify;
		const struct xnu_kernel_tables_snapshot *ledger;
		uint64_t tables_root;
		unsigned int desc_stage;
		const unsigned char *smoke_disk;
	} state;
	unsigned char page[PAGE_SIZE];
} kernel_tables_registration __aligned(PAGE_SIZE);
extern volatile unsigned long fki_x86_hook_stage;

/* Seen by the phase logger even when KPRINTF lines are rate-limited. */
unsigned long xnu_upcall_count;
unsigned long xnu_upcall_last;
/* Last SITE_TAG id, visible in the phase line even if the ring is stuck. */
unsigned long xnu_upcall_tag;
/* Set by the upcall trampoline: the XNU call site that made this upcall. */
unsigned long xnu_upcall_ret;
EXPORT_SYMBOL(xnu_upcall_ret);

/*
 * The upcall switches to Linux's CR3 before running here. Any argument that
 * points into XNU's address space must be translated to the host alias first.
 */
static unsigned long hx(unsigned long va)
{
	return hook_translate ? (unsigned long)hook_translate(va) : va;
}

/* Serial and formatted diagnostics use a bounded per-CPU accumulator. Keep
 * each complete line in the existing nonblocking trace ring, never printk()
 * or perform I/O in a foreign-world hook. */
static DEFINE_PER_CPU(struct fki_log_word_line, early_log_line);

static void emit_log_word_line(const char *text, unsigned int len)
{
	static const char prefix[] = "xnu log: ";
	char line[sizeof(prefix) - 1 + FKI_LOG_WORD_LINE_MAX + 1];

	memcpy(line, prefix, sizeof(prefix) - 1);
	memcpy(line + sizeof(prefix) - 1, text, len);
	line[sizeof(prefix) - 1 + len] = '\n';
	fki_trace_push(line, sizeof(prefix) - 1 + len + 1);
}

static void log_word(unsigned long word, unsigned long framing)
{
	struct fki_log_word_line *line;
	unsigned long flags;

	line = get_cpu_ptr(&early_log_line);
	local_irq_save(flags);
	fki_log_word_feed(line, word, framing, emit_log_word_line);
	local_irq_restore(flags);
	put_cpu_ptr(&early_log_line);
}

int xnu_hook_set_translate(xnu_hook_translate_fn fn)
{
	int cpu;

	/* Called before entry and after the hosted run is quiescent. Do not
	 * carry fragments into the next kernel; preserve a trailing fragment
	 * on normal teardown when it can still reach the ring. */
	for_each_possible_cpu(cpu) {
		struct fki_log_word_line *line = per_cpu_ptr(&early_log_line, cpu);

		if (!fn && hook_translate)
			fki_log_word_flush(line, emit_log_word_line);
		line->len = 0;
	}
	hook_translate = fn;
	return 0;
}
EXPORT_SYMBOL(xnu_hook_set_translate);

static bool kernel_tables_page_private(
    const struct xnu_kernel_tables_snapshot *ledger, const void *ptr)
{
	unsigned long va = (unsigned long)ptr & PAGE_MASK;
	struct page *page;

	if (is_vmalloc_or_module_addr((void *)va))
		page = vmalloc_to_page((void *)va);
	else if (virt_addr_valid((void *)va))
		page = virt_to_page((void *)va);
	else
		return false;
	return page && !xnu_kernel_tables_page_shared(ledger, va,
	    page_to_phys(page));
}

/* The whole original fixture hash is fixed at source build time. Do not
 * accept a guest-supplied digest, arbitrary image, or mere Mach-O magic. */
static bool fki_smoke_backing_matches(const struct xnu_kernel_tables_snapshot *ledger,
    const unsigned char *disk, unsigned long bytes)
{
	unsigned char digest[SHA256_DIGEST_SIZE];
	_Static_assert(FKI_SMOKE_EXEC_BYTES == FKI_SMOKE_DISK_BYTES, "disk fixture allocation");
	_Static_assert(sizeof(fki_smoke_exec_sha256) == SHA256_DIGEST_SIZE,
	    "executable fixture digest size");

	if (!fki_disk_policy_valid(ledger) || !disk || bytes != FKI_SMOKE_DISK_BYTES)
		return false;
	if (ledger->smoke_exec_ramdisk) {
		sha256(disk, bytes, digest);
		return !memcmp(digest, fki_smoke_exec_sha256, sizeof(digest));
	}
	return ledger->smoke_ramdisk && fki_smoke_disk_pattern(disk, bytes);
}

/* Allocate the backing in FKI, not in the mapped loader globals. This runs
 * only before entry. The one fixed-size firmware request cannot be influenced
 * by the guest and is bounded even when the file is malformed. The firmware
 * API borrows our buffer; release its handle before entering the guest.
 * Keep the exact verified bytes immutable and private for the entire run. */
static int fki_smoke_disk_open(const struct xnu_kernel_tables_snapshot *ledger,
    const unsigned char **out)
{
	const struct firmware *fw = NULL;
	struct device *dev;
	unsigned char *disk;
	unsigned int i;
	int err;

	if (!fki_disk_policy_valid(ledger) || !out)
		return -EINVAL;
	if (!ledger->smoke_ramdisk && !ledger->smoke_exec_ramdisk) {
		*out = NULL;
		return 0;
	}
	disk = vzalloc(FKI_SMOKE_DISK_BYTES);
	if (!disk)
		return -ENOMEM;
	for (i = 0; i < FKI_SMOKE_DISK_BYTES; i += PAGE_SIZE) {
		if (!kernel_tables_page_private(ledger, disk + i)) {
			err = -EACCES;
			goto fail;
		}
	}
	/* request_firmware_into_buf() uses device-managed firmware state;
	 * unlike request_firmware(), passing NULL is not supported. Give the
	 * bounded request a dedicated, fully registered Linux device object.
	 * It represents no actual disk and never becomes guest-visible. */
	dev = root_device_register("xnulinux-smoke-ramdisk");
	if (IS_ERR(dev)) {
		err = PTR_ERR(dev);
		goto fail;
	}
	if (!dev) {
		err = -ENODEV;
		goto fail;
	}
	err = request_firmware_into_buf(&fw,
	    ledger->smoke_exec_ramdisk ? FKI_SMOKE_EXEC_NAME : FKI_SMOKE_DISK_NAME,
	    dev, disk, FKI_SMOKE_DISK_BYTES);
	if (!err) {
		if (!fw) {
			err = -ENOEXEC;
		} else {
			if (fw->data != disk || !fki_smoke_backing_matches(ledger, disk, fw->size))
				err = -ENOEXEC;
			release_firmware(fw);
		}
	}
	/* Release all firmware/device state before publishing backing. The
	 * allocation is caller-owned and is the only retained reference. */
	root_device_unregister(dev);
	if (err)
		goto fail;
	if (!fki_smoke_backing_matches(ledger, disk, FKI_SMOKE_DISK_BYTES)) {
		err = -ENOEXEC;
		goto fail;
	}
	*out = disk;
	return 0;
fail:
	vfree(disk);
	return err;
}

static void fki_smoke_disk_close(const unsigned char *disk)
{
	vfree(disk);
}

int xnu_hook_set_kernel_tables_verify(xnu_hook_kernel_tables_fn fn,
    const struct xnu_kernel_tables_snapshot *ledger)
{
	struct xnu_kernel_tables_snapshot *copy;
	const unsigned char *disk;
	int err;
	_Static_assert(sizeof(*copy) <= PAGE_SIZE, "KERNEL_TABLES ledger size");

	/* Register only before the synchronous, single-BSP run begins, and
	 * unregister only after it has quiesced. No upcall can be in flight
	 * during allocation or free. Never retain a caller-owned pointer. */
	if (!fn) {
		if (ledger)
			return -EINVAL;
		WRITE_ONCE(kernel_tables_registration.state.verify, NULL);
		copy = (void *)READ_ONCE(kernel_tables_registration.state.ledger);
		WRITE_ONCE(kernel_tables_registration.state.ledger, NULL);
		disk = READ_ONCE(kernel_tables_registration.state.smoke_disk);
		WRITE_ONCE(kernel_tables_registration.state.smoke_disk, NULL);
		kernel_tables_registration.state.tables_root = 0;
		kernel_tables_registration.state.desc_stage = XNU_DESC_STAGE_BOOT;
		fki_desc_private_reset();
		/* Guest may have aborted after a real reply but before consuming
		 * it. The run is quiescent and its KC allocation still lives;
		 * erase only the exact validated private-ledger mailbox, not an
		 * address supplied by the guest. Never erase on failed register. */
		if (copy && fki_rng_bounce_layout_valid(copy))
			memzero_explicit((unsigned char *)copy->kc_va + copy->rng_offset,
			    LINUX64_REPLY_PAGE_SIZE);
		fki_smoke_disk_close(disk);
		vfree(copy);
		return 0;
	}
	if (!xnu_kernel_tables_layout_valid(ledger) || !ledger->verify_desc ||
	    !fki_rng_bounce_layout_valid(ledger) || !fki_disk_policy_valid(ledger))
		return -EINVAL;
	if (READ_ONCE(kernel_tables_registration.state.verify) ||
	    READ_ONCE(kernel_tables_registration.state.ledger) ||
	    READ_ONCE(kernel_tables_registration.state.smoke_disk))
		return -EBUSY;
	copy = vzalloc(sizeof(*copy));
	if (!copy)
		return -ENOMEM;
	*copy = *ledger;
	if (!kernel_tables_page_private(copy, &kernel_tables_registration) ||
	    !kernel_tables_page_private(copy, copy) ||
	    !kernel_tables_page_private(copy, fki_desc_private_page())) {
		pr_err("xnu: KERNEL_TABLES ledger overlaps explicit shared mappings\n");
		vfree(copy);
		return -EACCES;
	}
	err = fki_smoke_disk_open(copy, &disk);
	if (err) {
		pr_err("xnu: synthetic smoke ramdisk rejected (%d)\n", err);
		vfree(copy);
		return err;
	}
	if (disk && copy->smoke_exec_ramdisk)
		pr_info("xnu: synthetic read-only smoke executable registered (%u bytes, SHA256 verified)\n",
		    FKI_SMOKE_EXEC_BYTES);
	else if (disk)
		pr_info("xnu: synthetic read-only smoke ramdisk registered (%u bytes)\n",
		    FKI_SMOKE_DISK_BYTES);
	WRITE_ONCE(kernel_tables_registration.state.smoke_disk, disk);
	fki_desc_private_reset();
	kernel_tables_registration.state.tables_root = 0;
	kernel_tables_registration.state.desc_stage = XNU_DESC_STAGE_BOOT;
	WRITE_ONCE(kernel_tables_registration.state.ledger, copy);
	smp_store_release(&kernel_tables_registration.state.verify, fn);
	return 0;
}
EXPORT_SYMBOL(xnu_hook_set_kernel_tables_verify);

int fki_desc_check_guest(struct fki_x86_state *state)
{
    const struct xnu_kernel_tables_snapshot *ledger =
        READ_ONCE(kernel_tables_registration.state.ledger);
    if (!ledger || !ledger->verify_desc)
        return -EINVAL;
    return ledger->verify_desc(ledger, state,
        kernel_tables_registration.state.tables_root,
        kernel_tables_registration.state.desc_stage);
}

/* The two standard XSAVE areas are Linux-owned and deliberately absent from
 * the foreign arena/bridge map. Bound each private backing page before use. */
int fki_desc_buffers_private(const void *host, unsigned long host_size,
    const void *guest, unsigned long guest_size)
{
    const struct xnu_kernel_tables_snapshot *ledger =
        READ_ONCE(kernel_tables_registration.state.ledger);
    unsigned long h = (unsigned long)host, g = (unsigned long)guest, i;
    if (!ledger || !h || !g || ((h | g | host_size | guest_size) & (PAGE_SIZE - 1)) ||
        !host_size || !guest_size || host_size > 65536 || guest_size > 65536 ||
        host_size > ULONG_MAX - h || guest_size > ULONG_MAX - g ||
        (h < g + guest_size && g < h + host_size))
        return 0;
    for (i = 0; i < host_size; i += PAGE_SIZE)
        if (!kernel_tables_page_private(ledger, (const void *)(h + i)))
            return 0;
    for (i = 0; i < guest_size; i += PAGE_SIZE)
        if (!kernel_tables_page_private(ledger, (const void *)(g + i)))
            return 0;
    return 1;
}

/* These fills run only after the actual captured CR3 and exact fixed mailbox
 * mapping have been verified. Linux owns the CPU here; the guest cannot
 * concurrently consume the response until we return to its world. */
static int fki_fill_random(void *dst, unsigned int len)
{
	get_random_bytes(dst, len);
	return 0;
}

static int fki_fill_wallclock(void *dst, unsigned int len)
{
	struct timespec64 ts;
	__le64 out[2];

	/* The common bounded dispatch has positively checked len == 16. */
	ktime_get_real_ts64(&ts);
	if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= NSEC_PER_SEC ||
	    len != sizeof(out))
		return -ERANGE;
	out[0] = cpu_to_le64((fki_u64)ts.tv_sec);
	out[1] = cpu_to_le64((fki_u64)ts.tv_nsec);
	memcpy(dst, out, len);
	return 0;
}

static long fki_bounded_reply(unsigned long call, unsigned long a1, unsigned long a2)
{
	const struct xnu_kernel_tables_snapshot *ledger =
	    READ_ONCE(kernel_tables_registration.state.ledger);
	const struct fki_x86_state *capture = fki_desc_last_guest();
	const char *name = call == LINUX64_CALL_RANDOM ? "RANDOM" : "WALLCLOCK";
	char trace[96];
	int err;
	int n;

	/* Do not give the guest predictable/uncertified initialization entropy. */
	if (call == LINUX64_CALL_RANDOM && !rng_is_initialized())
		err = -EAGAIN;
	else
		err = fki_rng_bounce(ledger, capture,
		    kernel_tables_registration.state.tables_root,
		    kernel_tables_registration.state.desc_stage, call, a1, a2,
		    call == LINUX64_CALL_RANDOM ? fki_fill_random : fki_fill_wallclock);
	if (!err)
		return 0;
	/* A rejected reply is a clean foreign abort, never a partial success. */
	n = snprintf(trace, sizeof(trace), "xnu: bounded %s rejected (%d)\n", name, err);
	if (n > 0)
		fki_trace_push(trace, min_t(int, n, sizeof(trace) - 1));
	pr_err("xnu: bounded %s rejected (%d)\n", name, err);
	return 1;
}

/* Use the actual built-in Linux AES library, not a fake provider or an
 * opaque host context exposed to the guest. The modern kernel's aes_key
 * API owns its architecture-specific round keys; keep it private and wipe
 * it before returning to XNU. The real host CPU context is already restored. */
static int fki_aes_prepare(void *ctx, const unsigned char *key, unsigned int keylen)
{
	return aes_preparekey(ctx, key, keylen);
}

static void fki_aes_encrypt_block(const void *ctx, unsigned char *out,
    const unsigned char *in)
{
	aes_encrypt((const struct aes_key *)ctx, out, in);
}

static void fki_aes_decrypt_block(const void *ctx, unsigned char *out,
    const unsigned char *in)
{
	aes_decrypt((const struct aes_key *)ctx, out, in);
}

static void fki_aes_clear(void *ctx)
{
	memzero_explicit(ctx, sizeof(struct aes_key));
}

static long fki_bounded_aes(unsigned long a1, unsigned long a2)
{
	const struct xnu_kernel_tables_snapshot *ledger =
	    READ_ONCE(kernel_tables_registration.state.ledger);
	const struct fki_x86_state *capture = fki_desc_last_guest();
	const struct fki_aes_ops ops = {
		.prepare = fki_aes_prepare, .encrypt = fki_aes_encrypt_block,
		.decrypt = fki_aes_decrypt_block, .clear = fki_aes_clear,
	};
	struct aes_key expanded = {0};
	char trace[64];
	int err, n;

	err = fki_aes_bounce(ledger, capture,
	    kernel_tables_registration.state.tables_root,
	    kernel_tables_registration.state.desc_stage, a1, a2, &expanded, &ops);
	/* Also clear a context that was never prepared (e.g. invalid shape). */
	memzero_explicit(&expanded, sizeof(expanded));
	if (!err)
		return 0;
	/* Only status, never guest key/IV/plaintext/ciphertext. */
	n = snprintf(trace, sizeof(trace), "xnu: bounded AES rejected (%d)\n", err);
	if (n > 0)
		fki_trace_push(trace, min_t(int, n, sizeof(trace) - 1));
	pr_err("xnu: bounded AES rejected (%d)\n", err);
	return 1;
}

/* Read-only synthetic media, never a pathname, host block device or guest
 * pointer. No file I/O, allocation or backing mutation in a foreign upcall. */
static long fki_bounded_disk(unsigned long call, unsigned long a1, unsigned long a2)
{
	const struct xnu_kernel_tables_snapshot *ledger =
	    READ_ONCE(kernel_tables_registration.state.ledger);
	const struct fki_x86_state *capture = fki_desc_last_guest();
	const unsigned char *disk =
	    READ_ONCE(kernel_tables_registration.state.smoke_disk);
	char trace[88];
	int err, n;

	err = fki_disk_bounce(ledger, capture,
	    kernel_tables_registration.state.tables_root,
	    kernel_tables_registration.state.desc_stage, call, a1, a2, disk);
	if (!err)
		return 0;
	n = snprintf(trace, sizeof(trace), "xnu: bounded RAMDISK rejected (%d)\n", err);
	if (n > 0)
		fki_trace_push(trace, min_t(int, n, sizeof(trace) - 1));
	pr_err("xnu: bounded RAMDISK rejected (%d)\n", err);
	return 1;
}

/* SITE_TAG markers go only to the lock-free ring; the logger thread writes
 * them to xnu-boot.log. No printk() here: the observed hang at tag 0x48 was
 * between the upcall line (already in the ring) and this marker, i.e. inside
 * the KERN_DEBUG printk() that used to run first. Console output in the
 * foreign-world upcall path is not safe. */
static void site_trace(const char *what, unsigned long a1)
{
	char b[96];
	int n = snprintf(b, sizeof(b), "%s a1=0x%lx\n", what, a1);

	if (n > 0)
		fki_trace_push(b, min_t(int, n, sizeof(b) - 1));
}

static const char *fault_name(unsigned long v)
{
	switch (v) {
	case 6:  return "#UD";
	case 10: return "#TS";
	case 11: return "#NP";
	case 12: return "#SS";
	case 13: return "#GP";
	case 14: return "#PF";
	default: return "exception";
	}
}

long xnu_hook_x86(unsigned long call, unsigned long a1, unsigned long a2)
{
	char buf[256], sbuf[128];
	int n;
	int log_upcall = 1;
	int site_tag = call == LINUX64_CALL_SITE_TAG;

	xnu_upcall_last = call;
	xnu_upcall_count++;
	if (site_tag)
		xnu_upcall_tag = a1;
	fki_x86_hook_stage = 1;

	/* A formatted message may span many scalar words. They must not
	 * consume UPCALL_TRACE_MAX or enter the verbose printk path. */
	if (call == LINUX64_CALL_LOG_WORD) {
		log_word(a1, a2);
		fki_x86_hook_stage = 6;
		return 0;
	}

	/*
	 * Compact file trace of every upcall. The rate limit below only
	 * gates the verbose dmesg line: when XNU wedges right after a kprintf
	 * we still need the exact call site and the format string that was
	 * printed last. Cap the total so a noisy later boot cannot flood the
	 * log.
	 */
	if (n_upcall_trace < UPCALL_TRACE_MAX) {
		n_upcall_trace++;
		if (call == LINUX64_CALL_KPRINTF) {
			const char *p = (const char *)(uintptr_t)hx(a1);

			if (p)
				strscpy(sbuf, p, sizeof(sbuf));
			else
				sbuf[0] = '\0';
			n = snprintf(buf, sizeof(buf),
			    "upcall#%lu call=%lu ret=0x%lx kp=[%s]\n",
			    xnu_upcall_count, call, xnu_upcall_ret, sbuf);
		} else {
			n = snprintf(buf, sizeof(buf),
			    "upcall#%lu call=%lu ret=0x%lx "
			    "a1=0x%lx a2=0x%lx\n",
			    xnu_upcall_count, call, xnu_upcall_ret, a1, a2);
		}
		if (n > 0) {
			/* Nothing in the upcall path may take fki_debug_lock,
			 * call kernel_write() or printk(): the logger can own
			 * the mutex while the foreign world is live here. */
			fki_trace_push(buf, min_t(int, n, sizeof(buf) - 1));
		}
	}
	fki_x86_hook_stage = 2;

	/* Fine-grained breadcrumbs for the SITE_TAG path: a tag can be logged
	 * on entry and still wedge before the exit marker below. */
	if (site_tag) {
		site_trace("hook: upcall logged", a1);
		fki_x86_hook_stage = 3;
	}

	if (call == LINUX64_CALL_KPRINTF) {
		const char *p = (const char *)(uintptr_t)hx(a1);

		/* The vstart breadcrumbs from patch 0012 are only a handful of
		 * KPRINTF upcalls. Never rate-limit them: losing them makes the
		 * early-boot trace useless while a noisy kprintf() loop still
		 * gets capped below. */
		if (p && !strncmp(p, "xnu: ", 5)) {
			log_upcall = 1;
			last_kprintf_log = jiffies;
		} else if (time_before(jiffies,
		    last_kprintf_log + KPRINTF_LOG_INTERVAL)) {
			log_upcall = 0;
		} else {
			last_kprintf_log = jiffies;
		}
	}

	fki_x86_phase_set(40, call);
	/*
	 * SITE_TAG already has two ring markers ("upcall logged" and
	 * "verbose done"/"site tag done"). Keep the noisy pr_info() pair
	 * below for other calls only.
	 */
	if (log_upcall && !site_tag) {
		pr_info("upcall: call=%lu a1=0x%lx a2=0x%lx "
		    "preempt=0x%x nmi=%d irqoff=%d\n",
		    call, a1, a2, preempt_count(), (int)in_nmi(),
		    (int)irqs_disabled());
		/* Linux world with IRQs/preemption on: safe to write to file. */
		n = snprintf(buf, sizeof(buf),
		    "upcall: call=%lu a1=0x%lx a2=0x%lx\n", call, a1, a2);
		if (n > 0)
			fki_trace_push(buf, min_t(int, n, sizeof(buf) - 1));
	}
	if (site_tag) {
		site_trace("hook: verbose done", a1);
		fki_x86_hook_stage = 4;
	}

	switch (call) {
	case LINUX64_CALL_IDLE: {
		int err;

		/* Only a scalar relative wait is allowed in BSP mode. The old
		 * wake-pointer ABI is unsafe and cannot be silently accepted. */
		if (a2) {
			pr_err("xnu: invalid BSP IDLE request (a2 must be zero)\n");
			return 1;
		}
		err = fki_x86_idle_ns(a1);
		if (err)
			pr_err("xnu: unsafe Linux context for IDLE (%d)\n", err);
		return err ? 1 : 0;
	}

	case LINUX64_CALL_PREEMPTED: {
		int err;

		if (a1 > 1 || a2) {
			pr_err("xnu: invalid BSP PREEMPTED request\n");
			return 1;
		}
		err = fki_x86_yield();
		if (err)
			pr_err("xnu: unsafe Linux context for PREEMPTED (%d)\n", err);
		return err ? 1 : 0;
	}

	case LINUX64_CALL_RANDOM:
	case LINUX64_CALL_WALLCLOCK:
		return fki_bounded_reply(call, a1, a2);

	case LINUX64_CALL_AES_CBC:
		return fki_bounded_aes(a1, a2);

	case LINUX64_CALL_RAMDISK_SIZE:
	case LINUX64_CALL_RAMDISK_RW:
		return fki_bounded_disk(call, a1, a2);

	case LINUX64_CALL_CONSOLE_WRITE: {
		const char *s = (const char *)(uintptr_t)hx(a1);
		unsigned long i;

		for (i = 0; s && i < a2; i++) {
			if (s[i] == '\r' || s[i] == '\0')
				continue;
			printk(KERN_INFO "xnu: %c", s[i]);
		}
		return 0;
	}

	case LINUX64_CALL_KPRINTF: {
		char kbuf[256];
		const char *s = (const char *)(uintptr_t)hx(a1);

		if (!s || !log_upcall)
			return 0;
		strscpy(kbuf, s, sizeof(kbuf));
		printk(KERN_INFO "xnu] %s\n", kbuf);
		return 0;
	}

	case LINUX64_CALL_ASSERT: {
		struct linux64_assert_info *ai =
		    (struct linux64_assert_info *)(uintptr_t)hx(a1);
		const char *file = ai && ai->file
		    ? (const char *)(uintptr_t)hx((unsigned long)ai->file) : "?";
		const char *expr = ai && ai->expr
		    ? (const char *)(uintptr_t)hx((unsigned long)ai->expr) : "?";

		n_assert++;
		pr_alert("xnu: assertion failed at %s:%ld: %s\n",
		    file, ai ? ai->line : 0, expr);
		return 1;
	}

	case LINUX64_CALL_PANIC:
		n_panic++;
		/* Hosted panic text arrives as bounded scalar LOG_WORD calls.
		 * The terminal notification carries no guest pointer. */
		if (!a1) {
			pr_alert("xnu: panic: [scalar message emitted] caller=0x%lx\n", a2);
			return 1;
		}
		pr_alert("xnu: panic: %s\n",
		    (const char *)(uintptr_t)hx(a1));
		return 1;

	case LINUX64_CALL_FAULT: {
		const struct linux64_x86_fault *f =
		    (const struct linux64_x86_fault *)(uintptr_t)hx(a1);

		n_fault++;
		if (!f)
			return 1;
		pr_alert("xnu: unhandled %s: vector %llu error 0x%llx "
		    "cr2 0x%llx rip 0x%llx rsp 0x%llx rflags 0x%llx\n",
		    fault_name(f->vector), (unsigned long long)f->vector,
		    (unsigned long long)f->error_code,
		    (unsigned long long)f->cr2, (unsigned long long)f->rip,
		    (unsigned long long)f->rsp, (unsigned long long)f->rflags);
		/* No host page-fault repair yet: end the run with a clear trace. */
		return 1;
	}

	case LINUX64_CALL_USER_ENTER:
		n_user_enter++;
		if (n_user_enter == 1)
			pr_info("xnu: first user entry at 0x%lx\n", a1);
		return 0;

	case LINUX64_CALL_KERNEL_TABLES: {
		xnu_hook_kernel_tables_fn verify =
		    smp_load_acquire(&kernel_tables_registration.state.verify);
		const struct xnu_kernel_tables_snapshot *ledger =
		    READ_ONCE(kernel_tables_registration.state.ledger);

		/* a1 is a raw CR3 value, not a dereferenceable guest pointer.
		 * The loader owns the only bounded verification view. */
        const struct fki_x86_state *capture = fki_desc_last_guest();
		if (!verify || !ledger || a2 || !capture || capture->cr3 != a1 ||
            kernel_tables_registration.state.desc_stage != XNU_DESC_STAGE_BOOT ||
            verify(ledger, a1)) {
			pr_err("xnu: invalid KERNEL_TABLES request\n");
			return 1;
		}
        kernel_tables_registration.state.tables_root = a1;
        kernel_tables_registration.state.desc_stage = XNU_DESC_STAGE_TABLES;
        return 0;
	}

    case LINUX64_CALL_DESC_READY: {
        const struct xnu_kernel_tables_snapshot *ledger =
            READ_ONCE(kernel_tables_registration.state.ledger);
        const struct fki_x86_state *capture = fki_desc_last_guest();
        struct fki_x86_state checked;
        if (a1 != 1 || a2 || !ledger || !capture ||
            kernel_tables_registration.state.desc_stage != XNU_DESC_STAGE_TABLES)
            return 1;
        checked = *capture;
        if (ledger->verify_desc(ledger, &checked,
            kernel_tables_registration.state.tables_root, XNU_DESC_STAGE_READY)) {
            pr_err("xnu: descriptor readiness rejected\n");
            return 1;
        }
        kernel_tables_registration.state.desc_stage = XNU_DESC_STAGE_READY;
        pr_info("xnu: descriptor readiness verified live GDT/IDT/TSS/LDT\n");
        return 0;
    }

	case LINUX64_CALL_CPU_START:
	case LINUX64_CALL_CPU_HALT:
	case LINUX64_CALL_IPI:
		/* No AP entry, halt or IPI injection exists in the one-BSP
		 * contract. Linux owns the physical APIC. Never pretend success. */
		pr_err("xnu: unsupported BSP host call %lu target=0x%lx\n", call, a1);
		return 1;

	case LINUX64_CALL_SITE_TAG:
		/* Host-only breadcrumb from a patched XNU site. */
		fki_x86_hook_stage = 5;
		site_trace("site tag done", a1);
		fki_x86_hook_stage = 6;
		return 0;

	default:
		pr_warn_once("xnu: unhandled host call %lu\n", call);
		return 0;
	}
}
EXPORT_SYMBOL(xnu_hook_x86);

unsigned long xnu_hook_x86_fault_count(void)
{
	return n_fault;
}
EXPORT_SYMBOL(xnu_hook_x86_fault_count);
