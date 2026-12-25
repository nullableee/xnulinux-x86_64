/* SPDX-License-Identifier: APSL-2.0 */
/*
 * x86_64 host loader for the separate LINUX64 x86 path.
 *
 * Loads a macOS 26 x86_64 kernel collection, synthesises the x86 boot_args,
 * builds the minimum initial page tables XNU's vstart() needs, and enters it
 * through the x86 world switch. The first gate is a kprintf on the host console.
 */
#include "macho_x86.h"
#include "world_x86.h"
#include "stack_watch_window.h"
#include "boot_pt_verify.h"
#include "guest_desc_verify.h"
#include "guest_rng_verify.h"
#include "ram_arena.h"

#include "../include/linux64_abi_x86_64.h"
#include "../include/boot_args_x86_64.h"
#include "../fki-ko/fki.h"

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/stddef.h>
#include <linux/vmalloc.h>
#include <linux/kthread.h>
#include <linux/sched/task_stack.h>
#include <linux/delay.h>
#include <linux/random.h>
#include <asm/tsc.h>

MODULE_LICENSE("Proprietary");
MODULE_DESCRIPTION("XNU x86_64 host loader (APSL-2.0)");

/* ---- tunables ------------------------------------------------------------- */

static char *image = "xnu26.kernel";
module_param(image, charp, 0444);
static char *boot_line = "-v";
module_param(boot_line, charp, 0444);
static int ram_mb = 512;
module_param(ram_mb, int, 0444);
static bool smoke_ramdisk;
module_param(smoke_ramdisk, bool, 0444);
MODULE_PARM_DESC(smoke_ramdisk, "Opt in to the fixed generated read-only smoke ramdisk fixture");
static bool smoke_exec_ramdisk;
module_param(smoke_exec_ramdisk, bool, 0444);
MODULE_PARM_DESC(smoke_exec_ramdisk, "Opt in to the fixed generated read-only MOCKFS executable fixture");
static bool smoke_storage_transport;
module_param(smoke_storage_transport, bool, 0444);
MODULE_PARM_DESC(smoke_storage_transport, "Opt in to the fixed generated read-only nonbootable GPT/ext2 transport fixture");
static bool smoke_fat_diag;
module_param(smoke_fat_diag, bool, 0444);
MODULE_PARM_DESC(smoke_fat_diag, "Opt in to the dedicated read-only nonbootable FAT16 diagnostic fixture");
static bool smoke_macho_diag;
module_param(smoke_macho_diag, bool, 0444);
MODULE_PARM_DESC(smoke_macho_diag, "Opt in to the dedicated read-only Mach-O data diagnostic");
static bool smoke_dt_memory_map;
module_param(smoke_dt_memory_map, bool, 0444);
MODULE_PARM_DESC(smoke_dt_memory_map, "Mach-O data diagnostic only: inert name-only device tree discovery fixture");
static int nr_cpus = 1;
module_param(nr_cpus, int, 0444);
static int allow_unhosted;
module_param(allow_unhosted, int, 0444);
/* Historical offset probes were assembled for an earlier binary. Reject
 * requests for them instead of silently patching a different XNU build. */
static bool conservative_boot = true;
module_param(conservative_boot, bool, 0444);
MODULE_PARM_DESC(conservative_boot, "Require a hosted Mach-O with unmodified executable text (only supported mode)");
static int kprintf_probe;
module_param(kprintf_probe, int, 0444);

#define MAX_XNU_CPUS 16
static struct xnu_world_x86 worlds[MAX_XNU_CPUS];
static struct xnu_region {
	struct fki_region kc;
	struct fki_region ba;
	struct fki_region dt;
	struct fki_region pt;
	struct fki_region xsave;
	struct fki_region linux_xsave;
} mem;

/* One allocation owns all guest RAM. KC/BA/DT/EFI are non-owning views;
 * bridge stacks, XSAVE and initial host-built PTs are separate allocations,
 * never advertised as conventional guest memory. */
static struct fki_region ram_owner;
static struct xnu_ram_layout ram_layout;
static struct fki_region efi_region;

static struct xnu_image_x86 img;
static struct linux64_host_map host_map_store;
static u64_t a_vstart, a_hook, a_slide, a_cpu_entry, a_vint, a_ipi;
static u64_t kc_phys, kc_virt, xnu_slide;
/* XNU-visible address of the module-text upcall gate. */
static u64_t xnu_upcall_va;
/* Read by xnu_world_hook_trampoline_x86() before it leaves XNU's CR3. */
unsigned long xnu_host_cr3_x86;
static char *cmdline_copy;
static int stop_run;
module_param(stop_run, int, 0644);

/* The loader-owned stack allocation is the watchdog's only memory view.
 * Its immutable context and allocation outlive the joined watchdog thread. */
struct xnu_stack_watchdog_ctx {
	const void *host;
	u64_t bytes;
	u64_t top;
};
static volatile int xnu_run_active;

static void logs(const char *s)
{
	fki_log(s, strlen(s));
	fki_debug_log(s, strlen(s));
}

static void debugf(const char *fmt, ...)
{
	char buf[256];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0)
		fki_debug_log(buf, min_t(int, n, sizeof(buf) - 1));
}

/* This is copied into FKI-owned private memory before entering XNU. Never
 * consult the live module's mem/img/host_map_store for verifier bounds: they
 * can share writable pages with the mapped worlds[] array. */
_Static_assert(sizeof(struct xnu_kernel_tables_snapshot) <= PAGE_SIZE,
    "KERNEL_TABLES registration snapshot must fit one page");

static int verify_kernel_tables(const struct xnu_kernel_tables_snapshot *snapshot,
    unsigned long requested_cr3)
{
	uint64_t bad_va = 0, captured_cr3;
	int err;

	/* This loader enters one world (worlds[0]). The assembly captured
	 * its actual guest CR3 before switching to Linux; leave preserves it.
	 * All table pages must be in the reserved, contiguous KC scratch
	 * allocation beyond the copied image, never arbitrary host PAs. */
	captured_cr3 = READ_ONCE(worlds[0].xnu_state.cr3);
	err = xnu_verify_boot_tables(snapshot->kc_va, snapshot->kc_pa,
	    snapshot->kc_size, snapshot->tail_offset, captured_cr3, requested_cr3,
	    &snapshot->expected, &bad_va);
	if (err) {
		pr_err("xnu86: KERNEL_TABLES rejected cr3=0x%lx captured=0x%llx va=0x%llx (%d)\n",
		    requested_cr3, (unsigned long long)captured_cr3,
		    (unsigned long long)bad_va, err);
		return err;
	}
	pr_info("xnu86: KERNEL_TABLES verified live cr3=0x%lx, %u bootstrap mappings (read-only)\n",
	    requested_cr3, snapshot->expected.count);
	return 0;
}

/* All of these fields are read while Linux still owns the world and while the
 * loader allocations are live. FKI copies the snapshot before returning;
 * the temporary is freed before the first foreign instruction executes. */
static int register_kernel_tables_snapshot(const struct xnu_descriptor_layout *desc)
{
	struct xnu_kernel_tables_snapshot *snapshot;
	uint64_t image_size, rng_va, owner_offset;
	int err;

	if (!mem.kc.va || img.vmhigh <= img.vmlow ||
	    img.vmhigh - img.vmlow > mem.kc.size ||
	    !host_map_store.count || host_map_store.count > LINUX64_HOST_MAP_MAX)
		return -EINVAL;
	/* Derive the only host view of the entire carved arena from its genuine
	 * Linux-owned allocation. Never infer a host pointer from a guest PA. */
	if (!ram_owner.va || !ram_owner.handle || ram_layout.pa < ram_owner.pa ||
	    ram_owner.size > (uint64_t)(~(uintptr_t)0) - (uintptr_t)ram_owner.va)
		return -EINVAL;
	owner_offset = ram_layout.pa - ram_owner.pa;
	if (owner_offset > ram_owner.size ||
	    ram_layout.size > ram_owner.size - owner_offset ||
	    mem.kc.pa < ram_layout.pa || mem.kc.size > ram_layout.size ||
	    mem.kc.pa - ram_layout.pa > ram_layout.size - mem.kc.size ||
	    (uintptr_t)mem.kc.va != (uintptr_t)ram_owner.va + owner_offset +
	    (mem.kc.pa - ram_layout.pa))
		return -ERANGE;
	image_size = img.vmhigh - img.vmlow;
	if (image_size > ~(uint64_t)0 - (PAGE_SIZE - 1) ||
	    mem.kc.size < PAGE_SIZE ||
	    ALIGN(image_size, PAGE_SIZE) > mem.kc.size - PAGE_SIZE)
		return -EINVAL;
	snapshot = kzalloc(sizeof(*snapshot), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;
	snapshot->kc_va = mem.kc.va;
	snapshot->arena_va = (const unsigned char *)ram_owner.va + owner_offset;
	snapshot->kc_pa = mem.kc.pa;
	snapshot->kc_size = mem.kc.size;
	snapshot->tail_offset = ALIGN(image_size, PAGE_SIZE);
	snapshot->arena_pa = ram_layout.pa;
	snapshot->arena_size = ram_layout.size;
	snapshot->expected = host_map_store;
	snapshot->desc = *desc;
	snapshot->verify_desc = xnu_desc_verify_guest;
	rng_va = macho_x86_sym(&img, "_linux64_rng_bounce");
	if (rng_va < img.vmlow || !macho_x86_rng_span(&img, rng_va)) {
		pr_err("xnu86: missing exact writable Linux64 reply mailbox\n");
		kfree(snapshot);
		return -ENOEXEC;
	}
	snapshot->rng_offset = rng_va - img.vmlow;
	snapshot->verify_rng = xnu_rng_verify_guest;
	snapshot->smoke_ramdisk = smoke_ramdisk;
	snapshot->smoke_exec_ramdisk = smoke_exec_ramdisk;
	snapshot->smoke_storage_transport = smoke_storage_transport;
	snapshot->smoke_fat_diag = smoke_fat_diag;
	snapshot->smoke_macho_diag = smoke_macho_diag;
	if (((smoke_fat_diag || smoke_macho_diag) && snapshot->desc.smoke_root) ||
	    !xnu_desc_layout_valid(snapshot) || !fki_rng_bounce_layout_valid(snapshot) ||
	    memchr_inv((const char *)mem.kc.va + snapshot->rng_offset, 0,
	    LINUX64_REPLY_PAGE_SIZE)) {
		kfree(snapshot);
		return -EINVAL;
	}
	err = xnu_hook_set_kernel_tables_verify(verify_kernel_tables, snapshot);
	kfree(snapshot);
	return err;
}

/*
 * The watchdog runs on another Linux CPU and can read only the bootstrap
 * vmalloc stack which the loader owns. xnu_rsp is a stale diagnostic snapshot
 * and XNU may have already switched to a private guest-only stack. Never
 * dereference such a guest VA under Linux CR3; inspect foreign state through
 * the isolated emulator's diagnostics instead.
 */
static int xnu_stack_watchdog(void *arg)
{
	const struct xnu_stack_watchdog_ctx *ctx = arg;
	const u64_t stack_base = (u64_t)(uintptr_t)ctx->host;
	static char buf[8192];
	bool skipped = false;
	int seq = 0;

	while (!kthread_should_stop()) {
		if (READ_ONCE(xnu_run_active) && seq < 3) {
			u64_t rsp = READ_ONCE(worlds[0].xnu_rsp);
			struct xnu_stack_watch_window window;
			const u64_t *words;
			int n;
			unsigned int i;

			if (!xnu_stack_watch_range(stack_base, ctx->bytes, rsp,
			    &window)) {
				if (!skipped) {
					snprintf(buf, sizeof(buf),
					    "xnu stack: skipping saved rsp=0x%llx outside aligned loader stack base=0x%llx bytes=0x%llx\n",
					    (unsigned long long)rsp,
					    (unsigned long long)stack_base,
					    (unsigned long long)ctx->bytes);
					logs(buf);
					skipped = true;
				}
				goto wait;
			}

			/* Form the actual read pointer from the owned allocation,
			 * not the untrusted guest RSP, using the checked offset. */
			words = (const u64_t *)((const char *)ctx->host +
			    window.offset);
			n = snprintf(buf, sizeof(buf),
			    "xnu stack #%d top=0x%llx rsp=0x%llx base=0x%llx words=%u:",
			    ++seq, (unsigned long long)ctx->top,
			    (unsigned long long)rsp,
			    (unsigned long long)(stack_base + window.offset),
			    window.words);
			for (i = 0; i < window.words && n < (int)sizeof(buf) - 32; i++) {
				u64_t v = READ_ONCE(words[i]);

				if (v)
					n += snprintf(buf + n, sizeof(buf) - n,
					    " [%u]=%016llx", i,
					    (unsigned long long)v);
			}
			if (n > 0)
				logs(buf);
		}
wait:
		msleep_interruptible(1000);
	}
	return 0;
}

/* ---- initial page tables -------------------------------------------------- */

/*
 * XNU boots at its unslid link addresses (0xffffff8000...). Map the copied
 * kernel image there with 4 KiB pages while keeping a normal identity map of
 * low physical memory for vstart()'s early code. Linux keeps its own CR3; this
 * one is installed only in XNU's world state.
 */
#define XNU_VM_MIN_KERNEL XNU_RAM_KERNEL_VA
#define BOOT_PT_WINDOW XNU_RAM_LIMIT
#define PML4_KERNEL_INDEX 511
#define PML4_DBLMAP_INDEX 493
#define XNU_DBLMAP_SIZE   0xc4000ULL /* __HIB vmsize in this firmware */
#define PT_E_PRESENT      0x001
#define PT_E_WRITABLE     0x002
#define PT_E_LARGE        0x080

/*
 * The world switch and the hook gate execute from module text.  Map the
 * handful of host pages they touch into the XNU page tables at their native
 * Linux virtual addresses: module text/data, the current Linux stack (used
 * until fki_x86_enter() switches stacks) and the XNU stack itself.  The XNU
 * stack is vmalloc-backed so upcalls can also push on it after switching back
 * to Linux's CR3.
 */
#define HOST_PDPT_PAGES 8
#define HOST_PDE_PAGES  8
#define HOST_PTE_PAGES  8

#define PT_PML4       0
#define PT_PDPT_ID    1
#define PT_PDE_ID     2
#define PT_PDPT_K     3
#define PT_PDE_K      4
#define PT_HOST_PDPT  (PT_PDE_K + 1)
#define PT_HOST_PDE   (PT_HOST_PDPT + HOST_PDPT_PAGES)
#define PT_HOST_PTE   (PT_HOST_PDE + HOST_PDE_PAGES)
#define PT_PTE_K      (PT_HOST_PTE + HOST_PTE_PAGES)

struct init_pt {
	u64_t *pml4;
	u64_t *pdpt_id;
	u64_t *pde_id;
	u64_t *pdpt_k;
	u64_t *pde_k;
	u64_t **pte_k;
	unsigned long n_pte_pages;
	u64_t *host_pdpt[HOST_PDPT_PAGES];
	u64_t *host_pde[HOST_PDE_PAGES];
	u64_t *host_pte[HOST_PTE_PAGES];
	unsigned int n_host_pdpt, n_host_pde, n_host_pte;
	/* XNU's ID_MAP_VTOP() assumes the kernel image lives at PA 0x100000,
	 * but it is loaded at kc_pa.  Build a correct double-map subtree and
	 * install it in IdlePML4[493] after doublemap_init() runs. */
	u64_t *dm_pdpt, *dm_pde, *dm_pte;
	u64_t dm_pdpt_pa;
	struct fki_region region;
};

/* Consumed by xnu_world_site1_probe_x86() from module text. */
u64_t xnu_doublemap_pdpt_pa_x86;

static u64_t *pt_page_va(struct init_pt *pt, u64_t pt_pa, unsigned int idx)
{
	return (u64_t *)((char *)pt->region.va + ((u64_t)idx << PAGE_SHIFT));
}

static u64_t pt_page_pa(u64_t pt_pa, unsigned int idx)
{
	return pt_pa + ((u64_t)idx << PAGE_SHIFT);
}

/* Lazily allocate a child table, reusing the one already installed by the
 * kernel-half mapping (PML4[511] -> pdpt_k) when possible. */
static u64_t *pt_child_table(struct init_pt *pt, u64_t pt_pa, u64_t *parent,
    unsigned long index, u64_t **pool, unsigned int *used, unsigned int max,
    unsigned int base_idx)
{
	u64_t entry = parent[index];
	u64_t pa;
	unsigned int n;

	if (!entry) {
		if (*used >= max)
			return NULL;
		n = (*used)++;
		pool[n] = pt_page_va(pt, pt_pa, base_idx + n);
		entry = pt_page_pa(pt_pa, base_idx + n) |
		    PT_E_PRESENT | PT_E_WRITABLE;
		parent[index] = entry;
	}
	pa = entry & PAGE_MASK;
	return (u64_t *)((char *)pt->region.va + (pa - pt_pa));
}

static int record_host_map(u64_t va, u64_t pa)
{
	unsigned int i;

	if (!pa || ((va | pa) & (PAGE_SIZE - 1)))
		return -EINVAL;
	for (i = 0; i < host_map_store.count; i++) {
		if (host_map_store.va[i] == va) {
			host_map_store.pa[i] = pa;
			return 0;
		}
	}
	if (host_map_store.count >= LINUX64_HOST_MAP_MAX)
		return -ENOSPC;
	host_map_store.va[host_map_store.count] = va;
	host_map_store.pa[host_map_store.count] = pa;
	host_map_store.count++;
	return 0;
}

static int map_host_page(struct init_pt *pt, u64_t pt_pa, unsigned long va,
    bool sparse)
{
	struct page *page = NULL;
	u64_t *pdpt, *pde, *pte;
	unsigned long pml4_i, pdpt_i, pde_i, pte_i;
	u64_t pa;
	int err;

	if (is_vmalloc_addr((void *)va) ||
	    (va >= MODULES_VADDR && va < MODULES_END))
		page = vmalloc_to_page((void *)va);
	else if (!sparse && virt_addr_valid((void *)va))
		page = virt_to_page((void *)va);
	if (!page)
		return sparse ? 0 : -ENOENT;
	pa = page_to_phys(page);
	if (!pa)
		return -EINVAL;

	pml4_i = (va >> 39) & 0x1ffUL;
	pdpt_i = (va >> 30) & 0x1ffUL;
	pde_i = (va >> 21) & 0x1ffUL;
	pte_i = (va >> 12) & 0x1ffUL;

	pdpt = pt_child_table(pt, pt_pa, pt->pml4, pml4_i,
	    pt->host_pdpt, &pt->n_host_pdpt, HOST_PDPT_PAGES, PT_HOST_PDPT);
	if (!pdpt)
		return -ENOSPC;
	pde = pt_child_table(pt, pt_pa, pdpt, pdpt_i,
	    pt->host_pde, &pt->n_host_pde, HOST_PDE_PAGES, PT_HOST_PDE);
	if (!pde)
		return -ENOSPC;
	pte = pt_child_table(pt, pt_pa, pde, pde_i,
	    pt->host_pte, &pt->n_host_pte, HOST_PTE_PAGES, PT_HOST_PTE);
	if (!pte)
		return -ENOSPC;
	err = record_host_map(va, pa);
	if (err)
		return err;
	pte[pte_i] = pa | PT_E_PRESENT | PT_E_WRITABLE;
	return 0;
}

static int map_host_range(struct init_pt *pt, u64_t pt_pa,
    unsigned long start, unsigned long end, bool sparse)
{
	unsigned long va;
	int err;

	if (end <= start)
		return -EINVAL;
	for (va = start & PAGE_MASK; va < end; va += PAGE_SIZE) {
		err = map_host_page(pt, pt_pa, va, sparse);
		if (err) {
			pr_err("xnu86: host map failed for VA 0x%lx (%d, %u/%d entries)\n",
			    va, err, host_map_store.count, LINUX64_HOST_MAP_MAX);
			return err;
		}
	}
	return 0;
}

static int map_host_code(struct init_pt *pt, u64_t pt_pa,
    u64_t xnu_stack_va, u64_t stack_size)
{
	unsigned long stack_base = (unsigned long)task_stack_page(current);
	unsigned long xnu = (unsigned long)xnu_world_call_x86;
	unsigned long fki = (unsigned long)fki_x86_enter;
	const struct {
		unsigned long va, size;
	} required[] = {
		{ (unsigned long)worlds, sizeof(worlds) },
		{ (unsigned long)xnu_worlds_x86,
		    sizeof(xnu_worlds_x86[0]) * LINUX64_X86_CPU_SLOTS },
		{ (unsigned long)&fki_x86_phase, sizeof(fki_x86_phase) },
		{ (unsigned long)&fki_x86_phase_arg, sizeof(fki_x86_phase_arg) },
		{ stack_base, THREAD_SIZE },
		{ xnu_stack_va, stack_size },
		{ xnu, 1 },
		{ (unsigned long)xnu_world_upcall_x86, 1 },
		{ (unsigned long)xnu_world_hook_trampoline_x86, 1 },
		{ fki, 1 },
		{ (unsigned long)fki_x86_leave, 1 },
	};
	unsigned int i;
	int err;

	/* The upcall must be able to find its world and park the guest frame
	 * before leaving the guest page tables. The return switches back to
	 * them while still unwinding frames on this task's Linux stack.
	 * Map actual objects/stacks, not arbitrary neighboring vmalloc pages. */
	if (!stack_base || (unsigned long)&stack_base < stack_base ||
	    (unsigned long)&stack_base >= stack_base + THREAD_SIZE)
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(required); i++) {
		err = map_host_range(pt, pt_pa, required[i].va,
		    required[i].va + required[i].size, false);
		if (err)
			return err;
	}
	/* Include code around the transition functions, including FKI's
	 * adjacent load_state_asm (not exported separately). Gaps between
	 * allocated text pages are fine; running out of mappings is not. */
	err = map_host_range(pt, pt_pa, xnu - 4 * PAGE_SIZE,
	    xnu + 4 * PAGE_SIZE, true);
	if (err)
		return err;
	err = map_host_range(pt, pt_pa, fki - 8 * PAGE_SIZE,
	    fki + 8 * PAGE_SIZE, true);
	if (err)
		return err;
	debugf("pt: host sp=0x%lx xnu=0x%lx fki=0x%lx worlds=0x%lx "
	    "cr3var=0x%lx stack=0x%llx pdpt/pde/pte=%u/%u/%u map=%u\n",
	    stack_base, xnu, fki, (unsigned long)worlds,
	    (unsigned long)&xnu_host_cr3_x86,
	    (unsigned long long)xnu_stack_va, pt->n_host_pdpt,
	    pt->n_host_pde, pt->n_host_pte, host_map_store.count);
	return 0;
}

static int build_init_pt(struct init_pt *pt, u64_t kc_pa, u64_t vmlow,
    u64_t vmhigh, u64_t arena_base, u64_t arena_end,
    u64_t xnu_stack_va, u64_t stack_size,
    u64_t *out_phys)
{
	u64_t kc_image_end;
	unsigned long id_n_pde, k_pages, k_first_pt, k_n_pte, dm_base;
	unsigned long pt_size, i, n;
	u64_t pa;
	int err;

	if (arena_base >= arena_end || arena_end > BOOT_PT_WINDOW ||
	    ((arena_base | arena_end) & (XNU_RAM_ALIGN - 1)) ||
	    vmlow < XNU_VM_MIN_KERNEL ||
	    (vmlow & (PAGE_SIZE - 1)) || vmhigh <= vmlow ||
	    vmhigh - XNU_VM_MIN_KERNEL > arena_base ||
	    kc_pa < arena_base || kc_pa >= arena_end)
		return -ERANGE;

	/* Table coverage uses the owned arena's physical endpoint, not its
	 * byte count. The linked image lies below its physical static aliases. */
	k_pages = DIV_ROUND_UP(vmhigh - vmlow, PAGE_SIZE);
	if (k_pages > (arena_end - kc_pa) >> PAGE_SHIFT)
		return -ERANGE;
	kc_image_end = kc_pa + ((u64_t)k_pages << PAGE_SHIFT);
	id_n_pde = arena_end >> 21;
	k_n_pte = id_n_pde;
	/* A PTE index alone wraps every 2 MiB. Include the PDE index. */
	k_first_pt = (vmlow - XNU_VM_MIN_KERNEL) >> PAGE_SHIFT;
	dm_base = PT_PTE_K + k_n_pte;

	memset(pt, 0, sizeof(*pt));
	pt_size = (dm_base + 3) * PAGE_SIZE;
	if (fki_x86_shared_alloc(pt_size, &pt->region))
		return -ENOMEM;
	pt->pte_k = kzalloc(k_n_pte * sizeof(*pt->pte_k), GFP_KERNEL);
	if (!pt->pte_k) {
		fki_x86_shared_free(&pt->region);
		return -ENOMEM;
	}
	pt->n_pte_pages = k_n_pte;

	pa = pt->region.pa;
	pt->pml4 = (u64_t *)pt->region.va;
	pt->pdpt_id = (u64_t *)pt_page_va(pt, pa, PT_PDPT_ID);
	pt->pde_id = (u64_t *)pt_page_va(pt, pa, PT_PDE_ID);
	pt->pdpt_k = (u64_t *)pt_page_va(pt, pa, PT_PDPT_K);
	pt->pde_k = (u64_t *)pt_page_va(pt, pa, PT_PDE_K);
	for (i = 0; i < k_n_pte; i++)
		pt->pte_k[i] =
		    (u64_t *)pt_page_va(pt, pa, PT_PTE_K + i);
	pt->dm_pdpt = (u64_t *)pt_page_va(pt, pa, dm_base);
	pt->dm_pde = (u64_t *)pt_page_va(pt, pa, dm_base + 1);
	pt->dm_pte = (u64_t *)pt_page_va(pt, pa, dm_base + 2);
	pt->dm_pdpt_pa = pt_page_pa(pa, dm_base);

	memset(pt->region.va, 0, pt_size);

	/* Identity map ONLY the aligned, physically owned arena. vstart's
	 * physical boot_args and bounded bump allocations live here. */
	pt->pml4[0] = pt_page_pa(pa, PT_PDPT_ID) | PT_E_PRESENT | PT_E_WRITABLE;
	pt->pdpt_id[0] = pt_page_pa(pa, PT_PDE_ID) | PT_E_PRESENT | PT_E_WRITABLE;
	for (i = arena_base >> 21; i < id_n_pde; i++)
		pt->pde_id[i] = (i << 21) | PT_E_PRESENT | PT_E_WRITABLE | PT_E_LARGE;

	/* XNU kernel half -> copied KC physical pages (4 KiB pages) */
	pt->pml4[PML4_KERNEL_INDEX] =
	    pt_page_pa(pa, PT_PDPT_K) | PT_E_PRESENT | PT_E_WRITABLE;
	pt->pdpt_k[0] = pt_page_pa(pa, PT_PDE_K) | PT_E_PRESENT | PT_E_WRITABLE;
	for (i = 0; i < k_n_pte; i++)
		pt->pde_k[i] =
		    pt_page_pa(pa, PT_PTE_K + i) | PT_E_PRESENT | PT_E_WRITABLE;

	/* ml_static_ptovirt() aliases for owned guest frames only. Do not
	 * map the KC image at both its actual PA's static alias and the
	 * canonical linked VA. Prefix metadata and scratch/free RAM retain
	 * their static aliases until XNU rebuilds the bootstrap mappings. */
	for (i = arena_base >> PAGE_SHIFT; i < (arena_end >> PAGE_SHIFT); i++) {
		unsigned long pd = i >> 9;
		unsigned long pt_i = i & 0x1ffUL;

		if ((i << PAGE_SHIFT) >= kc_pa && (i << PAGE_SHIFT) < kc_image_end)
			continue;
		pt->pte_k[pd][pt_i] =
		    (i << PAGE_SHIFT) | PT_E_PRESENT | PT_E_WRITABLE;
	}

	/* Overlay the kernel image at its unslid link address (vmlow). */
	for (n = 0; n < k_pages; n++) {
		unsigned long idx = k_first_pt + n;
		unsigned long pd = idx >> 9;
		unsigned long pt_i = idx & 0x1ffUL;

		pt->pte_k[pd][pt_i] =
		    (kc_pa + n * PAGE_SIZE) | PT_E_PRESENT | PT_E_WRITABLE;
	}

	/* Correct double-map: XNU's own doublemap_init() derives PTE physical
	 * addresses with ID_MAP_VTOP() = (VA & 0xffffffff), i.e. PA 0x1a6000
	 * for master_gdt, while the image is actually at kc_pa.  Map the same
	 * HIB pages at the dblmap_base VA with the real kc_pa offsets. */
	pt->dm_pdpt[0] = pt_page_pa(pa, dm_base + 1) |
	    PT_E_PRESENT | PT_E_WRITABLE;
	pt->dm_pde[0] = pt_page_pa(pa, dm_base + 2) |
	    PT_E_PRESENT | PT_E_WRITABLE;
	for (n = 0; n < XNU_DBLMAP_SIZE >> PAGE_SHIFT; n++)
		pt->dm_pte[n] = (kc_pa + n * PAGE_SIZE) |
		    PT_E_PRESENT | PT_E_WRITABLE;

	/* Host pages that are live on both sides of the CR3 switch. */
	err = map_host_code(pt, pa, xnu_stack_va, stack_size);
	if (err) {
		kfree(pt->pte_k);
		fki_x86_shared_free(&pt->region);
		return err;
	}

	xnu_doublemap_pdpt_pa_x86 = pt->dm_pdpt_pa;
	*out_phys = pa;
	return 0;
}

static void free_init_pt(struct init_pt *pt)
{
	kfree(pt->pte_k);
	if (pt->region.va)
		fki_x86_shared_free(&pt->region);
}

/* Only create bounded non-owning views according to the validated layout.
 * The alignment slack of ram_owner is not part of the guest arena. */
static void ram_view(struct fki_region *out, u64_t offset, u64_t bytes)
{
	u64_t owner_offset = ram_layout.pa - ram_owner.pa + offset;

	out->va = (char *)ram_owner.va + owner_offset;
	out->pa = ram_layout.pa + offset;
	out->size = bytes;
	out->handle = NULL;
}

static int acquire_guest_ram(u64_t total)
{
	int err = xnu_ram_acquire(total, img.vmhigh - img.vmlow,
	    img.vmlow, img.vmhigh, &ram_owner, &ram_layout);

	if (err)
		return err;
	/* Only the carved aligned arena is guest-visible. Clear it explicitly
	 * before copying the image or constructing boot metadata. */
	memset((char *)ram_owner.va + (ram_layout.pa - ram_owner.pa),
	    0, ram_layout.size);
	ram_view(&mem.ba, XNU_RAM_BA_OFFSET, XNU_RAM_BA_SIZE);
	ram_view(&efi_region, XNU_RAM_EFI_OFFSET, XNU_RAM_PAGE);
	ram_view(&mem.dt, XNU_RAM_DT_OFFSET, XNU_RAM_PAGE);
	ram_view(&mem.kc, ram_layout.kc_offset, ram_layout.kc_size);
	pr_info("xnu86: owned arena pa=0x%llx..0x%llx (%llu MiB), KC=0x%llx, scratch=0x%llx, free tail=%llu MiB\n",
	    (unsigned long long)ram_layout.pa,
	    (unsigned long long)(ram_layout.pa + ram_layout.size),
	    (unsigned long long)(ram_layout.size >> 20),
	    (unsigned long long)mem.kc.pa,
	    (unsigned long long)(ram_layout.pa + ram_layout.scratch_offset),
	    (unsigned long long)((ram_layout.size - ram_layout.free_offset) >> 20));
	return 0;
}

static void release_guest_ram(void)
{
	/* The four views do not own any pages. Clear them before freeing the
	 * original allocation, so neither hook nor teardown can reuse them. */
	mem.kc = (struct fki_region){ 0 };
	mem.ba = (struct fki_region){ 0 };
	mem.dt = (struct fki_region){ 0 };
	efi_region = (struct fki_region){ 0 };
	ram_layout = (struct xnu_ram_layout){ 0 };
	xnu_ram_release(&ram_owner);
}

/* ---- EFI memory map ------------------------------------------------------- */

#define MAX_EFI_RANGES 2
static struct x86_efi_memory_range efi_map[MAX_EFI_RANGES];
static unsigned int efi_count;

static int build_efi_map(void)
{
	int err;

	if (!efi_region.va || efi_region.size < sizeof(efi_map))
		return -EINVAL;
	err = xnu_ram_efi_map(&ram_layout, efi_map, ARRAY_SIZE(efi_map), &efi_count);
	if (err)
		return err;
	memcpy(efi_region.va, efi_map, efi_count * sizeof(efi_map[0]));
	return 0;
}

/*
 * Minimal flattened device tree for XNU's PE_init_platform().
 *
 * PE_init_platform() needs /chosen:random-seed for early_random_init():
 * PE_get_random_seed() panics with "no random seed" if the property is
 * missing. The 64-byte seed matches BOOTLOADER_ENTROPY_REQUEST_SIZE on
 * x86_64. Hosted tsc_init() also consumes Linux's calibrated TSC
 * frequency (Hz) from /efi/platform:Linux64TSCFrequency. The same node
 * declares the actually enterable guest CPU count; Linux owns ACPI.
 *
 * Layout (pexpert/pexpert/device_tree.h):
 *   DeviceTreeNode { nProperties, nChildren }
 *   DeviceTreeNodeProperty { name[32], length, value[ROUND4(length)] }
 */
struct linux64_dt_name_prop {
	char name[32];
	u32_t length;
	unsigned char value[8]; /* "root\0" / "chosen\0", padded to 4 bytes */
};

struct linux64_dt_seed_prop {
	char name[32];
	u32_t length;
	unsigned char value[64];
};

struct linux64_dt_chosen {
	u32_t n_properties;
	u32_t n_children;
	struct linux64_dt_name_prop name;
	struct linux64_dt_seed_prop seed;
};

/* Device-tree property values are rounded to four bytes, not eight.
 * Keep node names their actual padded widths and the frequency value
 * byte-addressable: a uint64_t member could add unwanted padding. */
struct linux64_dt_efi_name_prop {
	char name[32];
	u32_t length;
	unsigned char value[4]; /* "efi\0" */
};

struct linux64_dt_platform_name_prop {
	char name[32];
	u32_t length;
	unsigned char value[12]; /* "platform\0" + padding */
};

struct linux64_dt_frequency_prop {
	char name[32];
	u32_t length;
	unsigned char value[8]; /* little-endian uint64_t Hz */
};

struct linux64_dt_cpu_count_prop {
	char name[32];
	u32_t length;
	unsigned char value[4]; /* little-endian uint32_t */
};

struct linux64_dt_platform {
	u32_t n_properties;
	u32_t n_children;
	struct linux64_dt_platform_name_prop name;
	struct linux64_dt_frequency_prop frequency;
	struct linux64_dt_cpu_count_prop cpu_count;
};

struct linux64_dt_efi {
	u32_t n_properties;
	u32_t n_children;
	struct linux64_dt_efi_name_prop name;
	struct linux64_dt_platform platform;
};

struct linux64_dt_root {
	u32_t n_properties;
	u32_t n_children;
	struct linux64_dt_name_prop name;
	struct linux64_dt_chosen chosen;
	struct linux64_dt_efi efi;
};

/* The SecureDT walker advances by 8-byte node headers and the 36-byte
 * property headers plus their four-byte-rounded value lengths. */
_Static_assert(offsetof(struct linux64_dt_root, chosen) == 52,
    "root/chosen DT layout");
_Static_assert(offsetof(struct linux64_dt_root, efi) == 204,
    "chosen/efi DT layout");
_Static_assert(offsetof(struct linux64_dt_root, efi.platform) == 252,
    "efi/platform DT layout");
_Static_assert(offsetof(struct linux64_dt_root, efi.platform.frequency.value) == 344,
    "TSC frequency DT layout");
_Static_assert(offsetof(struct linux64_dt_root, efi.platform.cpu_count.value) == 388,
    "guest CPU count DT layout");
_Static_assert(sizeof(struct linux64_dt_root) == 392,
    "flattened device tree size");

#define LINUX64_DT_SIZE sizeof(struct linux64_dt_root)

/* A single name-only node, deliberately containing no booter descriptor,
 * address, driver, trust property or storage metadata. */
struct linux64_dt_memory_map_node {
	u32_t n_properties;
	u32_t n_children;
	struct linux64_dt_platform_name_prop name;
};
_Static_assert(sizeof(struct linux64_dt_memory_map_node) == 56,
    "inert memory-map node size");
#define LINUX64_DT_MEMORY_MAP_SIZE (LINUX64_DT_SIZE + sizeof(struct linux64_dt_memory_map_node))
_Static_assert(LINUX64_DT_MEMORY_MAP_SIZE == 448,
    "diagnostic memory-map device tree size");

static int build_device_tree(void)
{
	struct linux64_dt_root *dt;
	struct linux64_dt_chosen *chosen;
	struct linux64_dt_efi *efi;
	struct linux64_dt_platform *platform;
	unsigned int khz = READ_ONCE(tsc_khz);
	u64_t hz = (u64_t)khz * 1000ULL;
	__le64 hz_le = cpu_to_le64(hz);
	/* Only worlds[0] is enterable. Prepared world slots, Linux CPUs,
	 * sockets and CPUID topology do not describe guest CPU availability. */
	__le32 guest_cpu_count_le = cpu_to_le32(1U);

	/* Never estimate the TSC from CPU frequency, a fabricated FSB,
	 * or an arbitrary model's MSRs. The Linux clock calibration is
	 * authoritative in the shared hardware/virtual TSC domain. */
	if (hz < 1000000ULL || hz > 100000000000ULL) {
		pr_err("xnu86: unusable Linux calibrated TSC frequency (%u kHz)\n", khz);
		return -EINVAL;
	}

	if (!mem.dt.va || mem.dt.size < LINUX64_DT_SIZE)
		return -EINVAL;
	dt = mem.dt.va;
	memset(dt, 0, LINUX64_DT_SIZE);

	dt->n_properties = 1;
	dt->n_children = 2;
	memcpy(dt->name.name, "name", sizeof("name"));
	dt->name.length = sizeof("root"); /* includes the NUL */
	memcpy(dt->name.value, "root", sizeof("root"));

	chosen = &dt->chosen;
	chosen->n_properties = 2;
	chosen->n_children = 0;
	memcpy(chosen->name.name, "name", sizeof("name"));
	chosen->name.length = sizeof("chosen");
	memcpy(chosen->name.value, "chosen", sizeof("chosen"));
	memcpy(chosen->seed.name, "random-seed", sizeof("random-seed"));
	chosen->seed.length = sizeof(chosen->seed.value);
	get_random_bytes(chosen->seed.value, chosen->seed.length);

	efi = &dt->efi;
	efi->n_properties = 1;
	efi->n_children = 1;
	memcpy(efi->name.name, "name", sizeof("name"));
	efi->name.length = sizeof("efi");
	memcpy(efi->name.value, "efi", sizeof("efi"));

	platform = &efi->platform;
	platform->n_properties = 3;
	platform->n_children = 0;
	memcpy(platform->name.name, "name", sizeof("name"));
	platform->name.length = sizeof("platform");
	memcpy(platform->name.value, "platform", sizeof("platform"));
	memcpy(platform->frequency.name, "Linux64TSCFrequency",
	    sizeof("Linux64TSCFrequency"));
	platform->frequency.length = sizeof(hz_le);
	memcpy(platform->frequency.value, &hz_le, sizeof(hz_le));
	memcpy(platform->cpu_count.name, "Linux64CPUCount",
	    sizeof("Linux64CPUCount"));
	platform->cpu_count.length = sizeof(guest_cpu_count_le);
	memcpy(platform->cpu_count.value, &guest_cpu_count_le,
	    sizeof(guest_cpu_count_le));
	pr_info("xnu86: hosted TSC frequency %llu Hz (Linux calibrated %u kHz)\n",
	    (unsigned long long)hz, khz);
	pr_info("xnu86: hosted topology 1 enterable CPU (BSP only)\n");

	return 0;
}

/* The caller opts in only with the non-executable Mach-O data diagnostic.
 * Keep the fixed baseline and verified-exec builder unchanged. Use only a
 * zeroed tail within the owned DT allocation and move the existing EFI
 * subtree; all validation precedes the first write. This publishes no
 * driver, address, kext data, attestation or trust metadata. */
static int insert_inert_memory_map(void *buffer, size_t capacity)
{
	struct linux64_dt_root *dt = buffer;
	struct linux64_dt_memory_map_node node = {0};
	const size_t insert = offsetof(struct linux64_dt_root, efi);

	if (!buffer || capacity < LINUX64_DT_MEMORY_MAP_SIZE)
		return -EINVAL;
	if (dt->n_properties != 1 || dt->n_children != 2 ||
	    dt->name.length != sizeof("root") ||
	    dt->chosen.n_properties != 2 || dt->chosen.n_children != 0 ||
	    dt->chosen.name.length != sizeof("chosen") ||
	    dt->chosen.seed.length != sizeof(dt->chosen.seed.value) ||
	    dt->efi.n_properties != 1 || dt->efi.n_children != 1 ||
	    dt->efi.name.length != sizeof("efi") ||
	    dt->efi.platform.n_properties != 3 || dt->efi.platform.n_children != 0 ||
	    dt->efi.platform.name.length != sizeof("platform") ||
	    dt->efi.platform.frequency.length != sizeof(dt->efi.platform.frequency.value) ||
	    dt->efi.platform.cpu_count.length != sizeof(dt->efi.platform.cpu_count.value) ||
	    memchr_inv((char *)dt + LINUX64_DT_SIZE, 0, sizeof(node)))
		return -EINVAL;

	node.n_properties = 1;
	memcpy(node.name.name, "name", sizeof("name"));
	node.name.length = sizeof("memory-map");
	memcpy(node.name.value, "memory-map", sizeof("memory-map"));
	memmove((char *)dt + insert + sizeof(node), (char *)dt + insert,
	    LINUX64_DT_SIZE - insert);
	memcpy((char *)dt + insert, &node, sizeof(node));
	dt->chosen.n_children = 1;
	return 0;
}

/* Only called after FKI successfully verifies and holds the immutable
 * exact executable fixture, before any foreign instruction. The platform
 * node is the last subtree, so append one complete 4-byte value property
 * to its end without changing native/default/patterned DT bytes. */
static int publish_verified_smoke_exec(void)
{
	struct linux64_dt_root *dt;
	struct linux64_dt_cpu_count_prop *prop;
	struct x86_boot_args *ba;
	__le32 one = cpu_to_le32(1U);
	const size_t extended_size = LINUX64_DT_SIZE + sizeof(*prop);
	_Static_assert(LINUX64_DT_SIZE + sizeof(*prop) == 432,
	    "verified executable device tree size");

	if (!mem.dt.va || mem.dt.size < extended_size ||
	    !mem.ba.va || mem.ba.size < sizeof(*ba))
		return -EINVAL;
	dt = mem.dt.va;
	ba = mem.ba.va;
	if (ba->device_tree_p != mem.dt.pa ||
	    ba->device_tree_length != LINUX64_DT_SIZE ||
	    dt->efi.platform.n_properties != 3 || dt->efi.platform.n_children != 0)
		return -EINVAL;
	prop = (void *)((char *)dt + LINUX64_DT_SIZE);
	if (memchr_inv(prop, 0, sizeof(*prop)))
		return -EINVAL;
	memcpy(prop->name, "Linux64SmokeExecRamdisk", sizeof("Linux64SmokeExecRamdisk"));
	prop->length = sizeof(one);
	memcpy(prop->value, &one, sizeof(one));
	dt->efi.platform.n_properties = 4;
	ba->device_tree_length = extended_size;
	return 0;
}

/* ---- XNU globals ---------------------------------------------------------- */

static void *xnu_va_to_host(u64_t va)
{
	if (va < img.vmlow || va >= img.vmhigh)
		return NULL;
	return (void *)((char *)mem.kc.va + (va - img.vmlow));
}

static void *xnu_va_translate(unsigned long va)
{
	return xnu_va_to_host(va);
}

static u64_t x86_read_cr3(void)
{
	u64_t v;

	asm volatile("mov %%cr3, %0" : "=r" (v));
	return v;
}

/*
 * The unmodified, source-built kernel calls its hosted ABI through two
 * writable 64-bit slots. Validate both at load time, then initialize them
 * together before first entry. Never write into a guest instruction section.
 */
static int write_xnu_globals(void)
{
	u64_t *hook = xnu_va_to_host(a_hook);
	u64_t *slide = xnu_va_to_host(a_slide);

	if (!hook || !slide || *hook != 0 || *slide != 0) {
		pr_err("xnu86: hosted ABI requires zero-initialized hook/slide slots\n");
		return -ENOEXEC;
	}
	*hook = xnu_upcall_va;
	*slide = xnu_slide;
	pr_info("xnu86: conservative boot: initialized hosted data; guest instructions unchanged\n");
	return 0;
}

/* ---- world setup ---------------------------------------------------------- */

/* Prepare the exact copied descriptors used by source patch 0026. The
 * original vstart uses the same real boot trap gates, but its first hosted
 * upcall is before vstart_idt_init. Prepare data before any guest executes. */
static int setup_guest_descriptors(struct xnu_world_x86 *w,
    struct xnu_descriptor_layout *d, const struct init_pt *pt)
{
    const struct { const char *name; unsigned int bytes; } symbols[] = {
        { "_master_gdt", XNU_GDT_SIZE },
        { "_master_ktss64", XNU_TSS_SIZE },
        { "_master_boot_idt64", XNU_IDT_SIZE },
        { "_master_idt64", XNU_IDT_SIZE },
        { "_master_ldt", XNU_LDT_SIZE },
    };
    struct fki_x86_state *state = &w->xnu_state;
    unsigned char *kc = mem.kc.va;
    u64_t off[ARRAY_SIZE(symbols)], trap, alt;
    unsigned int i, j;

    memset(d, 0, sizeof(*d));
    d->boot_pt_va = pt->region.va;
    d->boot_pt_pa = pt->region.pa;
    d->boot_pt_size = pt->region.size;
    d->image_base = img.vmlow;
    d->image_size = img.vmhigh - img.vmlow;
    for (i = 0; i < ARRAY_SIZE(symbols); ++i) {
        u64_t va = macho_x86_sym(&img, symbols[i].name);
        if (va < d->image_base || (va & (PAGE_SIZE - 1)) ||
            va - d->image_base >= d->image_size ||
            symbols[i].bytes > d->image_size - (va - d->image_base) ||
            !macho_x86_hib_desc_span(&img, va, symbols[i].bytes))
            return -ENOEXEC;
        off[i] = va - d->image_base;
        for (j = 0; j < i; ++j)
            if (off[j] == off[i])
                return -ENOEXEC;
    }
    d->gdt = off[0]; d->tss = off[1]; d->early_idt = off[2];
    d->idt = off[3]; d->ldt = off[4];
    trap = macho_x86_sym(&img, "_vstart_trap_handler");
    if (!trap || !macho_x86_boot_trap_span(&img, trap))
        return -ENOEXEC;
    alt = macho_x86_sym(&img, "_linux64_smoke_alt_root");
    if (alt) {
        /* Only the explicitly named one-page original synthetic fixture.
         * Its live clone still requires exact PML4 comparison on every entry. */
        if (d->image_size != 0x104000ULL || img.text_vmaddr - d->image_base != 0x100000ULL ||
            alt != img.text_vmaddr - PAGE_SIZE ||
            !macho_x86_hib_altroot_span(&img, alt))
            return -ENOEXEC;
        d->smoke_root = alt - d->image_base;
        for (i = 0; i < ARRAY_SIZE(symbols); ++i)
            if (off[i] == d->smoke_root)
                return -ENOEXEC;
        if (memchr_inv(kc + d->smoke_root, 0, PAGE_SIZE))
            return -ENOEXEC;
    }
    if (!xnu_desc_init_bootstrap(kc + d->gdt, kc + d->tss,
        kc + d->early_idt, d->image_base + d->tss, trap))
        return -ENOEXEC;
    state->gdt_base = d->image_base + d->gdt;
    state->gdt_rw_base = state->gdt_base;
    state->gdt_limit = XNU_GDT_SIZE - 1;
    state->idt_base = d->image_base + d->early_idt;
    state->idt_limit = XNU_IDT_SIZE - 1;
    state->cs = XNU_GUEST_CS;
    state->ss = XNU_GUEST_SS;
    state->tr = XNU_GUEST_TR;
    state->ldtr = 0;
    state->tss_access = 0x89;
    return 0;
}

static int setup_world(struct xnu_world_x86 *w, int cpu, u64_t cr3_phys,
    u64_t stack_top, u64_t xsave_va, u64_t xsave_size,
    u64_t linux_xsave_va, u64_t linux_xsave_size)
{
	struct fki_x86_state *s = &w->xnu_state;
	struct fki_x86_state *ls = &w->linux_state;

	memset(w, 0, sizeof(*w));
	s->cr3 = cr3_phys;
	s->idt_base = 0; /* Filled by setup_guest_descriptors(). */
	s->idt_limit = 0;
	s->gdt_base = 0; /* Filled by setup_guest_descriptors(). */
	s->gdt_limit = 0;
	s->tr = 0;
	s->gs_base = 0;
	s->kernel_gs_base = 0;
	s->star = s->lstar = s->cstar = s->sfmask = 0;
	s->xsave_va = xsave_va;
	s->xsave_size = xsave_size;
	/* Without this, Linux's FPU state is never saved/restored across upcalls. */
	ls->xsave_va = linux_xsave_va;
	ls->xsave_size = linux_xsave_size;
	w->xnu_stack_top = stack_top;
	w->xnu_rsp = stack_top;
	return 0;
}

/* ---- run ------------------------------------------------------------------ */

static int run_xnu(u64_t kc_pa, u64_t vmlow, u64_t vmhigh, u64_t kc_size,
    u64_t ba_phys)
{
	struct init_pt pt;
	struct xnu_descriptor_layout desc;
	u64_t image_size = vmhigh - vmlow;
	const u64_t stack_size = 16 << 10;
	struct xnu_stack_watchdog_ctx stack_watch;
	struct task_struct *stack_thread;
	u64_t stack_va, stack_top, xsave_va, linux_xsave_va, cr3_phys;
	u64_t apic;
	fki_u64 initial_xcr0 = 0;
	unsigned long xsave_bytes = 0;
	void *stack_host;
	void *affinity_cookie = NULL;
	long r;
	int cpu, err;

	/*
	 * The bootstrap stack is vmalloc-backed and mapped in both worlds.
	 * Later XNU stacks may be private to its own page tables.
	 */
	stack_host = vmalloc(stack_size);
	if (!stack_host) {
		pr_err("xnu86: cannot allocate XNU stack\n");
		return -ENOMEM;
	}
	memset(stack_host, 0, stack_size);
	stack_va = (u64_t)(uintptr_t)stack_host;
	stack_top = stack_va + stack_size - 16;

	stack_watch.host = stack_host;
	stack_watch.bytes = stack_size;
	stack_watch.top = stack_top;
	stack_thread = kthread_run(xnu_stack_watchdog, &stack_watch, "xnu-stack");
	if (IS_ERR(stack_thread))
		stack_thread = NULL;

	/* Module text is mapped in both worlds, so it is a safe hook gate. */
	xnu_upcall_va = (u64_t)(uintptr_t)xnu_world_hook_trampoline_x86;
	xnu_host_cr3_x86 = x86_read_cr3();

	memset((char *)mem.kc.va + image_size, 0, kc_size - image_size);

	host_map_store.count = 0;
	/* The guest reconstructs the complete canonical KC and HIB itself.
	 * Only preserve already-correct metadata aliases in the reserved
	 * arena prefix and explicit Linux-owned bridge mappings. */
	err = record_host_map(XNU_VM_MIN_KERNEL | mem.ba.pa, mem.ba.pa);
	if (!err)
		err = record_host_map(XNU_VM_MIN_KERNEL | mem.dt.pa, mem.dt.pa);
	if (!err)
		err = record_host_map(XNU_VM_MIN_KERNEL | efi_region.pa, efi_region.pa);
	if (err)
		goto out_stack_failure;
	debugf("loader: static alias ba=0x%llx dt=0x%llx efi=0x%llx\n",
	    (unsigned long long)(XNU_VM_MIN_KERNEL | mem.ba.pa),
	    (unsigned long long)(XNU_VM_MIN_KERNEL | mem.dt.pa),
	    (unsigned long long)(XNU_VM_MIN_KERNEL | efi_region.pa));
	err = build_init_pt(&pt, kc_pa, vmlow, vmhigh,
	    ram_layout.pa, ram_layout.pa + ram_layout.size,
	    stack_va, stack_size, &cr3_phys);
	if (err)
		goto out_stack_failure;
	/* Idle_PTs_init() rebuilds page tables; hand it the host mappings. */
	((struct x86_boot_args *)mem.ba.va)->host_map = host_map_store;

	/* Fix the execution CPU before asking FKI for its XSAVE geometry. A
	 * migration between CPUID enumeration and entry would invalidate the
	 * host's state layout and the selected guest feature mask. */
	cpu = get_cpu();
	put_cpu();
	err = fki_bind_cpu_saved(cpu, &affinity_cookie);
	if (err) {
		pr_err("xnu86: cannot bind hosted BSP to CPU %d (%d)\n", cpu, err);
		goto out_xsave;
	}

	/* FKI validates standard XSAVE geometry, control state and supported
	 * active features. Allocate its page-rounded maximum, not the current
	 * mask size (guest XCR0 may change during XNU's FPU initialization).
	 * A fresh guest image has architectural initial state, never copied
	 * Linux user registers. The host image is captured only at entry. */
	err = fki_x86_fpstate_size(&xsave_bytes);
	if (err) {
		pr_err("xnu86: unsupported hosted FPU geometry (%d)\n", err);
		goto out_xsave;
	}
	if (xsave_bytes < PAGE_SIZE || xsave_bytes > (64UL << 10) ||
	    (xsave_bytes & (PAGE_SIZE - 1))) {
		err = -EINVAL;
		goto out_xsave;
	}
	err = fki_x86_shared_alloc(xsave_bytes, &mem.xsave);
	if (err)
		goto out_xsave;
	if (!mem.xsave.va || mem.xsave.size != xsave_bytes ||
	    ((unsigned long)mem.xsave.va & 63UL)) {
		err = -EINVAL;
		goto out_xsave;
	}
	xsave_va = (u64_t)mem.xsave.va;
	err = fki_x86_fpstate_init(mem.xsave.va, xsave_bytes, &initial_xcr0);
	if (err)
		goto out_xsave;
	/* XNU uses exactly FP/SSE, AVX, or AVX512 standard masks. */
	if (initial_xcr0 != 0x3ULL && initial_xcr0 != 0x7ULL &&
	    initial_xcr0 != 0xe7ULL) {
		err = -EINVAL;
		goto out_xsave;
	}
	err = fki_x86_shared_alloc(xsave_bytes, &mem.linux_xsave);
	if (err)
		goto out_xsave;
	if (!mem.linux_xsave.va || mem.linux_xsave.size != xsave_bytes ||
	    ((unsigned long)mem.linux_xsave.va & 63UL)) {
		err = -EINVAL;
		goto out_xsave;
	}
	linux_xsave_va = (u64_t)mem.linux_xsave.va;
	memset(mem.linux_xsave.va, 0, xsave_bytes);

	err = setup_world(&worlds[0], 0, cr3_phys, stack_top, xsave_va,
	    mem.xsave.size, linux_xsave_va, mem.linux_xsave.size);
	if (err)
		goto out_xsave;
	worlds[0].xnu_state.xcr0 = initial_xcr0;
	err = setup_guest_descriptors(&worlds[0], &desc, &pt);
	if (err) {
		pr_err("xnu86: hosted bootstrap descriptors invalid (%d)\n", err);
		goto out_xsave;
	}

	/* Upcalls rediscover the world from CPUID, not from "CPU 0". */
	if (fki_x86_cpu_apic_id(cpu, &apic)) {
		pr_err("xnu86: cannot resolve APIC ID for CPU %d\n", cpu);
		err = -EINVAL;
		goto out_xsave;
	}
	xnu_worlds_x86[LINUX64_X86_CPU_SLOT(apic)] = &worlds[0];

	err = write_xnu_globals();
	if (err)
		goto out_xsave;
	err = register_kernel_tables_snapshot(&desc);
	if (err) {
		pr_err("xnu86: cannot register KERNEL_TABLES snapshot (%d)\n", err);
		goto out_xsave;
	}
	if (smoke_exec_ramdisk) {
		err = publish_verified_smoke_exec();
		if (err) {
			xnu_hook_set_kernel_tables_verify(NULL, NULL);
			goto out_xsave;
		}
	}
	debugf("run: globals ok hook=0x%llx xsave=0x%llx/0x%llx\n",
	    (unsigned long long)xnu_upcall_va,
	    (unsigned long long)xsave_va, (unsigned long long)linux_xsave_va);

	pr_info("xnu86: stack=0x%llx trampoline=0x%llx cr3=0x%llx\n",
	    (unsigned long long)stack_top,
	    (unsigned long long)xnu_upcall_va,
	    (unsigned long long)cr3_phys);
	debugf("run: cr3=0x%llx stack=0x%llx tramp=0x%llx ba=0x%llx\n",
	    (unsigned long long)cr3_phys, (unsigned long long)stack_top,
	    (unsigned long long)xnu_upcall_va, (unsigned long long)ba_phys);
	logs("xnu86: entering vstart\n");
	WRITE_ONCE(xnu_run_active, 1);
	r = xnu_world_call_x86(&worlds[0], a_vstart, ba_phys);
	WRITE_ONCE(xnu_run_active, 0);
	xnu_hook_set_kernel_tables_verify(NULL, NULL);
	pr_info("xnu86: vstart returned %ld\n", r);
	debugf("run: vstart returned %ld\n", r);
	/* A hook-requested foreign abort (including panic) is not a
	 * successful module init. Return a Linux errno after teardown;
	 * a genuine normal foreign return remains successful. */
	err = r ? -ECANCELED : 0;

out_xsave:
	/* Join before freeing the stack or returning (stack_watch lives here). */
	if (stack_thread)
		kthread_stop(stack_thread);
	if (affinity_cookie) {
		int restore_err = fki_restore_cpu_binding(affinity_cookie);

		if (restore_err) {
			pr_err("xnu86: cannot restore Linux CPU affinity (%d)\n", restore_err);
			if (!err)
				err = restore_err;
		}
	}
	fki_x86_shared_free(&mem.linux_xsave);
	fki_x86_shared_free(&mem.xsave);
	free_init_pt(&pt);
	vfree(stack_host);
	return err;

out_stack_failure:
	pr_err("xnu86: cannot build initial page tables (%d)\n", err);
	/* Join before freeing the stack or returning (stack_watch lives here). */
	if (stack_thread)
		kthread_stop(stack_thread);
	vfree(stack_host);
	return err;
}

/* ---- init / exit ---------------------------------------------------------- */

static int __init xnu_x86_init(void)
{
	const void *data = NULL;
	unsigned long size = 0;
	void *blob = NULL;
	u64_t total;
	u64_t ba_phys;
	struct x86_boot_args *ba;
	int err;

	if (smoke_dt_memory_map && !smoke_macho_diag) {
		pr_err("xnu86: inert memory map requires the separate Mach-O data diagnostic\n");
		return -EINVAL;
	}
	if ((unsigned int)smoke_ramdisk + (unsigned int)smoke_exec_ramdisk +
	    (unsigned int)smoke_storage_transport + (unsigned int)smoke_fat_diag +
	    (unsigned int)smoke_macho_diag > 1) {
		pr_err("xnu86: select only one synthetic read-only ramdisk fixture\n");
		return -EINVAL;
	}
	/* Storage transport is a prepared, nonbootable diagnostic only. Its
	 * controller must bind the trusted DEVELOPMENT kernel hash. This
	 * fixed firmware name and boot-line check prevent accidental use of the
	 * fixture with a default, alternate-root, or executable smoke run;
	 * neither is an authenticity check. */
	if (smoke_storage_transport) {
		if (!image || strcmp(image, "xnulinux-hosted-real.kernel") ||
		    !boot_line || strcmp(boot_line,
		    "-v mmio_uart=0 rd=md0 linux64-smoke-storage-transport")) {
			pr_err("xnu86: storage transport requires the exact prepared firmware and boot line\n");
			return -EINVAL;
		}
	} else if (boot_line && strstr(boot_line, "linux64-smoke-storage-transport")) {
		pr_err("xnu86: storage transport boot line requires its distinct fixture opt-in\n");
		return -EINVAL;
	}
	/* The FAT diagnostic is a separate source-built DEVELOPMENT artifact
	 * and immutable data-only fixture. Neither the alias nor boot line
	 * authenticates it; the prepared controller pins its reviewed digest. */
	if (smoke_fat_diag) {
		if (!image || strcmp(image, "xnulinux-hosted-fatdiag.kernel") ||
		    !boot_line || strcmp(boot_line,
		    "-v mmio_uart=0 rd=md0 linux64-smoke-fat-diag")) {
			pr_err("xnu86: FAT diagnostic requires the exact prepared firmware and boot line\n");
			return -EINVAL;
		}
	} else if ((image && !strcmp(image, "xnulinux-hosted-fatdiag.kernel")) ||
	    (boot_line && strstr(boot_line, "linux64-smoke-fat-diag"))) {
		pr_err("xnu86: FAT diagnostic requires its distinct fixture opt-in\n");
		return -EINVAL;
	}
	if (smoke_macho_diag) {
		if (!image || strcmp(image, "xnulinux-hosted-machodiag.kernel") ||
		    !boot_line || strcmp(boot_line,
		    "-v mmio_uart=0 rd=md0 linux64-smoke-macho-diag")) {
			pr_err("xnu86: Mach-O data diagnostic requires the exact prepared firmware and boot line\n");
			return -EINVAL;
		}
	} else if ((image && !strcmp(image, "xnulinux-hosted-machodiag.kernel")) ||
	    (boot_line && strstr(boot_line, "linux64-smoke-macho-diag"))) {
		pr_err("xnu86: Mach-O data diagnostic requires its distinct fixture opt-in\n");
		return -EINVAL;
	}
	if (!conservative_boot || kprintf_probe || allow_unhosted) {
		pr_err("xnu86: only conservative hosted boot is supported (conservative_boot=1 kprintf_probe=0 allow_unhosted=0)\n");
		return -EINVAL;
	}
	if (ram_mb < 1 || (ram_mb & 1) || ram_mb > (BOOT_PT_WINDOW >> 20)) {
		pr_err("xnu86: ram_mb must be a positive even MiB count within bootstrap coverage\n");
		return -EINVAL;
	}
	if (nr_cpus != 1) {
		pr_err("xnu86: hosted BSP-only mode requires nr_cpus=1 (requested %d)\n",
		    nr_cpus);
		return -EINVAL;
	}
	err = fki_blob_get(image, &data, &size, &blob);
	if (err) {
		pr_err("xnu86: cannot load %s from firmware (%d)\n", image, err);
		return err;
	}
	err = macho_x86_load(&img, data, size, ~0UL);
	if (err) {
		pr_err("xnu86: Mach-O parse failed (%d)\n", err);
		fki_blob_put(blob);
		return err;
	}
	if (!img.symtab ||
	    (img.filetype != MH_FILESET && img.filetype != MH_EXECUTE)) {
		pr_err("xnu86: not a supported Mach-O kernel (type %u)\n",
		    img.filetype);
		fki_blob_put(blob);
		return -EINVAL;
	}

	a_vstart = macho_x86_sym(&img, "_vstart");
	a_hook = macho_x86_sym(&img, "_linux64_hook");
	a_slide = macho_x86_sym(&img, "_linux64_slide");
	a_cpu_entry = macho_x86_sym(&img, "_linux64_cpu_entry");
	a_vint = macho_x86_sym(&img, "_linux64_vint");
	a_ipi = macho_x86_sym(&img, "_linux64_ipi_pending");
	pr_info("xnu86: _vstart=0x%llx _hook=0x%llx _slide=0x%llx\n",
	    a_vstart, a_hook, a_slide);
	debugf("loader: vstart=0x%llx hook=0x%llx slide=0x%llx\n",
	    (unsigned long long)a_vstart, (unsigned long long)a_hook,
	    (unsigned long long)a_slide);
	if (!macho_x86_hosted_layout(&img, a_vstart, a_hook, a_slide)) {
		pr_err("xnu86: invalid hosted ABI: need executable vstart and two distinct aligned data slots\n");
		fki_blob_put(blob);
		return -ENOEXEC;
	}

	if (smoke_storage_transport) {
		u64_t witness = macho_x86_sym(&img, "_linux64_smoke_storage_verified");
		u64_t complete = macho_x86_sym(&img, "_mdev_storage_probe_complete");

		/* Do not enter an older/alternate diagnostic kernel without the
		 * dedicated DEVELOPMENT stop and witness. The prepared controller
		 * checks their section metadata and artifact hash independently.
		 * These addresses are never used as loader write targets. */
		if (img.filetype != MH_EXECUTE || img.vmhigh <= img.vmlow ||
		    !witness || (witness & 3) || witness < img.vmlow ||
		    witness >= img.vmhigh || img.vmhigh - witness < 4 ||
		    !complete || complete < img.vmlow || complete >= img.vmhigh ||
		    (complete >= witness && complete - witness < 4) ||
		    !macho_x86_boot_trap_span(&img, complete) ||
		    macho_x86_sym(&img, "_linux64_smoke_alt_root")) {
			pr_err("xnu86: storage transport requires its dedicated DEVELOPMENT witness and terminal stop\n");
			fki_blob_put(blob);
			return -ENOEXEC;
		}
	}

	/* Never enter a dedicated diagnostic as an ordinary kernel (even if
	 * renamed). On its own mode, require exact linked RW/RX witnesses and
	 * no alternate root. FKI separately pins the data-only storage and
	 * rejects task/user execution; this check does not grant authorization. */
	if (!macho_x86_fat_diag_layout(&img, smoke_fat_diag) ||
	    !macho_x86_macho_diag_layout(&img, smoke_macho_diag) ||
	    ((smoke_fat_diag || smoke_macho_diag) &&
	    macho_x86_sym(&img, "_linux64_smoke_alt_root"))) {
		pr_err("xnu86: invalid or unselected FAT diagnostic DEVELOPMENT declaration\n");
		fki_blob_put(blob);
		return -ENOEXEC;
	}

	total = (u64_t)ram_mb << 20;
	err = acquire_guest_ram(total);
	if (err) {
		pr_err("xnu86: cannot acquire requested %d MiB owned guest arena (%d)\n",
		    ram_mb, err);
		goto out_blob;
	}
	/* The initial page tables map the kernel at its unslid link addresses. */
	img.slide = 0;
	err = macho_x86_copy(&img, mem.kc.va);
	if (err) {
		pr_err("xnu86: image copy failed (%d)\n", err);
		goto out_arena;
	}
	kc_phys = mem.kc.pa;
	kc_virt = (u64_t)mem.kc.va;
	xnu_slide = 0;
	debugf("loader: kc pa=0x%llx va=%p size=0x%llx\n",
	    (unsigned long long)kc_phys, mem.kc.va,
	    (unsigned long long)(img.vmhigh - img.vmlow));

	ba = kzalloc(sizeof(*ba), GFP_KERNEL);
	if (!ba) {
		err = -ENOMEM;
		goto out_arena;
	}
	cmdline_copy = kstrdup(boot_line, GFP_KERNEL);
	if (!cmdline_copy) {
		err = -ENOMEM;
		goto out_ba;
	}
	err = build_efi_map();
	if (err) {
		pr_err("xnu86: cannot build EFI map (%d)\n", err);
		goto out_cmdline;
	}
	err = build_device_tree();
	if (err) {
		pr_err("xnu86: cannot build device tree (%d)\n", err);
		goto out_cmdline;
	}

	if (smoke_dt_memory_map) {
		err = insert_inert_memory_map(mem.dt.va, mem.dt.size);
		if (err) {
			pr_err("xnu86: cannot publish inert diagnostic memory-map (%d)\n", err);
			goto out_cmdline;
		}
	}

	/* Report kaddr/ksize relative to __TEXT. HIB starts lower in the
	 * canonical image at the congruently aligned physical KC base. The
	 * hosted guest derives its exact aligned arena from BootMemStart,
	 * BootMemSize and PhysicalMemorySize, not an imaginary zero-based
	 * host physical address range. */
	{
		u64_t text_delta = img.text_vmaddr - img.vmlow;

		if (!text_delta || (text_delta & (PAGE_SIZE - 1)) ||
		    text_delta >= img.vmhigh - img.vmlow) {
			pr_err("xnu86: bad __TEXT offset 0x%llx\n",
			    (unsigned long long)text_delta);
			err = -EINVAL;
		} else {
			err = linux64_boot_args_init(ba, kc_phys + text_delta,
			    (u32_t)(img.vmhigh - img.text_vmaddr),
			    img.text_vmaddr - XNU_VM_MIN_KERNEL, cmdline_copy,
			    (u32_t)efi_region.pa, efi_map, efi_count,
			    sizeof(efi_map[0]), ram_layout.size, 0, 0);
			debugf("loader: kaddr=0x%llx ksize=0x%llx (delta=0x%llx)\n",
			    (unsigned long long)(kc_phys + text_delta),
			    (unsigned long long)(img.vmhigh - img.text_vmaddr),
			    (unsigned long long)text_delta);
		}
	}
	if (err) {
		pr_err("xnu86: boot_args init failed (%d)\n", err);
		goto out_cmdline;
	}
	ba->boot_mem_start = ram_layout.pa + ram_layout.scratch_offset;
	ba->boot_mem_size = ram_layout.size - ram_layout.scratch_offset;
	ba->device_tree_p = (u32_t)mem.dt.pa;
	ba->device_tree_length = smoke_dt_memory_map ?
	    LINUX64_DT_MEMORY_MAP_SIZE : LINUX64_DT_SIZE;
	memcpy(mem.ba.va, ba, sizeof(*ba));
	ba_phys = mem.ba.pa;
	debugf("loader: boot_args pa=0x%llx efi pa=0x%llx dt=0x%llx boot mem=0x%llx+0x%llx\n",
	    (unsigned long long)ba_phys, (unsigned long long)efi_region.pa,
	    (unsigned long long)mem.dt.pa,
	    (unsigned long long)ba->boot_mem_start,
	    (unsigned long long)ba->boot_mem_size);

	/* FKI must never retain a callback into an unloaded module, or a
	 * translator for KC pages after the run has released them. */
	err = xnu_hook_set_translate(xnu_va_translate);
	if (err)
		goto out_cmdline;
	err = run_xnu(kc_phys, img.vmlow, img.vmhigh, mem.kc.size, ba_phys);
	xnu_hook_set_translate(NULL);

out_cmdline:
	kfree(cmdline_copy);
	cmdline_copy = NULL;
out_ba:
	kfree(ba);
out_arena:
	release_guest_ram();
out_blob:
	fki_blob_put(blob);
	return err;
}

static void __exit xnu_x86_exit(void)
{
	stop_run = 1;
	xnu_hook_set_kernel_tables_verify(NULL, NULL);
	xnu_hook_set_translate(NULL);
}

module_init(xnu_x86_init);
module_exit(xnu_x86_exit);
