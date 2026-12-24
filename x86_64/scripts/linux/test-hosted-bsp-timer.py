#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise 0022's actual BSP/timer branches as a native C fixture.

Mock hardware operations and XNU software subsystem callback boundaries; no
APIC access, privileged instructions, VM, kernel build, or claim of real IRQs.
The IPI polling/virtual interrupt protocol is covered separately.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

patch = (Path(__file__).resolve().parents[2] /
         "patches/0022-linux64-x86-bsp-software-smp-timer.patch")
patch_text = patch.read_text()
parts = {}
for section in patch_text.split("diff --git ")[1:]:
    name = section.splitlines()[0].split()[0].removeprefix("a/")
    parts[name.rsplit("/", 1)[-1]] = "\n".join(
        line[1:] for line in section.splitlines()
        if line.startswith(" ") or (line.startswith("+") and not line.startswith("+++")))


def grab(source, pat):
    match = re.search(pat, parts[source], re.M | re.S)
    if match is None:
        raise SystemExit("Missing 0022 source: " + source + ": " + pat)
    return match.group()


def guard(source, marker):
    # Top-level C guard; nested braces remain indented two tabs or more.
    candidates = re.findall(r"^\tif \(linux64_hook[^\n]*\) \{\n.*?^\t\}",
                            parts[source], re.M | re.S)
    matches = [part for part in candidates if marker in part]
    if len(matches) != 1:
        raise SystemExit("Missing/ambiguous 0022 guard: " + source + ": " + marker)
    return matches[0]


smp_low = guard("mp_native.c", "Invalid Linux64 hosted BSP topology")
ap_start = guard("mp_native.c", "Linux64 hosted AP startup")
nmi_enable = guard("mp_native.c", "linux64_hook && enable")
nmi_send = next(g for g in re.findall(r"^\tif \(linux64_hook\) \{\n.*?^\t\}", parts["mp_native.c"], re.M | re.S)
                if 'panic("Linux64 hosted hardware NMI delivery' in g)
fast_ap = guard("mp.c", "No hosted AP world")
slow_ap = grab("mp.c", r"^intel_startCPU\(\n\tint     slot_num\)\n\{\n\tif \(linux64_hook\) \{\n.*?^\t\}").split("{\n", 1)[1]
kick = guard("mp.c", "Linux64 hosted remote CPU kick")
smp_start = grab("mp.c", r"^\tconsole_init\(\);.*?^\tcpu_thread_init\(\);$")
soft_timer = grab("rtclock_native.c", r"^static void\nrtc_hosted_config_timer\(void\).*?^\};")
select_timer = guard("rtclock_native.c", "rtc_timer_hosted")

prologue = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <setjmp.h>
#include <limits.h>

#define TRUE true
#define FALSE false
#define __unused __attribute__((unused))
#define MAX_LAPICIDS 256U
#define MAX_CPUS 64U
#define LAPIC_NMI_INTERRUPT 2
#define LAPIC_VECTOR(v) (0xf0+v)
#define INTERPROCESSOR 4
#define KICK 5
#define LAPIC_ICR_DM_INIT 0x500
#define LAPIC_ICR_DM_STARTUP 0x600
#define REAL_MODE_BOOTSTRAP_OFFSET 0x2000
#define KERN_SUCCESS 0
#define KERN_NOT_SUPPORTED 0x2e
#define EndOfAllTime UINT64_MAX
#define CPUID_FEATURE_TSCTMR (1ULL<<24)
#define NSEC_PER_USEC 1000ULL
#define MAX(a,b) ((a)>(b)?(a):(b))
#define DBGLOG_CPU_INIT(cpu) (void)(cpu)

typedef bool boolean_t;
typedef int kern_return_t;
typedef int cpu_t;
typedef uint64_t cpumask_t;
typedef void *x86_saved_state_t;
typedef int (*i386_intr_func_t)(x86_saved_state_t *);
typedef struct { void (*rtc_config)(void); uint64_t (*rtc_set)(uint64_t,uint64_t); } rtc_timer_t;
static unsigned long linux64_hook;
static unsigned int apic_id, real_ncpus, max_ncpus;
static int boot_cpu_id;
static int this_cpu;
static struct cpu_data { unsigned int cpu_phys_number; struct { uint64_t rtcDeadline,rtcPop; } lcpu; } cpud;
static int cpu_to_lapic[MAX_CPUS], lapic_to_cpu[MAX_LAPICIDS];
static bool hw_present, intr_enabled, tsc_deadline_supported, boot_arg_present;
static int boot_arg_timer;
static uint64_t rtc_decrementer_max, rtc_decrementer_min, now_ns;
static const uint64_t busFCvtt2n=2;
static boolean_t smp_initialized;
static uint32_t TSC_sync_margin=0xfff;
#if DEBUG || DEVELOPMENT
static bool mp_interrupt_watchdog_enabled=true;
#endif
static const char *expected_panic;
static jmp_buf panic_env;
static struct counters {
    unsigned int probe,init,configure,register_intr,install_bootstrap,
        map_init,map,icr,delay,nmi,ipi,kick,irq_flag,ap_fast,ap_slow,
        timer_cpuid,timer_boot_arg,timer_register,timer_config,timer_set,
        console,thread,call_init,call_cpu_init,prewarm;
    unsigned int last_vector,last_apic,last_cpu,last_icr;
} seen;

static _Noreturn void panic(const char *msg) {
    if(expected_panic && !strcmp(msg,expected_panic)) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",msg); abort();
}
#define EXPECT_PANIC(expr,msg) do { expected_panic=(msg); if(setjmp(panic_env)==0) { expr; abort(); } expected_panic=NULL; } while(0)
static unsigned int linux64_x86_apic_id(void) { return apic_id; }
static int cpu_number(void) { return this_cpu; }
static struct cpu_data *current_cpu_datap(void) { return &cpud; }
#define x86_lcpu() (&cpud.lcpu)
static uint64_t rtc_nanotime_read(void) { return now_ns; }
static cpumask_t cpu_to_cpumask(unsigned int cpu) { assert(cpu<64); return 1ULL<<cpu; }
static void lapic_cpu_map_init(void) {
    seen.map_init++;
    for(unsigned int i=0;i<MAX_CPUS;i++) cpu_to_lapic[i]=-1;
    for(unsigned int i=0;i<MAX_LAPICIDS;i++) lapic_to_cpu[i]=-1;
}
static void lapic_cpu_map(unsigned int apic,unsigned int cpu) {
    assert(apic<MAX_LAPICIDS && cpu<MAX_CPUS); seen.map++;
    cpu_to_lapic[cpu]=(int)apic; lapic_to_cpu[apic]=(int)cpu;
}
static bool lapic_probe(void) { assert(!linux64_hook); seen.probe++; return hw_present; }
static void lapic_init(void) { assert(!linux64_hook); seen.init++; lapic_cpu_map_init(); lapic_cpu_map(apic_id,boot_cpu_id); cpud.cpu_phys_number=apic_id; }
static void lapic_configure(bool x) { assert(!linux64_hook && !x); seen.configure++; }
static int NMIInterruptHandler(x86_saved_state_t *regs) { (void)regs; return 0; }
static int cpu_signal_handler(x86_saved_state_t *regs) { (void)regs; return 0; }
static int rtclock_intr(x86_saved_state_t *regs) { (void)regs; return 0; }
static void lapic_set_intr_func(int vector,i386_intr_func_t handler) {
    assert(!linux64_hook);
    assert((vector==LAPIC_NMI_INTERRUPT && handler==NMIInterruptHandler) || (vector==LAPIC_VECTOR(INTERPROCESSOR) && handler==cpu_signal_handler));
    seen.register_intr++;
}
static void slave_pstart(void) {}
static void install_real_mode_bootstrap(void (*entry)(void)) { assert(!linux64_hook && entry==slave_pstart); seen.install_bootstrap++; }
static void LAPIC_WRITE_ICR(unsigned int apic,unsigned int value) { assert(!linux64_hook); seen.icr++; seen.last_apic=apic; seen.last_icr=value; }
static void delay(unsigned int us) { assert(!linux64_hook && us==100); seen.delay++; }
static bool ml_set_interrupts_enabled(bool state) { bool old=intr_enabled; intr_enabled=state; seen.irq_flag++; return old; }
static void lapic_send_nmi(int cpu) { assert(!linux64_hook); seen.nmi++; seen.last_cpu=cpu; }
static void i386_cpu_IPI(int cpu) { assert(!linux64_hook); seen.ipi++; seen.last_cpu=cpu; }
static void lapic_send_ipi(int cpu,int vector){ assert(!linux64_hook && vector==LAPIC_VECTOR(KICK)); seen.kick++; seen.last_cpu=cpu; }
static bool cpu_is_running(int cpu) { assert(cpu>=0 && cpu<(int)real_ncpus); return true; }
static int x86_topo_lock;
static void mp_safe_spin_lock(void *p) { assert(p==&x86_topo_lock); }
static void simple_unlock(void *p) { assert(p==&x86_topo_lock); }
static uint64_t cpuid_features(void) { assert(!linux64_hook); seen.timer_cpuid++; return tsc_deadline_supported?CPUID_FEATURE_TSCTMR:0; }
static uint64_t tmrCvt(uint64_t a,uint64_t b) { return a*b; }
static bool PE_parse_boot_argn(const char *name,void *value,size_t bytes) {
    if(!strcmp(name,"TSC_deadline_timer")) { assert(!linux64_hook && bytes==sizeof(int)); seen.timer_boot_arg++; if(boot_arg_present) *(int *)value=boot_arg_timer; return boot_arg_present; }
    assert(!strcmp(name,"TSC_sync_margin") || !strcmp(name,"interrupt_watchdog")); return false;
}
static bool cpuid_vmm_present(void) { return true; }
#define kprintf(...) ((void)0)
static void lapic_set_timer_func(i386_intr_func_t f) { assert(!linux64_hook && f==rtclock_intr); seen.timer_register++; }
static void native_timer_config(void) { assert(!linux64_hook); seen.timer_config++; }
static uint64_t native_timer_set(uint64_t deadline,uint64_t now) { assert(!linux64_hook); seen.timer_set++; return deadline ? MAX(deadline,now+1) : 0; }
static rtc_timer_t rtc_timer_lapic={native_timer_config,native_timer_set};
static rtc_timer_t rtc_timer_tsc_deadline={native_timer_config,native_timer_set};
static rtc_timer_t *rtc_timer=&rtc_timer_lapic;
"""
# Exact new hosted branches and software timer table; preserve original native
# call sequence. Large unrelated native AP starts are represented by a marker
# after their guard, not by executing machine descriptor changes.
source = prologue + "\n" + soft_timer + r"""
static void rtc_timer_init(void) {
    int TSC_deadline_timer = 0;
""" + select_timer + r"""
    if ((cpuid_features() & CPUID_FEATURE_TSCTMR)) {
        TSC_deadline_timer = 1;
        PE_parse_boot_argn("TSC_deadline_timer", &TSC_deadline_timer, sizeof(TSC_deadline_timer));
    }
    if (TSC_deadline_timer) {
        rtc_timer = &rtc_timer_tsc_deadline;
        rtc_decrementer_max = UINT64_MAX;
        rtc_decrementer_min = 1 * NSEC_PER_USEC;
    } else {
        rtc_decrementer_max = tmrCvt(0x7fffffffULL, busFCvtt2n);
        rtc_decrementer_min = 1 * NSEC_PER_USEC;
    }
    lapic_set_timer_func((i386_intr_func_t)rtclock_intr);
}
/* Unchanged osfmk/i386/rtclock.c::setPop. */
static uint64_t setPop(uint64_t time) {
    uint64_t now;
    uint64_t pop;
    if (time == 0 || time == EndOfAllTime) {
        time = EndOfAllTime;
        now = 0;
        pop = rtc_timer->rtc_set(0,0);
    } else {
        now = rtc_nanotime_read();
        pop = rtc_timer->rtc_set(time,now);
    }
    x86_lcpu()->rtcDeadline = time;
    x86_lcpu()->rtcPop = pop;
    return pop-now;
}
static boolean_t i386_smp_init(int nmi_vector,i386_intr_func_t nmi_handler,int ipi_vector,i386_intr_func_t ipi_handler) {
""" + smp_low + r"""
    if (!lapic_probe()) return FALSE;
    lapic_init();
    lapic_configure(false);
    lapic_set_intr_func(nmi_vector,nmi_handler);
    lapic_set_intr_func(ipi_vector,ipi_handler);
    install_real_mode_bootstrap(slave_pstart);
    return TRUE;
}
static void i386_start_cpu(int lapic_id,__unused int cpu_num) {
""" + ap_start + r"""
    LAPIC_WRITE_ICR(lapic_id,LAPIC_ICR_DM_INIT);
    delay(100);
    LAPIC_WRITE_ICR(lapic_id,LAPIC_ICR_DM_STARTUP | (REAL_MODE_BOOTSTRAP_OFFSET>>12));
}
static boolean_t NMIPIs_enabled=FALSE;
static void NMIPI_enable(boolean_t enable) {
""" + nmi_enable + r"""
    NMIPIs_enabled=enable;
}
static void i386_send_NMI(int cpu) {
""" + nmi_send + r"""
    boolean_t state=ml_set_interrupts_enabled(FALSE);
    if (NMIPIs_enabled == FALSE) i386_cpu_IPI(cpu);
    else lapic_send_nmi(cpu);
    (void)ml_set_interrupts_enabled(state);
}
static kern_return_t intel_startCPU_fast(int slot_num) {
    kern_return_t rc;
""" + fast_ap + r"""
    assert(!linux64_hook && slot_num==1); seen.ap_fast++; rc=KERN_SUCCESS; return rc;
}
static kern_return_t intel_startCPU(int slot_num) {
""" + slow_ap + r"""
    assert(!linux64_hook && slot_num==1); seen.ap_slow++; return KERN_SUCCESS;
}
static void mp_cpus_kick(cpumask_t cpus) {
    cpu_t cpu;
    boolean_t intrs_enabled=FALSE;
""" + kick + r"""
    intrs_enabled=ml_set_interrupts_enabled(FALSE);
    mp_safe_spin_lock(&x86_topo_lock);
    for(cpu=0;cpu<(cpu_t)real_ncpus;cpu++) {
        if(((cpu_to_cpumask(cpu)&cpus)==0)||!cpu_is_running(cpu)) continue;
        lapic_send_ipi(cpu,LAPIC_VECTOR(KICK));
    }
    simple_unlock(&x86_topo_lock);
    ml_set_interrupts_enabled(intrs_enabled);
}
static void console_init(void) { seen.console++; }
static void cpu_thread_init(void) {
    seen.thread++;
    assert(seen.map_init==1 && seen.map==1);
    /* cpu_thread_init -> timer_resync_deadlines -> setPop. The hardware
     * stub asserts if this call happens before hosted timer selection. */
    assert(setPop(EndOfAllTime)==0);
    assert(cpud.lcpu.rtcPop==0 && cpud.lcpu.rtcDeadline==EndOfAllTime);
    if(linux64_hook) assert(rtc_timer==&rtc_timer_hosted);
}
static void mp_cpus_call_init(void) { assert(seen.thread==1); seen.call_init++; }
static void mp_cpus_call_cpu_init(int cpu) { assert(cpu==boot_cpu_id && seen.call_init==1); seen.call_cpu_init++; }
static void cpu_prewarm_init(void) { assert(smp_initialized && seen.call_cpu_init==1); seen.prewarm++; }
static void smp_init(void) {
""" + smp_start + r"""
    DBGLOG_CPU_INIT(boot_cpu_id);
    mp_cpus_call_init();
    mp_cpus_call_cpu_init(boot_cpu_id);
#if DEBUG || DEVELOPMENT
    if(PE_parse_boot_argn("interrupt_watchdog", &mp_interrupt_watchdog_enabled, sizeof(mp_interrupt_watchdog_enabled))) { }
#endif
    if(PE_parse_boot_argn("TSC_sync_margin", &TSC_sync_margin,sizeof(TSC_sync_margin))) {}
    else if(cpuid_vmm_present()) TSC_sync_margin=0;
    smp_initialized=TRUE;
    cpu_prewarm_init();
}

static void reset(bool hosted) {
    memset(&seen,0,sizeof(seen)); memset(&cpud,0,sizeof(cpud));
    memset(cpu_to_lapic,0x55,sizeof(cpu_to_lapic)); memset(lapic_to_cpu,0x55,sizeof(lapic_to_cpu));
    linux64_hook=hosted; boot_cpu_id=0; this_cpu=0; real_ncpus=max_ncpus=1; apic_id=19;
    smp_initialized=false; hw_present=true; intr_enabled=true; NMIPIs_enabled=false;
    rtc_timer=&rtc_timer_lapic; rtc_decrementer_min=rtc_decrementer_max=0;
    tsc_deadline_supported=false; boot_arg_present=false; boot_arg_timer=0; now_ns=250;
    TSC_sync_margin=0xfff;
}
static bool init_low(void) { return i386_smp_init(LAPIC_NMI_INTERRUPT,NMIInterruptHandler,LAPIC_VECTOR(INTERPROCESSOR),cpu_signal_handler); }
static void assert_no_hw(void) {
    assert(!seen.probe && !seen.init && !seen.configure && !seen.register_intr && !seen.install_bootstrap);
    assert(!seen.icr && !seen.delay && !seen.nmi && !seen.ipi && !seen.kick && !seen.irq_flag && !seen.ap_fast && !seen.ap_slow);
    assert(!seen.timer_cpuid && !seen.timer_boot_arg && !seen.timer_register && !seen.timer_config && !seen.timer_set);
}
static void assert_map(void) {
    assert(seen.map_init==1 && seen.map==1 && cpud.cpu_phys_number==apic_id);
    for(unsigned int cpu=0;cpu<MAX_CPUS;cpu++) assert(cpu_to_lapic[cpu]==(cpu==0?(int)apic_id:-1));
    for(unsigned int id=0;id<MAX_LAPICIDS;id++) assert(lapic_to_cpu[id]==(id==apic_id?0:-1));
}
static void assert_sw(void) { assert(seen.console==1 && seen.thread==1 && seen.call_init==1 && seen.call_cpu_init==1 && seen.prewarm==1 && smp_initialized && TSC_sync_margin==0); }
static void bad_topology(void) {
    EXPECT_PANIC(init_low(),"Invalid Linux64 hosted BSP topology");
    assert_no_hw(); assert(!seen.map_init && !seen.map && !seen.thread);
}
int main(void) {
    /* Explicitly no physical LAPIC even when available on host. */
    for(unsigned int id=0;id<MAX_LAPICIDS;id++) { reset(true); apic_id=id; assert(!init_low()); assert_map(); assert_no_hw(); }
    reset(true); boot_cpu_id=1; bad_topology();
    reset(true); this_cpu=1; bad_topology();
    reset(true); real_ncpus=0; bad_topology();
    reset(true); real_ncpus=2; bad_topology();
    reset(true); max_ncpus=0; bad_topology();
    reset(true); max_ncpus=2; bad_topology();
    reset(true); apic_id=MAX_LAPICIDS; bad_topology();
    reset(true); apic_id=UINT_MAX; bad_topology();
    reset(true); hw_present=false; tsc_deadline_supported=true; smp_init(); assert_map(); assert_sw(); assert_no_hw();
    assert(rtc_decrementer_min==1 && rtc_decrementer_max==UINT64_MAX);
    /* Future, equal, overdue and canceled deadlines in software only. */
    rtc_timer->rtc_config();
    assert(setPop(460)==210 && cpud.lcpu.rtcDeadline==460 && cpud.lcpu.rtcPop==460);
    rtc_timer_init(); assert(cpud.lcpu.rtcDeadline==460 && cpud.lcpu.rtcPop==460);
    assert(setPop(250)==0 && cpud.lcpu.rtcPop==250 && cpud.lcpu.rtcDeadline==250);
    assert(setPop(1)==0 && cpud.lcpu.rtcPop==250 && cpud.lcpu.rtcDeadline==1);
    assert(setPop(0)==0 && cpud.lcpu.rtcPop==0 && cpud.lcpu.rtcDeadline==EndOfAllTime);
    now_ns=UINT64_MAX-2; assert(setPop(UINT64_MAX-1)==1 && cpud.lcpu.rtcPop==UINT64_MAX-1);
    assert(setPop(2)==0 && cpud.lcpu.rtcPop==now_ns);
    assert(setPop(EndOfAllTime)==0 && cpud.lcpu.rtcPop==0);
    EXPECT_PANIC(i386_start_cpu(19,1),"Linux64 hosted AP startup is not implemented");
    assert(intel_startCPU_fast(-1)==KERN_NOT_SUPPORTED && intel_startCPU(INT_MAX)==KERN_NOT_SUPPORTED);
    NMIPI_enable(false); assert(!NMIPIs_enabled);
    EXPECT_PANIC(NMIPI_enable(true),"Linux64 hosted hardware NMI delivery is not implemented"); assert(!NMIPIs_enabled);
    EXPECT_PANIC(i386_send_NMI(0),"Linux64 hosted hardware NMI delivery is not implemented");
    EXPECT_PANIC(i386_send_NMI(-1),"Linux64 hosted hardware NMI delivery is not implemented");
    mp_cpus_kick(0); mp_cpus_kick(1); EXPECT_PANIC(mp_cpus_kick(2),"Linux64 hosted remote CPU kick is not implemented");
    assert_no_hw();
    /* Native no-APIC early return and original native hardware sequence. */
    reset(false); hw_present=false; smp_init(); assert(seen.probe==1 && seen.console==1 && !seen.thread && !seen.init && !seen.install_bootstrap && !smp_initialized);
    reset(false); smp_init(); assert_sw(); assert_map();
    assert(seen.probe==1 && seen.init==1 && seen.configure==1 && seen.register_intr==2 && seen.install_bootstrap==1);
    assert(!seen.timer_cpuid && !seen.timer_register && seen.timer_set==1 && rtc_timer==&rtc_timer_lapic);
    i386_start_cpu(42,1); assert(seen.icr==2 && seen.delay==1 && seen.last_apic==42 && seen.last_icr==(LAPIC_ICR_DM_STARTUP|(REAL_MODE_BOOTSTRAP_OFFSET>>12)));
    assert(intel_startCPU_fast(1)==KERN_SUCCESS && intel_startCPU(1)==KERN_SUCCESS && seen.ap_fast==1 && seen.ap_slow==1);
    NMIPI_enable(false); i386_send_NMI(1); assert(seen.ipi==1 && !seen.nmi && intr_enabled);
    NMIPI_enable(true); i386_send_NMI(1); assert(seen.ipi==1 && seen.nmi==1 && intr_enabled && seen.irq_flag==4);
    real_ncpus=2; mp_cpus_kick(3); assert(seen.kick==2 && seen.last_cpu==1 && intr_enabled);
    reset(false); rtc_timer_init(); assert(rtc_timer==&rtc_timer_lapic && seen.timer_cpuid==1 && seen.timer_register==1 && rtc_decrementer_min==1000 && rtc_decrementer_max==0x7fffffffULL*2);
    reset(false); tsc_deadline_supported=true; rtc_timer_init(); assert(rtc_timer==&rtc_timer_tsc_deadline && seen.timer_cpuid==1 && seen.timer_boot_arg==1 && seen.timer_register==1 && rtc_decrementer_max==UINT64_MAX);
    reset(false); tsc_deadline_supported=true; boot_arg_present=true; boot_arg_timer=0; rtc_timer_init(); assert(rtc_timer==&rtc_timer_lapic && seen.timer_cpuid==1 && seen.timer_boot_arg==1 && seen.timer_register==1 && rtc_decrementer_max==0x7fffffffULL*2);
    puts("PASS: hosted BSP software topology + timers; no APIC/SIPI/NMI/trampoline; native paths unchanged");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="xnulinux-bsp-timer-") as temp_dir:
    cfile = Path(temp_dir) / "test.c"
    executable = Path(temp_dir) / "test"
    cfile.write_text(source)
    for flavor in ("DEBUG", "DEVELOPMENT", "RELEASE"):
        subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", f"-D{flavor}=1", str(cfile), "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True)
