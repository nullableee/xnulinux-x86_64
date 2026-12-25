#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the pinned x86 XNU copyio's *early* control-flow rejection paths.

Compile the unmodified stock copyio(), access helpers and public wrappers
against disposable model structs. Fake virtual-address values are never
dereferenced; every hardware/copy primitive terminates the fixture if
reached. No real user mapping, guest execution, fault recovery, trust
provider, or authorization change. Native positive copies are out of
scope (including copyout to VA 0 in a kernel-pmap thread).
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import resource
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("xnu_source", type=Path)
tree = parser.parse_args().xnu_source.resolve()
source_file = tree / "osfmk/x86_64/copyio.c"
raw = source_file.read_bytes()
pinned = "0dedccfa7994a6903c59817ba32a565cbcf0c97425b7df6ab8100f3d4bd3c821"
if hashlib.sha256(raw).hexdigest() != pinned:
    raise SystemExit("copyio.c is not the audited XNU 12377.121.6 source")
native = raw.decode()


def extract(signature):
    start = native.index(signature)
    return native[start:native.index("\n}", start) + 2]


def macro(text, name):
    found = re.findall(r"^#define\s+" + re.escape(name) + r"\s+[^\n]+$", text, re.M)
    if len(found) != 1:
        raise SystemExit("missing unique definition: " + name)
    return found[0]


param = (tree / "osfmk/mach/i386/vm_param.h").read_text()
thread = (tree / "osfmk/i386/thread.h").read_text()
constants = "\n".join(macro(param, n) for n in
                      ("VM_MIN_KERNEL_ADDRESS", "VM_MIN_KERNEL_AND_KEXT_ADDRESS"))
constants += "\n" + macro(thread, "CopyIOActive")
constants += "\n" + "\n".join(macro(native, n) for n in (
    "COPYIN", "COPYOUT", "COPYINSTR", "COPYINPHYS", "COPYOUTPHYS",
    "COPYINATOMIC32", "COPYINATOMIC64", "COPYOUTATOMIC32", "COPYOUTATOMIC64"))
limit = re.findall(r"^const int copysize_limit_panic = [^\n]+;$", native, re.M)
if len(limit) != 1:
    raise SystemExit("unexpected copy limit declaration")
functions = "\n".join(extract(s) for s in (
    "static inline void\nuser_access_enable(",
    "static inline void\nuser_access_disable(",
    "static int\ncopyio(",
    "int\ncopyinmsg(",
    "int\ncopyin(",
    "int\ncopyin_atomic32(",
    "int\ncopyin_atomic64(",
    "int\ncopyout_atomic32(",
    "int\ncopyout_atomic64(",
    "int\ncopyinstr(",
    "int\ncopyoutmsg(",
    "int\ncopyout(",
))

preamble = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#define MB (1024 * 1024)
#define TRUE true
#define FALSE false
#define __improbable(x) (x)
#define KASAN 0
#define DEVELOPMENT 1
#define DEBUG 0
#define KDEBUG 0
#define COPYIO_TRACE_ENABLED 0
#define COPYIO_TRACE(...) do {} while(0)
#define ENABLE_SMAPLOG 0

typedef bool boolean_t;
typedef uint64_t user_addr_t;
typedef uint64_t vm_offset_t;
typedef uint64_t vm_size_t;
typedef uint32_t mach_msg_size_t;
_Static_assert(sizeof(void *) == 8, "64-bit host required");

struct pmap { uint64_t pm_cr3; boolean_t pagezero_accessible; };
typedef struct pmap *pmap_t;
struct map { pmap_t pmap; uint64_t max; };
struct thread { struct map *map; struct { unsigned specFlags; } machine; };
typedef struct thread *thread_t;

static struct pmap kp, up;
static struct map km, um;
static struct thread th;
static pmap_t kernel_pmap = &kp;
static boolean_t pmap_smap_enabled, no_shared_cr3;
static unsigned pmap_pcid_ncpus;
static unsigned thread_reads, zone_checks, map_max_reads, shim_checks;

static thread_t current_thread(void) { ++thread_reads; return &th; }
static void zone_element_bounds_check(vm_offset_t addr, vm_size_t length) {
    /* Observe the preflight call only, never inspect addr. */
    assert(addr != 0 && length != 0);
    ++zone_checks;
}
static uint64_t vm_map_max(struct map *m) {
    assert(m == &um); ++map_max_reads; return m->max;
}

/* Mock the *absence* of a copyout shim, but record its wrapper boundary. */
#define CALL_COPYOUT_SHIM_MSG(...) do { ++shim_checks; } while(0);
#define CALL_COPYOUT_SHIM_NRML(...) do { ++shim_checks; } while(0);

static _Noreturn void forbidden(const char *name) {
    fprintf(stderr, "Unexpected privileged/copy operation: %s\n", name);
    exit(23);
}
static _Noreturn void panic(const char *format, ...) {
    (void)format;
    forbidden("panic");
}
static boolean_t ml_set_interrupts_enabled(boolean_t flag) { (void)flag; forbidden("interrupt flag"); }
#define pmap_pcid_activate(...) forbidden("pmap_pcid_activate")
#define cpu_number() (forbidden("cpu_number"), 0)
#define get_cr3_base() (forbidden("get_cr3_base"), UINT64_C(0))
#define get_cr3_raw() (forbidden("get_cr3_raw"), UINT64_C(0))
#define set_cr3_raw(...) forbidden("set_cr3_raw")
#define stac() forbidden("stac")
#define clac() forbidden("clac")
#define PHYSMAP_PTOV(...) (forbidden("PHYSMAP_PTOV"), (void *)0)
#define _bcopy(...) (forbidden("_bcopy"), 0)
#define _copyin_atomic32(...) (forbidden("_copyin_atomic32"), 0)
#define _copyin_atomic64(...) (forbidden("_copyin_atomic64"), 0)
#define _copyout_atomic32(...) (forbidden("_copyout_atomic32"), 0)
#define _copyout_atomic64(...) (forbidden("_copyout_atomic64"), 0)
#define _bcopystr(...) (forbidden("_bcopystr"), 0)
"""

body = r"""
#define FAKEK ((char *)(uintptr_t)(VM_MIN_KERNEL_ADDRESS + UINT64_C(0x1000)))
#define UPPER UINT64_C(0x100000000)
#define CANARY UINT32_C(0x80)
#define LEN_SENTINEL UINT64_C(0x7f10203040506070)

static unsigned cases;

static void reset(bool kernel, unsigned variation) {
    kp=(struct pmap){0x1a000, false};
    up=(struct pmap){0x2a000, (variation & 1)!=0};
    km=(struct map){&kp, UINT64_MAX};
    um=(struct map){&up, UPPER};
    th=(struct thread){kernel ? &km : &um,
                       {CANARY | ((variation & 2) ? CopyIOActive : 0)}};
    pmap_smap_enabled=(variation & 4)!=0;
    no_shared_cr3=(variation & 8)!=0;
    pmap_pcid_ncpus=(variation & 16) ? 2 : 0;
    thread_reads=zone_checks=map_max_reads=shim_checks=0;
}

static void checked(int got, int expected, bool kernel, unsigned variation,
                    unsigned reads, unsigned checks, unsigned maxreads,
                    unsigned shims) {
    if(got!=expected) {
        fprintf(stderr, "case %u: got %d expected %d\n", cases+1,got,expected);
        exit(24);
    }
    assert(thread_reads == reads && zone_checks == checks);
    assert(map_max_reads == maxreads && shim_checks == shims);
    assert(th.map==(kernel ? &km : &um));
    assert(th.machine.specFlags==(CANARY | ((variation & 2) ? CopyIOActive : 0)));
    assert(kp.pm_cr3==0x1a000 && !kp.pagezero_accessible);
    assert(up.pm_cr3==0x2a000 && up.pagezero_accessible==((variation & 1)!=0));
    assert(km.pmap==&kp && km.max==UINT64_MAX && um.pmap==&up && um.max==UPPER);
    assert(kernel_pmap==&kp && pmap_smap_enabled==((variation & 4)!=0));
    assert(no_shared_cr3==((variation & 8)!=0));
    assert(pmap_pcid_ncpus==((variation & 16) ? 2u : 0u));
    ++cases;
}

static void direct_case(int type, bool kernel, unsigned variation,
                        user_addr_t address, vm_size_t length, int expected,
                        unsigned checks, unsigned maxreads) {
    vm_size_t output=LEN_SENTINEL;
    reset(kernel,variation);
    /* All addresses are inert integers or fabricated pointer values. */
    checked(copyio(type,address,FAKEK,length,&output,0),
            expected,kernel,variation,1,checks,maxreads,0);
    assert(output==LEN_SENTINEL);
}

int main(void) {
    for(unsigned v=0;v<32;++v) {
        for(int ty=COPYIN;ty<=COPYOUTATOMIC64;++ty) {
            unsigned check=(ty!=COPYINPHYS && ty!=COPYOUTPHYS);
            for(unsigned k=0;k<2;++k) {
                direct_case(ty,k,v,UINT64_MAX,0,0,0,0);
                direct_case(ty,k,v,UINT64_MAX,(vm_size_t)copysize_limit_panic+1,EINVAL,0,0);
                direct_case(ty,k,v,UINT64_MAX,UINT64_MAX,EINVAL,0,0);
            }
            /* Unsigned address-end wraparound short-circuits vm_map_max. */
            direct_case(ty,false,v,UINT64_MAX-7,8,EFAULT,check,0);
            direct_case(ty,false,v,UINT64_MAX-7,16,EFAULT,check,0);
            /* The end exceeds the modeled nonkernel map limit. */
            direct_case(ty,false,v,UPPER-8,16,EFAULT,check,1);
            direct_case(ty,false,v,UPPER,1,EFAULT,check,1);
            /* At the exact size cap, map rejection (not size rejection) wins. */
            direct_case(ty,false,v,UPPER, (vm_size_t)copysize_limit_panic,EFAULT,check,1);
            if(ty>=COPYINATOMIC32)
                direct_case(ty,true,v,0x1000,ty==COPYINATOMIC32 || ty==COPYOUTATOMIC32 ? 4 : 8,EFAULT,1,0);
        }

        for(unsigned k=0;k<2;++k) {
            for(unsigned off=1;off<4;++off) {
                reset(k,v); checked(copyin_atomic32(UPPER+off,(uint32_t *)FAKEK),EINVAL,k,v,0,0,0,0);
                reset(k,v); checked(copyout_atomic32(0,UPPER+off),EINVAL,k,v,0,0,0,0);
            }
            for(unsigned off=1;off<8;++off) {
                reset(k,v); checked(copyin_atomic64(UPPER+off,(uint64_t *)FAKEK),EINVAL,k,v,0,0,0,0);
                reset(k,v); checked(copyout_atomic64(0,UPPER+off),EINVAL,k,v,0,0,0,0);
            }
        }

        /* Public non-atomic and aligned copyin wrappers forward the rejection.
           Aligned copyout-atomic wrappers use a local kernel-stack address
           in XNU; the analogous host stack isn't a real XNU address.
           The aligned core atomic cases above exercise their type gates,
           rather than faking a native kernel-stack range. */
        reset(false,v); checked(copyin(UPPER,FAKEK,8),EFAULT,false,v,1,1,1,0);
        reset(false,v); checked(copyinmsg(UPPER,FAKEK,8),EFAULT,false,v,1,1,1,0);
        reset(false,v); checked(copyout(FAKEK,UPPER,8),EFAULT,false,v,1,1,1,1);
        reset(false,v); checked(copyoutmsg(FAKEK,UPPER,8),EFAULT,false,v,1,1,1,1);
        reset(false,v); checked(copyin_atomic32(UPPER,(uint32_t *)FAKEK),EFAULT,false,v,1,1,1,0);
        reset(false,v); checked(copyin_atomic64(UPPER,(uint64_t *)FAKEK),EFAULT,false,v,1,1,1,0);
        reset(true,v); checked(copyin_atomic32(0x1000,(uint32_t *)FAKEK),EFAULT,true,v,1,1,0,0);
        reset(true,v); checked(copyin_atomic64(0x1000,(uint64_t *)FAKEK),EFAULT,true,v,1,1,0,0);
        vm_size_t output=LEN_SENTINEL;
        reset(false,v); checked(copyinstr(UPPER,FAKEK,8,&output),EFAULT,false,v,1,1,1,0);
        /* Its public wrapper intentionally zeros only the caller's length. */
        assert(output==0);
        output=LEN_SENTINEL;
        reset(false,v); checked(copyinstr(UPPER,FAKEK,0,&output),0,false,v,1,0,0,0);
        assert(output==0);
    }

    printf("PASS: %u exact stock copyio early-control-flow cases; "
           "expected preflight reads/wrapper outputs only; "
           "no hardware access, data copy or native user mapping.\n", cases);
    return 0;
}
"""

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
with tempfile.TemporaryDirectory(prefix="xnu-copyio-rejection-") as tmp:
    temp = Path(tmp)
    c = temp / "test.c"
    exe = temp / "test"
    c.write_text(preamble + "\n" + constants + "\n" + limit[0] + "\n" + functions + "\n" + body)
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-sign-compare",
        "-fsanitize=undefined", "-fno-sanitize-recover=all",
        str(c), "-o", str(exe)], check=True, timeout=30)
    subprocess.run([str(exe)], check=True, cwd=temp, timeout=10,
                   env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1"})
