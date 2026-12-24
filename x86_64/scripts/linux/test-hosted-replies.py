#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Exercise the actual guest bounded host reply implementation in 0027.
Use two mmap aliases of a shared mailbox, inaccessible guest VA during mock
host callback, deterministic test bytes (not real entropy), and a simulated
write-protection fault on the destination. No actual kernel/VM/privilege.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
patch = root / "patches/0027-linux64-x86-bounded-host-replies.patch"
added = "\n".join(line[1:] for line in patch.read_text().splitlines()
                  if line.startswith("+") and not line.startswith("+++"))
start = added.index("#define LINUX64_REPLY_PAGE_BYTES")
end = added.index("\n}\n", added.index("linux64_read_wallclock(__UINT64_TYPE__ out[2])", start)) + 2
impl = added[start:end]
# Substitute the storage object only: exact guest helper functions and layout
# remain from the patch. The test guest alias is genuinely separate from host.
impl, count = re.subn(r"struct linux64_reply_page linux64_rng_bounce\n\s*__attribute__\(\(aligned\(4096\), section\(\"__DATA,__linux64rng\"\), used\)\) = \{ 0 \};",
                      '#define linux64_rng_bounce (*(struct linux64_reply_page *)guest_page)', impl)
assert count == 1, "missing actual dedicated mailbox declaration"

preamble = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <unistd.h>
#include <signal.h>
#include <sys/syscall.h>
#include "linux64_abi_x86_64.h"
#define PG 4096
#define PAYLOAD LINUX64_REPLY_MAX_BYTES

typedef bool boolean_t;
static unsigned long linux64_hook=1;
static unsigned int linux64_vint[1]={1};
static unsigned int linux64_cpu_slot(void) { return 0; }
static unsigned char *guest_page,*host_page,*destination;
static void *guest_reserved,*host_reserved,*dest_reserved;
static const size_t dst_size=3*PG;
static unsigned int stream_offset,calls,requested[128], prior;
static enum linux64_call request_calls[128];
static enum mode { GOOD, NO_TOKEN, WRONG_TOKEN, FAIL_SECOND, UNIFORM_VALUES, UTC, UTC_BAD_SEC, UTC_BAD_NSEC } mode;
static uint64_t queued[8];
static unsigned int queue_count, queue_index;
static jmp_buf panic_env;
static bool panic_expected;
static char last_panic[128];
static volatile sig_atomic_t fault_seen;
static unsigned char *fault_page;
static _Noreturn void panic(const char *text) {
    snprintf(last_panic,sizeof(last_panic),"%s",text);
    if(panic_expected) longjmp(panic_env,1);
    fprintf(stderr,"Unexpected panic: %s\n",last_panic); abort();
}
static unsigned long linux64_call2(enum linux64_call call,unsigned long len,unsigned long a2);
'''

source = preamble + "\n" + impl + r'''
static unsigned char random_byte(unsigned int i) { return (unsigned char)(0x81U+31U*i+(i>>7)); }
static void put_u64(volatile unsigned char *p,uint64_t value) {
    for(int i=0;i<8;i++) p[i]=(unsigned char)(value>>(8*i));
}
static unsigned long linux64_call2(enum linux64_call call,unsigned long len,unsigned long a2) {
    assert(linux64_hook && !a2 && len>0 && len<=512 && calls<128);
    assert(call==LINUX64_CALL_RANDOM || (call==LINUX64_CALL_WALLCLOCK && len==16));
    assert(linux64_reply_busy==1 && linux64_vint[0]==0 && linux64_rng_bounce.completed==0);
    request_calls[calls]=call; requested[calls]=len; ++calls;
    /* Simulate the CR3 change: only the host's fixed KC alias is mapped in
     * Linux. The guest pointer is deliberately inaccessible here. */
    assert(!mprotect(guest_page,PG,PROT_NONE));
    struct linux64_reply_page *host=(struct linux64_reply_page *)host_page;
    assert(host->completed==0);
    if(mode==UTC || mode==UTC_BAD_SEC || mode==UTC_BAD_NSEC) {
        assert(call==LINUX64_CALL_WALLCLOCK);
        put_u64(host->bytes,mode==UTC_BAD_SEC?UINT64_MAX:1798131234ULL);
        put_u64(host->bytes+8,mode==UTC_BAD_NSEC?1000000000ULL:987654321ULL);
    } else if(mode==UNIFORM_VALUES) {
        assert(call==LINUX64_CALL_RANDOM && len==8 && queue_index<queue_count);
        put_u64(host->bytes,queued[queue_index++]);
    } else {
        for(unsigned int i=0;i<len;i++) host->bytes[i]=random_byte(stream_offset+i);
        stream_offset+=(unsigned int)len;
    }
    uint64_t token=((uint64_t)call<<32)|len;
    if(mode==NO_TOKEN) token=0;
    if(mode==WRONG_TOKEN || (mode==FAIL_SECOND && calls==2)) token^=1;
    __atomic_store_n(&host->completed,token,__ATOMIC_RELEASE);
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));
    /* The existing hook trampoline's scratch register return isn't the
     * data/API success channel. Guest correctly requires the token. */
    return 0xa5U;
}
static void *make_guarded(int fd,size_t n,void **base) {
    *base=mmap(NULL,n+2*PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(*base!=MAP_FAILED);
    void *p=mmap((unsigned char *)*base+PG,n,PROT_READ|PROT_WRITE,
        MAP_FIXED|(fd>=0?MAP_SHARED:MAP_PRIVATE|MAP_ANONYMOUS),fd,0);
    assert(p!=(void *)MAP_FAILED && p==(unsigned char *)*base+PG);
    return p;
}
static void reset(unsigned int vif) {
    assert(!mprotect(guest_page,PG,PROT_READ|PROT_WRITE));
    assert(!mprotect(destination,dst_size,PROT_READ|PROT_WRITE));
    memset(host_page,0,PG); memset(destination,0x55,dst_size);
    linux64_reply_busy=0; linux64_hook=1; linux64_vint[0]=prior=vif;
    stream_offset=calls=queue_count=queue_index=0;
    mode=GOOD; panic_expected=false; fault_page=NULL; fault_seen=0;
    memset(last_panic,0,sizeof(last_panic));
}
static void all_wiped(void) {
    assert(linux64_rng_bounce.completed==0);
    for(unsigned int i=0;i<PAYLOAD;i++) assert(!linux64_rng_bounce.bytes[i]);
}
static void check_result(unsigned char *p,unsigned int bytes) {
    for(unsigned int i=0;i<bytes;i++) assert(p[i]==random_byte(i));
    all_wiped(); assert(!linux64_reply_busy && linux64_vint[0]==prior);
}
#define DENY(expr,text) do { panic_expected=true; if(setjmp(panic_env)==0) { expr; abort(); } panic_expected=false; assert(strstr(last_panic,text)); } while(0)

/* The legitimate destination write can fault after the native VM narrowed a
 * mapping. Model a user-space protection fault: first destination store
 * must happen only after completion, payload, busy and VIF ownership are
 * restored. No actual XNU trap is executed. */
static void protection_fault(int sig,siginfo_t *info,void *context) {
    (void)context;
    uintptr_t va=(uintptr_t)info->si_addr;
    if(sig!=SIGSEGV || !fault_page || va<(uintptr_t)fault_page || va>=(uintptr_t)fault_page+PG ||
       linux64_reply_busy || linux64_vint[0]!=prior || linux64_rng_bounce.completed!=0) _exit(91);
    for(unsigned int i=0;i<PAYLOAD;i++) if(linux64_rng_bounce.bytes[i]) _exit(92);
    if(syscall(SYS_mprotect,fault_page,PG,PROT_READ|PROT_WRITE)) _exit(93);
    fault_seen++;
}
int main(void) {
    int fd=memfd_create("guest-reply-fixture",MFD_CLOEXEC);
    assert(fd>=0 && !ftruncate(fd,PG));
    host_page=make_guarded(fd,PG,&host_reserved);
    guest_page=make_guarded(fd,PG,&guest_reserved);
    destination=make_guarded(-1,dst_size,&dest_reserved);
    assert(host_page!=guest_page && !close(fd));
    /* Stack and private dynamic destinations of realistic sizes. The last
     * partial chunk is exact and no guard/sentinel byte changes. */
    const unsigned int lengths[]={1,8,16,32,128,255,257,511,512,513,1024,4088,4096,8193};
    for(unsigned int n=0;n<sizeof(lengths)/sizeof(lengths[0]);n++) {
        unsigned int len=lengths[n]; reset(n&1); linux64_random(destination+13,len);
        check_result(destination+13,len);
        assert(calls==(len+511)/512 && requested[calls-1]==(len%512?len%512:512));
        for(unsigned int i=0;i+1<calls;i++) assert(requested[i]==512 && request_calls[i]==LINUX64_CALL_RANDOM);
        assert(destination[12]==0x55 && destination[13+len]==0x55);
    }
    reset(1); unsigned char stack[34]; memset(stack,0x55,sizeof(stack)); linux64_random(stack+1,32); check_result(stack+1,32); assert(stack[0]==0x55 && stack[33]==0x55);
    reset(0); linux64_random(NULL,0); assert(!calls && !linux64_reply_busy && !linux64_vint[0]);

    /* The guest validates pointer span without exposing it to host. Alias
     * rejection covers partial overlap/overflow, including old raw pointer ABI. */
    reset(1); DENY(linux64_random(NULL,1),"invalid random destination"); assert(!calls);
    reset(1); DENY(linux64_random(guest_page+8,1),"invalid random destination"); assert(!calls);
    reset(1); DENY(linux64_random(guest_page-1,2),"invalid random destination"); assert(!calls);
    reset(1); DENY(linux64_random((void *)(uintptr_t)(~(uintptr_t)0-2),4),"invalid random destination"); assert(!calls);
    reset(1); DENY(linux64_reply_chunk(LINUX64_CALL_RANDOM,destination,0),"invalid bounded host reply"); assert(!calls);
    reset(1); DENY(linux64_reply_chunk(LINUX64_CALL_RANDOM,destination,513),"invalid bounded host reply"); assert(!calls);
    reset(1); DENY(linux64_reply_chunk(LINUX64_CALL_WALLCLOCK,destination,15),"invalid bounded host reply"); assert(!calls);
    reset(1); DENY(linux64_reply_chunk(LINUX64_CALL_WALLCLOCK,destination,17),"invalid bounded host reply"); assert(!calls);
    reset(1); DENY(linux64_reply_chunk(LINUX64_CALL_IDLE,destination,8),"invalid bounded host reply"); assert(!calls);
    reset(1); linux64_hook=0; DENY(linux64_random(destination,8),"invalid bounded host reply"); assert(!calls);

    /* Terminal invalid responses never copy uncertified bytes; used payload
     * and completion cleared. Busy/VIF remain latched on fatal/abort, so no
     * guest execution is resumed. Quiescent host cleanup owns final wipe. */
    reset(1); mode=NO_TOKEN; DENY(linux64_random(destination,8),"missing or invalid host reply"); all_wiped(); assert(calls==1 && destination[0]==0x55 && linux64_reply_busy && linux64_vint[0]==0);
    reset(1); mode=WRONG_TOKEN; DENY(linux64_random(destination,17),"missing or invalid host reply"); all_wiped(); assert(calls==1 && destination[0]==0x55);
    reset(1); mode=FAIL_SECOND; DENY(linux64_random(destination,513),"missing or invalid host reply"); all_wiped(); assert(calls==2 && destination[512]==0x55); for(unsigned int i=0;i<512;i++) assert(destination[i]==random_byte(i));
    reset(1); linux64_rng_bounce.completed=1; linux64_rng_bounce.bytes[0]=0xfa;
    DENY(linux64_random(destination,8),"stale host reply"); assert(!calls && linux64_rng_bounce.completed==1 && linux64_rng_bounce.bytes[0]==0xfa && destination[0]==0x55);
    reset(1); linux64_reply_busy=1; DENY(linux64_random(destination,8),"recursive host reply"); assert(!calls && destination[0]==0x55);
    reset(2); DENY(linux64_random(destination,8),"recursive host reply"); assert(!calls && destination[0]==0x55);

    /* Native rejection sampling reads actual 8 byte stack replies, not the
     * status scalar. The boundary cases must not bias modulo results. */
    reset(1); mode=UNIFORM_VALUES; assert(linux64_random_uniform(0)==0 && !calls);
    queued[0]=5; queued[1]=37; queue_count=2;
    assert(linux64_random_uniform(10)==7 && calls==2 && queue_index==2); all_wiped();
    reset(1); mode=UNIFORM_VALUES; queued[0]=0; queued[1]=UINT64_MAX-2; queue_count=2;
    assert(linux64_random_uniform(UINT64_MAX)==UINT64_MAX-2 && calls==2); all_wiped();
    reset(1); mode=UNIFORM_VALUES; queued[0]=UINT64_MAX; queue_count=1;
    assert(linux64_random_uniform(1)==0 && calls==1); all_wiped();

    reset(1); mode=UTC; uint64_t out[2]={0,0}; linux64_read_wallclock(out);
    assert(out[0]==1798131234ULL && out[1]==987654321ULL && calls==1 && request_calls[0]==LINUX64_CALL_WALLCLOCK && requested[0]==16); all_wiped();
    reset(1); mode=UTC_BAD_SEC; DENY(linux64_read_wallclock(out),"invalid host UTC reply"); all_wiped(); assert(!linux64_reply_busy && linux64_vint[0]==1);
    reset(1); mode=UTC_BAD_NSEC; DENY(linux64_read_wallclock(out),"invalid host UTC reply"); all_wiped(); assert(!linux64_reply_busy && linux64_vint[0]==1);

    /* Simulated fault on the caller's private destination. Successful
     * recovery proves release-before-copy order of the actual C helper. */
    struct sigaction sa={0}; sa.sa_sigaction=protection_fault; sa.sa_flags=SA_SIGINFO;
    assert(!sigemptyset(&sa.sa_mask) && !sigaction(SIGSEGV,&sa,NULL));
    reset(1); fault_page=destination; assert(!mprotect(fault_page,PG,PROT_READ));
    linux64_random(destination,16); assert(fault_seen==1); check_result(destination,16);
    reset(0); fault_page=destination; assert(!mprotect(fault_page,PG,PROT_READ));
    linux64_random(destination,16); assert(fault_seen==1); check_result(destination,16);

    assert(!munmap(guest_reserved,3*PG)); assert(!munmap(host_reserved,3*PG)); assert(!munmap(dest_reserved,dst_size+2*PG));
    puts("PASS: guest RNG/UTC mailbox chunk/copy/wipe, VIF release before destination fault, stale/invalid completion, unbiased uniform input");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="xnu-reply-") as temp:
    cfile = Path(temp) / "test.c"
    binary = Path(temp) / "test"
    cfile.write_text(source)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-fsanitize=undefined", "-I", str(root / "include"), str(cfile), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
