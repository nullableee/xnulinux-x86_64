// SPDX-License-Identifier: GPL-2.0-only
// Test production ring logic with compiler atomics, no privileged instructions.
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef struct { int counter; } atomic_t;
#define READ_ONCE(p) __atomic_load_n(&(p), __ATOMIC_RELAXED)
#define WRITE_ONCE(p,v) __atomic_store_n(&(p), (v), __ATOMIC_RELAXED)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p,v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
static int atomic_read(const atomic_t *p) { return READ_ONCE(p->counter); }
static void atomic_inc(atomic_t *p) { __atomic_add_fetch(&p->counter, 1, __ATOMIC_RELAXED); }
static int atomic_cmpxchg(atomic_t *p,int old,int new) {
	__atomic_compare_exchange_n(&p->counter,&old,new,false,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);
	return old;
}
#include "../fki-ko/fki_trace_ring.h"

static struct fki_trace_ring ring;
static unsigned int expected;
static int check_order(const char *p, unsigned long len) {
	unsigned int value;
	assert(len == sizeof(value)); memcpy(&value,p,len);
	assert(value == expected++); return 0;
}
static void push_order(unsigned int value) { assert(fki_trace_ring_push(&ring,(const char*)&value,sizeof(value))); }

#define PRODUCERS 4
#define ATTEMPTS 20000
struct record { unsigned int source, seq; };
static bool seen[PRODUCERS][ATTEMPTS];
static unsigned int accepted[PRODUCERS], delivered;
static unsigned int finished;
static int check_unique(const char *p,unsigned long len) {
	struct record r; assert(len==sizeof(r)); memcpy(&r,p,len);
	assert(r.source<PRODUCERS && r.seq<ATTEMPTS && !seen[r.source][r.seq]);
	seen[r.source][r.seq]=true; delivered++; return 0;
}
static void *producer(void *arg) {
	unsigned int id=(unsigned int)(uintptr_t)arg;
	for(unsigned int i=0;i<ATTEMPTS;i++) {
		struct record r={id,i};
		if(fki_trace_ring_push(&ring,(const char*)&r,sizeof(r))) accepted[id]++;
	}
	__atomic_add_fetch(&finished,1,__ATOMIC_RELEASE); return NULL;
}
int main(void) {
	push_order(0); assert(fki_trace_ring_drain(&ring,check_order)==1);
	for(unsigned int i=1;i<=FKI_TRACE_SLOTS;i++) push_order(i);
	assert(!fki_trace_ring_push(&ring,"lost",4)); assert(atomic_read(&ring.dropped)==1);
	assert(fki_trace_ring_drain(&ring,check_order)==FKI_TRACE_SLOTS);
	push_order(FKI_TRACE_SLOTS+1); assert(fki_trace_ring_drain(&ring,check_order)==1);
	memset(&ring,0,sizeof(ring)); ring.tail=UINT_MAX-1; ring.head.counter=(int)(UINT_MAX-1);
	expected=0; push_order(0); push_order(1); push_order(2);
	assert(fki_trace_ring_drain(&ring,check_order)==3 && ring.tail==1);
	memset(&ring,0,sizeof(ring)); pthread_t workers[PRODUCERS];
	for(unsigned int i=0;i<PRODUCERS;i++) assert(!pthread_create(&workers[i],NULL,producer,(void*)(uintptr_t)i));
	while(__atomic_load_n(&finished,__ATOMIC_ACQUIRE)<PRODUCERS) {
		if(!fki_trace_ring_drain(&ring,check_unique)) sched_yield();
	}
	for(unsigned int i=0;i<PRODUCERS;i++) assert(!pthread_join(workers[i],NULL));
	fki_trace_ring_drain(&ring,check_unique);
	unsigned int total=0; for(unsigned int i=0;i<PRODUCERS;i++) total+=accepted[i];
	assert(total==delivered && delivered+(unsigned int)atomic_read(&ring.dropped)==PRODUCERS*ATTEMPTS);
	printf("trace ring: first record, full, wrap, and %u concurrent records verified (%u dropped)\n",delivered,(unsigned int)atomic_read(&ring.dropped));
}
