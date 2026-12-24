/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_TRACE_RING_H
#define FKI_TRACE_RING_H

/* One consumer, potentially nested/concurrent producers. The caller provides
 * Linux atomic_t, u8/u16, smp_* and memcpy (or the user-space test equivalents).
 * Counters are unsigned modulo 2^32; at most SLOTS may be outstanding. */
#define FKI_TRACE_SLOTS 1024u
#define FKI_TRACE_LINE 256u

struct fki_trace_ring {
	atomic_t head;
	atomic_t dropped;
	unsigned int tail;
	char lines[FKI_TRACE_SLOTS][FKI_TRACE_LINE];
	u16 lens[FKI_TRACE_SLOTS];
	u8 ready[FKI_TRACE_SLOTS];
};

static inline bool fki_trace_ring_push(struct fki_trace_ring *ring,
	const char *s, unsigned long len)
{
	unsigned int head, tail, slot;

	if (!s || !len)
		return false;
	for (;;) {
		tail = smp_load_acquire(&ring->tail);
		head = (unsigned int)atomic_read(&ring->head);
		if (head - tail >= FKI_TRACE_SLOTS) {
			/* Never overwrite a record owned by an earlier writer or by
			 * the consumer doing file I/O. Drop instead of waiting. */
			atomic_inc(&ring->dropped);
			return false;
		}
		if ((unsigned int)atomic_cmpxchg(&ring->head, (int)head,
		    (int)(head + 1u)) == head)
			break;
	}
	/* Reservation number zero belongs to slot zero, not slot one. */
	slot = head & (FKI_TRACE_SLOTS - 1);
	if (len >= FKI_TRACE_LINE)
		len = FKI_TRACE_LINE - 1;
	memcpy(ring->lines[slot], s, len);
	ring->lens[slot] = (u16)len;
	smp_store_release(&ring->ready[slot], 1);
	return true;
}

static inline unsigned int fki_trace_ring_drain(struct fki_trace_ring *ring,
	int (*write_line)(const char *, unsigned long))
{
	unsigned int end = (unsigned int)atomic_read(&ring->head);
	unsigned int tail = READ_ONCE(ring->tail), count = 0;

	/* != works across wrap. Snapshot end also bounds one drain pass. */
	while (tail != end) {
		unsigned int slot = tail & (FKI_TRACE_SLOTS - 1);

		if (!smp_load_acquire(&ring->ready[slot]))
			break; /* an earlier producer reserved but hasn't published */
		write_line(ring->lines[slot], ring->lens[slot]);
		WRITE_ONCE(ring->ready[slot], 0);
		tail++;
		smp_store_release(&ring->tail, tail);
		count++;
	}
	return count;
}
#endif
