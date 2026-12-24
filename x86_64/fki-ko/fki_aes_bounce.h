/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_AES_BOUNCE_H
#define FKI_AES_BOUNCE_H

#include "fki_rng_bounce.h"
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

/* CBC framing only: do not implement a substitute cipher here. Production
 * supplies the actual Linux AES library's prepare/encrypt/decrypt functions.
 * Tests can supply independent genuine AES block primitives. */
struct fki_aes_ops {
	int (*prepare)(void *ctx, const unsigned char *key, unsigned int keylen);
	void (*encrypt)(const void *ctx, unsigned char *out, const unsigned char *in);
	void (*decrypt)(const void *ctx, unsigned char *out, const unsigned char *in);
	void (*clear)(void *ctx);
};

/* Explicit erasure is also required in the standalone fixtures, so do not
 * use an ordinary memset of dead local crypto material. */
static inline void fki_aes_wipe(void *p, unsigned int len)
{
#ifdef __KERNEL__
	memzero_explicit(p, len);
#else
	volatile unsigned char *v = p;
	while (len--)
		*v++ = 0;
#endif
}

_Static_assert(LINUX64_AES_KEY_OFFSET == LINUX64_REPLY_HEADER_SIZE, "AES key offset");
_Static_assert(LINUX64_AES_IV_OFFSET == LINUX64_AES_KEY_OFFSET + LINUX64_AES_KEY_MAX, "AES IV offset");
_Static_assert(LINUX64_AES_DATA_OFFSET == LINUX64_AES_IV_OFFSET + LINUX64_AES_BLOCK_BYTES, "AES data offset");
_Static_assert(LINUX64_AES_DATA_OFFSET + LINUX64_AES_MAX_BLOCKS * LINUX64_AES_BLOCK_BYTES <=
    LINUX64_REPLY_PAGE_SIZE, "AES mailbox fits page");

/* Single-BSP, synchronous, bounded CBC over one verified image page. a1 is
 * the exact key length, optionally OR'd with the decrypt bit; a2 is the
 * number of blocks. NULL IV/ECB is represented by 16 zero bytes for one
 * block. Guest handles chaining across larger requests. The host never
 * retains a raw key, schedule or guest pointer across upcalls. */
static inline int
fki_aes_bounce(const struct xnu_kernel_tables_snapshot *l,
    const struct fki_x86_state *capture, uint64_t tables_root, unsigned int stage,
    unsigned long a1, unsigned long a2, void *ctx, const struct fki_aes_ops *ops)
{
	struct {
		unsigned char key[LINUX64_AES_KEY_MAX];
		unsigned char chain[LINUX64_AES_BLOCK_BYTES];
		unsigned char data[LINUX64_AES_MAX_BLOCKS * LINUX64_AES_BLOCK_BYTES];
		unsigned char block[LINUX64_AES_BLOCK_BYTES];
		unsigned char ciphertext[LINUX64_AES_BLOCK_BYTES];
	} scratch;
	unsigned int keylen, bytes, i, j;
	unsigned char *page;
	int decrypt, err;

	/* Before touching the mailbox, check the exact scalar envelope. Old
	 * pointer-based calls and all reserved bits/lengths fail closed. */
	if (!ctx || !ops || !ops->prepare || !ops->encrypt || !ops->decrypt ||
	    !ops->clear || !a2 || a2 > LINUX64_AES_MAX_BLOCKS ||
	    (a1 & ~(0xffUL | LINUX64_AES_DECRYPT)))
		return -EINVAL;
	keylen = a1 & 0xffUL;
	if (keylen != 16 && keylen != 24 && keylen != 32)
		return -EINVAL;
	decrypt = !!(a1 & LINUX64_AES_DECRYPT);
	bytes = (unsigned int)a2 * LINUX64_AES_BLOCK_BYTES;
	err = fki_reply_slot(l, capture, tables_root, stage, &page);
	if (err)
		return err;

	/* Now the exact guest-owned page is positively verified and the guest
	 * is paused. Work only on private local copies; no CBC block or key
	 * is ever read from an arbitrary guest pointer. */
	memset(&scratch, 0, sizeof(scratch));
	memcpy(scratch.key, page + LINUX64_AES_KEY_OFFSET, sizeof(scratch.key));
	memcpy(scratch.chain, page + LINUX64_AES_IV_OFFSET, sizeof(scratch.chain));
	memcpy(scratch.data, page + LINUX64_AES_DATA_OFFSET, bytes);
	for (i = keylen; i < sizeof(scratch.key); ++i) {
		if (scratch.key[i]) {
			err = -EINVAL;
			goto erase;
		}
	}
	err = ops->prepare(ctx, scratch.key, keylen);
	if (err)
		goto erase;

	for (i = 0; i < bytes; i += LINUX64_AES_BLOCK_BYTES) {
		unsigned char *data = scratch.data + i;
		if (decrypt) {
			/* Preserve input ciphertext before decrypting in place. */
			memcpy(scratch.ciphertext, data, sizeof(scratch.ciphertext));
			ops->decrypt(ctx, scratch.block, scratch.ciphertext);
			for (j = 0; j < LINUX64_AES_BLOCK_BYTES; ++j)
				data[j] = scratch.block[j] ^ scratch.chain[j];
			memcpy(scratch.chain, scratch.ciphertext, sizeof(scratch.chain));
		} else {
			for (j = 0; j < LINUX64_AES_BLOCK_BYTES; ++j)
				scratch.block[j] = data[j] ^ scratch.chain[j];
			ops->encrypt(ctx, data, scratch.block);
			memcpy(scratch.chain, data, sizeof(scratch.chain));
		}
	}

 erase:
	/* After a verified request has been consumed, always erase its raw key
	 * and IV. On error erase the used input too, publish no token and abort.
	 * A rejected shape/root above has not accessed or changed any payload. */
	fki_aes_wipe(page + LINUX64_AES_KEY_OFFSET, LINUX64_AES_KEY_MAX);
	fki_aes_wipe(page + LINUX64_AES_IV_OFFSET, LINUX64_AES_BLOCK_BYTES);
	if (err)
		fki_aes_wipe(page + LINUX64_AES_DATA_OFFSET, bytes);
	else
		memcpy(page + LINUX64_AES_DATA_OFFSET, scratch.data, bytes);
	ops->clear(ctx);
	fki_aes_wipe(&scratch, sizeof(scratch));
	if (err)
		return err;
	__atomic_store_n((uint64_t *)page,
	    ((uint64_t)LINUX64_CALL_AES_CBC << 32) | bytes, __ATOMIC_RELEASE);
	return 0;
}
#endif
