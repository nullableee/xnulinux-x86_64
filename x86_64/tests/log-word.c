/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../fki-ko/fki_log_word.h"

static char lines[8][FKI_LOG_WORD_LINE_MAX];
static unsigned int len[8];
static unsigned int seen;

static void emit(const char *text, unsigned int n)
{
	assert(seen < 8 && n <= FKI_LOG_WORD_LINE_MAX);
	memcpy(lines[seen], text, n);
	len[seen++] = n;
}

static unsigned long pack(const char *s, unsigned int n)
{
	unsigned long word = 0;
	assert(n <= LINUX64_LOG_WORD_MAX);
	for (unsigned int i = 0; i < n; i++)
		word |= (unsigned long)(unsigned char)s[i] << (8 * i);
	return word;
}

int main(void)
{
	struct fki_log_word_line a = {0}, b = {0};

	assert(fki_log_word_feed(&a, pack("hello ", 6), 6, emit));
	assert(seen == 0 && a.len == 6);
	assert(fki_log_word_feed(&b, pack("CPU2\n", 5), 5, emit));
	assert(seen == 1 && len[0] == 4 && !memcmp(lines[0], "CPU2", 4));
	assert(!fki_log_word_feed(&a, ~0UL, 9, emit));
	assert(!fki_log_word_feed(&a, ~0UL, 0x200 | 1, emit));
	assert(!fki_log_word_feed(&a, 0, 0, emit));
	assert(seen == 1 && a.len == 6);
	assert(fki_log_word_feed(&a, pack("world\n\r", 7), 7, emit));
	assert(seen == 2 && len[1] == 11 && !memcmp(lines[1], "hello world", 11));
	assert(a.len == 0);
	assert(fki_log_word_feed(&a, pack("\x1b\0X\x7f", 4), 4 | LINUX64_LOG_WORD_FLUSH, emit));
	assert(seen == 3 && len[2] == 3 && !memcmp(lines[2], "?X?", 3));
	for (unsigned int i = 0; i < FKI_LOG_WORD_LINE_MAX / 8; i++)
		assert(fki_log_word_feed(&a, pack("xxxxxxxx", 8), 8, emit));
	assert(seen == 4 && len[3] == FKI_LOG_WORD_LINE_MAX && a.len == 0);
	for (unsigned int i = 0; i < len[3]; i++)
		assert(lines[3][i] == 'x');
	assert(fki_log_word_feed(&a, pack("tail", 4), 4, emit));
	assert(fki_log_word_feed(&a, 0, LINUX64_LOG_WORD_FLUSH, emit));
	assert(seen == 5 && len[4] == 4 && !memcmp(lines[4], "tail", 4));
	fki_log_word_flush(&a, emit);
	assert(seen == 5);
	puts("PASS: scalar log chunks, framing, multiline/flush, bounds, sanitization, CPU isolation");
	return 0;
}
