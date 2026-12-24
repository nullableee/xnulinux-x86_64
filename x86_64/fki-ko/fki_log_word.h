/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_LOG_WORD_H
#define FKI_LOG_WORD_H

#include "../include/linux64_abi_x86_64.h"

/* Prefix plus text and newline must fit a 256-byte trace-ring record. */
#define FKI_LOG_WORD_LINE_MAX 240u
struct fki_log_word_line {
	unsigned int len;
	char text[FKI_LOG_WORD_LINE_MAX];
};

typedef void (*fki_log_word_emit_fn)(const char *, unsigned int);

static inline void fki_log_word_flush(struct fki_log_word_line *line,
	fki_log_word_emit_fn emit)
{
	if (line->len) {
		emit(line->text, line->len);
		line->len = 0;
	}
}

/* Input is two scalars, never guest memory. Return 0 for invalid framing;
 * otherwise consume at most eight bytes. No allocation, I/O, or blocking. */
static inline int fki_log_word_feed(struct fki_log_word_line *line,
	unsigned long word, unsigned long framing, fki_log_word_emit_fn emit)
{
	unsigned int n = framing & LINUX64_LOG_WORD_COUNT_MASK;
	unsigned int i;

	if ((framing & ~(unsigned long)(LINUX64_LOG_WORD_COUNT_MASK |
	    LINUX64_LOG_WORD_FLUSH)) || n > LINUX64_LOG_WORD_MAX ||
	    (!n && !(framing & LINUX64_LOG_WORD_FLUSH)))
		return 0;

	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)(word >> (8 * i));

		if (c == '\n') {
			fki_log_word_flush(line, emit);
			continue;
		}
		if (c == '\r' || !c)
			continue;
		/* Do not inject terminal control/escape bytes into host logs. */
		if ((c < 0x20 && c != '\t') || c == 0x7f)
			c = '?';
		line->text[line->len++] = (char)c;
		if (line->len == FKI_LOG_WORD_LINE_MAX)
			fki_log_word_flush(line, emit);
	}
	if (framing & LINUX64_LOG_WORD_FLUSH)
		fki_log_word_flush(line, emit);
	return 1;
}

#endif
