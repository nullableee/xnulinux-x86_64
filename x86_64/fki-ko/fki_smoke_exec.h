/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FKI_SMOKE_EXEC_H
#define FKI_SMOKE_EXEC_H

/* Exact original test artifact from tests/make-smoke-exec.py. This fixed
 * pin is not a guest or module parameter, path, trust cache or Apple code
 * signature. Native XNU still handles its ordinary executable policy. */
#define FKI_SMOKE_EXEC_NAME "xnulinux-smoke-exec-ramdisk.bin"
#define FKI_SMOKE_EXEC_BYTES 65536u
static const unsigned char fki_smoke_exec_sha256[32] = {
	0x83, 0xc8, 0xa0, 0x09, 0x9e, 0xe4, 0xd4, 0x26,
	0x81, 0x61, 0xe9, 0x68, 0xdf, 0xe0, 0xc7, 0x3e,
	0x70, 0x18, 0x7b, 0x72, 0xfb, 0x8b, 0x48, 0x6f,
	0xd4, 0xea, 0x62, 0x3b, 0x56, 0x85, 0xc8, 0x2c,
};
#endif
