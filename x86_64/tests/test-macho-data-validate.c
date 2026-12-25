/* SPDX-License-Identifier: APSL-2.0 */
/* Host-only test of the strict original inert metadata/data fixture. */
#include "macho-data-validate.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    HEADER = XNU_MACHO_DATA_HEADER_BYTES,
    PAYLOAD = XNU_MACHO_DATA_PAYLOAD_BYTES,
    OBJECT = XNU_MACHO_DATA_OBJECT_BYTES
};

int main(void)
{
    uint8_t original[OBJECT];
    assert(fread(original, 1, sizeof(original), stdin) == sizeof(original));
    assert(fgetc(stdin) == EOF);

    assert(xnu_macho_data_validate_header(original, HEADER, OBJECT));
    assert(xnu_macho_data_validate_payload(original + HEADER, PAYLOAD));

    /* Exact byte access must not assume a naturally aligned input buffer. */
    for (size_t shift = 0; shift < 16; ++shift) {
        uint8_t guarded[OBJECT + 16];
        memset(guarded, 0xa5, sizeof(guarded));
        memcpy(guarded + shift, original, OBJECT);
        assert(xnu_macho_data_validate_header(guarded + shift, HEADER, OBJECT));
        assert(xnu_macho_data_validate_payload(guarded + shift + HEADER, PAYLOAD));
        assert(!memcmp(guarded + shift, original, OBJECT));
        for (size_t i = 0; i < shift; ++i) assert(guarded[i] == 0xa5);
        for (size_t i = shift + OBJECT; i < sizeof(guarded); ++i) {
            assert(guarded[i] == 0xa5);
        }
    }

    /* Supply actual short allocations, not only a short logical length on
     * an otherwise full-sized object. ASan can detect an unintended read. */
    for (size_t n = 0; n < HEADER; ++n) {
        uint8_t *short_header = malloc(n ? n : 1);
        assert(short_header);
        memcpy(short_header, original, n);
        assert(!xnu_macho_data_validate_header(short_header, n, OBJECT));
        free(short_header);
    }
    for (size_t n = 0; n < PAYLOAD; ++n) {
        uint8_t *short_payload = malloc(n ? n : 1);
        assert(short_payload);
        memcpy(short_payload, original + HEADER, n);
        assert(!xnu_macho_data_validate_payload(short_payload, n));
        free(short_payload);
    }

    const uint64_t bad_file_sizes[] = {0, HEADER, OBJECT - 1, OBJECT + 1, UINT64_MAX};
    for (size_t i = 0; i < sizeof(bad_file_sizes) / sizeof(bad_file_sizes[0]); ++i) {
        assert(!xnu_macho_data_validate_header(original, HEADER, bad_file_sizes[i]));
    }
    assert(!xnu_macho_data_validate_header(NULL, HEADER, OBJECT));
    assert(!xnu_macho_data_validate_payload(NULL, PAYLOAD));
    for (size_t n = HEADER + 1; n <= OBJECT; ++n) {
        assert(!xnu_macho_data_validate_header(original, n, OBJECT));
    }
    uint8_t long_payload[PAYLOAD + 16];
    memcpy(long_payload, original + HEADER, PAYLOAD);
    memset(long_payload + PAYLOAD, 0, 16);
    for (size_t n = PAYLOAD + 1; n <= sizeof(long_payload); ++n) {
        assert(!xnu_macho_data_validate_payload(long_payload, n));
    }
    puts("PASS: exact-length validation, 1,208 short allocations, oversized inputs, "
         "null inputs and 16 alignment offsets");

    /* Every bit of the strictly fixed header and payload is specified.
     * Flip one bit at a time in a private copy and restore it immediately.
     * These are inert bytes for the data-only validator, never loaded. */
    uint8_t candidate[OBJECT];
    memcpy(candidate, original, OBJECT);
    for (size_t i = 0; i < HEADER; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            candidate[i] ^= (uint8_t)(1u << bit);
            assert(!xnu_macho_data_validate_header(candidate, HEADER, OBJECT));
            assert(xnu_macho_data_validate_payload(candidate + HEADER, PAYLOAD));
            candidate[i] ^= (uint8_t)(1u << bit);
        }
    }
    for (size_t i = HEADER; i < OBJECT; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            candidate[i] ^= (uint8_t)(1u << bit);
            assert(xnu_macho_data_validate_header(candidate, HEADER, OBJECT));
            assert(!xnu_macho_data_validate_payload(candidate + HEADER, PAYLOAD));
            candidate[i] ^= (uint8_t)(1u << bit);
        }
    }
    assert(!memcmp(candidate, original, OBJECT));
    assert(xnu_macho_data_validate_header(candidate, HEADER, OBJECT));
    assert(xnu_macho_data_validate_payload(candidate + HEADER, PAYLOAD));
    puts("PASS: all 1,472 header and 8,192 payload single-bit changes rejected");
    return 0;
}
