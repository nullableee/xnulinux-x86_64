/* SPDX-License-Identifier: APSL-2.0 */
#ifndef XNU_MACHO_DATA_VALIDATE_H
#define XNU_MACHO_DATA_VALIDATE_H
#include <stddef.h>
#include <stdint.h>

/* Strict independent validation of exactly one original data-only test
 * object's bounded command table and payload. NOT a Mach-O loader, code
 * signature check, general parser, or execution authorization. */
#define XNU_MACHO_DATA_OBJECT_BYTES 1208u
#define XNU_MACHO_DATA_HEADER_BYTES 184u
#define XNU_MACHO_DATA_PAYLOAD_BYTES 1024u

static inline uint32_t
xnu_mdo_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
xnu_mdo_le64(const uint8_t *p)
{
    return xnu_mdo_le32(p) | ((uint64_t)xnu_mdo_le32(p + 4) << 32);
}

static inline int
xnu_mdo_padded_name(const uint8_t *p, const char *name, size_t length)
{
    if (length > 16) return 0;
    for (size_t i = 0; i < 16; ++i) {
        if (p[i] != (i < length ? (uint8_t)name[i] : 0)) return 0;
    }
    return 1;
}

static inline int
xnu_macho_data_validate_header(const uint8_t *p, size_t available, uint64_t file_size)
{
    if (!p || available != XNU_MACHO_DATA_HEADER_BYTES || file_size != XNU_MACHO_DATA_OBJECT_BYTES)
        return 0;
    /* mach_header_64: native LE x86_64 MH_OBJECT, exactly one command,
     * exact table size, no flags or reserved bits. The entire fixed
     * command region is present before any following field is read. */
    if (xnu_mdo_le32(p) != 0xfeedfacfu || xnu_mdo_le32(p+4) != 0x01000007u ||
        xnu_mdo_le32(p+8) != 3 || xnu_mdo_le32(p+12) != 1 ||
        xnu_mdo_le32(p+16) != 1 || xnu_mdo_le32(p+20) != 152 ||
        xnu_mdo_le32(p+24) != 0 || xnu_mdo_le32(p+28) != 0)
        return 0;
    /* LC_SEGMENT_64: 72-byte command + precisely one 80-byte section,
     * unnamed object segment, read-only (no exec/write), no flags. */
    const uint8_t *sg = p + 32;
    if (xnu_mdo_le32(sg) != 0x19 || xnu_mdo_le32(sg+4) != 152 ||
        !xnu_mdo_padded_name(sg+8, "", 0) || xnu_mdo_le64(sg+24) != 0 ||
        xnu_mdo_le64(sg+32) != XNU_MACHO_DATA_PAYLOAD_BYTES ||
        xnu_mdo_le64(sg+40) != XNU_MACHO_DATA_HEADER_BYTES ||
        xnu_mdo_le64(sg+48) != XNU_MACHO_DATA_PAYLOAD_BYTES ||
        xnu_mdo_le32(sg+56) != 1 || xnu_mdo_le32(sg+60) != 1 ||
        xnu_mdo_le32(sg+64) != 1 || xnu_mdo_le32(sg+68) != 0)
        return 0;
    /* The only section is S_REGULAR data, with no instruction, reloc,
     * initializer or other flags, no relocation table, no reserved bits.
     * Require the exact end-of-file range without overflow. */
    const uint8_t *sc = sg + 72;
    uint32_t off = xnu_mdo_le32(sc+48);
    uint64_t size = xnu_mdo_le64(sc+40);
    if (!xnu_mdo_padded_name(sc, "__const", 7) || !xnu_mdo_padded_name(sc+16, "__DATA", 6) ||
        xnu_mdo_le64(sc+32) != 0 || size != XNU_MACHO_DATA_PAYLOAD_BYTES ||
        off != XNU_MACHO_DATA_HEADER_BYTES || off > file_size || size != file_size - off ||
        xnu_mdo_le32(sc+52) != 3 || xnu_mdo_le32(sc+56) != 0 || xnu_mdo_le32(sc+60) != 0 ||
        xnu_mdo_le32(sc+64) != 0 || xnu_mdo_le32(sc+68) != 0 ||
        xnu_mdo_le32(sc+72) != 0 || xnu_mdo_le32(sc+76) != 0)
        return 0;
    return 1;
}

static inline int
xnu_macho_data_validate_payload(const uint8_t *p, size_t size)
{
    static const char a[] = "XNULinux original Mach-O data fixture.\n";
    static const char b[] = "DATA-BOUNDARY-1\n";
    static const char c[] = "DATA-BOUNDARY-2\n";
    static const char d[] = "END-OF-DATA.\n";
    if (!p || size != XNU_MACHO_DATA_PAYLOAD_BYTES) return 0;
    for (size_t i = 0; i < size; ++i) {
        uint8_t expected = 0;
        if (i < sizeof(a)-1) expected = (uint8_t)a[i];
        else if (i >= 328 && i-328 < sizeof(b)-1) expected = (uint8_t)b[i-328];
        else if (i >= 840 && i-840 < sizeof(c)-1) expected = (uint8_t)c[i-840];
        else if (i >= 1011 && i-1011 < sizeof(d)-1) expected = (uint8_t)d[i-1011];
        if (p[i] != expected) return 0;
    }
    return 1;
}
#endif
