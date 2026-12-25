/* SPDX-License-Identifier: APSL-2.0 */
/* Compile-only public Darwin x86_64 disk query ABI. No I/O is performed. */
#include <sys/types.h>
#include <sys/disk.h>
#include <stddef.h>

#if !defined(__APPLE__) || !defined(__x86_64__) || !defined(__LP64__)
#error Expected Darwin x86_64 LP64, not a Linux host or another target
#endif

_Static_assert(sizeof(void *) == 8 && sizeof(uint64_t) == 8 && sizeof(uint32_t) == 4,
               "Darwin LP64 scalar sizes");

#define LAYOUT(type, size, alignment) \
    _Static_assert(sizeof(type) == (size), #type " size"); \
    _Static_assert(_Alignof(type) == (alignment), #type " alignment")
#define FIELD(type, field, offset) \
    _Static_assert(offsetof(type, field) == (offset), #type "." #field " offset")
#define QUERY(name, value, length) \
    _Static_assert((name) == (value), #name " command"); \
    _Static_assert(IOCPARM_LEN(name) == (length), #name " parameter length")

LAYOUT(dk_extent_t, 16, 8);
FIELD(dk_extent_t, offset, 0);
FIELD(dk_extent_t, length, 8);

LAYOUT(dk_firmware_path_t, 128, 1);
FIELD(dk_firmware_path_t, path, 0);

LAYOUT(dk_format_capacity_t, 16, 8);
FIELD(dk_format_capacity_t, blockCount, 0);
FIELD(dk_format_capacity_t, blockSize, 8);
FIELD(dk_format_capacity_t, reserved0096, 12);

LAYOUT(dk_format_capacities_t, 16, 8);
FIELD(dk_format_capacities_t, capacities, 0);
FIELD(dk_format_capacities_t, capacitiesCount, 8);
FIELD(dk_format_capacities_t, reserved0096, 12);

LAYOUT(dk_provision_extent_t, 24, 8);
FIELD(dk_provision_extent_t, offset, 0);
FIELD(dk_provision_extent_t, length, 8);
FIELD(dk_provision_extent_t, provisionType, 16);
FIELD(dk_provision_extent_t, reserved, 17);

LAYOUT(dk_provision_status_t, 40, 8);
FIELD(dk_provision_status_t, offset, 0);
FIELD(dk_provision_status_t, length, 8);
FIELD(dk_provision_status_t, options, 16);
FIELD(dk_provision_status_t, reserved, 24);
FIELD(dk_provision_status_t, extentsCount, 28);
FIELD(dk_provision_status_t, extents, 32);

LAYOUT(dk_error_description_t, 32, 8);
FIELD(dk_error_description_t, options, 0);
FIELD(dk_error_description_t, reserved, 8);
FIELD(dk_error_description_t, description_size, 16);
FIELD(dk_error_description_t, description, 24);

/* Query commands only; compare literal Darwin ioctl encodings, including
 * encoded parameter width, independent of the selected header view. */
QUERY(DKIOCGETFORMATCAPACITIES,           0xc010641au, 16);
QUERY(DKIOCGETBLOCKSIZE,                  0x40046418u, 4);
QUERY(DKIOCGETBLOCKCOUNT,                 0x40086419u, 8);
QUERY(DKIOCGETFIRMWAREPATH,               0x4080641cu, 128);
QUERY(DKIOCISFORMATTED,                   0x40046417u, 4);
QUERY(DKIOCISWRITABLE,                    0x4004641du, 4);
QUERY(DKIOCGETLOCATION,                   0x40086421u, 8);
QUERY(DKIOCGETMAXBLOCKCOUNTREAD,          0x40086440u, 8);
QUERY(DKIOCGETMAXBYTECOUNTREAD,           0x40086446u, 8);
QUERY(DKIOCGETMAXSEGMENTCOUNTREAD,        0x40086442u, 8);
QUERY(DKIOCGETMAXSEGMENTBYTECOUNTREAD,    0x40086444u, 8);
QUERY(DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT,0x4008644au, 8);
QUERY(DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT,0x4008644bu, 8);
QUERY(DKIOCGETFEATURES,                   0x4004644cu, 4);
QUERY(DKIOCGETPHYSICALBLOCKSIZE,          0x4004644du, 4);
QUERY(DKIOCGETCOMMANDPOOLSIZE,            0x4004644eu, 4);
QUERY(DKIOCGETPROVISIONSTATUS,            0xc028644fu, 40);
QUERY(DKIOCGETERRORDESCRIPTION,           0x40206450u, 32);
