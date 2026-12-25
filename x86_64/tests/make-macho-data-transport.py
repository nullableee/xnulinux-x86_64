#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Generate a fixed, original Mach-O data object in a private FAT16 fixture.

This separate diagnostic image replaces the old fixture's sole 49-byte text
file with a single inert 8.3 object. No boot code, executable sections,
entry point, relocations, symbols, signature, libraries or system files.
The only segment has read-only initial and maximum protections. Neither
this object nor its enclosing volume should be executed or mounted.

Generation is purely in memory; no arbitrary input/output paths or devices.
Other consumers must opt in and independently pin both exact digests.
"""
import hashlib
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OBJECT_BYTES = 1208
OBJECT_SHA256 = "0cdb30f1162ee5f77cd05bd777f23b70b1c8fc1aed82ae916227bddde7201301"
IMAGE_BYTES = 16 * 1024 * 1024
IMAGE_SHA256 = "8b1bc001c8b6414ee839b98aafc5548b66e472f017a236c22fd11669b85d7ea0"
FILENAME = b"MACHODATOBJ"


def generate_object():
    """Return original x86_64 MH_OBJECT bytes containing only ordinary data."""
    data = bytearray(1024)
    for offset, marker in (
        (0, b"XNULinux original Mach-O data fixture.\n"),
        (328, b"DATA-BOUNDARY-1\n"),
        (840, b"DATA-BOUNDARY-2\n"),
        (1011, b"END-OF-DATA.\n"),
    ):
        data[offset:offset + len(marker)] = marker
    # mach_header_64: x86_64, CPU_SUBTYPE_X86_64_ALL, MH_OBJECT,
    # one command of 152 bytes, no flags, no reserved bits.
    header = struct.pack("<8I", 0xfeedfacf, 0x01000007, 3, 1, 1, 152, 0, 0)
    # segment_command_64: unnamed MH_OBJECT segment, file data at offset
    # 184 (32 + 72 + 80), read-only protections, one section.
    segment = struct.pack("<II16sQQQQIIII",
                          0x19, 152, b"", 0, len(data), 184, len(data), 1, 1, 1, 0)
    # section_64: regular __DATA,__const, aligned to 8, no relocations
    # or instruction attributes. Zero in all reserved fields.
    section = struct.pack("<16s16sQQ8I", b"__const", b"__DATA", 0, len(data),
                          184, 3, 0, 0, 0, 0, 0, 0)
    result = header + segment + section + data
    if len(result) != OBJECT_BYTES or hashlib.sha256(result).hexdigest() != OBJECT_SHA256:
        raise ValueError("unexpected generated original Mach-O object")
    return result


def generate():
    """Return exact deterministic 16 MiB FAT16 bytes; never save an image."""
    # Reuse the canonical already pinned inert volume's geometry and metadata
    # helpers rather than duplicating FAT headers or modifying the old source.
    base = runpy.run_path(str(HERE / "make-fat-transport.py"))
    original = base["generate"]()
    if (len(original) != IMAGE_BYTES or hashlib.sha256(original).hexdigest() !=
            "469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"):
        raise ValueError("unexpected original FAT16 geometry")
    image = bytearray(original)
    del original
    obj = generate_object()
    # Two allocated clusters 2 -> 3 -> EOC in both FAT copies; no second
    # file, no new geometry, unchanged volume label and clean FAT state.
    for fat in (base["FAT1"], base["FAT2"]):
        struct.pack_into("<2H", image, fat + 4, 3, 0xffff)
    base["_entry"](image, base["ROOT"] + 32, FILENAME, 0x21, 2, len(obj))
    data_start = base["DATA"]
    image[data_start:data_start + len(obj)] = obj
    result = bytes(image)
    if len(result) != IMAGE_BYTES or hashlib.sha256(result).hexdigest() != IMAGE_SHA256:
        raise ValueError("unexpected Mach-O data-only FAT16 fixture")
    return result


if __name__ == "__main__":
    generate()
    print(f"Mach-O data object {OBJECT_BYTES} bytes; SHA256 {OBJECT_SHA256}")
    print(f"FAT16 image {IMAGE_BYTES} bytes; SHA256 {IMAGE_SHA256}")
