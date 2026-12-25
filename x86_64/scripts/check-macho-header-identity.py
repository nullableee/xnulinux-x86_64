#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compare a thin Mach-O's declared identity with two caller-supplied records.

Only the outer header, load-command envelopes and public LC_UUID,
LC_BUILD_VERSION and LC_VERSION_MIN_* identity fields are read. Tool records,
other command bodies, sections and referenced payloads are not read. There is
no loading, relocation, signing, or authorization. See synthetic tests for
the version-1 expectation and input-receipt schemas. Source/SDK identifiers
are compared as declarations; they are not extracted from the Mach-O and do
not authenticate or attest the build.
"""

import argparse
import json
import os
import re
import stat
import struct
import sys
import uuid


# Public Mach-O definitions: apple-oss-distributions/xnu, EXTERNAL_HEADERS
# /mach-o/loader.h, and LLVM BinaryFormat/MachO.h/MachO.def.
CPU_NAMES = {0x01000007: "x86_64", 0x0100000C: "arm64"}
# Legacy commands encode an OS family, not a simulator/device distinction.
# For non-macOS legacy rows, receipt platform identity remains unproven.
LEGACY = {0x24: 1, 0x25: 2, 0x2F: 3, 0x30: 4}
HEADER = struct.Struct("<8I")
MAX_COMMANDS = 4096
MAX_TABLE = 16 * 1024 * 1024
MAX_JSON = 64 * 1024


class IdentityError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise IdentityError(reason)


class Reader:
    """Regular inode only; no final-component symlink or device/FIFO I/O."""

    def __init__(self, path):
        checked = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            require(stat.S_ISREG(os.fstat(checked).st_mode),
                    "selected input is not a regular file")
            self.fd = os.open(f"/proc/self/fd/{checked}", os.O_RDONLY | os.O_CLOEXEC)
        finally:
            os.close(checked)
        try:
            self.before = os.fstat(self.fd)
            self.size = self.before.st_size
            self.read_bytes = 0
        except BaseException:
            os.close(self.fd)
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def read(self, offset, length):
        require(0 <= offset <= self.size and 0 <= length <= self.size - offset,
                "metadata range exceeds file size")
        self.read_bytes += length
        raw = os.pread(self.fd, length, offset)
        require(len(raw) == length, "short metadata read")
        return raw

    def verify_unchanged(self):
        after = os.fstat(self.fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(self.before, k) == getattr(after, k) for k in fields),
                "input changed during metadata read")


def packed(raw):
    return f"{raw >> 16}.{(raw >> 8) & 255}.{raw & 255}"


def header_identity(path):
    with Reader(path) as reader:
        magic, cpu, subtype, ft, count, size, _, _ = HEADER.unpack(reader.read(0, HEADER.size))
        require(magic == 0xFEEDFACF and cpu in CPU_NAMES,
                "expected thin little-endian Mach-O64 x86_64 or arm64")
        require(count <= MAX_COMMANDS and size <= MAX_TABLE and size % 8 == 0
                and count <= size // 8 and size <= reader.size - HEADER.size,
                "invalid load-command envelope")
        cursor, end = HEADER.size, HEADER.size + size
        image_uuid, versions = None, {}
        for _ in range(count):
            require(cursor <= end - 8, "truncated command envelope")
            lc, length = struct.unpack("<II", reader.read(cursor, 8))
            require(8 <= length <= end - cursor and length % 8 == 0,
                    "invalid command envelope length")
            if lc == 0x1B:  # LC_UUID
                require(length == 24 and image_uuid is None, "duplicate or malformed UUID")
                image_uuid = str(uuid.UUID(bytes=reader.read(cursor + 8, 16)))
            elif lc == 0x32 or lc in LEGACY:
                if lc == 0x32:  # LC_BUILD_VERSION
                    require(length >= 24, "short build-version command")
                    platform, minimum, sdk, ntools = struct.unpack(
                        "<4I", reader.read(cursor + 8, 16))
                    require(length == 24 + ntools * 8, "invalid build-version tool count")
                    encoding = "LC_BUILD_VERSION"
                else:
                    require(length == 16, "malformed legacy version command")
                    minimum, sdk = struct.unpack("<II", reader.read(cursor + 8, 8))
                    platform, encoding = LEGACY[lc], "LC_VERSION_MIN"
                require(platform != 0 and platform not in versions,
                        "missing or duplicate version platform")
                versions[platform] = {"platform": platform, "encoding": encoding,
                                      "minimum_os": packed(minimum), "sdk": packed(sdk)}
            cursor += length  # Deliberately skip all unselected bodies.
        require(cursor == end, "trailing load-command bytes")
        reader.verify_unchanged()
        return ({"architecture": CPU_NAMES[cpu], "cpu_subtype": subtype,
                 "file_type": ft, "uuid": image_uuid,
                 "versions": [versions[k] for k in sorted(versions)]}, reader.read_bytes)


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON field")
        out[key] = value
    return out


def read_record(path):
    with Reader(path) as reader:
        require(reader.size <= MAX_JSON, "identity record exceeds byte budget")
        raw = reader.read(0, reader.size)
        reader.verify_unchanged()
    return json.loads(raw, object_pairs_hook=unique_object)


def fields(obj, keys):
    require(type(obj) is dict and obj.keys() == set(keys), "unexpected identity-record fields")


def uint32(value):
    require(type(value) is int and 0 <= value <= 0xFFFFFFFF, "invalid integer field")


def string(value, regex):
    require(type(value) is str and re.fullmatch(regex, value) is not None, "invalid record string")


def version(value):
    string(value, r"(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})")
    major, minor, patch = (int(x) for x in value.split("."))
    require(major <= 65535 and minor <= 255 and patch <= 255, "invalid packed-version field")


def normalize_identity(value):
    fields(value, ("architecture", "cpu_subtype", "file_type", "uuid", "versions"))
    require(value["architecture"] in CPU_NAMES.values(), "unexpected architecture field")
    uint32(value["cpu_subtype"])
    uint32(value["file_type"])
    if value["uuid"] is not None:
        string(value["uuid"], r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    rows = value["versions"]
    require(type(rows) is list and len(rows) <= MAX_COMMANDS, "invalid version-record array")
    seen = set()
    for row in rows:
        fields(row, ("platform", "encoding", "minimum_os", "sdk"))
        uint32(row["platform"])
        require(row["platform"] != 0 and row["platform"] not in seen,
                "missing or duplicate declared platform")
        seen.add(row["platform"])
        require(row["encoding"] in ("LC_BUILD_VERSION", "LC_VERSION_MIN"), "unknown version encoding")
        require(row["encoding"] != "LC_VERSION_MIN" or row["platform"] in LEGACY.values(),
                "unsupported legacy platform")
        version(row["minimum_os"])
        version(row["sdk"])
    return {**value, "versions": sorted(rows, key=lambda x: x["platform"])}


def validate_inputs(value):
    fields(value, ("source_tag", "source_commit", "sdk_package_sha256", "sdk_build",
                   "sdk_platform", "sdk_version"))
    for key in ("source_tag", "sdk_build"):
        string(value[key], r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
    string(value["source_commit"], r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
    string(value["sdk_package_sha256"], r"[0-9a-f]{64}")
    uint32(value["sdk_platform"])
    require(value["sdk_platform"] != 0, "missing declared SDK platform")
    version(value["sdk_version"])


def compare(image, expectation, receipt):
    fields(expectation, ("schema_version", "identity", "inputs"))
    fields(receipt, ("schema_version", "inputs"))
    require(all(type(rec["schema_version"]) is int and rec["schema_version"] == 1
                for rec in (expectation, receipt)), "unsupported identity-record version")
    expected = normalize_identity(expectation["identity"])
    for rec in (expectation, receipt):
        validate_inputs(rec["inputs"])
    actual, read_bytes = header_identity(image)
    mismatches = [k for k in expected if expected[k] != actual[k]]
    inputs = receipt["inputs"]
    input_mismatches = sorted(k for k in inputs if inputs[k] != expectation["inputs"][k])
    row = next((r for r in actual["versions"] if r["platform"] == inputs["sdk_platform"]), None)
    if row is None or row["sdk"] == "0.0.0":
        sdk_relation = "not_declared"
    elif row["sdk"] != inputs["sdk_version"]:
        sdk_relation = "differs"
    elif row["encoding"] == "LC_VERSION_MIN" and row["platform"] != 1:
        sdk_relation = "legacy_platform_family_only"
    else:
        sdk_relation = "agrees"
    uuid_known = actual["uuid"] not in (None, "00000000-0000-0000-0000-000000000000")
    status = ("declared_metadata_differs" if mismatches or input_mismatches or sdk_relation == "differs"
              else "incomplete" if sdk_relation != "agrees" or not uuid_known
              else "declared_metadata_agrees")
    return {"report_version": 1, "status": status, "image_identity": actual,
            "header_bytes_read": read_bytes, "header_mismatch_fields": sorted(mismatches),
            "input_receipt_mismatch_fields": input_mismatches, "header_sdk_relation": sdk_relation,
            "source_provenance_authenticated": False,
            "runtime_compatibility_established": False, "trust_established": False,
            "limitations": ["Only selected outer load-command identity fields were inspected.",
                            "Input records are caller-supplied and not authenticated or tied to image bytes.",
                            "This is neither full Mach-O validation nor executable authorization."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="explicit local thin Mach-O")
    parser.add_argument("expectation", help="explicit JSON expectation")
    parser.add_argument("receipt", help="explicit JSON input receipt")
    args = parser.parse_args()
    try:
        report = compare(args.image, read_record(args.expectation), read_record(args.receipt))
    except (OSError, ValueError, OverflowError, RecursionError, TypeError) as exc:
        # Do not echo paths, receipt values, or raw input content.
        print("identity check rejected input: " + (str(exc) if isinstance(exc, IdentityError)
                                                  else type(exc).__name__), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0 if report["status"] == "declared_metadata_agrees" else 1


if __name__ == "__main__":
    sys.exit(main())
