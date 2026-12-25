#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Independent compile-only SDK/deployment metadata regression.

The default self-test examines original numeric Mach-O header fixtures only.
`compile CLANG_PREFIX SDK_ROOT NEW_PRIVATE_DIRECTORY` optionally compiles two
small original C arithmetic objects using the genuine pinned SDK 26.5, with
ordinary deployment flags 26.0 and 26.5. No linking, Mach-O execution,
kernel build, protected component or post-build version-field modification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import stat
import struct
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
MAX_COMMANDS = 64
MAX_COMMAND_BYTES = 65536
MAX_OBJECT = 1024 * 1024
MAGIC, CPU, SUBTYPE, MH_OBJECT = 0xFEEDFACF, 0x01000007, 3, 1
BUILD_VERSION = 0x32
LEGACY_VERSIONS = (0x24, 0x25, 0x2F, 0x30)
SDK_DEPENDENCIES = frozenset(("SDKSettings.json", "usr/include/Availability.h",
                              "usr/include/AvailabilityVersions.h", "usr/include/AvailabilityInternal.h",
                              "usr/include/AvailabilityInternalLegacy.h", "usr/include/TargetConditionals.h"))
SOURCE = """#include <Availability.h>
#include <TargetConditionals.h>
_Static_assert(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ == EXPECTED_MIN, "target driver min");
_Static_assert(__MAC_OS_X_VERSION_MIN_REQUIRED == EXPECTED_MIN, "SDK availability min");
_Static_assert(__MAC_OS_X_VERSION_MAX_ALLOWED == 260500, "SDK max");
_Static_assert(TARGET_OS_OSX && TARGET_CPU_X86_64, "macOS x86_64");
unsigned long fixture(unsigned long a, unsigned long b) { return a + 3UL * b; }
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def version(major, minor):
    return major << 16 | minor << 8


def format_version(n):
    return f"{n >> 16}.{(n >> 8) & 255}.{n & 255}"


def header(raw):
    require(len(raw) == 32, "truncated thin Mach-O header")
    magic, cpu, subtype, kind, ncmds, size, _, reserved = struct.unpack("<8I", raw)
    require((magic, cpu, subtype, kind, reserved) == (MAGIC, CPU, SUBTYPE, MH_OBJECT, 0),
            "expected baseline x86_64 MH_OBJECT")
    require(0 < ncmds <= MAX_COMMANDS and 8 <= size <= MAX_COMMAND_BYTES,
            "load-command bounds")
    return ncmds, size


def metadata(raw, expected_minimum, expected_sdk):
    """Validate just the bounded header/load-command table, never code."""
    ncmds, size = header(raw[:32])
    require(len(raw) == 32 + size, "truncated or extra load-command bytes")
    cursor, found = 32, None
    for _ in range(ncmds):
        require(cursor + 8 <= len(raw), "truncated command header")
        cmd, length = struct.unpack_from("<II", raw, cursor)
        require(length >= 8 and length % 8 == 0 and cursor + length <= len(raw),
                "invalid load-command length")
        require(cmd not in LEGACY_VERSIONS, "unexpected legacy version command")
        if cmd == BUILD_VERSION:
            require(found is None and length >= 24, "duplicate or short LC_BUILD_VERSION")
            platform, minimum, sdk, ntools = struct.unpack_from("<4I", raw, cursor + 8)
            require(ntools <= 8 and length == 24 + ntools * 8, "invalid build-tool table")
            require(platform == 1, "not the macOS platform")
            require(minimum == expected_minimum and sdk == expected_sdk,
                    "declared deployment or SDK version mismatch")
            found = {"platform": "macOS", "minimum_os": format_version(minimum),
                     "sdk": format_version(sdk), "build_tool_count": ntools}
        cursor += length
    require(cursor == len(raw) and found is not None, "missing LC_BUILD_VERSION or trailing table bytes")
    return found


def inspect_object(path, minimum, sdk):
    require(stat.S_ISREG(path.lstat().st_mode), "not a regular diagnostic object")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 32 < st.st_size <= MAX_OBJECT, "object size bounds")
        raw = f.read(32)
        _, size = header(raw)
        record = metadata(raw + f.read(size), minimum, sdk)
        f.seek(0)
        record.update(bytes=st.st_size, sha256=hashlib.file_digest(f, "sha256").hexdigest())
    return record


def dependencies(dep, source, sdk):
    raw = dep.read_text().replace("\\\n", " ")
    _, sep, tail = raw.partition(":")
    require(bool(sep), "missing compiler dependency trace")
    paths = {Path(p).resolve(strict=True) for p in shlex.split(tail)}
    require(source in paths, "missing original fixture dependency")
    paths.remove(source)
    expected = {(sdk / p).resolve(strict=True) for p in SDK_DEPENDENCIES}
    require(all(p.is_relative_to(sdk) for p in expected) and paths == expected,
            "unexpected or missing genuine SDK dependency")
    return len(paths)


def run_compile(prefix, sdk, destination):
    require(os.geteuid() != 0 and sys.platform == "linux", "use an ordinary Linux user")
    prefix, sdk = prefix.resolve(strict=True), sdk.resolve(strict=True)
    require(not os.path.lexists(destination), "destination already exists")
    out = destination.parent.resolve(strict=True) / destination.name
    for p in (prefix, sdk, REPO):
        require(not out.is_relative_to(p) and not p.is_relative_to(out), "destination overlaps input or repository")
    require(not any(os.path.lexists(p / ".git") for p in out.parents), "destination inside Git checkout")
    # Use the same exact record validation as the optional provenance receipt;
    # no separate guessed SDK version or postprocessing of generated bytes.
    provenance = runpy.run_path(str(HERE / "build-input-receipt.py"))
    sdk_meta = provenance["sdk_record"](sdk, provenance["PIN"])
    env = dict(os.environ, LC_ALL="C")
    for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
                "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "COMPILER_PATH", "GCC_EXEC_PREFIX",
                "LIBRARY_PATH", "CCC_OVERRIDE_OPTIONS", "CLANG_CONFIG_FILE"):
        env.pop(key, None)
    subprocess.run(["bash", str(HERE.parent / "build-xnu-clang-linux.sh"), "--verify", "--output", str(prefix)],
                   env=env, check=True, timeout=60)
    out.mkdir(mode=0o700, exist_ok=False)
    src = out / "original.c"
    src.write_text(SOURCE)
    clang = prefix / "bin/clang"
    results = []
    for minor, value in ((0, 260000), (5, 260500)):
        requested = f"26.{minor}"
        obj, dep = out / (requested + ".o"), out / (requested + ".d")
        # EXPECTED_MIN is used only in static assertions. The actual min/sdk
        # values come from Clang's ordinary target flag and genuine sysroot.
        subprocess.run([str(clang), "--target=x86_64-apple-darwin", f"-mmacosx-version-min={requested}",
                        "-isysroot", str(sdk), "-mkernel", "-ffreestanding", "-O2", "-Wall", "-Wextra", "-Werror",
                        f"-DEXPECTED_MIN={value}", "-MD", "-MF", str(dep), "-c", str(src), "-o", str(obj)],
                       env=env, check=True, timeout=60)
        record = inspect_object(obj, version(26, minor), version(26, 5))
        record.update(requested_minimum_os=requested, availability_static_assertions_pass=True,
                      genuine_sdk_dependency_count=dependencies(dep, src, sdk))
        results.append(record)
        print(f"PASS: ordinary min {requested}, MH_OBJECT min {record['minimum_os']}, SDK {record['sdk']}")
    require(results[0]["sha256"] != results[1]["sha256"], "different target versions emitted identical objects")
    receipt = {"sdk_metadata": sdk_meta, "results": results, "linked": False, "target_executed": False,
               "kernel_built": False, "runtime_or_trust_verified": False}
    (out / "metadata.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")


def synthetic(*commands, cpu=CPU, kind=MH_OBJECT, subtype=SUBTYPE, count=None):
    payload = b"".join(commands)
    return struct.pack("<8I", MAGIC, cpu, subtype, kind, len(commands) if count is None else count,
                       len(payload), 0, 0) + payload


def version_command(minimum=version(26, 0), sdk=version(26, 5), platform=1, tools=0):
    return struct.pack("<6I", BUILD_VERSION, 24, platform, minimum, sdk, tools)


class Tests(unittest.TestCase):
    def check(self, raw, minimum=version(26, 0)):
        return metadata(raw, minimum, version(26, 5))

    def reject(self, raw):
        with self.assertRaises(ValueError):
            self.check(raw)

    def test_two_independent_versions(self):
        self.assertEqual(self.check(synthetic(version_command()))["minimum_os"], "26.0.0")
        self.assertEqual(self.check(synthetic(version_command(version(26, 5))), version(26, 5))["sdk"], "26.5.0")

    def test_wrong_version_platform(self):
        self.reject(synthetic(version_command(version(26, 5))))
        self.reject(synthetic(version_command(sdk=version(26, 0))))
        self.reject(synthetic(version_command(sdk=0)))
        self.reject(synthetic(version_command(platform=2)))

    def test_wrong_cpu_subtype_or_filetype(self):
        self.reject(synthetic(version_command(), cpu=0x0100000C))
        self.reject(synthetic(version_command(), subtype=8))
        self.reject(synthetic(version_command(), kind=2))

    def test_bad_table_size_header_and_count(self):
        valid = synthetic(version_command())
        self.reject(valid[:-1])
        self.reject(valid + b"\x00")
        self.reject(valid[:31])
        self.reject(synthetic(version_command(), count=MAX_COMMANDS + 1))
        self.reject(synthetic(version_command(), count=2))
        self.reject(synthetic(version_command(), count=0))

    def test_duplicate_missing_and_legacy(self):
        self.reject(synthetic(version_command(), version_command()))
        self.reject(synthetic(struct.pack("<II", 0x1, 8)))
        self.reject(synthetic(version_command(), struct.pack("<II", 0x24, 8)))

    def test_invalid_load_command_and_tool_count(self):
        self.reject(synthetic(struct.pack("<II", BUILD_VERSION, 8)))
        self.reject(synthetic(struct.pack("<II", 1, 7)))
        self.reject(synthetic(version_command(tools=1)))
        self.reject(synthetic(version_command(tools=9)))


def main():
    if len(sys.argv) == 1 or sys.argv[1:] == ["self-test"]:
        unittest.main(argv=[sys.argv[0]])
        return
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("compile",))
    p.add_argument("clang_prefix", type=Path)
    p.add_argument("sdk_root", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    os.umask(0o077)
    try:
        run_compile(a.clang_prefix, a.sdk_root, a.output)
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        p.exit(2, f"SDK deployment metadata test: {err}\n")


if __name__ == "__main__":
    main()
