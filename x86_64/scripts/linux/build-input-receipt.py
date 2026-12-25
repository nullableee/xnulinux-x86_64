#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Opt-in, offline metadata receipt for the verified 0044 SDK 26.5 build route.

Reads only explicitly supplied regular files to compute bounded digests, two
pinned SDK metadata records, and the repository's public patch sequence.
It does not run tools, scan the SDK, read private header contents for display,
revalidate signatures, apply patches, or build/execute anything. The resulting
JSON contains role names/byte counts/digests, not caller paths or file bytes.
This inventory is not proof that the recorded inputs were used in a past
build, a complete transitive dependency closure, or a runtime/ABI attestation.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import sys

REPO = Path(__file__).resolve().parents[3]
SOURCE_TAG = "xnu-12377.121.6"
REQUIRED_TOOLS = frozenset(("host_cc", "target_c", "target_cxx", "linker", "mig", "migcom", "iig"))
OPTIONAL_TOOLS = frozenset(("tcsh", "make", "flex", "bison", "m4", "python", "gawk", "git",
                            "llvm_ar", "llvm_nm", "llvm_readobj", "llvm_objdump"))
CCTOOLS = ("ar", "ranlib", "lipo", "nm", "strip", "libtool", "otool", "nmedit",
           "unifdef", "dsymutil", "codesign_allocate")
HOST_LIBS = ("libmacho.a", "libstuff.a")
PRIOR_ROLES = frozenset(("sdk_extraction", "kdk_header_stage", "source_derivative",
                         "firehose_stage", "mockfs_config", "iig_reference_kernel"))
MAX_TOOL = 1024 * 1024 * 1024
MAX_PATCH = 8 * 1024 * 1024
MAX_PRIOR = 64 * 1024 * 1024
SDK_JSON = "SDKSettings.json"
SDK_PLIST = "System/Library/CoreServices/SystemVersion.plist"
HOST_PATCHES = ("host-setup.patch", "driverkit-export.patch")


@dataclass(frozen=True)
class Profile:
    patch_count: int
    source: tuple
    sdk_settings: tuple
    sdk_system: tuple
    runtimes: dict
    sdk_version: str = "26.5"
    sdk_build: str = "25F70"


PIN = Profile(
    44,
    (18026277, "3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c"),
    (7774, "f8d005f09381389167f9e0aeaa169bc9e7dff162ef22ca2fd8e98df7ff1acafe"),
    (599, "4fc59201cb9979797ab3158c8ddfa20b4a0be0cdc2b34f2942b65f395fc0ea76"),
    {
        "profile": (17976, "3c9019666e697a5ce5f4a7b7f6d6c411e58c33fedccb9d08ff5d526236b91a5f"),
        "builtins": (1320, "d94f95ff961b260f29f8bee55eaef43eeb2d413288f8d4edf5bafd314b739f16"),
        "firehose_archive": (6048, "84cec280e97c841864d9bc2dfe32c6321819403c322f460d9fbd9a361e70a355"),
        "firehose_header": (2582, "14be8d31d66882894037431ec5df75a88e39e2100e8246a7df20ac2f708b6cb2"),
    },
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def file_record(path, role, limit, *, expected=None, capture=False, tool_alias=False):
    """Use a finite regular-file read, report only size and digest.

    Tool names may be symlinks to installed executable files (e.g. clang++).
    Other input file symlinks are rejected; never publish their targets.
    Only the tiny pinned SDK settings records request capture for parsing.
    """
    try:
        p = path.resolve(strict=True) if tool_alias else path
        initial = p.lstat()
        require(stat.S_ISREG(initial.st_mode), f"{role}: expected regular file")
        require(0 < initial.st_size <= limit, f"{role}: file size outside bound")
        if expected is not None:
            require(initial.st_size == expected[0], f"{role}: pinned size mismatch")
        with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            before = os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode) and identity(before) == identity(initial),
                    f"{role}: source changed before read")
            if capture:
                require(limit <= 65536, f"{role}: metadata capture bound exceeded")
                content = f.read(before.st_size + 1)
                require(len(content) == before.st_size, f"{role}: short or changed file")
                digest = hashlib.sha256(content).hexdigest()
            else:
                # Explicit byte-count bound also handles growth during read.
                content = None
                remain, h = before.st_size, hashlib.sha256()
                while remain:
                    chunk = f.read(min(remain, 1024 * 1024))
                    require(bool(chunk), f"{role}: short file")
                    h.update(chunk)
                    remain -= len(chunk)
                require(not f.read(1), f"{role}: file grew during read")
                digest = h.hexdigest()
            require(identity(os.fstat(f.fileno())) == identity(before) == identity(p.lstat()),
                    f"{role}: file changed during read")
        if tool_alias:
            require(path.resolve(strict=True) == p, f"{role}: tool alias changed during read")
        if expected is not None:
            require(digest == expected[1], f"{role}: pinned SHA-256 mismatch")
        return {"bytes": before.st_size, "sha256": digest}, content
    except (OSError, RuntimeError):
        # Never echo exception paths, access tokens or path contents.
        raise ValueError(f"{role}: unable to read declared input") from None


def directory(path, role):
    try:
        p = path.resolve(strict=True)
        require(p.is_dir(), f"{role}: expected directory")
        return p
    except (OSError, RuntimeError):
        raise ValueError(f"{role}: unable to open declared directory") from None


def sdk_record(sdk, profile):
    sdk = directory(sdk, "sdk")
    # The only private metadata decoded consists of these two specific bounded
    # files. Extra JSON/plist keys, paths or values are never output.
    for name in (SDK_JSON, SDK_PLIST):
        try:
            require((sdk / name).resolve(strict=True).is_relative_to(sdk),
                    "SDK metadata path escapes the SDK")
        except (OSError, RuntimeError):
            raise ValueError("SDK metadata unavailable") from None
    a, raw = file_record(sdk / SDK_JSON, "SDKSettings", 65536, expected=profile.sdk_settings, capture=True)
    b, raw2 = file_record(sdk / SDK_PLIST, "SystemVersion", 65536, expected=profile.sdk_system, capture=True)
    try:
        j, p = json.loads(raw), plistlib.loads(raw2)
        require(j["Version"] == profile.sdk_version and j["CanonicalName"] == "macosx" + profile.sdk_version,
                "SDKSettings identity mismatch")
        require(p["ProductVersion"] == profile.sdk_version and p["ProductBuildVersion"] == profile.sdk_build
                and p["ProductName"] == "macOS", "SystemVersion identity mismatch")
    except (ValueError, KeyError, TypeError, plistlib.InvalidFileException):
        raise ValueError("SDK metadata identity mismatch") from None
    return {"version": profile.sdk_version, "build": profile.sdk_build,
            "settings": a, "system_version": b, "full_sdk_verified_by_this_tool": False}


def patches_record(repo, count):
    root = repo / "x86_64/patches"
    # Only the public numbered patch files. Fail on omissions, duplicates,
    # extra numbers or symlinked patch files. Publish order, not local names.
    try:
        require(stat.S_ISDIR(root.lstat().st_mode), "public patch directory is not a real directory")
        paths = sorted(root.glob("0*.patch"))
    except OSError:
        raise ValueError("unable to list public patch series") from None
    result = []
    require(len(paths) == count, "unexpected public patch count")
    for number, p in enumerate(paths, 1):
        label = f"{number:04d}"
        require(re.fullmatch(label + r"-[a-zA-Z0-9._+-]+\.patch", p.name) is not None,
                "non-contiguous or duplicate public patch sequence")
        meta, _ = file_record(p, "public patch " + label, MAX_PATCH)
        result.append({"number": label, **meta})
    host = []
    for name in HOST_PATCHES:
        meta, _ = file_record(repo / "x86_64/scripts/linux" / name, "public host patch " + name, MAX_PATCH)
        host.append({"name": name, **meta})
    return {"ordered_shared": result, "ordered_linux_host": host, "application_proven_by_this_tool": False}


def parse_roles(entries, allowed, required, label):
    paths = {}
    for entry in entries:
        role, sep, path = entry.partition("=")
        require(bool(sep and path) and role in allowed and role not in paths,
                f"invalid or repeated {label} role")
        paths[role] = Path(path)
    require(required <= paths.keys(), f"missing required {label} roles")
    return paths


def collect(repo, source, sdk, tc, host_libs, tools, runtimes, prior, *, profile=PIN):
    require(REQUIRED_TOOLS <= tools.keys() <= REQUIRED_TOOLS | OPTIONAL_TOOLS, "unexpected tool role set")
    require(runtimes.keys() == profile.runtimes.keys(), "unexpected runtime role set")
    require(prior.keys() <= PRIOR_ROLES, "unexpected prior-receipt role set")
    public_source, _ = file_record(source, "public XNU archive", profile.source[0], expected=profile.source)
    patches = patches_record(repo, profile.patch_count)
    sdk_meta = sdk_record(sdk, profile)
    records = {}
    for role, expected in profile.runtimes.items():
        records[role], _ = file_record(runtimes[role], "runtime " + role, expected[0], expected=expected)
    tc, host_libs = directory(tc, "cctools"), directory(host_libs, "host libraries")
    tool_records = {}
    for role, path in sorted(tools.items()):
        tool_records[role], _ = file_record(path, "tool " + role, MAX_TOOL, tool_alias=True)
    for name in CCTOOLS:
        tool_records["cctools_" + name], _ = file_record(tc / "bin" / name, "cctools " + name,
                                                        MAX_TOOL, tool_alias=True)
    libraries = {}
    for name in HOST_LIBS:
        libraries[name], _ = file_record(host_libs / name, "host archive " + name, MAX_TOOL)
    prior_records = {}
    for role, path in sorted(prior.items()):
        prior_records[role], _ = file_record(path, "prior metadata " + role, MAX_PRIOR)
    return {"schema": "xnulinux-build-input-inventory-v1", "source_tag": SOURCE_TAG,
            "source_archive": public_source, "patches": patches, "sdk_metadata": sdk_meta,
            "runtime_inputs": records, "tool_files": tool_records, "host_archives": libraries,
            "prior_receipts_or_reference_files": prior_records,
            "native_iig_provisional": True, "tool_execution_performed": False,
            "private_input_content_or_path_included": False,
            "full_dependency_closure_verified": False, "previous_build_usage_verified": False,
            "signature_reverification_performed": False, "runtime_or_abi_verified": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source-archive", "sdk-root", "cctools-root", "host-libs",
                 "profile-runtime", "builtins-runtime", "firehose-archive", "firehose-header"):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--tool", action="append", default=[], metavar="ROLE=PATH",
                   help="required: " + ", ".join(sorted(REQUIRED_TOOLS)) + "; optional: " + ", ".join(sorted(OPTIONAL_TOOLS)))
    p.add_argument("--prior", action="append", default=[], metavar="ROLE=PATH",
                   help="optional bounded digest-only prior evidence: " + ", ".join(sorted(PRIOR_ROLES)))
    a = p.parse_args()
    try:
        tools = parse_roles(a.tool, REQUIRED_TOOLS | OPTIONAL_TOOLS, REQUIRED_TOOLS, "tool")
        prior = parse_roles(a.prior, PRIOR_ROLES, set(), "prior evidence")
        runtimes = {"profile": a.profile_runtime, "builtins": a.builtins_runtime,
                    "firehose_archive": a.firehose_archive, "firehose_header": a.firehose_header}
        record = collect(REPO, a.source_archive, a.sdk_root, a.cctools_root, a.host_libs, tools, runtimes, prior)
    except (ValueError, OSError):
        # ValueError messages above use only fixed role names; never render
        # an unexpected OS exception referring to a user's filesystem.
        err = sys.exc_info()[1]
        p.exit(2, "build-input receipt: " + (str(err) if isinstance(err, ValueError) else "unable to read input") + "\n")
    print(json.dumps(record, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
