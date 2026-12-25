#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Compile-only public disk-query declarations on Darwin x86_64.

Caller supplies the verified SDK 26.5 (25F70), XNU 12377.121.6 source and
that build's EXPORT_HDRS. Check exact public header digests, then compare
literal layouts/command values in the SDK user, SDK public kernel and
current XNU export header views. No private KDK header, link or execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import subprocess

HERE = Path(__file__).resolve().parent
HEADERS = ("sys/disk.h", "sys/ioctl.h", "sys/ioccom.h")
IOCCOM = "b3284ebc39413010e71d77efbae1b5ec71d2cf0b3c9ae9f2095e7fe827976694"
PINS = {
    "sdk-user": (
        "c1c9a5fef8a304c04b307646aef576e93369ebd527045d0b88e25a8fe9983a5b",
        "37f1b92bccc8b2e3297e158ad4bc5102305199930a30101017a1c1518a409113",
        IOCCOM,
    ),
    "sdk-public-kernel": (
        "8574186a7919893afa5884386c9fdd87a9755f92b410784e3a6d1d2107110eeb",
        "f0097506fdecfc5e3567cbbc7c28a315295e0b242ffc3f3629b67aee0024442c",
        IOCCOM,
    ),
    "xnu-export": (
        "b6d73074aad02e3a5d909922d4bad8546b360e81f4955ccc3421b662fb0f9252",
        "0e04ffc00e601cb42240c56ea32e276c6d6e21d8e870a0a60f0f52afef47f0e1",
        IOCCOM,
    ),
}


def verify_headers(root, label):
    for rel, expected in zip(HEADERS, PINS[label]):
        path = root / rel
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise SystemExit(f"{label}: public header identity mismatch: {rel}")


def check_view(cc, label, expected_root, allowed, flags):
    result = subprocess.run(
        [cc, "-target", "x86_64-apple-macos26.0", "-std=c11", "-Werror",
         "-fsyntax-only", "-H", *flags, str(HERE / "test-public-disk-abi.c")],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, text=True,
    )
    if result.returncode:
        raise SystemExit(f"{label}: compile-only assertion failed\n{result.stderr}")
    paths = set()
    for line in result.stderr.splitlines():
        match = re.fullmatch(r"\.+ (.+)", line)
        if match:
            path = Path(match.group(1)).resolve(strict=True)
            if not any(path.is_relative_to(root) for root in allowed):
                raise SystemExit(f"{label}: include outside selected public/source roots")
            paths.add(path)
    for rel in HEADERS:
        selected = {path for path in paths if path.as_posix().endswith("/" + rel)}
        if selected != {(expected_root / rel).resolve(strict=True)}:
            raise SystemExit(f"{label}: unexpected selected public header: {rel}")
    print(f"PASS: {label}: 7 struct sizes/alignments, 23 field offsets, "
          "18 query command values and parameter lengths; include roots verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", required=True, help="Darwin-target Clang")
    parser.add_argument("--sdk", required=True, type=Path)
    parser.add_argument("--xnu", required=True, type=Path)
    parser.add_argument("--export-headers", required=True, type=Path)
    args = parser.parse_args()
    sdk, xnu, exports = (path.resolve(strict=True) for path in
                         (args.sdk, args.xnu, args.export_headers))
    settings = json.loads((sdk / "SDKSettings.json").read_text())
    version = plistlib.loads((sdk / "System/Library/CoreServices/SystemVersion.plist").read_bytes())
    if (settings.get("CanonicalName"), settings.get("Version"),
            version.get("ProductVersion"), version.get("ProductBuildVersion")) != (
                "macosx26.5", "26.5", "26.5", "25F70"):
        raise SystemExit("Expected the verified public SDK 26.5 build 25F70")
    user = sdk / "usr/include"
    kernel = sdk / "System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
    export_bsd = exports / "bsd"
    verify_headers(user, "sdk-user")
    verify_headers(kernel, "sdk-public-kernel")
    verify_headers(xnu / "bsd", "xnu-export")
    verify_headers(export_bsd, "xnu-export")
    resource = Path(subprocess.check_output([args.cc, "-print-resource-dir"],
                                            text=True, timeout=5).strip()).resolve(strict=True)
    print("PASS: SDK version/build and all selected public header SHA-256 pins")
    check_view(args.cc, "sdk-user", user, (sdk, resource), ["-isysroot", str(sdk)])
    check_view(args.cc, "sdk-public-kernel", kernel, (kernel, user),
               ["-mkernel", "-DKERNEL=1", "-nostdinc", "-I", str(kernel), "-I", str(user)])
    flags = ["-mkernel", "-DKERNEL=1", "-DKERNEL_PRIVATE=1", "-DPRIVATE=1", "-nostdinc"]
    for part in ("bsd", "osfmk", "libkern", "iokit", "pexpert", "libsa", "san", "security", "config"):
        flags += ["-I", str(exports / part)]
    external = xnu / "EXTERNAL_HEADERS"
    flags += ["-I", str(external), "-I", str(kernel), "-I", str(user)]
    check_view(args.cc, "xnu-export", export_bsd, (exports, external, kernel, user), flags)


if __name__ == "__main__":
    main()
