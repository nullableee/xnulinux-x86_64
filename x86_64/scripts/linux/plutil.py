#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Strict native property-list operations used by XNU's Linux-host build.

This implements only the actual XNU makefile invocations. It never silently
skips parsing or substitutes an empty symbol-set plist.
"""

import os
import plistlib
import stat
import sys
import tempfile
from pathlib import Path


class UsageError(ValueError):
    pass


class UniqueDict(dict):
    """Reject duplicate plist keys instead of silently losing an entry."""

    def __setitem__(self, key, value):
        if key in self:
            raise ValueError(f"duplicate plist key: {key!r}")
        super().__setitem__(key, value)


def load(path):
    with path.open("rb") as stream:
        return plistlib.load(stream, dict_type=UniqueDict)


def parse_flags(args, allowed):
    flags = {}
    files = []
    while args:
        arg = args.pop(0)
        if arg in allowed:
            if arg in flags:
                raise UsageError(f"duplicate option {arg}")
            value = True
            if allowed[arg]:
                if not args or args[0].startswith("-"):
                    raise UsageError(f"missing argument for {arg}")
                value = args.pop(0)
            flags[arg] = value
        elif arg.startswith("-"):
            raise UsageError(f"unsupported option {arg}")
        else:
            files.append(Path(arg))
    return flags, files


def binary_convert(source, destination):
    value = load(source)
    payload = plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=False)
    # Verify both the actual binary format and information preservation.
    if not payload.startswith(b"bplist00") or plistlib.loads(payload, dict_type=UniqueDict) != value:
        raise ValueError("binary plist round-trip failed")
    if destination.is_symlink():
        raise ValueError(f"refusing symlink output: {destination}")
    if destination.exists() and not destination.is_file():
        raise ValueError(f"not a regular output file: {destination}")
    mode = stat.S_IMODE((destination if destination.exists() else source).stat().st_mode) & 0o777
    # The common in-place conversion must never truncate the original plist
    # on invalid XML, an unsupported value, or a failed write.
    fd, tempname = tempfile.mkstemp(prefix=".xnu-plutil-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tempname, destination)
    except BaseException:
        try:
            os.unlink(tempname)
        except FileNotFoundError:
            pass
        raise


def run(args):
    if not args:
        raise UsageError("missing operation")
    op = args.pop(0)
    if op == "-lint":
        flags, files = parse_flags(args, {"-s": False})
        if not files:
            raise UsageError("-lint requires at least one file")
        for path in files:
            load(path)
            if "-s" not in flags:
                print(f"{path}: OK")
        return
    if op == "-convert":
        if not args or args.pop(0) != "binary1":
            raise UsageError("only -convert binary1 is supported")
        flags, files = parse_flags(args, {"-s": False, "-o": True})
        if len(files) != 1:
            raise UsageError("-convert binary1 requires exactly one input file")
        source = files[0]
        destination = Path(flags["-o"]) if "-o" in flags else source
        binary_convert(source, destination)
        return
    if op == "-extract":
        # MakeInc.kernel uses '-extract CFBundleVersion raw -n FILE' when
        # RC_DARWIN_KERNEL_VERSION is not explicitly supplied.
        if len(args) < 2 or args.pop(0) != "CFBundleVersion" or args.pop(0) != "raw":
            raise UsageError("only -extract CFBundleVersion raw is supported")
        flags, files = parse_flags(args, {"-n": False})
        if len(files) != 1:
            raise UsageError("-extract requires exactly one input file")
        value = load(files[0])
        if not isinstance(value, dict) or not isinstance(value.get("CFBundleVersion"), str):
            raise ValueError("CFBundleVersion is missing or not a string")
        print(value["CFBundleVersion"], end="" if "-n" in flags else "\n")
        return
    raise UsageError(f"unsupported operation: {op}")


def main():
    try:
        run(sys.argv[1:])
    except UsageError as exc:
        print(f"xnu-plutil: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # XML parsers can raise ExpatError as well as InvalidFileException.
        # At this command boundary a malformed plist is always a hard error.
        print(f"xnu-plutil: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
