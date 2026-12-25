#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Rebuild the pinned freestanding unsigned 128-bit compiler-rt builtins.

Offline only. The caller must provide the verified XNU Clang prefix and an
ordinary local LLVM source tree (a full checkout is unnecessary). This builds
arithmetic code and a native ELF known-answer fixture, never a kernel or a
proprietary SDK. Only the exact source/resource closure is staged. No existing
output, source tree, toolchain or SDK is modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
REVISION = "58c46bae21181fb4240cf964461bea738d96d50e"
TARGET = "x86_64-apple-macos26.0"
ARCHIVE_PIN = (1320, "d94f95ff961b260f29f8bee55eaef43eeb2d413288f8d4edf5bafd314b739f16")
BUILTINS = "compiler-rt/lib/builtins"
# Exact public LLVM source blobs at REVISION. The license is staged alongside
# the six translation inputs, not compiled or redistributed as a prebuilt SDK.
SOURCE_PINS = {
    "compiler-rt/LICENSE.TXT": (16708, "1a8f1058753f1ba890de984e48f0242a3a5c29a6a8f2ed9fd813f36985387e8d"),
    f"{BUILTINS}/int_endianness.h": (2804, "ec5175561075845b7b16a92ad5ecdfd42a284de2736dd07e4ca7011b75c37709"),
    f"{BUILTINS}/int_lib.h": (5146, "a5735bf1bfacecd6cf5785ed19ae62a981ff2f0923c38caa99f4af47f2be57b5"),
    f"{BUILTINS}/int_types.h": (7220, "198552b25faf8a75b077ea145591cd7f6762b7f2712321b18f5e38fee8cc2a1e"),
    f"{BUILTINS}/int_util.h": (2221, "63d06198ab720a75c20bfd84be895c2746581b129168bae6201e7384bbb0473b"),
    f"{BUILTINS}/udivmodti4.c": (5013, "2fb3eb297e006000935452cb34622b389c5ce39af6e1416b4a11398b78142251"),
    f"{BUILTINS}/udivti3.c": (699, "c0b20f06f6e0e8a6b5423ca6674cf0c57219d07554f6f35c9ecc36bf28915355"),
}
# Exact resource headers from the verified Clang 24 build. No fallback to host
# system headers or old SDK headers is allowed in either arithmetic object.
RESOURCE_PINS = {
    "__float_float.h": (5890, "bde8d423099e3bba501018bdde141cf2edea549ba528733d43dc534694181935"),
    "__float_header_macro.h": (449, "7ee2302b023d41fd787a326059980800594c6e2cbac134b3167947d0025a72d7"),
    "float.h": (1416, "0242ed0a0c17fb6c24ef6953c51d02d28eadb067dfa41d7ef59fe230caee3a10"),
    "limits.h": (3794, "6b59cc1b6f86c901bf41ce942b8434530e852eb16e79e6e9287f89441f71efca"),
    "stdbool.h": (1172, "48655faf4ebd4ca0af26a1ee8e3e16f8dc68385c9cd550ffb3629320681305b3"),
    "stdint.h": (27175, "5e0ab094f39830fafd0ecde083d329c423378ff325142a52700b17773977f6c3"),
}
OBJECT_PINS = {
    "udivti3.o": (400, "bcca86afcd4d135e4733451ff06d766317c8ebaa02c0ed9d0fbaf1190bc487e0"),
    "udivmodti4.o": (640, "abd64b9bcc4cb74f38918c4a11a70a273d6a99959ea1482b7cb6ea4dfe3fa552"),
}
NAMES = ("udivti3", "udivmodti4")
KAT_CASES = 156306


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_pinned(root, pins):
    """Read only the finite expected regular files; never follow child links."""
    result = {}
    for name, (size, digest) in pins.items():
        rel = Path(name)
        require(not rel.is_absolute() and ".." not in rel.parts, "invalid pin path")
        for parent in rel.parents:
            if parent != Path("."):
                require(stat.S_ISDIR((root / parent).lstat().st_mode),
                        f"non-directory or linked input parent: {parent}")
        path = root / rel
        require(stat.S_ISREG(path.lstat().st_mode), f"not a regular input: {name}")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), f"not a regular input: {name}")
            data = f.read(size + 1)
        require(len(data) == size and hashlib.sha256(data).hexdigest() == digest,
                f"size or SHA-256 mismatch: {name}")
        result[name] = data
    return result


def new_destination(path, *inputs):
    require(not os.path.lexists(path), "output already exists; refusing overwrite")
    out = path.parent.resolve(strict=True) / path.name
    require(out.parent.is_dir() and not os.path.lexists(out), "output must be new")
    require(not any(c.isspace() for c in str(out)), "choose an output path without whitespace")
    for p in (REPO, *inputs):
        require(not out.is_relative_to(p) and not p.is_relative_to(out),
                "output overlaps source, compiler or repository")
    require(not any(os.path.lexists(p / ".git") for p in out.parents),
            "output must be outside Git checkouts")
    for system in ("/bin", "/sbin", "/lib", "/lib64", "/usr", "/etc", "/boot",
                   "/opt", "/dev", "/proc", "/sys", "/run", "/var/lib", "/var/cache"):
        require(not out.is_relative_to(system), "choose a private user-owned output directory")
    return out


def stage_files(dest, files):
    dest.mkdir(mode=0o700)
    for rel, data in files.items():
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def clean_environment():
    env = dict(os.environ, LC_ALL="C")
    for name in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
                 "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "COMPILER_PATH", "GCC_EXEC_PREFIX",
                 "LIBRARY_PATH", "CCC_OVERRIDE_OPTIONS", "CLANG_CONFIG_FILE"):
        env.pop(name, None)
    return env


def run(args, env, *, cwd=None, capture=False):
    return subprocess.run([os.fspath(a) for a in args], cwd=cwd, env=env,
                          check=True, timeout=90, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def check_dependencies(depfiles, source, resource):
    expected = {source / p for p in SOURCE_PINS if p != "compiler-rt/LICENSE.TXT"}
    expected |= {resource / p for p in RESOURCE_PINS}
    seen = set()
    for dep in depfiles:
        target, separator, entries = dep.read_text().replace("\\\n", " ").partition(":")
        require(separator and target.strip().endswith(".o"), "invalid dependency trace")
        for filename in shlex.split(entries):
            path = Path(filename).resolve(strict=True)
            require(path in expected, "unexpected dependency outside pinned source/resource closure")
            seen.add(path)
    require(seen == expected, "dependency trace does not cover the exact pinned closure")


def verified_output(path, pin):
    require(stat.S_ISREG(path.lstat().st_mode), "invalid output file type")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "invalid output file type")
        size = os.fstat(f.fileno()).st_size
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require((size, digest) == pin, f"nonreproducible output: {path.name}")
    return digest


def vectors(path):
    """Generate bounded independent quotient/remainder reference values."""
    rng = random.Random(0x584E554449565449)
    maxu, mask = (1 << 128) - 1, (1 << 64) - 1
    edges = {0, 1, 2, 3, maxu, maxu-1, mask, 1 << 64, (1 << 64)+1,
             (1 << 127)-1, 1 << 127, (1 << 127)+1}
    for j in range(128):
        edges.update((1 << j, (1 << j)-1))
        if j < 127:
            edges.add((1 << j)+1)
    edges = sorted(edges)
    count = 0
    with path.open("xb") as f:
        def write(a, b):
            nonlocal count
            q, r = divmod(a, b)
            f.write(struct.pack("<8Q", *(word for v in (a, b, q, r)
                                        for word in (v >> 64, v & mask))))
            count += 1
        for a in edges:
            for b in edges:
                if b:
                    write(a, b)
        for i in range(10000):
            a = rng.getrandbits(128 if i % 2 else rng.randrange(1, 129))
            b = rng.getrandbits(128 if i % 3 == 0 else rng.randrange(1, 129)) or 1
            write(a, b)
    require(count == KAT_CASES, "unexpected KAT vector count")
    return count


def build(out, prefix, upstream):
    require(os.geteuid() != 0 and sys.platform == "linux" and platform.machine() == "x86_64",
            "run as an ordinary user on x86_64 Linux")
    prefix, upstream = prefix.resolve(strict=True), upstream.resolve(strict=True)
    require(prefix.is_dir() and upstream.is_dir(), "source and compiler must be directories")
    out = new_destination(out, prefix, upstream)
    # Reject altered or incomplete source before invoking any compiler.
    source_files = read_pinned(upstream, SOURCE_PINS)
    env = clean_environment()
    for tool in ("bash", "llvm-ar", "llvm-nm", "llvm-readobj", "mv"):
        require(shutil.which(tool, path=env["PATH"]) is not None, f"missing host tool: {tool}")
    clang = prefix / "bin/clang"
    run(["bash", HERE / "build-xnu-clang-linux.sh", "--verify", "--output", prefix], env)
    res = (Path(run([clang, "-print-resource-dir"], env, capture=True).strip()) / "include").resolve(strict=True)
    require(res.is_relative_to(prefix), "Clang resource headers outside verified prefix")
    resources = read_pinned(res, RESOURCE_PINS)
    # A failed run leaves only its own private scratch directory for diagnostics.
    # It never publishes an incomplete prefix or deletes a prior build.
    work = Path(tempfile.mkdtemp(prefix=".xnu-builtins.", dir=out.parent))
    print(f"Private scratch: {work}", flush=True)
    source, resource = work / "src", work / "resource"
    stage_files(source, source_files)
    stage_files(resource, resources)
    src = source / BUILTINS
    empty_sdk = work / "empty-sdk"
    empty_sdk.mkdir()
    flags = ["-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
             "-mno-red-zone", "-mno-sse", "-mno-sse2", "-mno-mmx", "-msoft-float",
             "-nostdinc", "-isystem", resource, "-I", src, "-Wall", "-Wextra", "-Werror"]
    target = [f"--target={TARGET}", "-isysroot", empty_sdk, "-mkernel"]
    outputs = []
    for name in ("obj-a", "obj-b"):
        obj = work / name
        obj.mkdir()
        for n in NAMES:
            run([clang, *target, *flags, "-MD", "-MF", obj / f"{n}.d", "-MT", f"{n}.o",
                 "-c", src / f"{n}.c", "-o", obj / f"{n}.o"], env)
            verified_output(obj / f"{n}.o", OBJECT_PINS[f"{n}.o"])
        check_dependencies([obj / f"{n}.d" for n in NAMES], source, resource)
        run(["llvm-ar", "rcsD", "libxnu_builtins.a", *(f"{n}.o" for n in NAMES)], env, cwd=obj)
        archive = obj / "libxnu_builtins.a"
        verified_output(archive, ARCHIVE_PIN)
        require(run(["llvm-ar", "t", archive], env, capture=True).splitlines()
                == [f"{n}.o" for n in NAMES], "unexpected archive members")
        run(["bash", HERE / "linux/verify-builtins-archive.sh", archive, ARCHIVE_PIN[1]], env)
        outputs.append(archive)
    require(outputs[0].read_bytes() == outputs[1].read_bytes(), "archive rebuild mismatch")
    archive = work / "libxnu_builtins.a"
    with archive.open("xb") as f:
        f.write(outputs[0].read_bytes())
    verified_output(archive, ARCHIVE_PIN)

    # Host-only ELF arithmetic KAT: separately compile the same pinned source.
    # The independent harness may use libc, but neither Mach-O object does.
    host = work / "host"
    host.mkdir()
    for n in NAMES:
        run([clang, "--target=x86_64-unknown-linux-gnu", *flags,
             "-c", src / f"{n}.c", "-o", host / f"{n}.o"], env)
    run([clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
         HERE / "linux/builtins-arithmetic-kat.c", *(host / f"{n}.o" for n in NAMES), "-o", host / "kat"], env)
    count = vectors(host / "vectors.bin")
    run([host / "kat", host / "vectors.bin", str(count)], env)
    # Confirm the provided input tree and resource headers were not modified.
    require(read_pinned(upstream, SOURCE_PINS) == source_files, "source changed during build")
    require(read_pinned(res, RESOURCE_PINS) == resources, "compiler resource headers changed during build")
    with clang.open("rb") as f:
        clang_digest = hashlib.file_digest(f, "sha256").hexdigest()
    receipt = {"source_revision": REVISION, "target": TARGET, "source_pins": SOURCE_PINS,
               "resource_pins": RESOURCE_PINS, "object_pins": OBJECT_PINS, "archive_pin": ARCHIVE_PIN,
               "compiler_sha256": clang_digest, "compiler_version": run([clang, "--version"], env, capture=True).splitlines()[0],
               "archive_tool_version": run(["llvm-ar", "--version"], env, capture=True).splitlines()[:2],
               "independent_archives_identical": True, "host_elf_arithmetic_cases": count,
               "kernel_built_or_executed": False, "target_macho_executed": False}
    (work / "BUILD-INFO.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    (work / "libxnu_builtins.a.sha256").write_text(f"{ARCHIVE_PIN[1]}  libxnu_builtins.a\n")
    # GNU mv -n refuses a concurrent destination; only this complete work dir
    # is published. A refusal leaves the prior destination and scratch intact.
    run(["mv", "-Tn", "--", work, out], env)
    require(not work.exists(), "another process created the destination")
    print(f"XNU_BUILTINS_RUNTIME={shlex.quote(str(out / 'libxnu_builtins.a'))}")
    print(f"XNU_BUILTINS_RUNTIME_SHA256={ARCHIVE_PIN[1]}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("destination", type=Path, help="new private build prefix")
    p.add_argument("clang_prefix", type=Path, help="verified XNU Clang prefix")
    p.add_argument("llvm_source", type=Path, help="local LLVM source root containing compiler-rt/")
    a = p.parse_args()
    os.umask(0o077)
    try:
        build(a.destination, a.clang_prefix, a.llvm_source)
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        p.exit(2, f"xnu-builtins: {err}\n")


if __name__ == "__main__":
    main()
