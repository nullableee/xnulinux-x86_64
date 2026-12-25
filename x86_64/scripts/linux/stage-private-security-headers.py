#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Prepare a private, compile-only XNU source copy with authenticated local headers.

No downloads, builds, installs, policy changes, or provider initialization.
The source pin must identify an independently audited patched source tree.
Do not commit the staged tree, extracted headers, or local receipt.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from dataclasses import dataclass

HEADER_PATHS = frozenset((
    "CodeSignature/Entitlements.h", "CodeSignature/Return.h",
    "CoreEntitlements/V2/API.h", "CoreEntitlements/V2/Acceleration.h",
    "CoreEntitlements/V2/Closure.h", "CoreEntitlements/V2/Context.h",
    "CoreEntitlements/V2/Kernel.h", "CoreEntitlements/V2/Return.h",
    "CoreEntitlements/V2/StackProtector.h", "TrustCache/API.h",
    "TrustCache/Image4.h", "TrustCache/RawTypes.h", "TrustCache/Return.h",
    "TrustCache/Types.h", "TrustCache/TypesConfig.h",
))
STUBS = {
    "CodeSignature/Entitlements.h": "fc14025db43ed210e01e9e2ef459ac89ab6d91408598b8c171a842521b5bc0c0",
    "CoreEntitlements/V2/API.h": "540018785027cce3d354eb3a5ab2b098e94fc97a1a8712d3c4b3adf8fb05454e",
    "CoreEntitlements/V2/Kernel.h": "fcde47ed6d9466afc7520ba24c089f0948ee93cb58be0fed8024e1992b3793af",
    "TrustCache/API.h": "c8a5236495d10f69a93cd03dcbfa976b0bfa633935a64cc553faba11d7645430",
}
CE_V1 = frozenset((
    "CoreEntitlements.h", "CoreEntitlementsPriv.h", "Entitlements.h",
    "EntitlementsPriv.h", "Errors.h", "Index.h", "KernelUtils.hpp",
    "QueryHelpers.h", "Result.h", "Runtime.h", "Serialization.h", "der_vm.h",
))
RECEIPT = ".xnulinux-private-header-stage.json"
LIMIT = 512 << 20
REPO = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class Profile:
    archive: str
    image: str
    image_size: int
    manifest: str
    package: str
    stub_hashes: dict
    ce_v1: frozenset


PIN = Profile(
    "3898466e5f4ba16c6e2ea291987e097792349a0b34dda89191c4b5e8da29118c",
    "90ed319cd1ba6e23d1eefcee89fa1b10743f4cf60b85208ae52aa9f45543c7aa",
    1179313408,
    "9a86a9b027bf8b45bd0f656d1cff7a666ebd69110a02bc4adc20f26413a92bc3",
    "77a1d5cf816ba191165651cc56eb692e31ce2350c6b2c6f09ec8ec0e21649b8e",
    STUBS, CE_V1,
)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def plain_path(path, *, missing=False):
    p = Path(os.path.abspath(path))
    require(p == p.resolve(strict=not missing), f"symbolic link path: {p}")
    return p


def regular(path):
    path = plain_path(path)
    require(stat.S_ISREG(path.lstat().st_mode), f"not a regular file: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), f"not a regular file: {path}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def digest(path):
    with regular(path) as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fingerprint(entries):
    return hashlib.sha256(json.dumps(entries, sort_keys=True,
                                      separators=(",", ":")).encode()).hexdigest()


def snapshot(root):
    root = plain_path(root)
    require(root.is_dir(), f"not a directory: {root}")
    records, size = {}, 0
    def walk_error(error):
        raise error
    for folder, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in sorted(dirs + files):
            p = Path(folder) / name
            rel = p.relative_to(root).as_posix()
            require(name != ".git" and len(records) < 25000, "Git or oversized tree")
            st = p.lstat()
            mode = stat.S_IMODE(st.st_mode)
            require(not (mode & 0o7000), f"unexpected special file mode: {rel}")
            if stat.S_ISDIR(st.st_mode):
                records[rel] = ["dir", mode]
            else:
                require(stat.S_ISREG(st.st_mode), f"non-regular source member: {rel}")
                size += st.st_size
                require(size <= LIMIT, "source/header tree exceeds bounded staging budget")
                records[rel] = ["file", mode, st.st_size, digest(p)]
    return records


def verify_original_ce(archive, records, pin):
    prefix = "xnu-xnu-12377.121.6/EXTERNAL_HEADERS/CoreEntitlements/"
    found = set()
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            if not item.name.startswith(prefix):
                continue
            name = item.name[len(prefix):]
            if name not in pin.ce_v1:
                continue
            require(name not in found and item.isfile() and item.size < 1 << 20,
                    "invalid original CE archive member")
            found.add(name)
            with tar.extractfile(item) as f:
                sha = hashlib.file_digest(f, "sha256").hexdigest()
            record = records.get("EXTERNAL_HEADERS/CoreEntitlements/" + name)
            require(record is not None and record[0] == "file" and
                    record[2:] == [item.size, sha], f"original CE changed: {name}")
    require(found == pin.ce_v1, "original CE archive members incomplete")


def verify_headers(headers, pin):
    records = snapshot(headers)
    files = {path for path, meta in records.items() if meta[0] == "file"}
    require(files == HEADER_PATHS | {"manifest.json"}, "unexpected extracted file inventory")
    dirs = {str(p) for rel in HEADER_PATHS for p in Path(rel).parents if p != Path(".")}
    require(dirs == {path for path, meta in records.items() if meta[0] == "dir"},
            "unexpected extracted directory inventory")
    manifest = headers / "manifest.json"
    require(records["manifest.json"][2] <= 65536 and
            records["manifest.json"][3] == pin.manifest, "wrong local KDK manifest digest")
    with regular(manifest) as f:
        m = json.load(f)
    require(m["build"] == "25F71" and m["archive_sha256"] == pin.image and
            m["package_sha256"] == pin.package, "wrong KDK provenance metadata")
    found, result = set(), {}
    for item in m["files"]:
        rel = item["path"]
        require(rel in HEADER_PATHS and rel not in found, "unknown or duplicate header")
        found.add(rel)
        data = records[rel]
        require(data[2:] == [item["bytes"], item["sha256"]] and
                0 < data[2] <= 65536, f"header digest/size mismatch: {rel}")
        with regular(headers / rel) as f:
            blob = f.read(data[2] + 1)
        require(len(blob) == data[2] and hashlib.sha256(blob).hexdigest() == data[3],
                f"header changed during read: {rel}")
        result["EXTERNAL_HEADERS/" + rel] = blob
    require(found == HEADER_PATHS, "KDK header inventory incomplete")
    return result


def stage(source, archive, headers, image, destination, source_sha, *, pin=PIN):
    source, archive, headers, image = map(plain_path, (source, archive, headers, image))
    dest = plain_path(destination, missing=True)
    require(not os.path.lexists(dest) and dest.parent.is_dir(), "destination must be new")
    require(all(source != p and source not in p.parents and p not in source.parents
                for p in (archive, headers, image)), "input trees overlap")
    require(all(dest != p and p not in dest.parents and dest not in p.parents
                for p in (source, archive, headers, image, REPO)),
            "destination must be separate from all inputs and repository")
    require(all(not os.path.lexists(p / ".git") for p in dest.parents),
            "private destination cannot be inside a Git checkout")
    require(re.fullmatch(r"[a-f0-9]{64}", source_sha) is not None, "invalid source pin")
    require(digest(archive) == pin.archive, "wrong original XNU archive")
    require(image.stat().st_size == pin.image_size and digest(image) == pin.image,
            "wrong exact KDK image")
    records = snapshot(source)
    require(fingerprint(records) == source_sha, "unapproved patched source tree")
    require(all(records.get(p, [None])[0] == "file" for p in
                ("config/MASTER.x86_64", "makedefs/MakeInc.cmd", "libkern/amfi/amfi.c")),
            "source is not a prepared XNU tree")
    require(RECEIPT not in records, "source is already a private staged tree")
    verify_original_ce(archive, records, pin)
    replacements = verify_headers(headers, pin)
    for rel in HEADER_PATHS:
        name = "EXTERNAL_HEADERS/" + rel
        require(records.get(str(Path(name).parent), [None])[0] == "dir",
                f"missing existing header directory: {rel}")
        if rel in pin.stub_hashes:
            old = records.get(name)
            require(old is not None and old[0] == "file" and old[3] == pin.stub_hashes[rel],
                    f"known stub missing or changed: {rel}")
        else:
            require(name not in records, f"would replace unexpected existing header: {rel}")
    # All checks before making any destination. There is deliberately no
    # recursive deletion/rollback: partial outputs lack the success receipt.
    dest.mkdir(mode=0o700, exist_ok=False)
    expected = dict(records)
    dirs = sorted((p for p, r in records.items() if r[0] == "dir"), key=lambda p: p.count("/"))
    for rel in dirs:
        (dest / rel).mkdir(mode=0o700, exist_ok=False)
    for rel, r in records.items():
        if r[0] != "file" or rel in replacements:
            continue
        with regular(source / rel) as src, (dest / rel).open("xb") as out:
            sha = hashlib.sha256()
            total = 0
            for block in iter(lambda: src.read(1 << 20), b""):
                total += len(block)
                require(total <= r[2], f"input grew while copying: {rel}")
                sha.update(block)
                out.write(block)
        require([total, sha.hexdigest()] == r[2:], f"input changed while copying: {rel}")
        (dest / rel).chmod(r[1])
    for rel, blob in sorted(replacements.items()):
        with (dest / rel).open("xb") as f:
            f.write(blob)
        (dest / rel).chmod(0o600)
        expected[rel] = ["file", 0o600, len(blob), hashlib.sha256(blob).hexdigest()]
    for rel in reversed(dirs):
        (dest / rel).chmod(records[rel][1])
    require(snapshot(source) == records, "original source changed during staging")
    require(snapshot(dest) == expected, "staged source differs from exact expected changes")
    receipt = {"compile_only": True, "provider_abi_or_activation_proven": False,
               "source_sha256": source_sha, "staged_sha256": fingerprint(expected),
               "xnu_archive_sha256": pin.archive, "kdk_image_sha256": pin.image,
               "package_sha256": pin.package, "header_manifest_sha256": pin.manifest,
               "replaced_stubs": sorted(pin.stub_hashes),
               "added_headers": sorted(HEADER_PATHS - pin.stub_hashes.keys())}
    with (dest / RECEIPT).open("x", encoding="utf-8") as f:
        json.dump(receipt, f, sort_keys=True, indent=2)
        f.write("\n")
    (dest / RECEIPT).chmod(0o600)
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    inspect = subs.add_parser("fingerprint")
    inspect.add_argument("source", type=Path)
    write = subs.add_parser("stage")
    for name in ("source", "archive", "headers", "image", "destination"):
        write.add_argument(name, type=Path)
    write.add_argument("--source-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action == "fingerprint":
            print(fingerprint(snapshot(args.source)))
        else:
            print(json.dumps(stage(args.source, args.archive, args.headers,
                                   args.image, args.destination, args.source_sha256),
                             sort_keys=True, indent=2))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"private header stage: {error}\n")
