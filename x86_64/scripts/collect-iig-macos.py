#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Collect only authentic Xcode IIG outputs for this XNU tag and build config."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


XNU_TAG = "xnu-12377.121.6"
XNU_REVISION = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
BUILD_DIR = Path("DEVELOPMENT_X86_64/iokit/DEVELOPMENT")
TEST_PREFIX = b"#if DEBUG || DEVELOPMENT\n"
TEST_SUFFIX = b"#endif\n"
EXPECTED_COUNTS = {"DriverKit": 18, "Tests/TestServices": 1}
RPC_CLASSES = {"OSObject", "OSAction", "IOService", "IOUserClient"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path):
    require(path.is_file() and not path.is_symlink(), f"missing regular file: {path}")
    return path.read_bytes()


def cmd(*args):
    return subprocess.check_output(args, text=True).strip()


def generated_version(data, definition):
    require(b"implementation generation is intentionally minimal" not in data,
            f"placeholder IIG output: {definition}")
    # Apple's IIG emits a short version in headers and a version with build
    # timestamp in implementations. Check the original .iig name too.
    pattern = (rb"^/\* iig\((DriverKit-[^\r\n)]+)\) generated from "
               + re.escape(definition.encode("utf-8")) + rb" \*/(?:\r?\n|$)")
    match = re.match(pattern, data)
    require(match is not None, f"unrecognized IIG generation marker: {definition}")
    return match.group(1).decode("utf-8")


def collect(source, objroot, dest):
    entries, versions, header_versions = [], set(), set()
    generated_root = objroot / BUILD_DIR
    for folder, count in EXPECTED_COUNTS.items():
        definitions = sorted((source / "iokit" / folder).glob("*.iig"))
        require(len(definitions) == count,
                f"unexpected .iig input count in {folder}: {len(definitions)} (expected {count})")
        for definition in definitions:
            stem = definition.stem
            subdir = Path("iokit") / folder
            header = subdir / f"{stem}.h"
            impl = subdir / f"{stem}.iig.cpp"
            referenced_header = generated_root / folder / header.name
            referenced_impl = generated_root / folder / impl.name
            header_bytes = read_regular(referenced_header)
            impl_bytes = read_regular(referenced_impl)
            if folder == "Tests/TestServices":
                # Apple's TestServices Makefile adds exactly two guard lines
                # to the raw IIG --impl .tmp output. The Linux replay must
                # provide the original bytes, so it can apply this same rule.
                tmp_impl = referenced_impl.with_name(referenced_impl.name + ".tmp")
                if tmp_impl.exists():
                    raw_impl = read_regular(tmp_impl)
                    require(impl_bytes == TEST_PREFIX + raw_impl + TEST_SUFFIX,
                            f"TestServices final output differs from guarded raw output: {impl}")
                else:
                    require(impl_bytes.startswith(TEST_PREFIX) and impl_bytes.endswith(TEST_SUFFIX),
                            f"TestServices final output lacks exact raw IIG wrapper: {impl}")
                    raw_impl = impl_bytes[len(TEST_PREFIX):-len(TEST_SUFFIX)]
                impl_bytes = raw_impl
            hdrver = generated_version(header_bytes, definition.name)
            implver = generated_version(impl_bytes, definition.name)
            require(implver == hdrver or implver.startswith(hdrver + " "),
                    f"header/implementation IIG version mismatch: {definition}")
            require(b"IIG_IMPLEMENTATION" in impl_bytes,
                    f"missing IIG implementation body: {impl}")
            if stem in RPC_CLASSES:
                for marker in (b"IORPCMessage", b"_Invoke", b"Dispatch("):
                    require(marker in impl_bytes, f"missing RPC implementation {marker!r}: {impl}")
            versions.add(implver)
            header_versions.add(hdrver)
            for path, data in ((header, header_bytes), (impl, impl_bytes)):
                saved = dest / path
                saved.parent.mkdir(parents=True, exist_ok=True)
                saved.write_bytes(data)
            entries.append({
                "input": definition.relative_to(source).as_posix(),
                "input_sha256": sha256(read_regular(definition)),
                "header": header.as_posix(), "header_sha256": sha256(header_bytes),
                "impl": impl.as_posix(), "impl_sha256": sha256(impl_bytes),
            })
    require(len(versions) == 1 and len(header_versions) == 1, "mixed IIG versions")
    return entries, versions.pop(), header_versions.pop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--objroot", required=True, type=Path)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    source, objroot, repo, output = (p.resolve() for p in
                                     (args.source, args.objroot, args.repo, args.output))
    require(not output.exists(), f"refusing existing artifact directory: {output}")
    require(cmd("git", "-C", str(source), "rev-parse", "HEAD") == XNU_REVISION,
            f"source checkout is not the pinned {XNU_TAG} commit {XNU_REVISION}")
    require(cmd("git", "-C", str(source), "rev-parse", "refs/tags/upstream^{commit}") == XNU_REVISION,
            "source checkout upstream tag does not match pinned commit")
    patches = sorted((repo / "x86_64/patches").glob("0*.patch"))
    require(bool(patches), "missing XNU patch set")
    revision = cmd("git", "-C", str(repo), "rev-parse", "HEAD")
    require(revision == os.environ.get("GITHUB_SHA"), "workflow revision does not match checkout")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    require(run_id.isdigit(), "missing GitHub Actions run ID")
    developer = Path(cmd("xcode-select", "-p")).resolve()
    iig = Path(cmd("xcrun", "--sdk", "macosx", "--find", "iig")).resolve()
    require(developer in iig.parents and iig.is_file(), "IIG is not inside the selected Xcode")
    sdk_version = cmd("xcrun", "--sdk", "macosx", "--show-sdk-version")
    require(sdk_version.startswith("26."), f"unexpected SDK version: {sdk_version}")
    xcode = cmd("xcodebuild", "-version")
    require(xcode.startswith("Xcode 26."), f"unexpected Xcode version: {xcode}")
    # Publish a directory only after all pairs and provenance have passed.
    staging = Path(tempfile.mkdtemp(prefix=".iig-collection-", dir=output.parent))
    try:
        entries, version, header_version = collect(source, objroot, staging)
        manifest = {
            "schema": 1, "xnu_tag": XNU_TAG, "source_revision": XNU_REVISION,
            "architecture": "X86_64", "kernel_config": "DEVELOPMENT",
            "workflow_run_id": run_id, "workflow_revision": revision,
            "patches_sha256": {p.name: sha256(read_regular(p)) for p in patches},
            "source_tree_diff_sha256": sha256(subprocess.check_output(
                ["git", "-C", str(source), "diff", "--binary", "HEAD"])),
            "generator": {
                "xcode": xcode, "sdk_version": sdk_version,
                "iig_version": version, "iig_header_version": header_version,
                "iig_path": str(iig), "iig_sha256": sha256(read_regular(iig)),
            },
            "entries": entries,
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        staging.rename(output)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    print(f"Verified {len(entries)} IIG input/output pairs from {version}: {output}")
    print(f"Manifest SHA-256: {sha256((output / 'manifest.json').read_bytes())}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"IIG collection failed: {error}") from error
