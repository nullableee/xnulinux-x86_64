#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Validate/replay an exact, locally supplied IIG generated-source bundle.

This never generates RPC IDs or implementations, fetches files, or loads a
proprietary SDK/tool. Verify the supplying workflow run and artifact digest
before passing its unpacked bundle to this script. A self-described manifest
is an integrity/compatibility check, not an independent proof of provenance.
"""

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath


TAG = "xnu-12377.121.6"
SOURCE_REVISION = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
CLASSES = (
    "IOBufferMemoryDescriptor", "IODMACommand", "IODataQueueDispatchSource",
    "IODispatchQueue", "IODispatchSource", "IOEventLink", "IOExtensiblePaniclog",
    "IOInterruptDispatchSource", "IOMemoryDescriptor", "IOMemoryMap", "IOService",
    "IOServiceNotificationDispatchSource", "IOServiceStateNotificationDispatchSource",
    "IOUserClient", "IOUserServer", "IOWorkGroup", "OSAction", "OSObject",
)
EXPECTED = tuple(f"iokit/DriverKit/{name}.iig" for name in CLASSES) + (
    "iokit/Tests/TestServices/TestDextRematch.iig",
)
MAX_OUTPUT = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
SHA_RE = re.compile(r"[0-9a-f]{64}")
REV_RE = re.compile(r"[0-9a-f]{40}")


class InvalidBundle(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise InvalidBundle(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def read_file(path, limit=MAX_OUTPUT):
    require(path.is_file() and not path.is_symlink(), f"expected regular non-symlink file: {path}")
    require(path.stat().st_size <= limit, f"oversize input: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"oversize input: {path}")
    return data


def version_marker(data, stem, *, implementation=False):
    text = data.decode("utf-8")
    require("\x00" not in text, f"non-source data in {stem}")
    # Genuine generated sources include the generator's DriverKit build ID.
    # Older local iig-linux copies raw DSL/creates empty methods and comments;
    # iig-lite states its msgids are not Apple ABI. Reject both, not just syntax.
    header = text[:8192]
    marker = re.search(r"/\*\s*iig\((DriverKit-[^()\r\n]+)\)\s+generated from "
                       + re.escape(stem) + r"\.iig\s*\*/", header)
    require(marker is not None, f"missing genuine IIG generation marker in {stem}")
    require(not re.search(r"iig-linux|iig-lite|msgids are NOT Apple-ABI|intentionally minimal|stub for the hosted",
                          header, re.I), f"placeholder/non-ABI IIG output: {stem}")
    require(len(data) >= 512, f"unreasonably small generated source: {stem}")
    if implementation:
        require(re.search(r"#\s*define\s+IIG_IMPLEMENTATION\b", text),
                f"missing IIG_IMPLEMENTATION in {stem}.iig.cpp")
        require(re.search(r"\b" + re.escape(stem) + r"\s*::\s*(?:Dispatch|_Dispatch|\w+_Invoke)\s*\(", text),
                f"missing real generated dispatch implementations in {stem}.iig.cpp")
        require("IORPC" in text, f"missing IORPC in {stem}.iig.cpp")
    else:
        # Real headers have method declarations, unlike the zero-content
        # compatibility macros. A raw NATIVE KERNEL declaration may occur
        # inside __DOCUMENTATION__ in genuine output, so don't reject it alone.
        require(re.search(r"(?m)^\s*#\s*define\s+" + re.escape(stem) + r"_Methods\b[ \t]+\S", text),
                f"missing nonempty method declaration macro in {stem}.h")
        require("IORPC" in text, f"missing IORPC declarations in {stem}.h")
    return marker.group(1)


def verify_pair(input_path, header, impl, expected_versions=None):
    stem = Path(input_path).stem
    h = version_marker(header, stem)
    c = version_marker(impl, stem, implementation=True)
    require(c == h or c.startswith(h + " "), f"generator versions differ for {stem}: {h} vs {c}")
    if expected_versions:
        require((h, c) == expected_versions, f"unexpected generator version for {stem}: {h} / {c}")
    return h


def metadata_value(manifest, key):
    # Generator provenance may appear at the top level or in `generator`.
    # Reject conflicting duplicate representations.
    values = [obj[key] for obj in (manifest, manifest["generator"]) if key in obj]
    require(bool(values) and all(v == values[0] for v in values), f"missing/conflicting provenance: {key}")
    return values[0]


def verify_provenance(manifest):
    require(type(manifest.get("schema")) is int and manifest["schema"] == 1, "unsupported IIG manifest schema")
    require(manifest.get("xnu_tag") == TAG, "wrong XNU source tag")
    source_revision = manifest.get("source_revision")
    require(source_revision == SOURCE_REVISION, "invalid source revision; expected pinned Apple tag commit")
    require(manifest.get("architecture") == "X86_64" and manifest.get("kernel_config") == "DEVELOPMENT", "wrong architecture/kernel config")
    diff_digest = manifest.get("source_tree_diff_sha256")
    require(isinstance(diff_digest, str) and SHA_RE.fullmatch(diff_digest), "missing source diff digest")
    gen = manifest.get("generator")
    require(isinstance(gen, dict), "missing generator provenance")
    for key in ("xcode", "sdk_version", "iig_version", "iig_header_version", "iig_path", "iig_sha256"):
        require(isinstance(gen.get(key), str) and bool(gen[key].strip()), f"missing generator {key}")
    require(re.search(r"\bXcode 26\.", gen["xcode"]), "expected Xcode 26.x provenance")
    require(re.fullmatch(r"26\.[0-9]+(?:\.[0-9]+)?", gen["sdk_version"]), "expected SDK 26.x provenance")
    h_ver, c_ver = gen["iig_header_version"], gen["iig_version"]
    require(re.fullmatch(r"DriverKit-[0-9][A-Za-z0-9_.-]*", h_ver), "expected genuine DriverKit IIG build version")
    require(c_ver == h_ver or c_ver.startswith(h_ver + " "), "IIG implementation/header version mismatch")
    require("portable" not in c_ver.lower(), "native portable IIG is not genuine Xcode artifact output")
    require(SHA_RE.fullmatch(gen["iig_sha256"]), "invalid IIG binary digest")
    require(gen["iig_path"].startswith("/Applications/Xcode") and gen["iig_path"].endswith("/iig"),
            "IIG path must be from the declared Xcode installation")
    run = metadata_value(manifest, "workflow_run_id")
    require(re.fullmatch(r"[1-9][0-9]*", str(run)), "invalid supplying workflow run ID")
    rev = metadata_value(manifest, "workflow_revision")
    require(isinstance(rev, str) and REV_RE.fullmatch(rev), "invalid workflow revision")
    patches = metadata_value(manifest, "patches_sha256")
    require(isinstance(patches, dict) and patches, "missing common patch digests")
    # Bind the generated inputs to the common hosted-XNU patch series. Linux's
    # separate host-setup patch is not applied on macOS and is not included.
    repo = Path(__file__).resolve().parents[3]
    current = {f.name: sha256(f.read_bytes()) for f in (repo / "x86_64/patches").glob("0*.patch")}
    normalized = {}
    for key, value in patches.items():
        require(isinstance(key, str) and isinstance(value, str) and SHA_RE.fullmatch(value), "invalid patch digest")
        name = PurePosixPath(key).name
        require(key in (name, f"x86_64/patches/{name}") and name not in normalized, "ambiguous patch digest path")
        normalized[name] = value
    require(current and current == normalized, "generated bundle common patch hashes differ from this checkout")
    return (h_ver, c_ver), str(run)


def verify_bundle(source, bundle):
    source = source.resolve(strict=True)
    bundle = bundle.resolve(strict=True)
    require(source.is_dir() and bundle.is_dir(), "source/bundle directory missing")
    manifest_path = bundle / "manifest.json"
    manifest_data = read_file(manifest_path, 1024 * 1024)
    manifest = json.loads(manifest_data, object_pairs_hook=unique_pairs)
    require(isinstance(manifest, dict), "manifest must be a JSON object")
    version, run = verify_provenance(manifest)
    definitions = {str(f.relative_to(source)) for d in ("iokit/DriverKit", "iokit/Tests/TestServices")
                   for f in (source / d).glob("*.iig")}
    require(definitions == set(EXPECTED), "local XNU IIG input set is not the expected 19 definitions")
    entries = manifest.get("entries")
    require(isinstance(entries, list) and len(entries) == len(EXPECTED), "expected exactly 19 generated pairs")
    files = {"manifest.json"}
    for rel in EXPECTED:
        stem_path = rel.removesuffix(".iig")
        files.update((stem_path + ".h", stem_path + ".iig.cpp"))
    # Reject symlinks/extras before reading any generated output, including
    # symlinked intermediate directories.
    allowed_dirs = {parent.as_posix() for rel in files for parent in PurePosixPath(rel).parents if parent != PurePosixPath('.')}
    actual = set()
    for p in bundle.rglob("*"):
        rel = p.relative_to(bundle).as_posix()
        require(not p.is_symlink(), f"symlink in generated bundle: {rel}")
        if p.is_file():
            actual.add(rel)
        else:
            require(p.is_dir() and rel in allowed_dirs, f"unexpected entry in generated bundle: {rel}")
    require(actual == files, "bundle contains missing or additional files (only generated source pairs and manifest are allowed)")
    validated = {}
    total = 0
    for entry in entries:
        require(isinstance(entry, dict), "invalid manifest entry")
        rel = entry.get("input")
        require(isinstance(rel, str) and rel in EXPECTED and rel not in validated, f"unknown/duplicate input: {rel!r}")
        stem_path = rel.removesuffix(".iig")
        h_rel, c_rel = stem_path + ".h", stem_path + ".iig.cpp"
        require(entry.get("header") == h_rel and entry.get("impl") == c_rel, f"unexpected output paths for {rel}")
        for field in ("input_sha256", "header_sha256", "impl_sha256"):
            digest = entry.get(field)
            require(isinstance(digest, str) and SHA_RE.fullmatch(digest), f"invalid {field} for {rel}")
        inp = read_file(source / rel)
        require(sha256(inp) == entry["input_sha256"], f"IIG definition changed: {rel}")
        header = read_file(bundle / h_rel)
        impl = read_file(bundle / c_rel)
        require(sha256(header) == entry["header_sha256"], f"generated header digest mismatch: {h_rel}")
        require(sha256(impl) == entry["impl_sha256"], f"generated implementation digest mismatch: {c_rel}")
        total += len(header) + len(impl)
        require(total <= MAX_TOTAL, "generated bundle exceeds size budget")
        verify_pair(rel, header, impl, version)
        validated[rel] = header, impl
    require(set(validated) == set(EXPECTED), "missing generated pair")
    return validated, version[0], run, sha256(manifest_data)


def verify_native(source, generated, reference, expected_digest):
    """Independent ID check for explicit native generators, not full ABI proof."""
    require(SHA_RE.fullmatch(expected_digest), "invalid reference kernel SHA256")
    reference_data = read_file(reference, 128 * 1024 * 1024)
    require(sha256(reference_data) == expected_digest, "reference kernel SHA256 mismatch")
    require(reference_data[:8] == bytes.fromhex("cffaedfe07000001"), "reference is not an x86_64 Mach-O")
    definitions = {str(f.relative_to(source)) for d in ("iokit/DriverKit", "iokit/Tests/TestServices")
                   for f in (source / d).glob("*.iig")}
    require(definitions == set(EXPECTED), "local XNU IIG input set is not the expected 19 definitions")
    ids = {}
    versions = set()
    for rel in EXPECTED:
        stem_path = rel.removesuffix(".iig")
        header = read_file(generated / (stem_path + ".h"))
        impl = read_file(generated / (stem_path + ".iig.cpp"))
        versions.add(verify_pair(rel, header, impl))
        for name, value in re.findall(rb"(?m)^\s*#\s*define\s+(\w+_ID)\s+0x([0-9a-fA-F]{1,16})ULL\b", header):
            value = int(value, 16)
            if name in ids:
                require(ids[name] == value, f"inconsistent IIG ID {name.decode()}")
            ids[name] = value
    require(len(versions) == 1, "mixed native IIG versions")
    # The reference's code includes the actual 64-bit message ID constants.
    # Matching IDs is necessary but does not prove complete dispatch/layout ABI.
    require(len(ids) >= 106, f"unexpectedly few IIG RPC IDs: {len(ids)}")
    missing = [name.decode() for name, value in ids.items() if value.to_bytes(8, "little") not in reference_data]
    require(not missing, "IIG RPC IDs absent from verified Apple reference: " + ", ".join(missing))
    print(f"PASS: 19 real native IIG pairs from {versions.pop()}; {len(ids)} RPC IDs match verified Apple kernel; full ABI unproven")


def write_atomic(destination, data):
    require(not destination.is_symlink(), f"refusing symlink output: {destination}")
    require(not destination.exists() or destination.is_file(), f"not a regular output: {destination}")
    fd, tempname = tempfile.mkstemp(prefix=".iig-replay-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
        os.replace(tempname, destination)
    except BaseException:
        try:
            os.unlink(tempname)
        except FileNotFoundError:
            pass
        raise


def replay(args):
    source = Path(os.environ["XNU_IIG_SOURCE"]).resolve(strict=True)
    bundle = Path(os.environ["XNU_IIG_BUNDLE"]).resolve(strict=True)
    outroot = Path(os.environ["XNU_IIG_OUTPUT_ROOT"]).resolve(strict=True)
    require("--" in args, "expected IIG compiler flag delimiter")
    cut = args.index("--")
    opts = args[:cut]
    cflags = args[cut + 1:]
    require(len(opts) % 2 == 0, "malformed IIG request")
    values = unique_pairs(zip(opts[0::2], opts[1::2]))
    require(set(values) in ({"--def", "--header", "--impl"},
                            {"--def", "--header", "--impl", "--framework-name"}), "unsupported IIG argument")
    required_flags = {"-D__IIG=1", "-DDRIVERKIT_PRIVATE=1", "-DPRIVATE_WIFI_ONLY=1", "-DXNU_PLATFORM_MacOSX", "-std=gnu++2b"}
    require(required_flags.issubset(cflags) and any(cflags[i:i+2] == ["-x", "c++"] for i in range(len(cflags)-1)), "IIG semantic generation flags differ")
    inp = Path(values["--def"]).resolve(strict=True)
    rel = inp.relative_to(source).as_posix()
    require(rel in EXPECTED, f"unrecognized IIG definition: {rel}")
    in_driverkit = rel.startswith("iokit/DriverKit/")
    require(values.get("--framework-name") == ("DriverKit" if in_driverkit else None), "framework name differs")
    stem = inp.stem
    targets = [Path(values["--header"]), Path(values["--impl"])]
    require(targets[0].name == f"{stem}.h" and targets[1].name == f"{stem}.iig.cpp" + ("" if in_driverkit else ".tmp"),
            "requested generated file names differ")
    parent = targets[0].parent.resolve(strict=True)
    require(parent == targets[1].parent.resolve(strict=True) and parent.is_relative_to(outroot),
            "IIG output must stay inside the dedicated build object tree")
    require(parent.name == "DriverKit" if in_driverkit else parent.parts[-2:] == ("Tests", "TestServices"),
            "IIG output directory does not match the definition group")
    pairs, _, _, manifest_hash = verify_bundle(source, bundle)
    recorded_hash = os.environ.get("XNU_IIG_MANIFEST_SHA256")
    require(recorded_hash == manifest_hash, "bundle manifest changed since preflight")
    # Copy only the matching verified bytes. TestDextRematch's make rule
    # supplies a .tmp destination, then wraps it in its own DEVELOPMENT guard.
    for target, data in zip(targets, pairs[rel]):
        write_atomic(parent / target.name, data)


def main():
    args = sys.argv[1:]
    try:
        if len(args) == 3 and args[0] == "--verify":
            _, version, run, digest = verify_bundle(Path(args[1]), Path(args[2]))
            print(f"PASS: 19 IIG source/output pairs; generator {version}, workflow {run}, manifest SHA256 {digest}")
        elif len(args) == 4 and args[0] == "--verify-generated":
            version = verify_pair(args[1], read_file(Path(args[2])), read_file(Path(args[3])))
            print(f"PASS: genuine IIG pair for {Path(args[1]).stem}: {version}")
        elif len(args) == 5 and args[0] == "--verify-native":
            verify_native(Path(args[1]).resolve(strict=True), Path(args[2]).resolve(strict=True),
                          Path(args[3]).resolve(strict=True), args[4])
        elif args and args[0] == "--def":
            replay(args)
        else:
            raise InvalidBundle("usage: iig-replay.py --verify PATCHED_XNU BUNDLE | --verify-generated DEFINITION HEADER IMPL | --verify-native SOURCE GENERATED REFERENCE_KERNEL SHA256 | IIG arguments")
    except Exception as exc:
        print(f"iig-replay: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
