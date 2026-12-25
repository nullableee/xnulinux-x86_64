#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Stage a private upstream MASTER directory for the opt-in native smoke builds."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat


def stage(source: Path, destination: Path, *, fat_diag: bool = False, macho_diag: bool = False) -> dict:
    if fat_diag and macho_diag:
        raise ValueError("select only one dedicated diagnostic")
    source = source.resolve(strict=True)
    destination = destination.resolve()
    if destination == source or source in destination.parents or destination in source.parents:
        raise ValueError("private config must be outside the source config directory")
    masters = sorted(p for p in source.iterdir() if p.name == "MASTER" or p.name.startswith("MASTER."))
    if {"MASTER", "MASTER.x86_64"} - {p.name for p in masters}:
        raise ValueError("missing upstream MASTER files")
    inputs = {}
    for p in masters:
        if not stat.S_ISREG(p.lstat().st_mode):
            raise ValueError(f"not a regular MASTER file: {p.name}")
        inputs[p.name] = p.read_bytes()
    if not re.search(rb"(?m)^options\s+MOCKFS\b", inputs["MASTER"]):
        raise ValueError("upstream MOCKFS option is missing")
    if (fat_diag or macho_diag) and not re.search(rb"(?m)^options\s+XNUFATDIAG\b", inputs["MASTER"]):
        raise ValueError("diagnostic XNUFATDIAG option is missing")
    if macho_diag and not re.search(rb"(?m)^options\s+XNUMACHODIAG\b", inputs["MASTER"]):
        raise ValueError("diagnostic XNUMACHODIAG option is missing")
    # The Linux build driver selects exactly DEVELOPMENT; this private config
    # is never used by the normal build. Keep all other upstream bytes intact.
    data = inputs["MASTER.x86_64"]
    group = re.compile(rb"(?m)^(#\s*FILESYS_DEV\s*=\s*\[)([^]\r\n]*)(\][ \t]*)$")
    matches = list(group.finditer(data))
    if len(matches) != 1 or any(x in matches[0].group(2).split() for x in (b"mockfs", b"xnufatdiag", b"xnumachodiag")) or b"FILESYS_BASE" not in matches[0].group(2).split():
        raise ValueError("unexpected upstream FILESYS_DEV definition")
    m = matches[0]
    body = m.group(2).rstrip(b" \t")
    suffix = m.group(2)[len(body):]
    outputs = dict(inputs)
    options = b" mockfs"
    if fat_diag or macho_diag:
        options += b" xnufatdiag"
    if macho_diag:
        options += b" xnumachodiag"
    outputs["MASTER.x86_64"] = (
        data[:m.start()] + m.group(1) + body + options + suffix + m.group(3) + data[m.end():]
    )
    destination.mkdir(mode=0o700, exist_ok=False)
    for name, blob in outputs.items():
        p = destination / name
        p.write_bytes(blob)
        p.chmod(0o600)
    digest = lambda b: hashlib.sha256(b).hexdigest()
    return {"input_sha256": {n: digest(b) for n,b in inputs.items()},
            "staged_sha256": {n: digest(b) for n,b in outputs.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_config", type=Path)
    parser.add_argument("private_config", type=Path)
    diagnostics = parser.add_mutually_exclusive_group()
    diagnostics.add_argument("--fat-diag", action="store_true",
                             help="select the dedicated development FAT16 text diagnostic")
    diagnostics.add_argument("--macho-diag", action="store_true",
                             help="select the dedicated development FAT16 Mach-O data diagnostic")
    args = parser.parse_args()
    try:
        manifest = stage(args.source_config, args.private_config,
                         fat_diag=args.fat_diag, macho_diag=args.macho_diag)
    except (OSError, ValueError) as error:
        parser.exit(2, f"stage-mockfs-config: {error}\n")
    print(json.dumps(manifest, sort_keys=True, indent=2))
