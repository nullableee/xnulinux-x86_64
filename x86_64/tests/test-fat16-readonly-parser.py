#!/usr/bin/env python3
# SPDX-License-Identifier: APSL-2.0
"""Build a tiny host diagnostic and test only generated in-memory FAT16."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EXPECTED = "469bf2cdffcb80ab0bd9e5153776e082b10b55a362c32186f1eda3085dc6e2c1"

data = runpy.run_path(str(HERE / "make-fat-transport.py"))["generate"]()
if len(data) != 16 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != EXPECTED:
    raise SystemExit("original FAT16 fixture hash mismatch")

with tempfile.TemporaryDirectory(prefix="xnu-fat16-parser-") as directory:
    binary = Path(directory) / "host-test"
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-pedantic", str(HERE / "fat16-readonly-parser.c"),
                    str(HERE / "test-fat16-readonly-parser.c"),
                    "-o", str(binary)], check=True, timeout=30,
                   stdin=subprocess.DEVNULL)
    subprocess.run([str(binary)], input=data, check=True, timeout=10)
