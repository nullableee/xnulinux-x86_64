#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
# Compile the actual patched XNU trap header; never execute the trap fixture.
set -euo pipefail
[[ $# == 4 ]] || { echo "Usage: $0 PATCHED_XNU TARGET_CC TARGET_CXX NEW_OUTPUT_DIR" >&2; exit 2; }
source=$(realpath -e -- "$1")
cc=$2
cxx=$3
out=$4
[[ -f $source/osfmk/i386/trap.h ]] || { echo 'Missing XNU trap.h' >&2; exit 2; }
mkdir -- "$out"
cat > "$out/traps.c" <<'PROBE'
#define XNU_KERNEL_PRIVATE 1
#include <i386/trap.h>
#ifdef __cplusplus
extern "C" {
#endif
void probe_zero(void) { ml_recoverable_trap(0); }
void probe_small(void) { ml_recoverable_trap(0x2a); }
void probe_hard(void) { ml_fatal_trap(0xbffe); }
void probe_soft(void) { ml_recoverable_trap(0xfffe); }
void probe_bound(void) { ml_bound_chk_soft_trap(0x19); }
#ifdef __cplusplus
}
#endif
PROBE
for language in c c++; do
    driver=$cc
    [[ $language != c++ ]] || driver=$cxx
    obj="$out/traps-$language.o"
    "$driver" --target=x86_64-apple-macos26.0 -mkernel -O2 -I"$source/osfmk" -x "$language" -c "$out/traps.c" -o "$obj"
    llvm-objdump --macho --disassemble "$obj" > "$out/disasm-$language.txt"
    python3 - "$out/disasm-$language.txt" <<'PY'
import re, sys
from pathlib import Path

blocks = {}
current = None
for line in Path(sys.argv[1]).read_text().splitlines():
    match = re.fullmatch(r'_(probe_\w+):', line)
    if match:
        current = match[1]
        blocks[current] = []
    elif current:
        blocks[current].append(line)

# handle_kernel_breakpoint() accepts this exact prefix, extracts the low
# 16 bits of the disp32 operand and resumes eight bytes later for soft traps.
for name, code, fatal in [
    ('probe_zero', 0, False), ('probe_small', 0x2a, False),
    ('probe_hard', 0xbffe, True), ('probe_soft', 0xfffe, False),
    ('probe_bound', 0xff19, False),
]:
    body = '\n'.join(blocks[name])
    encoding = (b'\x67\x0f\xb9\x80' + code.to_bytes(4, 'little')).hex(' ')
    if body.count(encoding) != 1 or ('retq' in body) == fatal:
        raise SystemExit(f'ERROR: {name} has wrong encoding/return behavior:\n{body}')
    print(f'{name}: {encoding}; {"fatal" if fatal else "recoverable"}')
PY
done
echo 'PASS: actual XNU UD1 fixed-disp32 encoding and fatal/recoverable behavior (C/C++)'
