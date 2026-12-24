#!/bin/bash
# SPDX-License-Identifier: MIT
# Smoke-check Linux-native Darwin target tools with an empty SDK.
# This links a tiny freestanding kernel-shaped Mach-O, NOT an XNU build.
set -euo pipefail

usage() {
    echo "Usage: $0 /path/to/clang++ /path/to/ld64 [/path/to/libcc_kext.a]" >&2
    echo "If ld64 needs private host libraries, set LD_LIBRARY_PATH to their absolute directories." >&2
}
if [[ $# -lt 2 || $# -gt 3 ]]; then
    usage
    exit 2
fi
resolve_tool() {
    local tool
    tool=$(command -v -- "$1") || { echo "ERROR: executable not found: $1" >&2; return 1; }
    # Keep clang++'s basename/symlink, which controls the driver mode.
    [[ "$tool" = /* ]] || tool="$PWD/$tool"
    [[ -x "$tool" ]] || { echo "ERROR: not executable: $tool" >&2; return 1; }
    printf '%s\n' "$tool"
}
cxx=$(resolve_tool "$1")
ld64=$(resolve_tool "$2")
objdump=$(resolve_tool "${LLVM_OBJDUMP:-llvm-objdump}")
nm=$(resolve_tool "${LLVM_NM:-llvm-nm}")
command -v python3 >/dev/null || { echo "ERROR: python3 missing" >&2; exit 1; }

runtime=()
if [[ $# -eq 3 ]]; then
    archive=$(realpath -- "$3")
    [[ -f "$archive" ]] || { echo "ERROR: archive not found: $3" >&2; exit 1; }
    runtime=("$archive")
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
# An old port of ld64 can abort on unsupported input. Do not retain a core.
ulimit -c 0
mkdir empty-sdk
cat > mini.c <<'EOF'
typedef unsigned long u64;
__attribute__((section("__DATA,__data"),used,aligned(8)))
volatile u64 linux64_hook = 0;
__attribute__((section("__DATA,__data"),used,aligned(8)))
volatile u64 linux64_slide = 0;
__attribute__((section("__DATA,__data"),used))
volatile u64 boot_magic = 0x584e554c4c564dULL;

__attribute__((section("__HIB,__text"),used,noinline))
u64 smoke_add(u64 a, u64 b) { return a + b + boot_magic; }

__attribute__((used))
void vstart(u64 input) { boot_magic = smoke_add(input, 42); }

#ifdef TEST_RUNTIME
/* Force the compiler to pull ___udivti3 from the supplied archive. */
typedef unsigned __int128 u128;
__attribute__((used,noinline))
u128 smoke_div(u128 a, u128 b) { return a / b; }
#endif
EOF
cat > entry.s <<'EOF'
.section __HIB,__text,regular,pure_instructions
.globl __start
.p2align 4
__start:
    xor %edi,%edi
    callq _vstart
    retq
EOF

extra=()
if (( ${#runtime[@]} )); then extra=(-DTEST_RUNTIME); fi
target=(--target=x86_64-apple-macos26.0 -isysroot "$tmp/empty-sdk")
"$cxx" "${target[@]}" -x c -nostdinc -mkernel -ffreestanding \
    -fno-stack-protector -fno-builtin -mno-red-zone -O2 -Wall -Wextra -Werror \
    "${extra[@]}" -c mini.c -o mini.o
"$cxx" "${target[@]}" -nostdinc -c entry.s -o entry.o
# These are the kernel-shaped subset of XNU's x86_64 link flags. The
# -fapple-kext driver adds -static; ld64.lld does not implement that mode
# or -segaddr. Never suppress these errors or pretend a dyld image works.
if ! "$cxx" "${target[@]}" -nostdlib -fapple-kext --ld-path="$ld64" \
    -Wl,-e,__start,-pagezero_size,0x0,-pie \
    -Wl,-segaddr,__HIB,0xffffff8000100000,-image_base,0xffffff8000200000 \
    -Wl,-seg_page_size,__TEXT,0x200000 \
    -Wl,-sectalign,__TEXT,__text,0x1000,-sectalign,__HIB,__text,0x1000 \
    -Wl,-no_zero_fill_sections,-function_starts,-version_load_command,-headerpad,152 \
    -Wl,-add_split_seg_info,-kernel -o kernel.macho mini.o entry.o "${runtime[@]}"; then
    echo "ERROR: kernel-style Mach-O link failed. A plain ld64.lld is not a kernel-capable ld64 replacement." >&2
    exit 1
fi

# Inspect the actual load commands, rather than assuming a successful
# command line means the linker honored fixed-address and static flags.
python3 - kernel.macho <<'PY'
import struct
import sys
from pathlib import Path

b = Path(sys.argv[1]).read_bytes()
def require(ok, message):
    if not ok:
        raise SystemExit("ERROR: " + message)
require(len(b) >= 32, "truncated Mach-O header")
magic, cpu, subtype, kind, ncmds, cmdsize, flags, _ = struct.unpack_from("<8I", b)
require((magic, cpu, kind) == (0xfeedfacf, 0x01000007, 2),
        "expected little-endian Mach-O x86_64 MH_EXECUTE")
require((flags & 0x4) == 0 and flags & 0x200000,
        "expected PIE without MH_DYLDLINK")
require(32 + cmdsize <= len(b), "truncated load commands")
pos = 32
segments = {}
thread_pc = None
split = False
for _ in range(ncmds):
    require(pos + 8 <= 32 + cmdsize, "truncated load command")
    cmd, size = struct.unpack_from("<2I", b, pos)
    require(size >= 8 and pos + size <= 32 + cmdsize, "invalid load command length")
    # LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_LOAD_WEAK_DYLIB, LC_MAIN,
    # LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_LAZY_LOAD_DYLIB.
    require(cmd not in (0xc, 0xe, 0x80000018, 0x80000028, 0x8000001f,
                        0x80000023, 0x20), "unexpected dynamic-loader command")
    if cmd == 0x19:
        require(size >= 72, "invalid segment command")
        raw, va, vs, off, fs, maxp, initp, _, _ = struct.unpack_from("<16s4Q4I", b, pos + 8)
        name = raw.rstrip(b"\0").decode("ascii")
        require(fs <= vs and off + fs <= len(b), "segment exceeds file")
        require(name not in segments, "duplicate segment: " + name)
        segments[name] = (va, vs, off, fs, initp)
    elif cmd == 5:
        require(size >= 184, "truncated LC_UNIXTHREAD")
        flavor, count = struct.unpack_from("<2I", b, pos + 8)
        require(flavor == 4 and count == 42, "wrong LC_UNIXTHREAD flavor")
        thread_pc = struct.unpack_from("<Q", b, pos + 16 + 16*8)[0]
    elif cmd == 0x1e:
        split = True
    pos += size
require(pos == 32 + cmdsize, "load command count and size differ")
require("__PAGEZERO" not in segments, "kernel has PAGEZERO")
for name, va in (("__HIB", 0xffffff8000100000), ("__TEXT", 0xffffff8000200000)):
    require(name in segments and segments[name][0] == va,
            "wrong fixed address for " + name)
require(segments["__TEXT"][2] == 0 and segments["__TEXT"][4] == 5,
        "__TEXT must contain header and be executable/readable")
require("__DATA" in segments and segments["__DATA"][4] == 3,
        "expected writable __DATA")
hib, hsize, *_ = segments["__HIB"]
require(thread_pc is not None and hib <= thread_pc < hib + hsize,
        "LC_UNIXTHREAD RIP must point into __HIB")
require(split, "missing LC_SEGMENT_SPLIT_INFO")
print("Mach-O kernel-style layout: x86_64 MH_EXECUTE, fixed HIB/TEXT, "
      "LC_UNIXTHREAD, LC_SEGMENT_SPLIT_INFO, no dynamic loader")
PY
symbols=$("$nm" kernel.macho)
for symbol in __start _vstart _linux64_hook _linux64_slide; do
    grep -Eq "[[:space:]]$symbol$" <<<"$symbols" || {
        echo "ERROR: missing expected symbol: $symbol" >&2; exit 1;
    }
done
if [[ -n $("$nm" -u kernel.macho) ]]; then
    echo "ERROR: unresolved symbol(s)" >&2; exit 1
fi
if (( ${#runtime[@]} )); then
    grep -Eq '[[:space:]]___udivti3$' <<<"$symbols" || {
        echo "ERROR: expected compiler runtime symbol missing" >&2; exit 1;
    }
    echo "Compiler runtime archive resolves x86_64 128-bit division."
fi
"$objdump" --macho --private-headers kernel.macho | grep -E '^ *cmd LC_(UNIXTHREAD|SEGMENT_SPLIT_INFO)|^ *MH_MAGIC| rip '
echo "PASS: Linux-native Darwin Mach-O toolchain (no SDK; fixture only, not XNU)."
