#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Static verification of the actual assembled privileged transition. Never
# execute it outside the separately controlled VM; no kernel module is loaded.
set -eu
[ "$(uname -sm)" = 'Linux x86_64' ] || { echo 'SKIP: requires x86_64 Linux'; exit 77; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -c "$root/fki-ko/fki_x86_state.S" -o "$tmp/state.o"
"${CC:-cc}" -c "$root/xnu-ko/world_x86.S" -o "$tmp/world.o"
"${OBJDUMP:-objdump}" -dr "$tmp/state.o" > "$tmp/state.txt"
"${OBJDUMP:-objdump}" -dr "$tmp/world.o" > "$tmp/world.txt"
python3 - "$tmp/state.txt" "$tmp/world.txt" <<'PY'
import re, sys
state, world = (open(p).read() for p in sys.argv[1:])
def body(doc, name):
    start = re.search(r'^\w+ <'+re.escape(name)+r'>:\n', doc, re.M)
    assert start, name
    end = re.search(r'^\w+ <[^>]+>:\n', doc[start.end():], re.M)
    return doc[start.end():start.end()+end.start()] if end else doc[start.end():]
def ordering(doc, patterns):
    off = 0
    for p in patterns:
        m = re.search(p, doc[off:], re.M)
        assert m, f'not found in required order: {p}'
        off += m.end()
raw = body(state, 'fki_x86_capture_state_asm')
for m in ('sidt','sgdt','str','sldt','xgetbv','rdmsr'):
    assert re.search(r'\b'+m+r'\b', raw), m
assert not re.search(r'\bcall\b', raw)
load = body(state, 'fki_x86_load_state_asm')
# CR3, writable GDT, paired CS and SS reload, available TSS byte and
# unconditional LTR, LDT (including null), segment-selector bases, then IDT.
ordering(load, [r'mov\s+%rax,%cr3', r'lgdt\s+', r'lretq', r'mov\s+%eax,%ss',
                r'mov\s+%dl,0x5\(%rcx,%rax,1\)', r'\bltr\b', r'\blldt\b',
                r'mov\s+%eax,%ds', r'mov\s+%eax,%es',r'mov\s+%eax,%fs',
                r'mov\s+%eax,%gs',r'lgdt\s+', r'wrmsr', r'lidt\s+'])
assert not re.search(r'\b(?:je|jne|jz|jnz|str|cli|sti|call|xsetbv)\b', load)
assert not re.search(r'mov\s+%\w+,%cr0', load)
leave = body(state, 'fki_x86_leave')
ordering(leave, [r'fki_x86_capture_state_asm',r'mov\s+%rax,%cr3',
                 r'fki_desc_host_state',r'fki_x86_load_state_asm',r'fki_x86_leave_finish'])
assert len(re.findall(r'\bcall\b', leave)) == 3
enter = body(state, 'fki_x86_enter')
ordering(enter,[r'fki_x86_enter_prep',r'cmp\s+\$0xffffffffffffffff,%rax',r'\bje\b',r'fki_x86_load_state_asm'])
up = body(world, 'xnu_world_upcall_x86')
ordering(up, [r'mov\s+%rsp,0x68\(%r15\)',r'mov\s+0x30\(%r15\),%rsp',r'fki_x86_leave',r'xnu_upcall_ret',r'xnu_hook_x86',r'fki_x86_enter'])
assert not re.search(r'mov\s+%\w+,%cr3',up), 'world upcall switched before capture'
print('PASS: assembled owner capture/restore sequence, writable GDT, unconditional TR/LDTR, host C ordering, rejection gate')
PY
