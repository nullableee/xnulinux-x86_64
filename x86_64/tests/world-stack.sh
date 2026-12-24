#!/bin/sh
# SPDX-License-Identifier: APSL-2.0
# Runs only on x86_64 Linux; never loads a module or writes system state.
set -eu
[ "$(uname -sm)" = 'Linux x86_64' ] || { echo 'SKIP: requires x86_64 Linux'; exit 77; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -DXNU_WORLD_STACK_TEST -std=c11 -O2 -Wall -Wextra -Werror -fno-pie -no-pie -pthread \
    "$root/tests/world-stack.c" "$root/xnu-ko/world_x86.S" -o "$tmp/world-stack"
"$tmp/world-stack"
