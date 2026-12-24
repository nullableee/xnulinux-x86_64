#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -I"$root/xnu-ko" \
    "$root/tests/macho-loader.c" "$root/xnu-ko/macho_x86.c" -o "$tmp/test"
"$tmp/test" "$@"
