#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -I"$root/xnu-ko" \
    "$root/tests/macho-fileset-metadata.c" "$root/xnu-ko/macho_x86.c" -o "$tmp"
"$tmp"
