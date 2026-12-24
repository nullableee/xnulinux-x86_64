#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin=$(mktemp)
trap 'rm -f -- "$bin"' EXIT HUP INT TERM
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
    -fsanitize=undefined -fno-sanitize-recover=all \
    "$here/ram-arena-ownership.c" -o "$bin"
"$bin"
