#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/xnu-rng-bounce.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=undefined \
    "$here/rng-bounce.c" -o "$tmp/probe"
"$tmp/probe"
