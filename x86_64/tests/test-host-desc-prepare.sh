#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/xnu-host-desc.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=undefined \
    "$here/host-desc-prepare.c" -o "$tmp/probe"
"$tmp/probe"
