#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/xnu-guest-desc.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=undefined \
    "$here/guest-desc-stages.c" -o "$tmp/probe"
"$tmp/probe"
