#!/usr/bin/env bash
# SPDX-License-Identifier: APSL-2.0
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/xnu-desc-alias.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=undefined \
    "$here/descriptor-alias.c" -o "$tmp/probe"
"$tmp/probe"
