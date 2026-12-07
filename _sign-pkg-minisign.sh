#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

cd -- "$(dirname "$0")"

# Create reproducible signature for package
if [ -n "${MINISIGN_KEY:-}" ] && \
   [ -s "${MINISIGN_KEY}" ] && \
   [ -n "${MINISIGN_KEY_PASS:+1}" ]; then
  file="$1"
  case "${_HOST}" in
    bsd|mac) unixts="$(TZ=UTC stat -f '%m' "${file}")";;
    *)       unixts="$(TZ=UTC stat -c '%Y' "${file}")";;
  esac
  echo "Package signing with minisign: '${file}'"
  minisign -v
  # Signature saved to "${file}.minisig2"
  # https://jedisct1.github.io/minisign/
  minisign -S -s "${MINISIGN_KEY}" -m "${file}" -t "timestamp:${unixts} file:${file} hashed" <<EOF
${MINISIGN_KEY_PASS}
EOF
fi
