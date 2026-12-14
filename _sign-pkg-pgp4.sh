#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

cd -- "$(dirname "$0")"

# Create signature for package
if [ -n "${SIGN_PKG_KEY_ID:-}" ] && \
   [ -n "${SIGN_PKG_KEY_PASS:+1}" ] && \
   gpg --list-public-keys "${SIGN_PKG_KEY_ID}" >/dev/null 2>&1; then
  file="$1"
  echo "Package signing (PGP4): '${file}'"
  gpg --batch --yes --no-tty \
    --pinentry-mode loopback --passphrase-fd 0 \
    --keyid-format 0xlong \
    --compatibility-flags 'no-manu' \
    --detach-sign --armor --local-user "${SIGN_PKG_KEY_ID}" "${file}" <<EOF
${SIGN_PKG_KEY_PASS}
EOF
  touch -c -r "${file}" "${file}.asc"
fi
