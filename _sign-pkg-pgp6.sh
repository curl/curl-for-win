#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

cd -- "$(dirname "$0")"

# Create signature for package
if [ -n "${SIGN_PGP6_KEY:-}" ] && \
   [ -s "${SIGN_PGP6_KEY}" ] && \
   [ -n "${SIGN_PGP6_KEY_PASS:+1}" ]; then
  file="$1"
  sq inspect --dump-bad-signatures "${SIGN_PGP6_KEY}"
  sq inspect "${SIGN_PGP6_KEY}"
  echo "Package signing (PGP6): '${file}'"
  sq --batch --password-file /dev/stdin sign --signer-file "${SIGN_PGP6_KEY}" --signature-file "${file}.pgp6.asc" "${file}" <<EOF
${SIGN_PGP6_KEY_PASS}
EOF
  touch -c -r "${file}" "${file}.pgp6.asc"
fi
