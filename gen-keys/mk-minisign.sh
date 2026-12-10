#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# Requires:
#   brew install minisign minizign age pwgen

readonly base="$1"
readonly revi="$2"
readonly prfx="${base}_${revi}-minisign2"

install -m 600 /dev/null "${prfx}.password"; key_pass="$(pwgen --secure 42 1 | tee -a "${prfx}.password")"

printf "%s\n%s\n" "${key_pass}" "${key_pass}" | minisign -G -p "${prfx}.pub" -s "${prfx}.key"

# Encrypt private key once again, for distribution (ASCII, binary)
age-keygen  -pq --output="${prfx}.key.age.key"
age --encrypt --identity="${prfx}.key.age.key" --armor "${prfx}.key" > "${prfx}.key.age.asc"

echo 'test payload' > test.bin
minisign -S -s "${prfx}.key" -m test.bin <<EOF
${key_pass}
EOF
minisign -Vp "${prfx}.pub" -m test.bin
