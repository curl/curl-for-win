#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# Requires:
#   brew install age pwgen diffutils  # for cmp

algo="$1"
key="$2"

install -m 600 /dev/null "${key}.password"; key_pass="$(pwgen --secure 42 1 | tee -a "${key}.password")"

curve=''
if [ "${algo}" = 'ecdsa' ]; then
  curve='-b 521'
fi
rm -f "${key}"
# shellcheck disable=SC2086
ssh-keygen -N "${key_pass}" -a 256 -Z aes256-gcm@openssh.com -t "${algo}" ${curve} -f "${key}" -C "${key}"

echo "${key} $(cat "${key}.pub")" > "${key}.id"

# Encrypt private key once again, for distribution (ASCII, binary)
age-keygen  -pq --output="${key}.age.key"
age --encrypt --identity="${key}.age.key" --armor "${key}" > "${key}.age.asc"

if age --decrypt --identity="${key}.age.key" "${key}.age.asc" | cmp --quiet -- "${key}" -; then
  cp -p -- "${key}.age.asc" "$3"
fi

echo 'test payload' > test.bin
unset DISPLAY
export SIGN_SSH_KEY_PASS="${key_pass}"
export SSH_ASKPASS_REQUIRE='force'
export SSH_ASKPASS; SSH_ASKPASS="$(pwd)/../mk-ssh-keygen-askpass.sh"
rm -f test.bin.sig  # to avoid interactive question
ssh-keygen -Y sign -n 'file' -f "${key}" test.bin
ssh-keygen -Y verify -n 'file' -f "${key}.id" -I "${key}" -s test.bin.sig < test.bin
