#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# https://datatracker.ietf.org/doc/html/draft-dkg-openpgp-stateless-cli-16

# Requires:
#   brew install hopenpgp-tools optipng qrencode scour
#
# hop (hopenpgp-tools) 0.25.8+

master="${1:-release-test@localhost-sign-sop}"

install -m 600 /dev/null "${master}.password"; pwgen --secure 42 1 >> "${master}.password"

# RSA-4096
hop generate-key --signing-only --profile rfc4880 --with-key-password "${master}.password" '' > "${master}-private.asc"
hop dearmor < "${master}-private.asc" | tee "${master}-private.pgp" | hot dump > "${master}-private.asc.txt"
hop extract-cert < "${master}-private.asc" > "${master}-public.asc"
hop dearmor < "${master}-public.asc" | hot dump > "${master}-public.asc.txt"

grep -a -F 'issuer fingerprint' "${master}-public.asc.txt" | grep -a -o -E '[A-F0-9]{40,}' | head -n 1 > "${master}-id.txt"

# paperkey --secret-key "${master}-private.gpg" --output "${master}-private.gpg.paperkey.txt"

# Encrypt private key once again, for distribution (ASCII, binary)
age-keygen  -pq --output="${master}-private.pgp.age.key"
age --encrypt --identity="${master}-private.pgp.age.key" --armor "${master}-private.pgp" > "${master}-private.pgp.age.asc"

#echo 'test payload' > test.bin
#hop sign --with-key-password "${master}.password" "${master}-private.asc" < test.bin > test.bin.asc
#hop verify "${master}-private.pgp" test.bin.asc < test.bin
#gpg --verify test.bin.asc test.bin
