#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# https://datatracker.ietf.org/doc/html/draft-dkg-openpgp-stateless-cli-16

# Requires:
#   brew install hopenpgp-tools age
#
# hop (hopenpgp-tools) 0.27.1+

master="${1:-release-test@localhost-sign}"

install -m 600 /dev/null "${master}.password"; key_pass="$(pwgen --secure 42 1 | tee -a "${master}.password")"

hop generate-key --signing-only --profile rfc9580 --with-key-password "${master}.password" '' > "${master}-private.asc"
hop dearmor < "${master}-private.asc" | tee "${master}-private.pgp" | hot dump --output-format YAML > "${master}-private.asc.txt"
hop dearmor < "${master}-private.asc" | tee "${master}-private.pgp" | hot dump > "${master}-private.asc.dump.txt"
hop extract-cert < "${master}-private.asc" > "${master}-public.asc"
hop dearmor < "${master}-public.asc" | hot dump --output-format YAML > "${master}-public.asc.txt"
hop dearmor < "${master}-public.asc" | hot dump > "${master}-public.asc.dump.txt"

# Encrypt private key once again, for distribution (ASCII, binary)
age-keygen  -pq --output="${master}-private.pgp.age.key"
age --encrypt --identity="${master}-private.pgp.age.key" --armor "${master}-private.pgp" > "${master}-private.pgp.age.asc"

echo 'test payload' > test.bin
exec 3<<EOF
${key_pass}
EOF
hop sign --with-key-password /dev/fd/3 "${master}-private.asc" < test.bin > test.bin.asc
hop verify test.bin.asc "${master}-public.asc" < test.bin
