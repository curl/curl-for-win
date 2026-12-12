#!/usr/bin/env bash

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# Requires:
#   brew install sequoia-sq

master="${1:-release-test@localhost-sign}"

export SEQUOIA_CERT_STORE="${PWD}"/my-store-cert

install -m 600 /dev/null "${master}.password"; key_pass="$(pwgen --secure 42 1 | tee -a "${master}.password")"
out="$(sq --key-store "${PWD}"/my-store key generate \
  --userid "<${master}>" --own-key --expiration +10y \
  --can-sign --cannot-authenticate --cannot-encrypt \
  --cipher-suite mldsa87-ed448 --encryption-algorithm mlkem1024-x448 --signing-algorithm mldsa87-ed448 \
  --new-password-file "${master}.password" \
  --profile rfc9580 2>&1)"
printf '%s' "${out}"
cert="$(echo "${out}" | grep -E -o 'Fingerprint: [A-F0-9]+' | cut -c 14-)"
subk="$(echo "${out}" | grep -E -o 'Subkey: [A-F0-9]+' | cut -c 9-)"
rm -f "${master}-private.asc" "${master}-public.asc" "${master}-subkey-private.asc"
sq --key-store "${PWD}"/my-store key export --cert="${cert}" --output "${master}-private.asc"
sq inspect "${master}-private.asc" > "${master}-private.asc.txt"
sq packet dump "${master}-private.asc" > "${master}-private.asc.pkt.txt"
sq packet dump --hex "${master}-private.asc" > "${master}-private.asc.dump.txt"
sq --key-store "${PWD}"/my-store cert export --cert="${cert}" > "${master}-public.asc"
sq inspect "${master}-public.asc" > "${master}-public.asc.txt"
sq packet dump "${master}-public.asc" > "${master}-public.asc.pkg.txt"
sq packet dump --hex "${master}-public.asc" > "${master}-public.asc.dump.txt"
sq --key-store "${PWD}"/my-store key subkey export --cert="${cert}" --key="${subk}" --output "${master}-subkey-private.asc"
sq inspect "${master}-subkey-private.asc" > "${master}-subkey-private.asc.txt"
sq packet dump "${master}-subkey-private.asc" > "${master}-subkey-private.asc.pkt.txt"
sq packet dump --hex "${master}-subkey-private.asc" > "${master}-subkey-private.asc.dump.txt"

printf '%s' "${cert}" > "${master}-id.txt"
echo "SIGN_PKG_KEY_ID=${cert}"

# Encrypt private key once again, for distribution (ASCII, binary)
rm -f "${master}-subkey-private.asc.age.key"
age-keygen  -pq --output="${master}-subkey-private.asc.age.key"
age --encrypt --identity="${master}-subkey-private.asc.age.key" --armor "${master}-subkey-private.asc" > "${master}-subkey-private.asc.age.asc"

echo 'test payload' > test.bin
rm -f test.bin.sig2
sq --batch --password-file /dev/stdin sign --signer-file "${master}-subkey-private.asc" --signature-file test.bin.sig2 test.bin <<EOF
${key_pass}
EOF
# verify direct
sq verify --signer-file "${master}-public.asc" --signature-file test.bin.sig2 test.bin
# verify import + id
export SEQUOIA_CERT_STORE="${PWD}"/my-store-cert-consumer
sq cert import "${master}-public.asc"
sq verify --signer "${cert}" --signature-file test.bin.sig2 test.bin
