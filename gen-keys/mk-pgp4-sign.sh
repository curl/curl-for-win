#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# Requires:
#   brew install gnupg optipng pgpdump qrencode scour age pwgen

case "$(uname)" in
  *Darwin*)
    MY_GPG="$(brew --prefix)/opt/gnupg/bin/gpg";;
  *)
    MY_GPG='gpg';;
esac

my_gpg() {
  "${MY_GPG}" --full-timestrings "$@"
}

dir="$(mktemp -d)"; export GNUPGHOME="${dir}"

if [ -n "${1:-}${2:-}${3:-}" ]; then
  base="$1"
  name="$2"
  mail="$3"
else
  base=''
  name='release-test'
  mail='release-test@localhost'
fi
usage='sign'
master="${base}${mail}-${usage}"

install -m 600 /dev/null "${master}.password"; key_pass="$(pwgen --secure 42 1 | tee -a "${master}.password")"

# FIXME:
# Private keys are stored and exported using obsolete SHA1 and less-secure
# AES128, and no way to override that:
#   "iter+salt S2K, algo: 7 (AES128), SHA1 protection, hash: 2"
#   https://dev.gnupg.org/T1800 (open since 2014-12-30)
#   https://dev.gnupg.org/T5783 (2022-01-15)
#   https://lists.gnupg.org/pipermail/gnupg-users/2017-January/057506.html
#   https://security.stackexchange.com/questions/119245/how-does-gnupg-encrypt-secret-keys
# Remains a problem with the v5 storage format introduced in gpg 2.3.0.

# infinite expiry date: 0
# default value: default
my_gpg --verbose \
  --batch --yes --no-tty \
  --keyid-format 0xlong \
  --s2k-cipher-algo AES256 \
  --s2k-digest-algo SHA512 \
  --s2k-count 65011712 \
  --cert-digest-algo SHA512 \
  --compress-algo 'Uncompressed' \
  --default-preference-list 'SHA512 Uncompressed' \
  --personal-digest-preferences 'SHA512' \
  --personal-cipher-preferences '' \
  --personal-aead-preferences '' \
  --personal-compress-preferences 'Uncompressed' \
  --with-fingerprint \
  --with-subkey-fingerprint \
  --display-charset utf-8 \
  --disable-dsa2 \
  --force-aead \
  --full-timestrings \
  --no-comments \
  --generate-key - << EOF 2>&1 | grep -a -F 'revocation certificate' | grep -a -o -E '[A-F0-9]{40,}' | head -n 1 > "${master}-id.txt"
Key-Type: ECDSA
Key-Curve: secp521r1
Key-Usage: ${usage}
Name-Real: ${name}
#Name-Comment: my comment
Name-Email: ${mail}
Expire-Date: 10y
Passphrase: ${key_pass}
%commit
%echo ! Done.
EOF

fp="$(cat "${master}-id.txt")"; rm -f -- "${master}-id.txt"
echo "SIGN_PKG_KEY_ID=${fp}"

# Save the automatically generated revocation certificate
cp -p -- "${GNUPGHOME}/openpgp-revocs.d/${fp}.rev" "${master}-revocation.asc"

qrencode --type png "OPENPGP4FPR:${fp}" --output "${master}-public-qr-fingerprint.png"
optipng -silent -preserve -fix -strip all -o3 "${master}-public-qr-fingerprint.png"
qrencode --type svg --inline --svg-path --rle "OPENPGP4FPR:${fp}" | \
  scour --strip-xml-prolog --enable-comment-stripping --enable-id-stripping --enable-viewboxing --remove-metadata > "${master}-public-qr-fingerprint.svg"

id="${mail}"

{
  my_gpg \
    --batch --yes \
    --keyid-format 0xlong \
    --list-public-keys
  my_gpg \
    --batch --yes \
    --keyid-format 0xlong \
    --list-secret-keys
} 2>/dev/null > "${master}-id.txt"

# Export public key
my_gpg \
  --batch --yes --no-tty \
  --keyid-format 0xlong \
  --armor --export "${id}" > "${master}-public.asc"
pgpdump "${master}-public.asc" 2>/dev/null \
      > "${master}-public.asc.dump.txt" || true
my_gpg --list-packets --verbose --debug 0x02 2>/dev/null \
  < "${master}-public.asc" \
  > "${master}-public.asc.pkt.txt"

my_gpg --batch --dearmor < "${master}-public.asc" | qrencode --type png --output "${master}-public-qr.png"
optipng -silent -preserve -fix -strip all -o3 "${master}-public-qr.png"
my_gpg --batch --dearmor < "${master}-public.asc" | qrencode --type svg --inline --svg-path --rle | \
  scour --strip-xml-prolog --enable-comment-stripping --enable-id-stripping --enable-viewboxing --remove-metadata > "${master}-public-qr.svg"

# Export private key (encrypted, binary)
echo "${key_pass}" | my_gpg \
  --batch --yes --no-tty \
  --keyid-format 0xlong \
  --pinentry-mode loopback --passphrase-fd 0 \
  --export-secret-key "${id}" > "${master}-private.gpg"

# Export private key (encrypted)
echo "${key_pass}" | my_gpg \
  --batch --yes --no-tty \
  --keyid-format 0xlong \
  --pinentry-mode loopback --passphrase-fd 0 \
  --export-secret-key --armor "${id}" > "${master}-private.asc"
pgpdump "${master}-private.asc" 2>/dev/null \
      > "${master}-private.asc.dump.txt" || true
my_gpg --list-packets --verbose --debug 0x02 2>/dev/null \
  < "${master}-private.asc" \
  > "${master}-private.asc.pkt.txt"

# brew install paperkey
# paperkey --secret-key "${master}-private.gpg" --output "${master}-private.gpg.paperkey.txt"

# Encrypt private key once again, for distribution (ASCII, binary)
age-keygen  -pq --output="${master}-private.gpg.age.key"
age --encrypt --identity="${master}-private.gpg.age.key" --armor "${master}-private.gpg" > "${master}-private.gpg.age.asc"

echo 'test payload' > test.bin
gpg --batch --yes --no-tty \
  --pinentry-mode loopback --passphrase-fd 0 \
  --keyid-format 0xlong \
  --compatibility-flags 'no-manu' \
  --detach-sign --armor --local-user "${fp}" test.bin <<EOF
${key_pass}
EOF
gpg --verify test.bin.asc test.bin

rm -r -f -- "${dir}"; unset GNUPGHOME
