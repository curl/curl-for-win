#!/usr/bin/env bash

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# Requires: curl, cosign, minisign, openssh-client, gpg, sha256sum

set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

cd -- "$(dirname "${0}")"/../..

echo '::group::versions'
cosign version
minisign -v
ssh -V
sq version
gpg --version
echo '::endgroup::'

dir="$(mktemp -d)"; export GNUPGHOME="${dir}"

gpg --import sign-pkg-public.asc

for suffix in \
  win64-mingw.zip \
  win64-mingw.tar.xz \
  win64a-mingw.zip \
  win64a-mingw.tar.xz \
; do

  url="$(curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
    --location "https://curl.se/windows/latest.cgi?p=${suffix}" --output /dev/null --write-out '%{url_effective}')"

  echo "--- Downloading ${url}"
  rm -f _pkg.bin*
  # TODO: add _pkg.bin.pgp6.asc once available
  curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
    --output _pkg.bin          "${url}" \
    --output _pkg.bin.asc      "${url}.asc" \
    --output _pkg.bin.minisig2 "${url}.minisig2" \
    --output _pkg.bin.sigstore "${url}.sigstore" \
    --output _pkg.bin.sig      "${url}.sig" \
    --output _pkg.bin.txt      "${url}.txt"
  ls -l _pkg.bin*

  echo "--- Verifying ${url}"
  echo '--- cosign ---'
  cosign verify-blob --key cosign.pub.asc --bundle _pkg.bin.sigstore _pkg.bin
  echo '--- minisign ---'
  minisign -Vp minisign2.pub -m _pkg.bin
  minisign -VP U0w3vo1g7QVRvV08HoI9VE1G2EN6mmw1PkWqzanw5QRjM1zYJMFNWoi4 -m _pkg.bin
  echo '--- SSH ---'
  ssh-keygen -Y verify -n file -f id-curl-for-win-sign.id -I id-curl-for-win-sign -s _pkg.bin.sig < _pkg.bin
  echo '--- PGP6 ---'
  if [ -f _pkg.bin.pgp6.asc ]; then  # TODO: delete this condition once used live
    sq verify --signer-file sign-pkg-public.pgp6.asc --signature-file _pkg.bin.pgp6.asc _pkg.bin
  fi
  echo '--- PGP4 ---'
  gpg --batch --keyserver-options timeout=15 --display-charset utf-8 --keyid-format 0xlong --verify-options show-primary-uid-only \
    --verify _pkg.bin.asc _pkg.bin 2>&1
  echo '--- SHA-256 ---'
  sed "s|(.*)|(_pkg.bin)|" _pkg.bin.txt | sha256sum -c -
  echo '---'
  rm -f _pkg.bin*
done

rm -r -f -- "${dir}"; unset GNUPGHOME
