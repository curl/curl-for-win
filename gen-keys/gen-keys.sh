#!/bin/sh

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

[ -d workdir ] && rm -r -f workdir
mkdir -m 700 workdir
(
  cd workdir

  # 1. code signing certificate and key

  name='curl-for-win'
  year='2024'
  ../mk-cert-code.sh "${name}" "${year}" rsa

  cp -p -- "${name}_${year}-ca-cert.pem"      ../curl-for-win-ca-cert.pem
  cp -p -- "${name}_${year}-code.p12.age.asc" ../sign-code.p12.asc

  # 2. PGP4 package signing key

  name='curl-for-win-release-test'
  mail="${name}@localhost"
  ../mk-pgp4-sign.sh '' "${name}" "${mail}"

  cp -p -- "${mail}-sign-public.asc"          ../sign-pkg-public.asc
  cp -p -- "${mail}-sign-private.gpg.age.asc" ../sign-pkg-key.pgp4.asc

  # 3. minisign package signing key

  name='curl-for-win'
  year='2026'
  ../mk-minisign.sh "${name}" "${year}"

  cp -p -- "${name}_${year}-minisign2.pub"         ../minisign2.pub
  cp -p -- "${name}_${year}-minisign2.key.age.asc" ../minisign2.key.asc

  # 4. package blob cosign key pair

  name='curl-for-win'
  year='2025'
  ../mk-cosign.sh "${name}" "${year}"

  # TODO: migrate away from hard default P-256 keypair once possible
  cp -p -- "${name}_${year}-cosign.pub"         ../cosign.pub.asc
  cp -p -- "${name}_${year}-cosign.key.age.asc" ../cosign.key.asc

  # 5. SSH package signing key

  name='id-curl-for-win-sign'
  # TODO: switch to mldsa87-p384, then mldsa87-ed448 once feasible
  ../mk-ssh-keygen.sh mldsa44-ed25519 "${name}" ../id-curl-for-win-sign.key.asc

  cp -p -- "${name}.id" ../id-curl-for-win-sign.id

  # 6. SSH deploy key for CI script (restricted)

  # TODO: switch to mldsa44-ed25519, then mldsa87-p384, then mldsa87-ed448 once feasible
  ../mk-ssh-keygen.sh ecdsa 'id-curl-for-win-deploy' ../deploy.key.asc

  # 7. PGP6 package signing key

  name='curl-for-win-release-test-pgp6@localhost-sign'
  ../mk-pgp6-sign.sh "${name}"

  cp -p -- "${name}-public.asc"                 ../sign-pkg-public.pgp6.asc
  cp -p -- "${name}-subkey-private.asc.age.asc" ../sign-pkg-key.pgp6.asc

  # 8. PGP6-SOP (Stateless OpenPGP) package signing key

  name='curl-for-win-release-test-sop-sign'
  # TODO: switch to PQC once supported
  ../mk-pgp6-sop-sign.sh "${name}"

  cp -p -- "${name}-public.asc"          ../sign-pkg-sop-public.pgp6.asc
  cp -p -- "${name}-private.pgp.age.asc" ../sign-pkg-sop-key.pgp6.asc
)
