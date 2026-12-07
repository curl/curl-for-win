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

  # 2. GPG package signing key

  # TODO: switch to RSA-4096
  name='curl-for-win-release-test'
  mail="${name}@localhost"
  ../mk-gpg-sign.sh '' "${name}" "${mail}"

  cp -p -- "${mail}-sign-public.asc"          ../sign-pkg-public.asc
  cp -p -- "${mail}-sign-private.gpg.age.asc" ../sign-pkg.gpg.asc

  # 3. minisign package signing key

  # TODO: switch to SLH-DSA algorithm
  name='curl-for-win'
  year='2026'
  ../mk-minisign.sh "${name}" "${year}"

  cp -p -- "${name}_${year}-minisign.pub"         ../minisign.pub
  cp -p -- "${name}_${year}-minisign.key.age.asc" ../minisign.key.asc

  # 4. package blob cosign key pair

  name='curl-for-win'
  year='2025'
  ../mk-cosign.sh "${name}" "${year}"

  cp -p -- "${name}_${year}-cosign.pub"         ../cosign.pub.asc
  cp -p -- "${name}_${year}-cosign.key.age.asc" ../cosign.key.asc

  # 5. SSH package signing key

  # TODO: switch to mldsa87-p384
  ../mk-ssh-keygen.sh mldsa44-ed25519 'id-curl-for-win-sign' ../id-curl-for-win-sign.key.asc

  echo "id-curl-for-win-sign $(cat id-curl-for-win-sign.pub)" > ../id-curl-for-win-sign.id

  # 6. SSH deploy key for CI script (restricted)

  # TODO: switch to mldsa44-ed25519, then mldsa87-p384 once feasible
  ../mk-ssh-keygen.sh ecdsa 'id-curl-for-win-deploy' ../deploy.key.asc

  # 7. SOP (Stateless OpenPGP) package signing key

  name='curl-for-win-release-test@localhost-sign'
  ../mk-sop-sign.sh "${name}"

  cp -p -- "${name}-public.asc"          ../sign-pkg-sop-public.asc
  cp -p -- "${name}-private.gpg.age.asc" ../sign-pkg-sop.gpg.asc
)
