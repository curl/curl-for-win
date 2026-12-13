#!/usr/bin/env bash

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

[[ "$(uname -s)" = *'ARM64'* ]] && env='clang-aarch64' || env='x86_64'

time pacman --noconfirm --ask 20 --noprogressbar --sync --refresh --sysupgrade --sysupgrade
time pacman --noconfirm --ask 20 --noprogressbar --sync --refresh --sysupgrade --sysupgrade
time pacman --noconfirm --ask 20 --noprogressbar --sync --needed \
  mingw-w64-"${env}"-{clang,cmake,ninja,jq,python-pefile,rsync,gettext,osslsigncode,age,minisign} \
  zip

[[ "${CW_CONFIG:-}" = *'boringssl'* ]] && \
time pacman --noconfirm --ask 20 --noprogressbar --sync --needed \
  mingw-w64-"${env}"-go

if [[ "${CW_CONFIG:-}" = *'awslc'* ]] || [[ "${CW_CONFIG:-}" = *'boringssl'* ]]; then
  time pacman --noconfirm --ask 20 --noprogressbar --sync --needed \
    mingw-w64-"${env}"-nasm
fi

./_build.sh
