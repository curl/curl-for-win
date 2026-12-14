#!/usr/bin/env bash

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

cd -- "$(dirname "$0")"

mode="${2:-}"

if [ "${_HOST}" = 'mac' ]; then
  tar() { gtar "$@"; }
fi

_cdo="$(pwd)"

if [ "${_NAM}" != "${_UNIPKG}" ]; then

  chmod -R a+rw-s,go-w "${_DST}"
  # NOTE: Not effective on MSYS2:
  find "${_DST}" -name '*.a' -exec chmod a-x '{}' +
  if [ "${_OS}" = 'win' ]; then
    find "${_DST}" \( -name '*.exe' -o -name '*.dll' \) -exec chmod a+x '{}' +
  fi

  # First, merge this package into the unified package
  unipkg="${_UNIPKG}"
  {
    [ -d "${_DST}/bin" ]      && rsync --archive --update "${_DST}/bin"     "${unipkg}"
    [ -d "${_DST}/include" ]  && rsync --archive --update "${_DST}/include" "${unipkg}"
    if [ "${_NAM}" = 'libssh2' ]; then
      mkdir -p -- "${unipkg}/dep/${_NAM}"
      rsync --archive --update "${_DST}/docs" "${unipkg}/dep/${_NAM}"
    fi
    [ -d "${_DST}/lib" ]      && rsync --archive --update "${_DST}/lib" "${unipkg}"
    if [ "${_NAM}" = 'curl' ]; then
      cp -f -p -- "${_DST}"/*.* "${unipkg}"
      rsync --archive --update "${_DST}/docs" "${unipkg}"
    else
      _NAM_DEP="${unipkg}/dep/${_NAM}"
      mkdir -p -- "${_NAM_DEP}"
      cp -f -p -- "${_DST}"/*.* "${_NAM_DEP}"
    fi
  }
fi

create_pkg() {
  arch_ext="$2"

  if [ "${_NAM}" != "${_UNIPKG}" ]; then
    _suf="${_FLAV}"
  else
    _suf=''  # _FLAV already added, do not add it a second time
  fi
  # Alter filename for non-release packages
  if [[ "${_CONFIG}" = *'main'* ]]; then
    if [ "${PUBLISH_PROD_FROM}" != "${_HOST}" ]; then
      _suf+="-built-on-${_HOST}"
    fi
  else
    _suf+="-test-built-on-${_HOST}"
  fi

  _pkg="${_OUT}${_suf}${arch_ext}"

  _FLS="$(dirname "$0")/_files"

  (
    cd -- "${_DST}/.."
    case "${_HOST}" in
      win) find "${_BAS}" -exec attrib +A -R -- '{}' \;
    esac

    find "${_DST}" -depth -type d -exec touch -c -r "$1" -- '{}' +

    find "${_BAS}" | sort > "${_FLS}"

    rm -f -- "${_cdo}/${_pkg}"
    case "${arch_ext}" in
      .tar.xz) TZ=UTC tar --create \
        --format=ustar \
        --owner=0 --group=0 --numeric-owner \
        --sort=name \
        --no-recursion \
        --files-from "${_FLS}" | xz > "${_cdo}/${_pkg}";;
      .zip) TZ=UTC zip --quiet -9 --strip-extra \
        --names-stdin - < "${_FLS}" > "${_cdo}/${_pkg}";;
    esac
    touch -c -r "$1" "${_cdo}/${_pkg}"
  )

  rm -f -- "${_FLS}"

  # <filename>: <size> bytes <YYYY-MM-DD> <HH:MM>
  case "${_HOST}" in
    bsd|mac) TZ=UTC stat -f '%N: %z bytes %Sm' -t '%Y-%m-%d %H:%M' "${_pkg}";;
    *)       TZ=UTC stat -c '%n: %s bytes %y' "${_pkg}";;
  esac

  sha256sum --tag -- "${_pkg}" | tee "${_pkg}.txt" | tee -a hashes.txt

  # Sign production releases, or when explicitly asked to do so (e.g. daily builds)
  if [ -z "${_suf}" ] || \
     [ "${CW_PKG_SIGN:-}" = '1' ]; then
    ./_sign-pkg-pgp4.sh "${_pkg}"
    ./_sign-pkg-pgp6.sh "${_pkg}"
    ./_sign-pkg-cosign.sh "${_pkg}"
    ./_sign-pkg-minisign.sh "${_pkg}"
    ./_sign-pkg-ssh.sh "${_pkg}"
  fi
}

if [ "${CW_NOPKG:-}" = '1' ]; then
  if [ "${CW_PKG_NODELETE:-}" != '1' ]; then
    rm -r -f -- "${_DST:?}"
  fi
  exit
fi

if [ "${_NAM}" != "${_UNIPKG}" ]; then
  ver_raw="${_VER}"
  if [[ "${ver_raw}" =~ (.+)-([a-f0-9]{40,}) ]]; then
    ver="${BASH_REMATCH[1]}"
  else
    ver="${ver_raw}"
  fi
  url=''
  [ "${#ver}" -ge 32 ] && ver="$(printf '%.8s' "${ver}")"
  namver="${_NAM} ${ver}"
  [ -f "${_NAM}/__url__.txt" ] && url=" $(cat "${_NAM}/__url__.txt")"
  echo "${namver}${url}" >> "${_UNIMFT}"
  echo "${namver}${url}" >> "${_URLS}"
  if ! grep -q -a -F "${namver}" -- "${_BLD}"; then
    echo "${namver}" >> "${_BLD}"
  fi
elif [ "${mode}" = 'macuni' ] || [[ "${_CONFIG}" != *'macuni'* ]]; then
  create_pkg "$1" '.tar.xz'
  if [ "${_OS}" = 'win' ]; then
    create_pkg "$1" '.zip'
  fi
fi

if [ "${mode}" = 'unified' ] && [[ "${_CONFIG}" = *'macuni'* ]]; then
  touch "${_DST}/__macuni__.txt"
else
  # If this is a unified (containing all packages) release tree and we have
  # been asked to not delete them (e.g. for manual post-processing or
  # packaging), leave them on the disk.
  if [ "${_NAM}" = "${_UNIPKG}" ] && [ "${CW_PKG_NODELETE:-}" = '1' ]; then
    exit
  fi
  rm -r -f -- "${_DST:?}"
fi
