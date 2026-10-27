#!/usr/bin/env bash

# Copyright (C) Viktor Szakats. See LICENSE.md
# SPDX-License-Identifier: MIT

# shellcheck disable=SC3040,SC2039
set -o xtrace -o errexit -o nounset; [ -n "${BASH:-}${ZSH_NAME:-}" ] && set -o pipefail

# Build configuration environment variables:
#
# CW_BLD
#      List of components to build. E.g. 'curl' or 'zlibng libssh2 curl' or 'none'.
#      Optional. Default: (all)
#
# CW_GET
#      List of components to (re-)download. E.g. 'zlibng curl' or 'none'.
#      Optional. Default: (all)
#
# CW_NOGET
#      List of components to never download. E.g. 'curl'.
#      Optional. Default: (none)
#
# CW_LLVM_MINGW_PATH
#      Point to LLVM MinGW installation (for win target).
#
# CW_LLVM_MINGW_ONLY
#      Use llvm-mingw for all Windows builds. Default: 0
#
# CW_LLVM_MINGW_DL
#      Download and install llvm-mingw. Default: 0
#
# CW_CONFIG
#      Build configuration. Certain keywords select certain configurations. E.g.: 'main-micro'.
#      Optional. Default: 'main' (inherited from the active repo branch name)
#
#      Supported keywords:
#        main       production build
#        test       test build (.map files enabled by default, publishing disabled)
#        dev        development build (use source snapshots instead of stable releases)
#        canonsrc   prefer the canonical URL for source tarballs (vs. the mirror)
#        noh3       build without HTTP/3 (QUIC) support
#        nobrotli   build without brotli
#        nozstd     build without zstd
#        nozlib     build without zlib
#        zlibold    build with zlib (classic) instead of zlib-ng
#        noftp      build without FTP/FTPS support
#        nohttp     build without HTTP and proxy support
#        nocookie   build without cookie support
#        noproxy    build without proxy support
#        noverbose  build without verbose strings
#        nogss      build without GSS-API support (for mac target. Other targets do not have it enabled)
#        imap       build with IMAP protocol (for zero, bldtst or pico build)
#        awslc      build with AWS-LC [EXPERIMENTAL]
#        boringssl  build with BoringSSL [EXPERIMENTAL]
#        libressl   build with LibreSSL
#        openssl    build with OpenSSL
#        ostls      build with OS-supplied TLS backend-only (Schannel)
#        osnotls    build without OS-supplied TLS backends
#        libssh1    build with libssh
#        libssh2    build with libssh2
#        mini       build with less features, see README.md
#        micro      build with less features, see README.md
#        nano       build with less features, see README.md
#        pico       build with less features, see README.md
#        bldtst     build without 3rd-party dependencies (except zlib) (for testing)
#        zero       build without 3rd-party dependencies (for testing, implies 'small' option)
#        trurl      build trurl (default for 'dev' and 'test' configs) (alongside a second, minimal, libcurl, for trurl only)
#        notrurl    build without trurl (in 'dev' and 'test' configs)
#        nocertdata build without certdata (also to avoid accessing api.github.com in non-dev builds)
#        thinlto    build with ThinLTO enabled (requires llvm) [EXPERIMENTAL]
#        osslsmall  build AWS-LC/BoringSSL with OPENSSL_SMALL=ON option (~300 KB size reduction)
#        minsizerel build with MinSizeRel CMake configuration.
#        small      optimize for size. 15-25% (via minsizerel) + ~200 (via unitbatch) + ~300 KB (via osslsmall) size reduction.
#        r64        build riscv64 target only [EXPERIMENTAL]
#        a64        build arm64 target only
#        x64        build x86_64 target only
#        x86        build i686 target only (i686 not built by default) (for win target)
#        nounity    build without CMake UNITY mode (slower builds for slightly smaller binaries)
#        unitybatch enable UNITY batching (default for 'dev' config) (~200 KB size reduction, faster builds)
#        fullunity  disable UNITY batching (in 'dev' config, too)
#        nocurltool do not build the curl tool
#        prefill    pre-fill curl auto-detection results on well-known *nix targets (not recommended for production)
#        curldocs   include curl Markdown manual pages in the package
#        msvcrt     build against msvcrt instead of UCRT (for win target)
#        gcc        build with GCC (including Apple clang aliased to gcc) (defaults to llvm, and "gcc" (= Apple clang) for mac target)
#        unicode    build curl in UNICODE mode (for win target) [EXPERIMENTAL]
#        osnoidn    build curl without OS-supplied IDN support
#        werror     turn compiler warnings into errors
#        nodumpconf do not dump curl_config.h
#        noWINE     do not install WINE (to show/extract version info from freshly built curl/trurl)
#        debug      debug build
#        curltests  build curl tests
#        win        build Windows target (default)
#        mac        build macOS target (requires macOS host)
#        linux      build Linux target (requires Linux host)
#        musl       build Linux target with musl CRT (for linux target) (default for Alpine)
#        macuni     build macOS universal (arm64 + x86_64) package (for mac target)
#        libgroup   build with the `--start-group` binutils 'ld' (GCC) hack [DEBUG]
#
# CW_JOBS
#      Number of parallel make jobs. Default: 2
#
# CW_CCSUFFIX
#      llvm/clang and gcc suffix. E.g. '-8' for clang-8.
#      Optional. Default: (empty)
#
# CW_REVISION
#      Override the stable build revision number.
#
# CW_MAP
#      Build or not .map files. Default: 0 for release config
#
# CW_PDB
#      Build or not .pdb files. Default: 0. (for win target, requires llvm)
#
# CW_NOTIME
#      Do not measure built times. Default: 0
#
# CW_NOPKG
#      Skip packaging steps.
#
# CW_PKG_NODELETE
#      Leave the unified package tree on the disk. Default: 0
#
# CW_PKG_FLATTEN
#      Flatten unified package dir layout for executables. Default: 0
#
# CW_PKG_SIGN
#      Enable package signing. Default: 1 for the 'main' branch, 0 otherwise
#
# SIGN_CODE_AGE_PASS, SIGN_CODE_KEY_PASS: for code signing
# COSIGN_AGE_PASS, COSIGN_KEY_PASS, MINISIGN_AGE_PASS, MINISIGN_KEY_PASS, SIGN_SSH_AGE_PASS, SIGN_SSH_KEY_PASS, SIGN_PKG_AGE_PASS, SIGN_PKG_KEY_PASS, SIGN_PGP6_AGE_PASS, SIGN_PGP6_KEY_PASS: for package signing
# DEPLOY_AGE_PASS, DEPLOY_KEY_PASS: for publishing results
#      Secrets used for the above operations.
#      Optional. Skipping any operation missing a secret.

# TODO:
#   - switch to git tags / auto-generated tarballs to retrieve dependency sources.
#     How to verify integrity / signature? Also, Git hash is still SHA1.
#     Some Git servers do not provide stable tarballs, e.g. googlesource.com.
#     A stable reference release date can be difficult to obtain when using
#     a dynamically/automatically generated source tarball, depending on server.
#     GitHub offers a stable timestamp, but not e.g. googlesource.com.
#     Tags/versions need to be resolved to hashes securely and permanently.
#   - add FreeBSD builds?
#   - linux: musl alpine why need -static-pie and not -static?
#   - linux: musl libcurl.so.4.8.0 tweak to be also portable (possible?)
#     fix apps linked against musl libcurl.so. Or stop making/distributing it?
#     they require '/lib/ld-musl-x86_64.so.1' / '/lib/ld-musl-aarch64.so.1' now.
#     meaning e.g.: `apt install musl; LD_LIBRARY_PATH=. ./trurl`
#   - merge _ci-*.sh scripts into one.
#   - win: Drop x86 support.
#       https://data.firefox.com/dashboard/hardware#operating-system-metric-overview-2
#     A hidden aspect of x86 support: For legacy x86 binaries (or possibly legacy
#     source code with no prospect of porting to 64-bit), 32-bit binaries is sometimes
#     the only method that integrate well. Other methods might be calling the 64-bit
#     curl tool as an external app, or RPC between components of different archs.

# Distros:
#   - https://github.com/chocolatey-community/chocolatey-packages/tree/master/automatic/curl
#   - https://github.com/ScoopInstaller/Main/blob/master/bucket/curl.json
#   - https://github.com/microsoft/winget-pkgs/tree/master/manifests/c/cURL/cURL

# Resources:
#   - https://clang.llvm.org/docs/Toolchain.html
#   - https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html
#   - https://github.com/mstorsjo/llvm-mingw
#   - https://github.com/llvm/llvm-project
#   - https://salsa.debian.org/pkg-llvm-team
#   - https://git.code.sf.net/p/mingw-w64/mingw-w64
#     https://github.com/mirror/mingw-w64
#   - https://sourceware.org/git/binutils-gdb.git
#   - https://github.com/netwide-assembler/nasm

# Manuals:
#   - https://www.man7.org/linux/man-pages/man1/as.1.html
#   - https://sourceware.org/binutils/docs/as.html
#   - https://sourceware.org/binutils/docs-2.41/as.html
#
#   - https://www.man7.org/linux/man-pages/man1/gcc.1.html
#   - https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html
#   - https://gcc.gnu.org/onlinedocs/gcc-13.2.0/gcc/Optimize-Options.html#index-fsemantic-interposition
#
#   - https://www.man7.org/linux/man-pages/man1/ld.1.html
#   - https://sourceware.org/binutils/docs/ld.html
#   - https://sourceware.org/binutils/docs-2.41/ld.html
#   - https://man.archlinux.org/man/extra/lld/ld.lld.1.en
#
#   - https://rui314.github.io/mold.html

# Build times for Windows with quictls (2023-10-25):
#   - cmake-unity:  27 min 22 sec   1642s   100%
#   - gnumake:      29 min 11 sec   1751s   107%   100%

# Supported build tools:
#
#   zlib             cmake
#   zlibng           cmake
#   zstd             cmake
#   brotli           cmake
#   cares            cmake
#   libpsl           manual
#   nghttp2          cmake
#   nghttp3          cmake
#   ngtcp2           cmake
#   openssl          proprietary
#   awslc/boringssl  cmake
#   libressl         cmake
#   libssh           cmake
#   libssh2          cmake-unity
#   curl             cmake-unity
#   trurl            cmake gnumake
#   osslsigncode     cmake

cd -- "$(dirname "$0")"

export LC_ALL=C
export LC_MESSAGES=C
export LANG=C

export GREP_OPTIONS=
export ZIPOPT=
export ZIP=

unamem="$(uname -m)"

# for macOS ARM64 hosts
if [ "${unamem}" = 'arm64' ]; then
  unamem='aarch64'
fi

readonly _LOG='logurl.txt'
readonly _SELF='curl-for-win'
if [ -n "${APPVEYOR_ACCOUNT_NAME:-}" ]; then
  # https://www.appveyor.com/docs/environment-variables/
  _SLUG="${APPVEYOR_REPO_NAME}"
  _LOGURL="${APPVEYOR_URL}/project/${APPVEYOR_ACCOUNT_NAME}/${APPVEYOR_PROJECT_SLUG}/build/${APPVEYOR_BUILD_VERSION}/job/${APPVEYOR_JOB_ID}?fullLog=true"
# _LOGURL="${APPVEYOR_URL}/api/buildjobs/${APPVEYOR_JOB_ID}/log"
  _COMMIT="${APPVEYOR_REPO_COMMIT}"
  _COMMIT_SHORT="$(printf '%.8s' "${_COMMIT}")"
elif [ -n "${GITHUB_RUN_ID:-}" ]; then
  # https://docs.github.com/actions/writing-workflows/choosing-what-your-workflow-does/store-information-in-variables#default-environment-variables
  _SLUG="${GITHUB_REPOSITORY}"
  _LOGURL="${GITHUB_SERVER_URL}/${_SLUG}/actions/runs/${GITHUB_RUN_ID}"
  _COMMIT="${GITHUB_SHA}"
  _COMMIT_SHORT="$(printf '%.8s' "${_COMMIT}")"
elif [ -n "${CI_JOB_ID:-}" ]; then
  # https://docs.gitlab.com/ce/ci/variables/index.html
  _SLUG="${CI_PROJECT_PATH}"
  _LOGURL="${CI_SERVER_URL}/${_SLUG}/-/jobs/${CI_JOB_ID}/raw"
  _COMMIT="${CI_COMMIT_SHA}"
  _COMMIT_SHORT="$(printf '%.8s' "${_COMMIT}")"
else
  _SLUG="curl/${_SELF}"
  _LOGURL=''
  _COMMIT="$(git rev-parse --verify HEAD || true)"
  _COMMIT_SHORT="$(git rev-parse --short=8 HEAD || true)"
fi
echo "${_LOGURL}" | tee "${_LOG}"

export _ROOT="${PWD}"

export _CONFIG
if [ -n "${CW_CONFIG:-}" ]; then
  _CONFIG="${CW_CONFIG}"
else
  _CONFIG="${APPVEYOR_REPO_BRANCH:-}${CI_COMMIT_REF_NAME:-}${GITHUB_REF_NAME:-}"
fi
[ -n "${_CONFIG}" ] || _CONFIG="$(git symbolic-ref --short --quiet HEAD || true)"
[ -n "${_CONFIG}" ] || _CONFIG='main'
if command -v git >/dev/null 2>&1; then
  # Broken on AppVeyor CI since around 2023-02:
  #   fatal: No remote configured to list refs from.
  _URL_BASE="$(git ls-remote --get-url | sed 's/\.git$//' || true)"
fi
if [ -z "${_URL_BASE}" ]; then
  _URL_BASE="https://github.com/${_SLUG}"
fi
if [ -n "${_COMMIT}" ]; then
# _URL_FULL="${_URL_BASE}/tree/${_COMMIT}"
  _TAR="${_URL_BASE}/archive/${_COMMIT}.tar.gz"
else
# _URL_FULL="${_URL_BASE}"
  _TAR="${_URL_BASE}/archive/refs/heads/${_CONFIG}.tar.gz"
fi

# Detect host OS
export _HOST
case "$(uname)" in
  *_NT*)   _HOST='win';;
  Linux*)  _HOST='linux';;
  Darwin*) _HOST='mac';;
  *BSD)    _HOST='bsd';;
  *)       _HOST='unrecognized';;
esac

export _DISTRO=''
export _DISTVER=''
if [ "${_HOST}" = 'linux' ] && [ -s /etc/os-release ]; then
  _DISTRO="$(grep -a '^ID=' /etc/os-release | cut -c 4- | tr -d '"' || true)"
  _DISTRO="${_DISTRO:-unrecognized}"
  # Note: debian:sid returns the same string as debian:testing
  _DISTVER="$(grep -a '^VERSION_CODENAME=' /etc/os-release | cut -c 18- || true)"
  _DISTVER="${_DISTVER:-unrecognized}"
fi

export _OS='win'
[[ "${_CONFIG}" = *'mac'* ]] && _OS='mac'
[[ "${_CONFIG}" = *'linux'* ]] && _OS='linux'

export _CERTDATA='certdata.txt'
export _PSL='public_suffix_list.dat'

[ -n "${CW_CCSUFFIX:-}" ] || CW_CCSUFFIX=''

if [ "${_OS}" = 'mac' ]; then
  _CONFCC='gcc'  # = Apple clang
else
  _CONFCC='llvm'
fi
[[ "${_CONFIG}" = *'gcc'* ]] && _CONFCC='gcc'
[[ "${_CONFIG}" = *'llvm'* ]] && _CONFCC='llvm'

export _CRT
if [ "${_OS}" = 'win' ]; then
  _CRT='ucrt'
  [[ "${_CONFIG}" = *'msvcrt'* ]] && _CRT='msvcrt'
elif [ "${_OS}" = 'linux' ]; then
  if [ "${_HOST}" = 'mac' ]; then
    # Assume musl-cross toolchain via Homebrew, based on musl-cross-make
    # https://github.com/richfelker/musl-cross-make
    # https://github.com/FiloSottile/homebrew-musl-cross
    # https://words.filippo.io/easy-windows-and-linux-cross-compilers-for-macos/
    _CONFCC='gcc'
    _CRT='musl'
  elif [ "${_DISTRO}" = 'alpine' ]; then
    _CRT='musl'
  else
    # TODO: make musl the default (once all issues are cleared)
    _CRT='gnu'
    [[ "${_CONFIG}" = *'musl'* ]] && _CRT='musl'
  fi
else
  # macOS: /usr/lib/libSystem.B.dylib
  _CRT='sys'
fi

export DYN_DIR
export DYN_EXT
export BIN_EXT
if [ "${_OS}" = 'win' ]; then
  DYN_DIR='bin'
  DYN_EXT='.dll'
  BIN_EXT='.exe'
elif [ "${_OS}" = 'mac' ]; then
  DYN_DIR='lib'
  DYN_EXT='.dylib'
  BIN_EXT=''
elif [ "${_OS}" = 'linux' ]; then
  DYN_DIR='lib'
  DYN_EXT='.so'
  BIN_EXT=''
fi

if [ -z "${CW_MAP:-}" ]; then
  export CW_MAP='0'
  [[ "${_CONFIG}" != *'main'* ]] && CW_MAP='1'
fi
if [ -z "${CW_PDB:-}" ]; then
  export CW_PDB='0'
fi

export _JOBS=2
[ -n "${CW_JOBS:-}" ] && _JOBS="${CW_JOBS}"

my_time='time'
[ -n "${CW_NOTIME:-}" ] && my_time=

# Form suffix for alternate builds
export _FLAV=''
if [[ "${_CONFIG}" = *'zero'* ]]; then
  _FLAV='-zero'
elif [[ "${_CONFIG}" = *'bldtst'* ]]; then
  _FLAV='-bldtst'
elif [[ "${_CONFIG}" = *'pico'* ]]; then
  _FLAV='-pico'
elif [[ "${_CONFIG}" = *'nano'* ]]; then
  _FLAV='-nano'
elif [[ "${_CONFIG}" = *'micro'* ]]; then
  _FLAV='-micro'
elif [[ "${_CONFIG}" = *'mini'* ]]; then
  _FLAV='-mini'
elif [[ "${_CONFIG}" = *'noh3'* ]]; then
  _FLAV='-noh3'
fi

# Required for an ugly OpenSSL hack.
# https://clang.llvm.org/docs/CrossCompilation.html
case "${_HOST}" in
  win)   _HOST_TRIPLET="${unamem}-pc-mingw32";;
  linux) _HOST_TRIPLET="${unamem}-pc-linux";;
  bsd)   _HOST_TRIPLET="${unamem}-pc-bsd";;
  mac)   _HOST_TRIPLET="${unamem}-apple-darwin";;
  *)     _HOST_TRIPLET="${unamem}-pc-$(uname -s | tr '[:upper:]' '[:lower:]')";;  # lazy guess
esac

if [ "${_HOST}" = 'linux' ]; then
  # Short triplet used on the filesystem
  _HOST_TRIPLETSH="${unamem}-linux-gnu"
else
  _HOST_TRIPLETSH="${_HOST_TRIPLET}"
fi

export _PKGOS
if [ "${_OS}" = 'win' ]; then
  _PKGOS='mingw'
elif [ "${_OS}" = 'mac' ]; then
  _PKGOS='macos'
else
  _PKGOS="${_OS}"
fi

export PUBLISH_PROD_FROM
if [ "${APPVEYOR_REPO_PROVIDER:-}" = 'gitHub' ] || \
   [ -n "${GITHUB_RUN_ID:-}" ]; then
  PUBLISH_PROD_FROM='linux'
else
  PUBLISH_PROD_FROM=''
fi

export _BLD='build.txt'
export _URLS='urls.txt'

rm -f ./*-*-"${_PKGOS}"*.*
rm -f hashes.txt "${_BLD}" "${_URLS}"

touch hashes.txt "${_BLD}" "${_URLS}"

. ./_versions.sh

# Revision suffix used in package filenames
export _REVSUFFIX="${_REV}"; [ -z "${_REVSUFFIX}" ] || _REVSUFFIX="_${_REVSUFFIX}"

# Download sources
. ./_dl.sh

# Install required component
if [ "${_OS}" = 'win' ] && [ "${_HOST}" = 'mac' ]; then
  if [ ! -d .venv ]; then
    python3 -m venv .venv
    .venv/bin/python3 -m pip --cert "$(brew --prefix)/etc/ca-certificates/cert.pem" \
      --disable-pip-version-check --no-input --no-cache-dir --require-virtualenv install --progress-bar off -r requirements.txt
  fi
  export PATH; PATH="$(pwd)/.venv/bin:${PATH}"
fi

# Find and setup llvm-mingw downloaded above.
if [ "${_OS}" = 'win' ] && \
   [ -z "${CW_LLVM_MINGW_PATH:-}" ] && \
   [ -d 'llvm-mingw' ]; then
  export CW_LLVM_MINGW_PATH; CW_LLVM_MINGW_PATH="$(pwd)/llvm-mingw"
  export CW_LLVM_MINGW_VER_; CW_LLVM_MINGW_VER_="$(cat 'llvm-mingw/version.txt')"
  echo "! Using llvm-mingw: '${CW_LLVM_MINGW_PATH}' (${CW_LLVM_MINGW_VER_})"
fi

# Download PQC-compatible age version if not offered by the environment
if [ "${_HOST}" = 'linux' ] && \
   [ -n "${SIGN_CODE_AGE_PASS:+1}${COSIGN_AGE_PASS:+1}${DEPLOY_AGE_PASS:+1}${MINISIGN_AGE_PASS:+1}${SIGN_PKG_AGE_PASS:+1}${SIGN_PGP6_AGE_PASS:+1}${SIGN_SSH_AGE_PASS:+1}" ]; then
  age_ver_str="$(age --version | tr -d 'v')"
  age_ver="$(printf '%02d%02d' \
    "$(printf '%s' "${age_ver_str}" | cut -d '.' -f 1)" \
    "$(printf '%s' "${age_ver_str}" | cut -d '.' -f 2)")"
  if [ "${age_ver}" -lt 0103 ]; then  # debian:trixie
    if [ "${unamem}" = 'x86_64' ]; then
      curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
        --location --proto-redir =https "https://github.com/FiloSottile/age/releases/download/v${AGE_LINUX_AMD64_VER_}/age-v${AGE_LINUX_AMD64_VER_}-linux-amd64.tar.gz" --output pkg.bin
      sha256sum pkg.bin | tee /dev/stderr | grep -w -F -- "${AGE_LINUX_AMD64_HASH}" >/dev/null && tar -xf pkg.bin && rm -f pkg.bin
    elif [ "${unamem}" = 'aarch64' ]; then
      curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
        --location --proto-redir =https "https://github.com/FiloSottile/age/releases/download/v${AGE_LINUX_ARM64_VER_}/age-v${AGE_LINUX_ARM64_VER_}-linux-arm64.tar.gz" --output pkg.bin
      sha256sum pkg.bin | tee /dev/stderr | grep -w -F -- "${AGE_LINUX_ARM64_HASH}" >/dev/null && tar -xf pkg.bin && rm -f pkg.bin
    fi
    export PATH; PATH="$(pwd)/age:${PATH}"
  fi
  command -v age
  age --version
fi

# Decrypt package signing key (PGP4)
SIGN_PKG_KEY='sign-pkg-key.pgp4.asc'
if [ -s "${SIGN_PKG_KEY}" ] && \
   [ -n "${SIGN_PKG_KEY_ID:-}" ] && \
   [ -n "${SIGN_PKG_AGE_PASS:+1}" ]; then
  age --decrypt --identity=- "${SIGN_PKG_KEY}" <<EOF | \
  gpg --batch --quiet --import
${SIGN_PKG_AGE_PASS}
EOF
fi

# Decrypt package signing key (PGP6)
if command -v sq >/dev/null 2>&1; then
  sequoia_ver_str="$(sq version 2>&1 | head -n 1 | cut -d ' ' -f 2)"
  sequoia_ver="$(printf '%02d%02d%02d' \
    "$(printf '%s' "${sequoia_ver_str}" | cut -d '.' -f 1)" \
    "$(printf '%s' "${sequoia_ver_str}" | cut -d '.' -f 2)" \
    "$(printf '%s' "${sequoia_ver_str}" | cut -d '.' -f 3)")"
  if [ "${sequoia_ver}" -ge 010501 ]; then  # debian:forky
    export SIGN_PGP6_KEY='sign-pkg-key.pgp6'
    if [ -s "${SIGN_PGP6_KEY}.asc" ] && \
       [ -n "${SIGN_PGP6_AGE_PASS:+1}" ]; then
      install -m 600 /dev/null "${SIGN_PGP6_KEY}"
      age --decrypt --identity=- "${SIGN_PGP6_KEY}.asc" >> "${SIGN_PGP6_KEY}" <<EOF
${SIGN_PGP6_AGE_PASS}
EOF
    fi
  fi
  sq version || true
fi

# Download PQC-compatible cosign version if not offered by the environment
if [ "${_HOST}" = 'linux' ] && \
   [ -n "${COSIGN_AGE_PASS:+1}" ]; then
  if ! cosign sign-blob --help | grep -F -- --signing-algorithm >/dev/null; then
    if [ "${unamem}" = 'x86_64' ]; then
      curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
        --location --proto-redir =https "https://github.com/sigstore/cosign/releases/download/v${COSIGN_LINUX_AMD64_VER_}/cosign-linux-amd64" --output pkg.bin
      sha256sum pkg.bin | tee /dev/stderr | grep -w -F -- "${COSIGN_LINUX_AMD64_HASH}" >/dev/null && mkdir cosign && mv pkg.bin cosign/cosign && chmod +x cosign/cosign
    elif [ "${unamem}" = 'aarch64' ]; then
      curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
        --location --proto-redir =https "https://github.com/sigstore/cosign/releases/download/v${COSIGN_LINUX_ARM64_VER_}/cosign-linux-arm64" --output pkg.bin
      sha256sum pkg.bin | tee /dev/stderr | grep -w -F -- "${COSIGN_LINUX_ARM64_HASH}" >/dev/null && mkdir cosign && mv pkg.bin cosign/cosign && chmod +x cosign/cosign
    fi
    export PATH; PATH="$(pwd)/cosign:${PATH}"
  fi
  command -v cosign
  cosign version || true
fi

# Decrypt package signing cosign key
if command -v cosign >/dev/null 2>&1; then
  export COSIGN_KEY; COSIGN_KEY='cosign.key'
  if [ -s "${COSIGN_KEY}.asc" ] && \
     [ -n "${COSIGN_AGE_PASS:+1}" ]; then
    install -m 600 /dev/null "${COSIGN_KEY}"
    age --decrypt --identity=- "${COSIGN_KEY}.asc" >> "${COSIGN_KEY}" <<EOF
${COSIGN_AGE_PASS}
EOF
  fi
fi

# Download PQC-compatible minisign version if not offered by the environment
if [ "${_HOST}" = 'linux' ] && \
   [ -n "${MINISIGN_AGE_PASS:+1}" ]; then
  minisign_ver_str="$(minisign -v | sed 's/minisign //g')"
  minisign_ver="$(printf '%02d%02d' \
    "$(printf '%s' "${minisign_ver_str}" | cut -d '.' -f 1)" \
    "$(printf '%s' "${minisign_ver_str}" | cut -d '.' -f 2)")"
  if [[ "${minisign_ver}" -lt 0200 && ( "${unamem}" = 'aarch64' || "${unamem}" = 'x86_64' ) ]]; then
    curl --disable --fail --silent --show-error --connect-timeout 15 --max-time 60 --retry 3 --retry-connrefused --retry-max-time 60 \
      --location --proto-redir =https "https://github.com/jedisct1/minisign/releases/download/${MINISIGN_LINUX_VER_}/minisign-${MINISIGN_LINUX_VER_}-linux.tar.gz" --output pkg.bin
    sha256sum pkg.bin | tee /dev/stderr | grep -w -F -- "${MINISIGN_LINUX_HASH}" >/dev/null && tar -xf pkg.bin && rm -f pkg.bin
    export PATH; PATH="$(pwd)/minisign-linux/${unamem}:${PATH}"
  fi
  command -v minisign
  minisign -v
fi

# Decrypt package signing minisign key
if command -v age >/dev/null 2>&1 &&
   command -v minisign >/dev/null 2>&1; then
  export MINISIGN_KEY; MINISIGN_KEY='minisign2.key'
  if [ -s "${MINISIGN_KEY}.asc" ] && \
     [ -n "${MINISIGN_AGE_PASS:+1}" ]; then
    install -m 600 /dev/null "${MINISIGN_KEY}"
    age --decrypt --identity=- "${MINISIGN_KEY}.asc" >> "${MINISIGN_KEY}" <<EOF
${MINISIGN_AGE_PASS}
EOF
  fi
fi

# Decrypt package signing SSH key
if command -v age >/dev/null 2>&1 &&
   command -v ssh-keygen >/dev/null 2>&1; then
  export SIGN_SSH_KEY; SIGN_SSH_KEY='id-curl-for-win-sign.key'
  if [ -s "${SIGN_SSH_KEY}.asc" ] && \
     [ -n "${SIGN_SSH_AGE_PASS:+1}" ]; then
    install -m 600 /dev/null "${SIGN_SSH_KEY}"
    age --decrypt --identity=- "${SIGN_SSH_KEY}.asc" >> "${SIGN_SSH_KEY}" <<EOF
${SIGN_SSH_AGE_PASS}
EOF
  fi
fi

# decrypt code signing key
export SIGN_CODE_KEY; SIGN_CODE_KEY="$(pwd)/sign-code.p12"
if [ -s "${SIGN_CODE_KEY}.asc" ] && \
   [ -n "${SIGN_CODE_AGE_PASS:+1}" ]; then
  install -m 600 /dev/null "${SIGN_CODE_KEY}"
  age --decrypt --identity=- "${SIGN_CODE_KEY}.asc" >> "${SIGN_CODE_KEY}" <<EOF
${SIGN_CODE_AGE_PASS}
EOF
fi

if [ "${_OS}" = 'win' ] && \
   [ -s "${SIGN_CODE_KEY}" ]; then
  if command -v osslsigncode >/dev/null 2>&1; then
    export _OSSLSIGNCODE=osslsigncode
    "${_OSSLSIGNCODE}" --version  # We need 2.2 or newer
  elif [ -x "$(pwd)/osslsigncode-local" ]; then
    export _OSSLSIGNCODE; _OSSLSIGNCODE="$(pwd)/osslsigncode-local"
    "${_OSSLSIGNCODE}" --version
  elif [ -n "${SIGN_CODE_AGE_PASS:+1}" ]; then
    unset SIGN_CODE_KEY_PASS
    echo "! WARNING: osslsigncode not found, code signing disabled."
  fi
fi

_ori_path="${PATH}"

bld() {
  bldtools='(cmake|gnumake)'
  pkg="$1"
  if [ -z "${CW_BLD:-}" ] || echo " ${CW_BLD} " | grep -E -- " ${pkg}(-${bldtools})? " >/dev/null; then
    shift

    export _BLDDIR="${_PKGDIR}"

    pkgori="${pkg}"
    [ -n "${2:-}" ] && pkg="$2"
    # allow selecting an alternate build tool
    withbuildtool="$(echo "${CW_BLD:-}" | \
      grep -a -o -E -- "${pkg}-${bldtools}" || true)"
    if [ -n "${withbuildtool}" ] && [ -f "${withbuildtool}.sh" ]; then
      pkg="${withbuildtool}"

      bldtool="$(echo "${pkg}" | \
        grep -a -o -E -- "-${bldtools}")"
      _BLDDIR+="${bldtool}-${_CC}"
    fi

    _BLDDIR+='-bld'

    ${my_time} "./${pkg}.sh" "$1" "${pkgori}"

    if [ "${CW_DEV_MOVEAWAY:-}" = '1' ] && [ "${pkg}" != "${pkgori}" ]; then
      mv -n -- "${pkgori}" "${pkg}"
    fi
  fi
}

build_single_target() {
  export _CPU="$1"
  export _CC="${_CONFCC}"

  # Select and advertise a single copy of components having multiple
  # implementations.

  export _ZLIB=''
  if   [[ "${_DEPS}" = *'zlibng'* ]]; then
    _ZLIB='zlibng'
  elif [[ "${_DEPS}" = *'zlibold'* ]]; then
    _ZLIB='zlib'
  fi
  [ -d "${_ZLIB}" ] || _ZLIB=''

  export _OPENSSL=''; boringssl=0
  if   [[ "${_DEPS}" = *'libressl'* ]]; then
    _OPENSSL='libressl'
  elif [[ "${_DEPS}" = *'awslc'* ]]; then
    _OPENSSL='awslc'; boringssl=1
  elif [[ "${_DEPS}" = *'boringssl'* ]]; then
    _OPENSSL='boringssl'; boringssl=1
  elif [[ "${_DEPS}" = *'openssl'* ]]; then
    _OPENSSL='openssl'
  fi
  [ -d "${_OPENSSL}" ] || _OPENSSL=''

  use_llvm_mingw=0
  versuffix_llvm_mingw=''
  versuffix_non_llvm_mingw=''
  if [ "${_OS}" = 'win' ]; then
    if [ "${CW_LLVM_MINGW_ONLY:-}" = '1' ]; then
      use_llvm_mingw=1
    elif [ "${_CPU}" = 'a64' ]; then
      use_llvm_mingw=1
      versuffix_llvm_mingw=' (ARM64)'
    fi
  fi

  # Toolchain
  export _TOOLCHAIN=''
  if [ "${_OS}" = 'win' ]; then
    if [ "${use_llvm_mingw}" = '1' ]; then
      if [ "${_CC}" != 'llvm' ] || \
         [ "${_CRT}" != 'ucrt' ] || \
         [ -z "${CW_LLVM_MINGW_PATH:-}" ]; then
        echo "! WARNING: '${_CONFIG}/${_CPU}' builds require llvm/clang, UCRT and CW_LLVM_MINGW_PATH. Skipping."
        return
      fi
      _TOOLCHAIN='llvm-mingw'
    else
      _TOOLCHAIN='mingw-w64'
    fi
  elif [ "${_OS}" = 'mac' ] && [ "${_CC}" = 'gcc' ]; then
    if "${_CC}${CW_CCSUFFIX}" --version | grep -a -E '(Apple clang|Apple LLVM|based on LLVM)' >/dev/null; then
      _CC='llvm'
      _TOOLCHAIN='llvm-apple'  # Apple clang
    fi
  fi

  export _TRIPLET=''
  _SYSROOT=''

  _CCPREFIX=
  _CCSUFFIX=
  export _MAKE='make'
  export MAKEFLAGS="-j${_JOBS}"
  export _RUN_BIN=''

  if [ "${_TOOLCHAIN}" != 'llvm-mingw' ]; then
    _CCSUFFIX="${CW_CCSUFFIX}"
  fi

  # GCC-specific machine selection option
  [ "${_CPU}" = 'x86' ] && _OPTM='-m32'
  [ "${_CPU}" = 'x64' ] && _OPTM='-m64'
  [ "${_CPU}" = 'a64' ] && _OPTM='-marm64pe'

  [ "${_CPU}" = 'x86' ] && _machine='i686'
  [ "${_CPU}" = 'x64' ] && _machine='x86_64'
  [ "${_CPU}" = 'a64' ] && _machine='aarch64'
  [ "${_CPU}" = 'r64' ] && _machine='riscv64'

  export _CPUPUB="${_machine}"

  if [ "${_OS}" = 'mac' ] && [ "${_machine}" = 'aarch64' ] && [ "${_CC}" = 'llvm' ]; then
    # llvm-apple supports multiple archs separated by ';', e.g. 'arm64e;x86_64'
    # It also understands arm64e (vs arm64)
    # Revert to arm64, because documents suggests that arm64e is not supported
    # by macOS by default (for user apps) and enabling it is an involved process
    # (as of macOS Ventura):
    #   https://github.com/lelegard/arm-cpusysregs/blob/9ba5a0a1d989807ea3da5f98fa6de56174bbefe0/docs/arm64e-on-macos.md#enabling-arm64e-on-macos-13-ventura
    _machines='arm64'
  # _machines='arm64e'
  else
    _machines="${_machine}"
  fi

  export _CURL_DLL_SUFFIX=''
  export _CURL_DLL_SUFFIX_NODASH=''
  if [ "${_OS}" = 'win' ]; then
    [ "${_CPU}" = 'x64' ] && _CURL_DLL_SUFFIX_NODASH="${_CPU}"
    [ "${_CPU}" = 'a64' ] && _CURL_DLL_SUFFIX_NODASH='arm64'
    [ -n "${_CURL_DLL_SUFFIX_NODASH}" ] && _CURL_DLL_SUFFIX="-${_CURL_DLL_SUFFIX_NODASH}"
  fi

  if [ "${_OS}" = 'win' ]; then
    [ "${_CPU}" = 'x86' ] && pkgcpu='win32'
    [ "${_CPU}" = 'x64' ] && pkgcpu='win64'
    [ "${_CPU}" = 'a64' ] && pkgcpu='win64a'
  else
    # TODO: add support for macOS universal (multi-CPU) builds?
    pkgcpu="${_machine}"
  fi
  export _PKGSUFFIX="-${pkgcpu}-${_PKGOS}"

  # Reset for each target
  PATH="${_ori_path}"

  if [ "${_HOST}" = 'mac' ]; then
    brew_root="$(brew --prefix)"
    _MAC_LLVM_PATH="${brew_root}/opt/llvm/bin"  # or "$(brew --prefix llvm)/bin"
  fi

  if [ "${_OS}" = 'win' ]; then
    if [ "${_HOST}" = 'win' ]; then
      export PATH
      if [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
        PATH="${CW_LLVM_MINGW_PATH}/bin:${_ori_path}"
      else
        [ "${_CPU}" = 'x86' ] && _MSYSROOT='/mingw32'
        [ "${_CPU}" = 'x64' ] && _MSYSROOT='/mingw64'
        [ "${_CPU}" = 'a64' ] && _MSYSROOT='/clangarm64'

        [ -n "${_MSYSROOT}" ] && PATH="${_MSYSROOT}/bin:${_ori_path}"
      fi
      _MAKE='mingw32-make'

      _RUN_BIN='true'
      # Skip ARM64 target on 64-bit Intel, run all targets on ARM64:
      if [ "${unamem}" = 'x86_64' ] && \
         [ "${_CPU}" != 'a64' ]; then
        _RUN_BIN=
      elif [ "${unamem}" = 'aarch64' ]; then
        _RUN_BIN=
      fi
    else
      if [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
        export PATH="${CW_LLVM_MINGW_PATH}/bin:${_ori_path}"
      elif [ "${_CC}" = 'llvm' ] && [ "${_HOST}" = 'mac' ]; then
        export PATH="${_MAC_LLVM_PATH}:${_ori_path}"
      fi
      _TRIPLET="${_machine}-w64-mingw32"
      # Prefixes do not work with MSYS2/mingw-w64, because `ar`, `nm` and
      # `ranlib` are missing from them. They are accessible either _without_
      # one, or as prefix + `gcc-ar`, `gcc-nm`, `gcc-runlib`.
      _CCPREFIX="${_TRIPLET}-"
      # mingw-w64 sysroots
      if [ "${_TOOLCHAIN}" != 'llvm-mingw' ]; then
        if [ "${_HOST}" = 'mac' ]; then
          _SYSROOT="${brew_root}/opt/mingw-w64/toolchain-${_machine}"
        elif [ "${_HOST}" = 'linux' ]; then
          _SYSROOT="/usr/${_TRIPLET}"
        fi
      fi

      _RUN_BIN='true'
      if [ "${_HOST}" = 'linux' ] || \
         [ "${_HOST}" = 'bsd' ]; then
        # Run targets on same CPU:
        if [ "${unamem}" = 'x86_64' ]; then
          if [ "${_CPU}" = 'x64' ]; then
            if command -v wine64 >/dev/null 2>&1; then
              _RUN_BIN='wine64'
            elif command -v wine >/dev/null 2>&1; then
              _RUN_BIN='wine'
            fi
          elif [ "${_CPU}" = 'x86' ]; then
            if command -v wine32 >/dev/null 2>&1; then
              _RUN_BIN='wine32'
            fi
          fi
        elif [ "${unamem}" = 'aarch64' ]; then
          if [ "${_CPU}" = 'a64' ]; then
            if command -v wine64 >/dev/null 2>&1; then
              _RUN_BIN='wine64'
            elif command -v wine >/dev/null 2>&1; then
              _RUN_BIN='wine'
            fi
          fi
        fi
      elif [ "${_HOST}" = 'mac' ]; then
        # Run x64 and x86 targets on Intel and ARM (requires Wine 8.x):
        if [[ "${_CPU}" = 'x64' || "${_CPU}" = 'x86' ]]; then
          if command -v wine >/dev/null 2>&1; then
            _RUN_BIN='wine'
          elif command -v wine64 >/dev/null 2>&1; then
            _RUN_BIN='wine64'
          fi
        fi
      fi
    fi
  else
    if [ "${_CC}" = 'llvm' ] && [ "${_TOOLCHAIN}" != 'llvm-apple' ] && [ "${_HOST}" = 'mac' ]; then
      export PATH="${_MAC_LLVM_PATH}:${_ori_path}"
    fi

    if [ "${_OS}" = 'linux' ]; then
      # Include CRT type in Linux triplets, to make it visible in
      # the curl version banner.
      if [ "${_HOST}" = 'mac' ]; then
        _TRIPLET="${_machine}-linux-musl"
        _TRIPLETSH="${_TRIPLET}"
        _CCPREFIX="${_TRIPLET}-"
      elif [ "${_DISTRO}" = 'alpine' ]; then
        # E.g. x86_64-alpine-linux-musl
        _TRIPLET="${_machine}-${_DISTRO}-linux-${_CRT}"
        _TRIPLETSH="${_TRIPLET}"
      else
        if [ "${_CRT}" = 'musl' ]; then
          # E.g. x86_64-unknown-linux-musl
          _TRIPLET="${_machine}-unknown-linux-${_CRT}"
        else
          _TRIPLET="${_machine}-pc-linux-${_CRT}"
        fi
        # Short triplet used on the filesystem
        _TRIPLETSH="${_machine}-linux-gnu"
      fi

      if [ "${_DISTRO}" = 'debian' ] && \
         [ "${_CC}" = 'gcc' ] && \
         [ "${unamem}" != "${_machine}" ] && \
         [ ! -d "/usr/lib/gcc-cross/${_TRIPLETSH}" ]; then
        echo "! WARNING: '${_CONFIG}/${_CPU}' build requires gcc-cross package. Skipping."
        return
      fi

      if [ "${unamem}" != "${_machine}" ] && [ "${_CC}" = 'gcc' ]; then
        # https://packages.debian.org/testing/arm64/gcc-x86-64-linux-gnu/filelist
        # https://packages.debian.org/testing/arm64/binutils-x86-64-linux-gnu/filelist
        # /usr/bin/x86_64-linux-gnu-gcc
        # https://packages.debian.org/testing/amd64/gcc-aarch64-linux-gnu/filelist
        # https://packages.debian.org/testing/amd64/binutils-aarch64-linux-gnu/filelist
        # /usr/bin/aarch64-linux-gnu-gcc
        _CCPREFIX="${_TRIPLETSH}-"
      fi

      _RUN_BIN='true'
      if [ "${_HOST}" = 'linux' ] && [ "${_OS}" = 'linux' ]; then
        # Skip running non-native builds
        if [ "${unamem}" = "${_machine}" ]; then
          _RUN_BIN=''
        elif [ "${_DISTRO}" = 'debian' ] && [ "${_CRT}" != 'gnu' ] && command -v "qemu-${_machine}-static" >/dev/null 2>&1; then
          _RUN_BIN="qemu-${_machine}-static"
        fi
      fi
    elif [ "${_OS}" = 'mac' ]; then
      _TRIPLET="${_machine}-apple-darwin"

      _RUN_BIN='true'
      if [ "${_HOST}" = 'mac' ]; then
        # Skip running arm64 on x86_64
        if [ "${_CPU}" = 'x64' ] || \
           [ "${unamem}" = 'aarch64' ]; then
          _RUN_BIN=''
        fi
      fi
    fi
  fi

  if [ "${_CC}" = 'llvm' ]; then
    ccver="$("clang${_CCSUFFIX}" -dumpversion)"
  else
    ccver="$("${_CCPREFIX}gcc${_CCSUFFIX}" -dumpversion)"

    if [ "${_CRT}" = 'ucrt' ]; then
      # Create specs files that overrides msvcrt with ucrt. We need this
      # for gcc when building against UCRT.
      #   https://stackoverflow.com/questions/57528555/how-do-i-build-against-the-ucrt-with-mingw-w64
      _GCCSPECS="$(pwd)/gcc-specs-ucrt"
      "${_CCPREFIX}gcc${_CCSUFFIX}" -dumpspecs | sed 's/-lmsvcrt/-lucrt/g' > "${_GCCSPECS}"
    fi
  fi

  export _CCVER
  _CCVER="$(printf '%02d' \
    "$(printf '%s' "${ccver}" | grep -a -o -E '^[0-9]+')")"

  export _OSVER='0000'

  # Setup common toolchain configuration options

  export _TOP; _TOP="$(pwd)"  # Must be an absolute path
  export _PKGDIR="_${_CPU}-${_OS}-${_CRT}"
  export _PKGDIRS="${_PKGDIR}"
  [ -n "${_OPENSSL}" ] && _PKGDIRS+="-${_OPENSSL}"
  _PREFIX='/usr'
  export _PP="${_PKGDIR}${_PREFIX}"
  export _PPS="${_PKGDIRS}${_PREFIX}"
  export _CC_GLOBAL=''
  export _CFLAGS_GLOBAL=''
  export _CFLAGS_GLOBAL_CMAKE=''
  export _CFLAGS_GLOBAL_RAW=''
  export _CPPFLAGS_GLOBAL=''
  export _CXXFLAGS_GLOBAL=''
  export _RCFLAGS_GLOBAL=''
  export _LDFLAGS_GLOBAL=''
  export _LDFLAGS_BIN_GLOBAL=''
  export _LDFLAGS_CXX_GLOBAL=''  # CMake uses this
  export _CMAKE_GLOBAL=''
  export _CMAKE_CXX_GLOBAL=''
  export _CMAKE_ASM_GLOBAL=''
  export _CROSS=0

  if [ "${_DISTVER}" = 'trixie' ]; then
    _CMAKE_GLOBAL+=' -Wno-dev'  # Suppress CMake warnings meant for upstream developers
  else
    _CMAKE_GLOBAL+=' -Wno-author'  # Suppress CMake warnings meant for upstream developers
  fi

  export _MK
  if command -v ninja >/dev/null 2>&1; then
    _MK='ninja'
  else
    _MK='gnumake'
  fi

  _CMAKE_GLOBAL+=' -Werror=unused-cli'

  if [ "${_MK}" = 'ninja' ]; then
    _CMAKE_GLOBAL+=' -G Ninja'
  fi

  if [[ "${_CONFIG}" =~ (minsizerel|small|zero) ]]; then
    _CFLAGS_GLOBAL_RAW+=' -Os'
    _CMAKE_GLOBAL+=' -DCMAKE_BUILD_TYPE=MinSizeRel'
  else
    _CFLAGS_GLOBAL_RAW+=' -O3'
    _CMAKE_GLOBAL+=' -DCMAKE_BUILD_TYPE=Release'
  fi

  # for CMake and openssl
  unset CC

  if [ "${_OS}" = 'win' ]; then

    _CPPFLAGS_GLOBAL+=' -D_WIN32_WINNT=0x0600'  # Windows Vista

    if [ "${_HOST}" != "${_OS}" ] || \
       [ "${unamem}" != "${_machine}" ]; then
      _CMAKE_GLOBAL="-DCMAKE_SYSTEM_NAME=Windows ${_CMAKE_GLOBAL}"
      _CROSS=1
    fi

    [ "${_CPU}" = 'x86' ] && _RCFLAGS_GLOBAL+=' --target=pe-i386'
    [ "${_CPU}" = 'x64' ] && _RCFLAGS_GLOBAL+=' --target=pe-x86-64'
    [ "${_CPU}" = 'a64' ] && _RCFLAGS_GLOBAL+=" --target=${_TRIPLET}"  # llvm-windres supports triplets here. https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-rc/llvm-rc.cpp

    if [ "${_HOST}" = 'win' ]; then
      # '-G MSYS Makefiles' command-line option is problematic due to spaces
      # and unwanted escaping/splitting. Pass it via envvar instead.
      export CMAKE_GENERATOR='MSYS Makefiles'
      # Without this, the value '/usr/local' becomes 'msys64/usr/local'
      export MSYS2_ARG_CONV_EXCL='-DCMAKE_INSTALL_PREFIX='
    fi

    if [ "${_CRT}" = 'ucrt' ]; then
      _CPPFLAGS_GLOBAL+=' -D_UCRT'
      _LDFLAGS_GLOBAL+=' -Wl,-lucrt'
      if [ "${_CC}" = 'gcc' ]; then
        _LDFLAGS_GLOBAL+=" -specs=${_GCCSPECS}"
      fi
    fi

    _LDFLAGS_GLOBAL+=' -Wl,--tsaware'

    _CPPFLAGS_GLOBAL+=' -D_FORTIFY_SOURCE=3'  # Requires mingw-w64 11.0.0

    _CPPFLAGS_GLOBAL+=' -D_FILE_OFFSET_BITS=64'

  elif [ "${_OS}" = 'mac' ]; then
    if [ "${_HOST}" != "${_OS}" ]; then
      _CMAKE_GLOBAL="-DCMAKE_SYSTEM_NAME=Darwin ${_CMAKE_GLOBAL}"
      _CROSS=1
    fi
    # macOS 11.00 Big Sur 2020-11-12. First release to support arm64.
    # NOTES:
    # - older releases (<10.15) not supported by llvm/clang v22+ C++ headers.
    # - 10.8 (and older) trigger C++ issues with Xcode and CMake.
    macminver='11.00'
    _CMAKE_GLOBAL+=" -DCMAKE_OSX_DEPLOYMENT_TARGET=${macminver}"
    # TODO: This option might have been renamed to `-mmacos-version-min=`?
    _CFLAGS_GLOBAL+=" -mmacosx-version-min=${macminver}"
    _OSVER="$(printf '%02d%02d' \
      "$(printf '%s' "${macminver}" | cut -d '.' -f 1)" \
      "$(printf '%s' "${macminver}" | cut -d '.' -f 2)")"
    if [ "${_CC}" != 'gcc' ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_OSX_ARCHITECTURES=${_machines}"
    fi
  elif [ "${_OS}" = 'linux' ]; then
    if [ "${_HOST}" != "${_OS}" ] || \
       [ "${unamem}" != "${_machine}" ]; then
      _CMAKE_GLOBAL="-DCMAKE_SYSTEM_NAME=Linux ${_CMAKE_GLOBAL}"
      _CROSS=1
    fi

    # Override defaults such as: 'lib/aarch64-linux-gnu'
    _CMAKE_GLOBAL+=' -DCMAKE_INSTALL_LIBDIR=lib'

    # OpenSSF guide:
    # https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html
    # https://github.com/ossf/wg-best-practices-os-developers/blob/main/docs/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C%2B%2B.md

    if [[ ( "${_CC}" = 'llvm' && "${_CCVER}" -ge '16' ) || \
          ( "${_CC}" = 'gcc'  && "${_CCVER}" -ge '13' ) ]]; then
      _CFLAGS_GLOBAL+=' -fstrict-flex-arrays=3'

      if [ "${_CC}" = 'gcc' ] && [ "${_CCVER}" -ge '15' ] && [ "${unamem}" = 'aarch64' ] && [ "${unamem}" = "${_machine}" ]; then
        # To silence compiler warning with arm64 GCC targeting arm64 with the '-fstrict-flex-arrays=3'
        # option set. Seen with GCC 15.2.0/16.2.0 when compiling curl:
        # ```
        #     inlined from 'Curl_headers_push' at curl/lib/headers.c:382:12:
        # curl/lib/headers.c:329:12: error: writing 1 byte into a region of size 0 [-Werror=stringop-overflow=]
        #   329 |     *end-- = 0; /* null-terminate */
        #       |     ~~~~~~~^~~
        # ```
        # Default is -Wstringop-overflow=2, also happens with -Wstringop-overflow=1.
        _CFLAGS_GLOBAL+=' -Wno-stringop-overflow'
      fi
    fi

    # With musl, this seems to be a no-op as of Alpine v3.18
    # https://en.wikipedia.org/wiki/Buffer_overflow_protection
    _CFLAGS_GLOBAL+=' -fstack-protector-all'

    if false && [ "${_CC}" = 'gcc' ] && [ "${_CCVER}" -ge '14' ]; then
      # https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html#index-fhardened
      _CFLAGS_GLOBAL+=' -fhardened'
    else
      # https://en.wikipedia.org/wiki/Position-independent_code#PIE
      _CFLAGS_GLOBAL_RAW+=' -fPIC'
      _CMAKE_GLOBAL+=' -DCMAKE_POSITION_INDEPENDENT_CODE=ON'

      # With musl, this relies on package `fortify-headers` (Alpine)
      _CPPFLAGS_GLOBAL+=' -D_FORTIFY_SOURCE=2'
      # Requires glibc 2.34, gcc 12 (2022)
      #   https://developers.redhat.com/articles/2023/02/06/how-improve-application-security-using-fortifysource3
      #   https://developers.redhat.com/articles/2022/09/17/gccs-new-fortification-level
    # _CPPFLAGS_GLOBAL+=' -D_FORTIFY_SOURCE=3'

      if [ "${_CPU}" = 'x64' ] || \
         [ "${_CPU}" = 'x86' ] || \
         [ "${_CC}" = 'gcc' ]; then
        _CFLAGS_GLOBAL+=' -fstack-clash-protection'
      fi

      _LDFLAGS_GLOBAL+=' -Wl,-z,relro,-z,now'
    fi

    _LDFLAGS_GLOBAL+=' -Wl,-z,noexecstack'  # Seems to be the default on our platforms, but make it explicit.
    _LDFLAGS_GLOBAL+=' -Wl,-z,nodlopen'

    if [ "${_CRT}" = 'musl' ]; then
      if [ "${_HOST}" = 'mac' ]; then
        _LDFLAGS_BIN_GLOBAL+=' -static'
      elif [ "${_DISTRO}" = 'alpine' ]; then
        _LDFLAGS_BIN_GLOBAL+=' -static-pie'
      else
        _LDFLAGS_BIN_GLOBAL+=' -static'
      fi
    fi
  fi

  _CFLAGS_GLOBAL+=' -fno-delete-null-pointer-checks'
  if [ "${_CC}" = 'llvm' ]; then
    _CFLAGS_GLOBAL+=' -ftrivial-auto-var-init=zero'
    if [ "${_CCVER}" -ge '18' ]; then
      _CFLAGS_GLOBAL+=' -fno-strict-aliasing'
    fi
  elif [ "${_CC}" = 'gcc' ]; then
    _CFLAGS_GLOBAL+=' -fno-strict-aliasing'
    _CFLAGS_GLOBAL+=' -fno-strict-overflow'
    if [ "${_CCVER}" -ge '12' ]; then
      # Seen to cause false-positive -Wmaybe-uninitialized warnings in this combination
      # Tested combo with false positive: mac + gcc 16.1.0 + a64
      # Tested combos without the issue: mac + gcc 16.1.0 + x64, mac + gcc 15.3.0 + a64
      # Ref: https://github.com/curl/curl/pull/22209
      if [[ "${_CCVER}" != '16' || "${_OS}" != 'mac' || "${_CPU}" != 'a64' ]]; then
        _CFLAGS_GLOBAL+=' -ftrivial-auto-var-init=zero'
      fi
    fi
    if [ "${_CCVER}" -ge '15' ]; then
      _CFLAGS_GLOBAL+=' -fzero-init-padding-bits=all'
    fi
  fi

  if [ "${_CROSS}" = '1' ]; then
    _CMAKE_GLOBAL+=" -DCMAKE_SYSTEM_PROCESSOR=${_machine}"
  fi

  _CFLAGS_GLOBAL+=' -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer'

  # https://fedoraproject.org/wiki/Security_Features_Matrix
  # RISC-V: https://gcc.gnu.org/onlinedocs/gcc/RISC-V-Options.html
  if [ "${_CPU}" = 'x64' ] || \
     [ "${_CPU}" = 'x86' ]; then
    # https://maskray.me/blog/2022-12-18-control-flow-integrity
    if [[ "${_CCVER}" != '16' || "${_OS}" != 'mac' || "${_CPU}" != 'x64' ]]; then
      _CFLAGS_GLOBAL+=' -fcf-protection=full'
    fi
    if [ "${_OS}" = 'linux' ]; then
      # https://github.com/llvm/llvm-project/issues/44828
      # https://reviews.llvm.org/D59780
      # https://github.com/llvm/llvm-project/commit/7cd429f27d4886bb841ed0e3702e970f5f6cccd1
      _LDFLAGS_GLOBAL+=' -Wl,-z,cet-report=warning -Wl,-z,force-ibt,-z,shstk'
    elif [ "${_OS}" = 'win' ] && [ "${_CC}" = 'llvm' ]; then
      _LDFLAGS_GLOBAL+=' -Wl,-Xlink=-cetcompat'
    fi
  elif [ "${_CPU}" = 'a64' ]; then
    # https://gcc.gnu.org/onlinedocs/gcc/AArch64-Options.html
    _CFLAGS_GLOBAL+=' -mbranch-protection=standard'
  fi

  _CMAKE_GLOBAL+=' -DCMAKE_INSTALL_MESSAGE=NEVER'
  _CMAKE_GLOBAL+=" -DCMAKE_INSTALL_PREFIX=${_PREFIX}"

  # Hide symbols by default. Our goal is to create curl and libcurl, and to
  # export the libcurl interface from the libcurl shared lib, without exporting
  # the interfaces of its dependencies statically linked to the libcurl shared
  # lib. This needs setting the default visibility 'hidden' and make sure that
  # no dependency build is overriding this default, nor do they enable any
  # per-function attribute to override it. Except when building libcurl itself.
  # https://gcc.gnu.org/wiki/Visibility
  #
  # FIXME: We enable assembly code with most TLS backends (and zstd has some
  # too on some targets). I have not found a way to enforce hidden visibility
  # for symbols declared in assembly code (via .global or .globl) meaning these
  # continue to leak out from the libcurl shared library.
  if [ "${_OS}" != 'win' ]; then
    _CFLAGS_GLOBAL+=' -fvisibility=hidden'
  fi

  if [ "${boringssl}" = '1' ]; then
    if [ "${_OS}" = 'win' ]; then
      _LDFLAGS_CXX_GLOBAL+=' -Wl,-Bstatic -lstdc++'
      _LDFLAGS_CXX_GLOBAL+=' -lstdc++'
    fi
  fi

  # These options have just minor effect when using -fvisibility=hidden, but
  # we are going for it.
  if [ "${_OS}" = 'linux' ]; then
    # https://maskray.me/blog/2021-05-09-fno-semantic-interposition
    # https://maskray.me/blog/2021-05-16-elf-interposition-and-bsymbolic
    # https://flameeyes.blog/2012/10/07/symbolism-and-elf-files-or-what-does-bsymbolic-do/
    _CFLAGS_GLOBAL+=' -fno-semantic-interposition'
    _LDFLAGS_GLOBAL+=' -Wl,-Bsymbolic'  # -Wl,-Bsymbolic-functions (safer option, but libcurl isn't affected)
  fi

  # curl recommended options to reduce binary size:
  # https://github.com/curl/curl/blob/master/docs/INSTALL.md#reducing-size

  _CFLAGS_GLOBAL+=' -fno-unwind-tables'
  # Also to make -Wl,--gc-sections work on Windows: https://sourceware.org/bugzilla/show_bug.cgi?id=11539
  _CFLAGS_GLOBAL+=' -fno-asynchronous-unwind-tables'

  if [ "${_OS}" = 'mac' ]; then
    _LDFLAGS_GLOBAL+=' -Wl,-dead_strip'
  else
    # May cause `osslsigncode` (as of v2.7, 2023-12) to crash while signing
    # a trurl.exe built with a CMake non-unity libcurl static library. Same
    # worked with unity mode.
    # $ export CW_CONFIG=test-x64-zero-osnotls-osnoidn-nohttp-win-nocurltool-nounity
    # $ Segmentation fault: 11  osslsigncode sign -h sha512 -in "${file}" -out "${file}-signed" -time "${unixts}" -pkcs12 "${SIGN_CODE_KEY}" -readpass [...]
    # These options add extra information to static libs that allows to
    # drop unused functions (instead of objects) when linking binaries.
    # The end result is smaller binaries and larger static libs. It also
    # resolves the downside of unity builds which generate a single object
    # per lib (currently libcurl and libssh2). Build times seem to remain
    # around the same. Makes '.map' files grow significantly.
    _CFLAGS_GLOBAL+=' -ffunction-sections -fdata-sections'
    _LDFLAGS_GLOBAL+=' -Wl,--gc-sections'
  fi

  if [ "${_CC}" = 'llvm' ] && [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
    if [ "${_OPENSSL}" != 'awslc' ] || [ "${_OS}" != 'win' ]; then
      _LDFLAGS_GLOBAL+=' -Wl,--icf=all'
    fi
  fi

  _CCRT='libgcc'  # compiler runtime, 'libgcc' (for libgcc and libstdc++) or 'clang-rt' (for compiler-rt and libc++)
  if [ "${_TOOLCHAIN}" = 'llvm-apple' ] || \
     [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
    # Not an option
    _CCRT='clang-rt'
  elif [ "${_CC}" = 'llvm' ]; then
    if [ "${_DISTRO}" = 'alpine' ]; then
      _CCRT='clang-rt'
    # Debian does not support clang-rt for cross-builds easily,
    # it requires manually installing package `libclang-rt-17-dev`.
    elif [ "${_OS}" = 'linux' ] && [ "${_DISTRO}" = 'debian' ]; then
      if [ "${unamem}" = "${_machine}" ] || [ -d 'my-pkg/usr/lib/clang' ]; then
        _CCRT='clang-rt'
      fi
    fi
  fi

  export _LD
  _BINUTILS_PREFIX="${_CCPREFIX}"
  _BINUTILS_SUFFIX=''
  if [ "${_CC}" = 'llvm' ]; then
    if [ "${_TOOLCHAIN}" = 'llvm-apple' ]; then
      # --target= works too, but prefer -arch for its multi-arch support (we are not using it yet)
      _CC_GLOBAL="clang${_CCSUFFIX} -arch ${_machines}"
    else
      _CC_GLOBAL="clang${_CCSUFFIX} --target=${_TRIPLET}"
    fi
    if [ -n "${_SYSROOT}" ]; then
      _CC_GLOBAL+=" --sysroot=${_SYSROOT}"
    fi
    if [ "${_HOST}" = 'linux' ] && [ "${_OS}" = 'win' ]; then
      # We used to pass this via CFLAGS for CMake to make it detect llvm/clang,
      # so we need to pass this via CMAKE_C_FLAGS, though meant for the linker.
      if [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
        _LDFLAGS_GLOBAL+=" -L${CW_LLVM_MINGW_PATH}/${_TRIPLET}/lib"
      elif [ "${_CCRT}" = 'libgcc' ]; then
        # https://packages.debian.org/testing/amd64/gcc-mingw-w64-x86-64-posix/filelist
        # https://packages.debian.org/testing/amd64/gcc-mingw-w64-x86-64-win32/filelist
        # /usr/lib/gcc/x86_64-w64-mingw32/10-posix/
        # /usr/lib/gcc/x86_64-w64-mingw32/10-win32/
        # /usr/lib/gcc/x86_64-w64-mingw32/12/
        # Sort and pick last to try landing on 'win32' (vs. 'posix')
        tmp="$(find "/usr/lib/gcc/${_TRIPLET}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"
        if [ -z "${tmp}" ]; then
          >&2 echo '! Error: Failed to detect mingw-w64 dev env root.'
          exit 1
        fi
        _LDFLAGS_GLOBAL+=" -L${tmp}"

        if [ "${boringssl}" = '1' ]; then
          _CXXFLAGS_GLOBAL+=" -isystem ${tmp}/include/c++"
          _CXXFLAGS_GLOBAL+=" -isystem ${tmp}/include/c++/${_TRIPLET}"
          _CXXFLAGS_GLOBAL+=" -isystem ${tmp}/include/c++/backward"
        fi
      fi
    elif [ "${_HOST}" = 'linux' ] && [ "${_OS}" = 'linux' ] && [ "${unamem}" != "${_machine}" ] && [ "${_CRT}" != 'musl' ]; then
      _CFLAGS_GLOBAL+=" -isystem /usr/${_TRIPLETSH}/include"
      _LDFLAGS_GLOBAL+=" -L/usr/${_TRIPLETSH}/lib"
      if [ "${_CCRT}" = 'libgcc' ]; then
        # https://packages.debian.org/testing/all/libgcc-16-dev-arm64-cross/filelist
        # /usr/lib/gcc-cross/aarch64-linux-gnu/16/
        tmp="$(find "/usr/lib/gcc-cross/${_TRIPLETSH}" -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)"
        if [ -z "${tmp}" ]; then
          >&2 echo '! Error: Failed to detect gcc-cross env root.'
          exit 1
        fi
        _LDFLAGS_GLOBAL+=" -L${tmp}"
      fi
    fi

    # Requires llvm v16 and mingw-w64 v11 built with `--enable-cfguard`.
    if [ "${_OS}" = 'win' ] && [ "${_CPU}" != 'x86' ]; then
      # Refs:
      #   https://github.com/mstorsjo/llvm-mingw/issues/301
      #   https://gist.github.com/alvinhochun/a65e4177e2b34d551d7ecb02b55a4b0a
      #   https://github.com/mstorsjo/llvm-mingw/compare/master...alvinhochun:llvm-mingw:alvin/cfguard.diff
      #   https://github.com/mingw-w64/mingw-w64/compare/master...alvinhochun:mingw-w64:alvin/cfguard.diff
      #
      # The build is successful with standard distro llvm 16 + mingw-w64 11,
      # but executables fail to run. The linker shows this warning:
      #   ld.lld: warning: Control Flow Guard is enabled but '_load_config_used' is missing
      # Omitting linker option `-mguard=cf` makes the warning disappear, but
      # the executables fail to run anyway. It means that cfguard needs
      # llvm-mingw with all objects compiled with cfguard, and cfguard enabled
      # at link time to end up with a runnable exe.
      _CFLAGS_GLOBAL+=' -mguard=cf'
      _LDFLAGS_GLOBAL+=' -mguard=cf'
    fi

    if [ -n "${_SYSROOT}" ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_SYSROOT=${_SYSROOT}"
    fi
    _CMAKE_GLOBAL+=" -DCMAKE_C_COMPILER=clang${_CCSUFFIX}"
    _CMAKE_CXX_GLOBAL+=" -DCMAKE_CXX_COMPILER=clang++${_CCSUFFIX}"
    if [ "${_OS}" = 'linux' ] && [ "${_DISTRO}" = 'debian' ] && [ "${_DISTVER}" = 'forky' ] && [ "${unamem}" = 'aarch64' ] && [ "${_CRT}" = 'musl' ] && [ "${_CCVER}" = '22' ]; then
      # Workaround for --target=x86_64-unknown-linux-musl option missing from compiler command-line
      # for ASM (.S) source (e.g. in LibreSSL) on debian:forky arm64 Linux hosts (llvm 22.1.8-1+b2 + cmake 4.3.4-1)
      # when doing MUSL builds.
      # Same works with llvm 22.1.8-1~deb13u4 + cmake 3.31.6-2 on debian:trixie. Also works on Intel Linux
      # hosts with debian:forky. It also works on debian:forky arm64 with llvm 21.1.8-13 + cmake 4.3.4-1.
      # It also works on debian:sid arm64 with llvm 22.1.8-1+b2 + cmake 4.3.4-1 and llvm 23.1.2-1 + cmake 4.3.4-1.
      # It also works in all combinations with glibc.
      # It seems like a forky-specific llvm 22.1.8 MUSL triplet regression.
      # Despite this script passing the same CMake options in all these scenarios.
      export ASM="clang${_CCSUFFIX} --target=${_TRIPLET}"
    else
      _CMAKE_ASM_GLOBAL+=" -DCMAKE_ASM_COMPILER=clang${_CCSUFFIX}"
    fi

    if [ "${_TOOLCHAIN}" = 'llvm-apple' ]; then
      _LD='ld-apple'
    else
      _LD='lld'
    fi

    if [ "${_TOOLCHAIN}" != 'llvm-mingw' ] && \
       [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
      _BINUTILS_PREFIX='llvm-'
      _BINUTILS_SUFFIX="${_CCSUFFIX}"
      _LDFLAGS_GLOBAL+=" -fuse-ld=lld${_CCSUFFIX}"
      if [ "${_HOST}" = 'mac' ] && [ "${_OS}" = 'win' ]; then
        _RCFLAGS_GLOBAL+=" -I${_SYSROOT}/${_TRIPLET}/include"
      fi
    fi
    # Avoid warning, as seen on macOS when doing native builds with Homebrew
    # llvm v16:
    #   ld64.lld: warning: Option `-s' is obsolete. Please modernize your usage.
    #   ld: warning: option -s is obsolete and being ignored
    if [ "${_HOST}" != 'mac' ] || [ "${_OS}" != 'mac' ]; then
      _LDFLAGS_GLOBAL+=' -Wl,-s'  # Omit .buildid segment with the timestamp in it
    fi

    if [ "${_OS}" = 'linux' ]; then
      _LDFLAGS_GLOBAL+=' -Wl,--build-id=none'  # Omit build-id
    fi

    # Avoid warnings when passing C compiler options to the linker.
    # Use it with CMake and OpenSSL's proprietary build system.
    _CFLAGS_GLOBAL_CMAKE+=' -Wno-unused-command-line-argument'
  else
    _CC_GLOBAL="${_CCPREFIX}gcc${_CCSUFFIX}"

    if [ "${_OS}" = 'win' ]; then
      # Also accepted on linux, but does not seem to make any difference
      _CC_GLOBAL+=' -static-libgcc'
    fi

    if [ "${_OS}" = 'win' ]; then
      _LDFLAGS_GLOBAL="${_OPTM} ${_LDFLAGS_GLOBAL}"
      # https://lists.ffmpeg.org/pipermail/ffmpeg-devel/2015-September/179242.html
      if [ "${_CPU}" = 'x86' ]; then
        _LDFLAGS_BIN_GLOBAL+=' -Wl,--pic-executable,-e,_mainCRTStartup'
      else
        _LDFLAGS_BIN_GLOBAL+=' -Wl,--pic-executable,-e,mainCRTStartup'
      fi
      _CFLAGS_GLOBAL="${_OPTM} ${_CFLAGS_GLOBAL}"
    fi

    _CMAKE_GLOBAL+=" -DCMAKE_C_COMPILER=${_CCPREFIX}gcc${_CCSUFFIX}"
    _CMAKE_CXX_GLOBAL+=" -DCMAKE_CXX_COMPILER=${_CCPREFIX}g++${_CCSUFFIX}"

    if [ "${_OS}" = 'mac' ]; then
      _LD='ld-apple'
    else
      _LD='ld'
    fi

    _BINUTILS_SUFFIX="${_CCSUFFIX}"
  fi

  # NOTE: C++ standard headers must be included _before_ C ones.
  #       Make sure to pass _CXXFLAGS_GLOBAL before _CFLAGS_GLOBAL to the builds.
  if [ "${boringssl}" = '1' ] && [ "${_HOST}" = 'linux' ] && [ "${_OS}" = 'linux' ] && [[ "${_CRT}" = 'musl' || "${_CC}" = 'llvm' ]]; then
    # NOTE: debian musl is incompatible with libstdc++ (from gcc).
    #       Must use libc++ (from llvm/clang).
    #       with debian glibc, libstdc++ is compatible with both gcc and llvm.
    if [ "${_DISTRO}" = 'debian' ] && [[ "${_CRT}" = 'musl' || "${_CC}" = 'llvm' ]] && [ -d 'my-pkg/usr/include/c++' ]; then
      # use the local installed libc++ package
      # https://packages.debian.org/forky/amd64/libc++-22-dev/filelist
      # https://packages.debian.org/forky/riscv64/libc++-22-dev/filelist
      #   <PWD>/my-pkg/usr/include/c++/v1 [symlink]
      #   <PWD>/my-pkg/usr/lib/llvm-22/include/c++/v1
      #   <PWD>/my-pkg/usr/lib/riscv64-linux-gnu/libc++.a
      #   <PWD>/my-pkg/usr/lib/x86_64-linux-gnu/libc++.a
      tmp="$(find "${PWD}/my-pkg/usr/include/c++" -mindepth 1 -maxdepth 1 -type d,l | head -n 1 || true)"
      if [ -z "${tmp}" ]; then
        >&2 echo '! Error: Failed to detect C++-cross (local) env root.'
        exit 1
      fi
      _LDFLAGS_CXX_GLOBAL+=" -L${PWD}/my-pkg/usr/lib/${_TRIPLETSH}"
      _LDFLAGS_CXX_GLOBAL+=' -lc++'
      _CXXFLAGS_GLOBAL+=" -isystem ${tmp}"
    elif [ "${_DISTRO}" = 'debian' ] && [ "${unamem}" != "${_machine}" ]; then
      # https://packages.debian.org/forky/all/libstdc++-16-dev-arm64-cross/filelist
      #   /usr/lib/gcc-cross/aarch64-linux-gnu/16/libstdc++.a
      #   /usr/aarch64-linux-gnu/include/c++/16/
      #   /usr/riscv64-linux-gnu/include/c++/16/aarch64-linux-gnu/
      # https://packages.debian.org/forky/all/libstdc++-16-dev-riscv64-cross/filelist
      #   /usr/lib/gcc-cross/riscv64-linux-gnu/16/libstdc++.a
      #   /usr/riscv64-linux-gnu/include/c++/16/
      #   /usr/riscv64-linux-gnu/include/c++/16/riscv64-linux-gnu/
      tmp="$(find "/usr/lib/gcc-cross/${_TRIPLETSH}" -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)"
      if [ -z "${tmp}" ]; then
        >&2 echo '! Error: Failed to detect C++-cross env root.'
        exit 1
      fi
      tmp="$(basename "${tmp}")"  # 16
      _LDFLAGS_CXX_GLOBAL+=" -L/usr/lib/gcc-cross/${_TRIPLETSH}/${tmp}"
      _LDFLAGS_CXX_GLOBAL+=' -lstdc++'
      _CXXFLAGS_GLOBAL+=" -isystem /usr/${_TRIPLETSH}/include/c++/${tmp}"
      _CXXFLAGS_GLOBAL+=" -isystem /usr/${_TRIPLETSH}/include/c++/${tmp}/${_TRIPLETSH}"
      _CXXFLAGS_GLOBAL+=" -isystem /usr/${_TRIPLETSH}/include/c++/${tmp}/backward"
    elif [ "${_DISTRO}" = 'debian' ] && [ "${unamem}" = "${_machine}" ]; then
      # https://packages.debian.org/forky/amd64/libstdc++-16-dev/filelist
      #   /usr/lib/gcc/x86_64-linux-gnu/16/libstdc++.a
      #   /usr/include/c++/16/
      #   /usr/include/x86_64-linux-gnu/c++/16/
      #   /usr/include/c++/16/backward
      tmp="$(find "/usr/include/c++" -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)"
      if [ -z "${tmp}" ]; then
        >&2 echo '! Error: Failed to detect C++ env root.'
        exit 1
      fi
      tmp="$(basename "${tmp}")"  # 16
      _LDFLAGS_CXX_GLOBAL+=" -L/usr/lib/gcc/${_TRIPLETSH}/${tmp}"
      _LDFLAGS_CXX_GLOBAL+=' -lstdc++'
      _CXXFLAGS_GLOBAL+=" -isystem /usr/include/c++/${tmp}"
      _CXXFLAGS_GLOBAL+=" -isystem /usr/include/${_TRIPLETSH}/c++/${tmp}"
      _CXXFLAGS_GLOBAL+=" -isystem /usr/include/c++/${tmp}/backward"
    elif [ "${_DISTRO}" = 'alpine' ] && [ "${_CC}" = 'llvm' ]; then
      # libc++-dev, libc++-static
      # https://pkgs.alpinelinux.org/contents?file=&path=&name=libc%5B%2B%5D%5B%2B%5D-dev&branch=edge&repo=main&arch=x86_64&page=34
      # https://pkgs.alpinelinux.org/contents?file=&path=&name=libc%5B%2B%5D%5B%2B%5D-static&branch=edge&repo=main&arch=x86_64
      #   /usr/lib/libc++.a
      #   /usr/include/c++/v1/
      _LDFLAGS_CXX_GLOBAL+=' -L/usr/lib'
      _LDFLAGS_CXX_GLOBAL+=' -lc++'
      _CXXFLAGS_GLOBAL+=' -isystem /usr/include/c++/v1'
    elif [ "${_DISTRO}" = 'alpine' ]; then  # compatible with both gcc and llvm, we only use it for gcc
      # libstdc++-dev
      # https://pkgs.alpinelinux.org/contents?page=17&file=&path=&name=libstdc%5B%2B%5D%5B%2B%5D-dev&branch=edge&repo=main&arch=x86_64
      #   /usr/lib/libstdc++.a
      #   /usr/include/c++/15.2.0
      #   /usr/include/c++/15.2.0/x86_64-alpine-linux-musl
      #   /usr/include/c++/15.2.0/backward
      tmp="$(find "/usr/include/c++" -mindepth 1 -maxdepth 1 -type d | head -n 1 || true)"
      if [ -z "${tmp}" ]; then
        >&2 echo '! Error: Failed to detect C++ env root.'
        exit 1
      fi
      _LDFLAGS_CXX_GLOBAL+=' -L/usr/lib'
      _LDFLAGS_CXX_GLOBAL+=' -lstdc++'
      _CXXFLAGS_GLOBAL+=" -isystem ${tmp}"
      _CXXFLAGS_GLOBAL+=" -isystem ${tmp}/${_TRIPLETSH}"
      _CXXFLAGS_GLOBAL+=" -isystem ${tmp}/backward"
    fi
  fi

  # Avoid picking up dependencies from system locations
  export PKG_CONFIG_LIBDIR=

  if [ "${_OS}" = 'mac' ]; then
    # Minimum SDK version supported by Xcode releases:
    #   https://developer.apple.com/support/xcode/

    # Do not pick up components from this prefix:
    _CMAKE_GLOBAL+=" -DCMAKE_IGNORE_PREFIX_PATH=$(brew --prefix)"

    # Explicitly set the SDK root.
    # We set it for all build tools for macOS to gain control over this.
    _SYSROOT="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null)"  # E.g. /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
    _SDKVER="$(xcrun --sdk macosx --show-sdk-version)"  # E.g. 13.1

    # Xcode version
    if xcodebuild -version >/dev/null 2>/dev/null; then
      # This fails in gcc builds for some reason:
      _ver="$(xcodebuild -version 2>/dev/null | head -n 1 || true)"
      xcodebuild -version || true
    else
      _ver="$(pkgutil --pkg-info=com.apple.pkg.CLTools_Executables | grep -a -F 'version:' || true)"
    fi
    _XCODEVERFULL="$(printf '%s' "${_ver}" | grep -a -o -E ' [0-9]+\.[0-9]+' | cut -c 2-)"
    _XCODEVER="$(printf '%s' "${_ver}" | grep -a -o -E ' [0-9]+' | cut -c 2-)"  # major version, 2 digits

    # Installed/selected Xcode version and SDK version:
    echo "Default sysroot: ${_SYSROOT}"
    echo "macOS SDK version: ${_SDKVER}"
    echo "Xcode version: ${_XCODEVERFULL}"

    if [ "${_CC}" = 'gcc' ]; then
      # Show and select SDK major version used while building Homebrew gcc.
      # We must stick to this to have its SDK hack-layer match with the actual SDK:
      _SYSROOT="$("${_CCPREFIX}gcc${_CCSUFFIX}" --print-sysroot)"
      echo "Overriding default sysroot for gcc: ${_SYSROOT}"
    fi

    if [ -n "${_SYSROOT}" ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_OSX_SYSROOT=${_SYSROOT}"
      _CC_GLOBAL+=" --sysroot=${_SYSROOT}"
    fi

    if [ "${_TOOLCHAIN}" = 'llvm-apple' ] && [ "${boringssl}" = '1' ] && [ "${_CCVER}" -lt '21' ]; then
      _CFLAGS_GLOBAL+=" -isystem ${_SYSROOT}/usr/include/c++/v1"
    fi

    if [ "${_TOOLCHAIN}" = 'llvm-apple' ] && [ "${_XCODEVER}" -ge '15' ]; then
      _LDFLAGS_GLOBAL+=' -Wl,-ld_new'
    fi
  fi

  if [ "${_CRT}" = 'musl' ] && [ "${_DISTRO}" = 'debian' ]; then
    if [ "${_OPENSSL}" = 'openssl' ]; then
      # Workaround for:
      #   ../crypto/mem_sec.c:60:13: fatal error: linux/mman.h: No such file or directory
      # Based on: https://github.com/openssl/openssl/issues/7207#issuecomment-880121450
      _my_incdir='_sys_include'; rm -r -f -- "${_my_incdir}"; mkdir "${_my_incdir}"; _my_incdir="$(pwd)/${_my_incdir}"
      ln -s -f "/usr/include/${_HOST_TRIPLETSH}/asm" "${_my_incdir}/asm"
      ln -s -f '/usr/include/asm-generic'            "${_my_incdir}/asm-generic"
      ln -s -f '/usr/include/linux'                  "${_my_incdir}/linux"
      _CPPFLAGS_GLOBAL+=" -isystem ${_my_incdir}"
    fi
  fi

  _CMAKE_GLOBAL+=" -DCMAKE_C_COMPILER_TARGET=${_TRIPLET}"
  _CMAKE_CXX_GLOBAL+=" -DCMAKE_CXX_COMPILER_TARGET=${_TRIPLET}"
  if [ "${_CC}" = 'llvm' ]; then
    _CMAKE_ASM_GLOBAL+=" -DCMAKE_ASM_COMPILER_TARGET=${_TRIPLET}"
  fi

  # Needed to exclude compiler info from objects, but for our Windows COFF
  # outputs this seems to be a no-op as of llvm/clang 13.x/14.x.
  # Still necessary with GCC 12.1.0 though.
  if [ "${_CC}" = 'gcc' ]; then
    _CFLAGS_GLOBAL+=' -fno-ident'
  fi

  # for awslc/boringssl
  export _STRIP_BINUTILS=''
  if [ "${_OS}" = 'win' ] && [ "${_CC}" = 'llvm' ] && [ "${boringssl}" = '1' ]; then
    if [ "${_CPU}" = 'x64' ] || \
       [ "${_CPU}" = 'x86' ]; then
      # Make sure to pick the prefixed binutils strip tool from an unmodified
      # PATH. This avoids picking the llvm-mingw copy using the same name.
      tmp="${_CCPREFIX}strip"
      if command -v "${tmp}" >/dev/null 2>&1; then
        _STRIP_BINUTILS="$(PATH="${_ori_path}" command -v "${tmp}" 2>/dev/null)"
      else
        echo "! Warning: binutils strip tool '${tmp}' not found. BoringSSL/AWC-LC libs may not be reproducible."
      fi
    fi
  fi

  if [ "${_OS}" = 'win' ] && [ "${_LD}" = 'lld' ]; then
    # https://learn.microsoft.com/cpp/build/reference/dependentloadflag
    # https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order#search-order-using-load_library_search-flags
    _LDFLAGS_GLOBAL+=' -Wl,--dependent-load-flag=0x800'  # 0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32, requires llvm 20+
  fi

  export _STRINGS_BIN
  if [ "${_CC}" = 'llvm' ] && [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
    _STRINGS_BIN='llvm-strings'
  else
    _STRINGS_BIN='strings'
  fi

  # Used for ar, nm, ranlib
  _BINCORE_PREFIX="${_BINUTILS_PREFIX}"
  _BINCORE_SUFFIX="${_BINUTILS_SUFFIX}"

  if [ "${_CC}" = 'gcc' ] && [ -n "${_BINUTILS_SUFFIX}" ]; then
    _BINCORE_PREFIX+='gcc-'
    _BINUTILS_SUFFIX=''
  fi

  export _STRIP_BIN
  export _STRIPFLAGS_BIN
  export _STRIPFLAGS_DYN
  export _STRIP_LIB
  export _STRIPFLAGS_LIB
  # All mac except standard llvm which uses a standard strip tool.
  if [ "${_OS}" = 'mac' ]; then
    # Xcode strip command-line interface is different than GNU/llvm strip.
    # Binaries are by default reproducible. After strip, they lose some
    # debug data and remain reproducible.
    _STRIP_BIN='strip'
    _STRIPFLAGS_BIN='-D'
    _STRIPFLAGS_DYN='-x'
    if [ -d "${brew_root}/opt/llvm/bin" ]; then  # check for Homebrew package
      _STRIP_LIB="${brew_root}/opt/llvm/bin/llvm-strip"
      # GNU binutils `--strip-debug` ends up outputting a static lib that is
      # unlinkable, with this error:
      #   ld: in ./libcurl.a(unity_0_c.c.o), section __DATA/__bss address out of range file './libcurl.a' for architecture x86_64
      # To prevent `strip` actually stripping anything and breaking the library,
      # I tried `--strip-dwo` instead. This strips DWARF objects, which these
      # libraries do not have. This in turn aborted with arm64 (tested with
      # arm64e) input files with this error:
      #   /usr/local/opt/binutils/bin/strip: unity_0_c.c.o: invalid operation
      # `llvm-strip` seems to work with both x86_64 and arm64e inputs. Its
      # option `--no-strip-all` results in the same output as `--strip-debug`
      # (tested with `libcurl.a`):
      _STRIPFLAGS_LIB='--enable-deterministic-archives --strip-debug'
    else
      # FIXME (upstream):
      # Apple's own strip tool chokes on arm64 static libs, with error
      #   strip: error: symbols referenced by relocation entries that can't be stripped in: [...]/usr/lib/liba.a(libcommon-lib-tls_pad.o) (for architecture arm64)
      # and then tens of thousands of lines of bogus output.
      # This was only seen on arm64 (only tested cross-builds) and openssl.
      # Replacing `strip -D` with `strip -S` fixes it, however, this does not
      # strip timestamps and other info, so we must also call `libtool -D` on
      # that. Then it turns out that `libtool -D` does a shoddy job and strips
      # these info from a couple of objects only and leaves it there for most
      # of the others. This is broken for x86_64 inputs as well, where the
      # timestamp is stripped, but not the local gid/uid. It means making a
      # macOS static lib reproducible likely needs a manual script. Well, no,
      # that method fails because `ar` always bakes the on-disk timestamp and
      # gid/uid into the .a output, with no option to disable this.
      # It means it does not seem possible to create reproducible static libs
      # with Xcode as of v14 (year 2023).
      _STRIP_LIB='echo'
      _STRIPFLAGS_LIB="${_STRIPFLAGS_BIN}"
      # Apple strip cannot create reproducible static libs due to a series of
      # bugs. Do not use.
      echo 'WARNING: Using Xcode strip. Static libraries CANNOT be made reproducible.'
    fi
  else
    _STRIP_BIN="${_BINUTILS_PREFIX}strip${_BINUTILS_SUFFIX}"
    _STRIPFLAGS_BIN='--enable-deterministic-archives --strip-all'
    _STRIPFLAGS_DYN="${_STRIPFLAGS_BIN}"
    _STRIP_LIB="${_STRIP_BIN}"
    _STRIPFLAGS_LIB='--enable-deterministic-archives --strip-debug'
  fi
  export _OBJDUMP="${_BINUTILS_PREFIX}objdump${_BINUTILS_SUFFIX}"
  export _READELF="${_BINUTILS_PREFIX}readelf${_BINUTILS_SUFFIX}"  # symlink to llvm-readobj in llvm
  if [ "${_OS}" = 'win' ]; then
    export RC="${_BINUTILS_PREFIX}windres${_BINUTILS_SUFFIX}"
  fi
  export AR="${_BINCORE_PREFIX}ar${_BINCORE_SUFFIX}"
  export NM="${_BINCORE_PREFIX}nm${_BINCORE_SUFFIX}"
  export RANLIB="${_BINCORE_PREFIX}ranlib${_BINCORE_SUFFIX}"

  # LTO
  # https://blog.llvm.org/2016/06/thinlto-scalable-and-incremental-lto.html
  # https://convolv.es/guides/lto/
  if [[ "${_CONFIG}" = *'thinlto'* ]]; then
    if [[ "${_CC}" = 'llvm' ]]; then
      _CFLAGS_GLOBAL+=' -flto=thin'

      # `llvm-strip` as of v17 does not support ThinLTO objects, with:
      #   The file was not recognized as a valid object file
      # Static libs may not be reproducible!
      _STRIP_LIB='echo'

      # Apple `lipo` cannot deal with ThinLTO static libs created by non-Apple llvm:
      #   fatal error: /Applications/Xcode_14.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/lipo: archive with no architecture specification: ./curl-8.5.0-aarch64-macos/lib/libngtcp2.a (can't determine architecture for it)
      if [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
        _CONFIG="${_CONFIG//macuni/ }"
      fi
    fi
  fi

  if [ "${_HOST}" = 'mac' ] && [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
    if [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_AR=${CW_LLVM_MINGW_PATH}/bin/${AR}"
    elif [ "${_CC}" = 'llvm' ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_AR=${_MAC_LLVM_PATH}/${AR}"
    elif [ "${_OS}" = 'win' ]; then
      _CMAKE_GLOBAL+=" -DCMAKE_AR=${_SYSROOT}/bin/${AR}"
    fi
  fi

  # Workaround for gcc 13 mis-selecting its own dynamic linker, instead
  # of using the musl one:
  #   `-dynamic-linker /lib/ld-linux-riscv64-lp64d.so.1`
  if [ "${_CC}" = 'gcc' ] && [ "${_CRT}" = 'musl' ] && [ "${_DISTRO}" = 'debian' ] && [ "${_CPU}" = 'r64' ]; then
    _LDFLAGS_GLOBAL+=" -Wl,--dynamic-linker=/lib/ld-musl-${_machine}.so.1"
  fi

  # Workaround for llvm 21/22/23 (20 untested) not picking up the gcc install root
  # on arm64 machines.
  if [ "${_CC}" = 'llvm' ] && [ "${_CRT}" = 'gnu' ] && [ "${_OS}" = 'linux' ] && [ "${_DISTRO}" = 'debian' ] && [ "${unamem}" = 'aarch64' ] && [ "${unamem}" = "${_machine}" ] && [ "${_CCVER}" -ge '21' ] && [ "${_CCVER}" -le '23' ]; then
    gccroot="/usr/lib/gcc/${_TRIPLETSH}"        # /usr/lib/gcc/aarch64-linux-gnu/15
    ccrtdir="$(find "${gccroot}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"
    if [ -z "${ccrtdir}" ]; then
      >&2 echo '! Error: Failed to detect gcc env root.'
      exit 1
    fi
    _LDFLAGS_GLOBAL+=" --gcc-install-dir=${ccrtdir}"
  fi

  # for curl and trurl, and potentially dependencies setting -Werror
  if [ "${_OS}" = 'linux' ] && [ "${_CC}" = 'llvm' ] && [ "${_CCVER}" = '22' ]; then
    # Do not error on:
    # ```
    # clang-22: error: future releases of the clang compiler will prefer GCC installations containing
    # libstdc++ include directories; '/usr/lib/gcc/x86_64-linux-gnu/15' would be chosen over
    # '/usr/lib/gcc/x86_64-linux-gnu/16' [-Werror,-Wgcc-install-dir-libstdcxx]
    # ```
    # Could not figure out how to fix it to avoid the warning in the first
    # place.
    _CFLAGS_GLOBAL+=' -Wno-error=gcc-install-dir-libstdcxx'
  fi

  if [ "${_CCRT}" = 'libgcc' ] && [ "${_CRT}" = 'musl' ] && [ "${_DISTRO}" = 'debian' ]; then
    if [ "${_CC}" = 'gcc' ]; then
      ccrtlib="$("${_CCPREFIX}gcc${_CCSUFFIX}" -print-libgcc-file-name)"               # /usr/lib/gcc/aarch64-linux-gnu/12/libgcc.a
      ccrsdir="$(dirname "${ccrtlib}")"                                                # /usr/lib/gcc/aarch64-linux-gnu/12
      ccrtlib="$(basename "${ccrtlib}" | cut -c 4-)"  # delete 'lib' prefix
      ccrtlib="-Wl,-l${ccrtlib%.*}"  # 'gcc'
      ccridir="${ccrsdir}"
    else
      if [ "${unamem}" = "${_machine}" ]; then
        gccroot="/usr/lib/gcc/${_TRIPLETSH}"        # /usr/lib/gcc/aarch64-linux-gnu/12
      else  # cross
        gccroot="/usr/lib/gcc-cross/${_TRIPLETSH}"  # /usr/lib/gcc-cross/x86_64-linux-gnu/12
      fi
      ccrtdir="$(find "${gccroot}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"
      if [ -z "${ccrtdir}" ]; then
        >&2 echo '! Error: Failed to detect gcc env root.'
        exit 1
      fi
      ccrsdir="${ccrtdir}"
      ccrtlib="-Wl,-lgcc -Wl,-lgcc_eh"
      if [ "${boringssl}" != '1' ]; then
        _LDFLAGS_CXX_GLOBAL+=' -nostdlib++'
      fi
      ccridir="$("clang${_CCSUFFIX}" -print-resource-dir)"                             # /usr/lib/llvm-13/lib/clang/13.0.1
    fi
    libprefix="/usr/lib/${_machine}-linux-musl"
    _CFLAGS_GLOBAL+=" -static -nostdinc -isystem ${ccridir}/include -isystem /usr/include/${_machine}-linux-musl"
    _LDFLAGS_GLOBAL+=" -nostartfiles -Wl,${libprefix}/Scrt1.o -Wl,${libprefix}/crti.o -Wl,${libprefix}/crtn.o"
    _LDFLAGS_GLOBAL+=" -L${libprefix} -L${ccrsdir} -Wl,-lc ${ccrtlib}"
  fi

  if [ "${_CCRT}" = 'clang-rt' ]; then
    if [ "${_TOOLCHAIN}" != 'llvm-apple' ]; then
      if [ "${_CRT}" = 'musl' ] && [ "${_DISTRO}" = 'debian' ]; then
        ccrsdir="$("clang${_CCSUFFIX}" -print-resource-dir)"                           # /usr/lib/llvm-13/lib/clang/13.0.1
        if [ "${unamem}" = "${_machine}" ]; then
          # llvm-19 returns wrong value: /usr/lib/llvm-19/lib/clang/19/lib/x86_64-pc-linux-gnu (this directory is missing)
        # ccrtdir="$("clang${_CCSUFFIX}" -print-runtime-dir)"                          # /usr/lib/llvm-13/lib/clang/13.0.1/lib/linux
          ccrtlib="$("clang${_CCSUFFIX}" -print-libgcc-file-name -rtlib=compiler-rt)"  # /usr/lib/llvm-13/lib/clang/13.0.1/lib/linux/libclang_rt.builtins-aarch64.a
          ccrtdir="$(dirname "${ccrtlib}")"
          ccrtlib="$(basename "${ccrtlib}" | cut -c 4-)"  # delete 'lib' prefix
          ccrtlib="-Wl,-l${ccrtlib%.*}"  # clang_rt.builtins-aarch64 or gcc
        elif [ -d 'my-pkg/usr/lib/clang' ]; then  # cross
          # If we have the target CPU's clang-rt package installed, use it:
          ccrtdir="$(find -L \
            "$(pwd)/my-pkg/usr/lib/clang" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"  # ./my-pkg/usr/lib/clang/15/lib/linux -> ./my-pkg/usr/lib/clang/18/lib/${_machine}-unknown-linux-gnu
          if [ -z "${ccrtdir}" ]; then
            >&2 echo '! Error: Failed to detect cross-clang-rt env root.'
            exit 1
          fi
          if [ -d "${ccrtdir}/lib/${_machine}-unknown-linux-gnu" ]; then  # new dir layout seen on 2024-07-13
            ccrtdir+="/lib/${_machine}-unknown-linux-gnu"
            ccrtlib="${ccrtdir}/libclang_rt.builtins.a"
          else
            ccrtdir+='/lib/linux'
            ccrtlib="${ccrtdir}/libclang_rt.builtins-${_machine}.a"
          fi
          ccrtlib="$(basename "${ccrtlib}" | cut -c 4-)"  # delete 'lib' prefix
          ccrtlib="-Wl,-l${ccrtlib%.*}"  # clang_rt.builtins-aarch64 or gcc
        else  # cross
          # Fall back to libgcc because I could not figure out how to install the
          # cross-clangrt package on Debian (providing `libclang_rt.builtins-x86_64.a`)
          # with `apt install libclang-common-15-dev:amd64`.
          # The error is:
          #   "The following packages have unmet dependencies"
          ccrtdir="$(find "/usr/lib/gcc-cross/${_TRIPLETSH}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"  # /usr/lib/gcc-cross/x86_64-linux-gnu/12
          if [ -z "${ccrtdir}" ]; then
            >&2 echo '! Error: Failed to detect gcc-cross env root.'
            exit 1
          fi
          ccrtlib="-Wl,-lgcc -Wl,-lgcc_eh"
        fi
        libprefix="/usr/lib/${_machine}-linux-musl"
        _CFLAGS_GLOBAL+=" -nostdinc -isystem ${ccrsdir}/include -isystem /usr/include/${_machine}-linux-musl"
        _LDFLAGS_GLOBAL+=" -nostdlib -nodefaultlibs -nostartfiles ${libprefix}/crt1.o ${libprefix}/crti.o ${libprefix}/crtn.o"
        _LDFLAGS_GLOBAL+=" -L${libprefix} -L${ccrtdir} -Wl,-lc ${ccrtlib}"
      else
        if [ "${_DISTRO}" = 'debian' ] && [ "${unamem}" != "${_machine}" ] && [ -d 'my-pkg/usr/lib/clang' ]; then
          # If we have the target CPU's clang-rt package installed, use it:
          ccrtdir="$(find -L \
            "$(pwd)/my-pkg/usr/lib/clang" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"  # ./my-pkg/usr/lib/clang/15/lib/linux -> ./my-pkg/usr/lib/clang/18/lib/${_machine}-unknown-linux-gnu
          if [ -z "${ccrtdir}" ]; then
            >&2 echo '! Error: Failed to detect cross-clang-rt env root.'
            exit 1
          fi
          if [ -d "${ccrtdir}/lib/${_machine}-unknown-linux-gnu" ]; then  # new dir layout seen on 2024-07-13
            ccrtdir+="/lib/${_machine}-unknown-linux-gnu"
            ccrtlib="${ccrtdir}/libclang_rt.builtins.a"
          else
            ccrtdir+='/lib/linux'
            ccrtlib="${ccrtdir}/libclang_rt.builtins-${_machine}.a"
          fi
          ccrtlib="$(basename "${ccrtlib}" | cut -c 4-)"  # delete 'lib' prefix
          ccrtlib="-Wl,-l${ccrtlib%.*}"  # clang_rt.builtins-aarch64 or gcc
          libprefix="/usr/${_TRIPLETSH}/lib"
          _LDFLAGS_GLOBAL+=' -nodefaultlibs'
          # On riscv64 glibc startup files are not compatible with clang_rt.
          # Use the ones from the gcc-cross package instead.
          #   ld.lld-17: error: relocation R_RISCV_PCREL_HI20 cannot be used against symbol '__global_pointer$'; recompile with -fPIC
          #   >>> defined in /usr/riscv64-linux-gnu/lib/Scrt1.o
          #   >>> referenced by /usr/riscv64-linux-gnu/lib/Scrt1.o:(.text+0x2C)
          if [ "${_CPU}" = 'r64' ]; then
            gccroot="/usr/lib/gcc-cross/${_TRIPLETSH}"  # /usr/lib/gcc-cross/riscv64-linux-gnu/16
            gccrtdir="$(find "${gccroot}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1 || true)"
            if [ -z "${gccrtdir}" ]; then
              >&2 echo '! Error: Failed to detect cross-gcc env root.'
              exit 1
            fi
            _LDFLAGS_GLOBAL+=" --gcc-install-dir=${gccrtdir}"
          else
            # lld by default wants to load startfiles from:
            #   /usr/bin/../lib/gcc-cross/x86_64-linux-gnu/12/../../../../x86_64-linux-gnu/lib/
            # or similar. Manually specify the ones belonging to glibc.
            _LDFLAGS_GLOBAL+=" -nostartfiles ${libprefix}/Scrt1.o ${libprefix}/crti.o ${libprefix}/crtn.o"
          fi
          _LDFLAGS_GLOBAL+=" -L${libprefix} -L${ccrtdir} -Wl,-lc ${ccrtlib}"
        fi
        _LDFLAGS_GLOBAL+=' -rtlib=compiler-rt'
      fi
      if [ "${boringssl}" != '1' ]; then
        _LDFLAGS_CXX_GLOBAL+=' -nostdlib++'
      fi
    fi
  else
    if [ "${_OS}" = 'win' ]; then
      # Also accepted on linux, but does not seem to make any difference
      _LDFLAGS_GLOBAL+=' -static-libgcc'
      _LDFLAGS_CXX_GLOBAL+=' -static-libstdc++'
    fi
  fi

  # Unified, per-target package: Initialize
  export _UNIPKG="curl-${CURL_VER_}${_REVSUFFIX}${_PKGSUFFIX}${_FLAV}"
  rm -r -f -- "${_UNIPKG:?}"
  mkdir -p -- "${_UNIPKG}"
  export _UNIMFT="${_UNIPKG}/BUILD-MANIFEST.txt"

  # Detect versions
  clangver=''
  if [ "${_TOOLCHAIN}" = 'llvm-apple' ]; then
    clangver="clang-apple ${ccver}"
  elif [ "${_CC}" = 'llvm' ]; then
    clangver="clang ${ccver}"
  fi

  toolchver=''
  toolchurl=''
  mingwver=''
  libgccver=''
  libcver=''
  versuffix=''
  if [ "${_OS}" = 'win' ]; then
    if [ "${_TOOLCHAIN}" = 'llvm-mingw' ]; then
      toolchver='llvm-mingw'
      [ -f "${toolchver}/__url__.txt" ] && toolchurl=" $(cat "${toolchver}/__url__.txt")"
      toolchver+=" ${CW_LLVM_MINGW_VER_:-?}"
      versuffix="${versuffix_llvm_mingw}"
      # Extract mingw-w64 version from llvm-mingw/generic-w64-mingw32/include/_mingw_mac.h
      ma="$(grep -a -h -E -R --include '_*.h' 'define +__MINGW64_VERSION_MAJOR +[0-9]+' -- "${CW_LLVM_MINGW_PATH}"/generic* | head -n 1 | grep -a -E -o ' [0-9]+' | tr -d ' ')"
      mi="$(grep -a -h -E -R --include '_*.h' 'define +__MINGW64_VERSION_MINOR +[0-9]+' -- "${CW_LLVM_MINGW_PATH}"/generic* | head -n 1 | grep -a -E -o ' [0-9]+' | tr -d ' ')"
      bf="$(grep -a -h -E -R --include '_*.h' 'define +__MINGW64_VERSION_BUGFIX +[0-9]+' -- "${CW_LLVM_MINGW_PATH}"/generic* | head -n 1 | grep -a -E -o ' [0-9]+' | tr -d ' ')"
      [ -n "${ma}${mi}${bf}" ] && mingwver="mingw-w64 ${ma}.${mi}.${bf}"
    else
      case "${_HOST}" in
        mac)
          mingwver="$(HOMEBREW_NO_AUTO_UPDATE=1 brew info --json=v2 --formula mingw-w64 | jq --raw-output '.formulae[] | select(.name == "mingw-w64") | .versions.stable')";;
        linux)
          [ -n "${mingwver}" ] || mingwver="$(dpkg-query --showformat='${Version}' --show mingw-w64-common || true)"
          [ -n "${mingwver}" ] || mingwver="$(rpm --query --queryformat '.%{VERSION}' mingw64-crt || true)"
          if [ -z "${mingwver}" ]; then
            [ -n "${mingwver}" ] || mingwver="$(pacman --query --info mingw-w64-crt || true)"
            [ -n "${mingwver}" ] || mingwver="$(apk    info --webpage mingw-w64-crt || true)"
            [ -n "${mingwver}" ] && mingwver="$(printf '%s' "${mingwver}" | grep -a -E '(^Version|webpage:)' | grep -a -o -E '[0-9][0-9.]*' | head -n 1 || true)"
          fi
          ;;
      esac
      [ -n "${mingwver}" ] && mingwver="mingw-w64 ${mingwver}"
      versuffix="${versuffix_non_llvm_mingw}"
    fi
  elif [ "${_OS}" = 'linux' ]; then
    if [ "${_CC}" = 'llvm' ] && [ "${_CCRT}" = 'libgcc' ]; then
      if [ "${unamem}" = "${_machine}" ]; then
        [ -n "${libgccver}" ] || libgccver="$(dpkg-query --showformat='${Version}' --show 'libgcc-*-dev' || true)"
        [ -n "${libgccver}" ] || libgccver="$(rpm --query --queryformat '.%{VERSION}' libgcc || true)"
        if [ -z "${libgccver}" ]; then
          [ -n "${libgccver}" ] || libgccver="$(pacman --query --info gcc-libs || true)"
          [ -n "${libgccver}" ] || libgccver="$(apk    info --webpage libgcc || true)"
          [ -n "${libgccver}" ] && libgccver="$(printf '%s' "${libgccver}" | grep -a -E '(^Version|webpage:)' | grep -a -o -E '[0-9][0-9.]*' | head -n 1 || true)"
        fi
      else
        [ -n "${libgccver}" ] || libgccver="$(dpkg-query --showformat='${Version}' --show 'libgcc-*-dev-*-cross' || true)"
      fi
      [ -n "${libgccver}" ] && libgccver="libgcc ${libgccver}"
    fi

    if [ "${_CRT}" = 'musl' ]; then
      if [ "${_HOST}" = 'mac' ]; then
        # Terrible hack to retrieve musl version
        libcver="$(grep -a -o -E '\x00[0-9]+\.[0-9]+\.[0-9]+\x00' "${brew_root}/opt/musl-cross/libexec/${_machine}-linux-musl/lib/libc.so" | head -n 1 || true)"
      fi
      [ -n "${libcver}" ] || libcver="$(dpkg-query --showformat='${Version}\n' --show musl | head -n 1 || true)"
      [ -n "${libcver}" ] || libcver="$(rpm --query --queryformat '.%{VERSION}' musl-devel || true)"
      if [ -z "${libcver}" ]; then
        [ -n "${libcver}" ] || libcver="$(pacman --query --info musl || true)"
        [ -n "${libcver}" ] || libcver="$(apk    info --webpage musl || true)"
        [ -n "${libcver}" ] && libcver="$(printf '%s' "${libcver}" | grep -a -E '(^Version|webpage:)' | grep -a -o -E '[0-9][0-9.]*' | head -n 1 || true)"
      fi
      [ -n "${libcver}" ] && libcver="musl ${libcver}"
    else
      # FIXME: Debian-specific
      # There is no installed glibc package. Check for the non-installed source package instead.
      libcver="$(apt-cache show --no-all-versions 'glibc-source' | grep -a -o -E 'Version: [0-9]+\.[0-9]+' | cut -c 10- || true)"
      [ -n "${libcver}" ] && libcver="glibc ${libcver}"
    fi
  fi

  binver=''
  if [ "${_CC}" = 'gcc' ]; then
    # '|| true' added to workaround 141 pipe failures on Alpine
    # after grep successfully parsing the version number.
    # https://stackoverflow.com/questions/19120263/why-exit-code-141-with-grep-q
    binver="binutils $("${_STRIP_BIN}" --version | grep -o -a -E '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
  elif [ "${_TOOLCHAIN}" != 'llvm-apple' ] && \
       [ -n "${_STRIP_BINUTILS}" ] && \
       [ "${boringssl}" = '1' ]; then
    binver="binutils $("${_STRIP_BINUTILS}" --version | grep -o -a -E '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
  elif [ "${_TOOLCHAIN}" = 'llvm-apple' ] && \
       [ "${_STRIP_LIB}" != "${_STRIP_BIN}" ] && \
       [ "${_STRIP_LIB}" != 'echo' ]; then
    # `llvm-strip` used on static libs as a replacement for Xcode strip
    binver="llvm-strip $("${_STRIP_LIB}" --version | grep -o -a -E '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true)"
  fi

  nasmver=''
  if [ "${boringssl}" = '1' ] && [ "${_OS}" = 'win' ]; then
    nasmver="nasm $(nasm --version | grep -o -a -E '[0-9]+\.[0-9]+(\.[0-9]+)?')"
  fi

  gccver=''
  [ "${_CC}" = 'llvm' ] || gccver="gcc ${ccver}"

  {
    [ -n "${_COMMIT}" ]   && echo ".${_SELF} ${_COMMIT_SHORT}"
    [ -n "${clangver}" ]  && echo ".${clangver}${versuffix}"
    [ -n "${gccver}" ]    && echo ".${gccver}${versuffix}"
    [ -n "${libgccver}" ] && echo ".${libgccver}"
    [ -n "${libcver}" ]   && echo ".${libcver}"
    [ -n "${mingwver}" ]  && echo ".${mingwver}"
    [ -n "${toolchver}" ] && echo ".${toolchver}${toolchurl}${versuffix}"
    [ -n "${binver}" ]    && echo ".${binver}"
    [ -n "${nasmver}" ]   && echo ".${nasmver}"
  } >> "${_BLD}"

  {
    [ -n "${_COMMIT}" ]   && echo ".${_SELF} ${_COMMIT_SHORT} ${_TAR}"
    [ -n "${clangver}" ]  && echo ".${clangver}${versuffix}"
    [ -n "${gccver}" ]    && echo ".${gccver}${versuffix}"
    [ -n "${libgccver}" ] && echo ".${libgccver}"
    [ -n "${libcver}" ]   && echo ".${libcver}"
    [ -n "${mingwver}" ]  && echo ".${mingwver}"
    [ -n "${toolchver}" ] && echo ".${toolchver}${toolchurl}${versuffix}"
    [ -n "${binver}" ]    && echo ".${binver}"
    [ -n "${nasmver}" ]   && echo ".${nasmver}"
  } >> "${_URLS}"

  {
    [ -n "${clangver}" ]  && echo ".${clangver}"
    [ -n "${gccver}" ]    && echo ".${gccver}"
    [ -n "${libgccver}" ] && echo ".${libgccver}"
    [ -n "${libcver}" ]   && echo ".${libcver}"
    [ -n "${mingwver}" ]  && echo ".${mingwver}"
    [ -n "${toolchver}" ] && echo ".${toolchver}${toolchurl}${versuffix}"
  } >> "${_UNIMFT}"

  bld zlib                 "${ZLIB_VER_}"
  bld zlibng             "${ZLIBNG_VER_}" zlib
  bld zstd                 "${ZSTD_VER_}"
  bld brotli             "${BROTLI_VER_}"
  bld cares               "${CARES_VER_}"
  bld psl                   "${PSL_VER_}"
  bld libpsl             "${LIBPSL_VER_}"
  bld nghttp3           "${NGHTTP3_VER_}"
  bld awslc               "${AWSLC_VER_}" boringssl
  bld boringssl       "${BORINGSSL_VER_}"
  bld libressl         "${LIBRESSL_VER_}"
  bld openssl           "${OPENSSL_VER_}"
  bld ngtcp2             "${NGTCP2_VER_}"
  bld nghttp2           "${NGHTTP2_VER_}"
  bld libssh             "${LIBSSH_VER_}"
  bld libssh2           "${LIBSSH2_VER_}"
  bld certdata         "${CERTDATA_VER_}"
  bld curl                 "${CURL_VER_}"

  # Special build path for trurl. We first build another libcurl tailored
  # for trurl. This means using no dependencies and just the options necessary
  # for trurl, to keep binary size low, with static linking.
  if [[ "${_DEPS}" = *'trurl'* ]]; then
    save_CONFIG="${_CONFIG}"
    save_PKGDIR="${_PKGDIR}"
    save_PKGDIRS="${_PKGDIRS}"
    save_ZLIB="${_ZLIB}"
    save_OPENSSL="${_OPENSSL}"
    save_PP="${_PP}"
    save_PPS="${_PPS}"

    # Always apply this for libcurl for trurl and trurl itself
    _CFLAGS_GLOBAL_RAW+=' -Os'
    _CMAKE_GLOBAL+=' -DCMAKE_BUILD_TYPE=MinSizeRel'

    # Minimal curl configuration optimized for trurl (if differs from the main config)
    if [[ "${_CONFIG}" != *'zero'* || \
          "${_CONFIG}" != *'osnotls'* || \
          "${_CONFIG}" != *'osnoidn'* || \
          "${_CONFIG}" != *'nohttp'* || \
          "${_CONFIG}" != *'noverbose'* ]]; then

      # CURL_FOR_TRURL disables: shared libcurl, tests (if enabled), packaging
      _CONFIG+='-zero-osnotls-osnoidn-nohttp-noverbose-nocurltool-CURL_FOR_TRURL'

      _PKGDIR="_${_CPU}-${_OS}-${_CRT}-for-trurl"
      _PKGDIRS="${_PKGDIR}"
      _ZLIB=
      _OPENSSL=
      _PP="${_PKGDIR}${_PREFIX}"
      _PPS="${_PKGDIRS}${_PREFIX}"

      save_CW_BLD="${CW_BLD:-}"
      [ -n "${CW_BLD:-}" ] && CW_BLD="${CW_BLD} curl"  # to allow disabling the main curl build, and still be able to build trurl

      bld curl                 "${CURL_VER_}"

      CW_BLD="${save_CW_BLD}"
    fi

    bld trurl               "${TRURL_VER_}"

    _CONFIG="${save_CONFIG}"
    _PKGDIR="${save_PKGDIR}"
    _PKGDIRS="${save_PKGDIRS}"
    _ZLIB="${save_ZLIB}"
    _OPENSSL="${save_OPENSSL}"
    _PP="${save_PP}"
    _PPS="${save_PPS}"
  fi

  # Unified, per-target package: Build
  export _NAM="${_UNIPKG}"
  export _VER="${CURL_VER_}"
  export _OUT="${_UNIPKG}"
  export _BAS="${_UNIPKG}"
  export _DST="${_UNIPKG}"

  _ref='curl/RELEASE-NOTES'

  if [ ! -f "${_ref}" ]; then
    # This can happen with CW_BLD partial builds.
    echo '! WARNING: curl build missing. Skip packaging.'
  else
    touch -c -r "${_ref}" "${_UNIMFT}"

    (
      cd "${_DST}"
      set +x
      _fn='BUILD-HASHES.txt'
      find . -type f | grep -a -E '/(bin|include|lib)/' | sort | xargs -r sha256sum --tag -- > "${_fn}"
      touch -c -r "../${_ref}" "${_fn}"
    )

    ./_mk-url-file.sh "${_ref}" 'BUILD-README' "${_URL_BASE}"

    ./_pkg.sh "${_ref}" 'unified'
  fi
}

# Build binaries
if [ "${_OS}" = 'win' ]; then
  if [[ "${_CONFIG}" = *'x64'* || ! "${_CONFIG}" =~ (a64|x86) ]]; then
    build_single_target x64
  fi
  if [[ "${_CONFIG}" = *'a64'* || ! "${_CONFIG}" =~ (x64|x86) ]]; then
    build_single_target a64
  fi
  if [[ "${_CONFIG}" = *'x86'* ]]; then
    build_single_target x86
  fi
elif [ "${_OS}" = 'mac' ]; then
  # TODO: This method is suboptimal. We might want to build pure C
  #       projects in dual mode and only manual-merge libs that have
  #       ASM components.
  platcount=0
  if [[ "${_CONFIG}" = *'a64'* || "${_CONFIG}" != *'x64'* ]]; then
    build_single_target a64; ((platcount++))
  fi
  if [[ "${_CONFIG}" = *'x64'* || "${_CONFIG}" != *'a64'* ]]; then
    build_single_target x64; ((platcount++))
  fi
  if [[ "${platcount}" -gt 1 ]] && \
     [[ "${_CONFIG}" = *'macuni'* ]]; then
    ./_macuni.sh
  fi
elif [ "${_OS}" = 'linux' ]; then
  if [ "${_HOST}" = 'mac' ]; then
    # Custom installs of musl-cross may support various CPU targets
    if [[ "${_CONFIG}" = *'x64'* || "${_CONFIG}" != *'a64'* ]] && \
       command -v x86_64-linux-musl-gcc >/dev/null 2>&1; then
      build_single_target x64
    fi
    if [[ "${_CONFIG}" = *'a64'* || "${_CONFIG}" != *'x64'* ]] && \
       command -v aarch64-linux-musl-gcc >/dev/null 2>&1; then
      build_single_target a64
    fi
  elif [ "${_DISTRO}" = 'alpine' ]; then
    # No trivial cross-builds with alpine-musl
    if [ "${unamem}" = 'aarch64' ]; then
      build_single_target a64
    elif [ "${unamem}" = 'x86_64' ]; then
      build_single_target x64
    fi
  else
    [[ "${_CONFIG}" = *'r64'* || ! "${_CONFIG}" =~ (a64|x64) ]] && build_single_target r64
    [[ "${_CONFIG}" = *'a64'* || ! "${_CONFIG}" =~ (x64|r64) ]] && build_single_target a64
    [[ "${_CONFIG}" = *'x64'* || ! "${_CONFIG}" =~ (a64|r64) ]] && build_single_target x64
  fi
fi

case "${_HOST}" in
  mac)   rm -f -P -- "${SIGN_CODE_KEY}";;
  linux) [ -w "${SIGN_CODE_KEY}" ] && command -v srm >/dev/null 2>&1 && srm -- "${SIGN_CODE_KEY}";;
esac
rm -f -- "${SIGN_CODE_KEY}"

# Upload/deploy binaries
. ./_ul.sh

if [ -n "${COSIGN_KEY:-}" ]; then
  case "${_HOST}" in
    mac)   rm -f -P -- "${COSIGN_KEY}";;
    linux) [ -w "${COSIGN_KEY}" ] && command -v srm >/dev/null 2>&1 && srm -- "${COSIGN_KEY}";;
  esac
  rm -f -- "${COSIGN_KEY}"
fi

if [ -n "${MINISIGN_KEY:-}" ]; then
  case "${_HOST}" in
    mac)   rm -f -P -- "${MINISIGN_KEY}";;
    linux) [ -w "${MINISIGN_KEY}" ] && command -v srm >/dev/null 2>&1 && srm -- "${MINISIGN_KEY}";;
  esac
  rm -f -- "${MINISIGN_KEY}"
fi

if [ -n "${SIGN_SSH_KEY:-}" ]; then
  case "${_HOST}" in
    mac)   rm -f -P -- "${SIGN_SSH_KEY}";;
    linux) [ -w "${SIGN_SSH_KEY}" ] && command -v srm >/dev/null 2>&1 && srm -- "${SIGN_SSH_KEY}";;
  esac
  rm -f -- "${SIGN_SSH_KEY}"
fi

# Leave "flat" layout for curl tool if requested
if [ "${CW_PKG_FLATTEN:-}" = '1' ]; then
  # TODO: omit the external CA bundle?: -a -not -name 'curl-ca-bundle.crt' \
  find \
    curl-*-*-*/bin \
    curl-*-*-*/lib -type f \( \
    -name 'curl*'          -o \
    -name 'trurl*'         -o \
    -name 'libcurl*.dll'   -o \
    -name 'libcurl*.dylib' -o \
    -name 'libcurl.so*'    \) \
    | sort | while read -r f; do
    mv -- "${f}" "$(dirname "${f}")/.."
  done
fi
