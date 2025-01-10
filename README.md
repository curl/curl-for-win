<!--
Copyright (C) Viktor Szakats
SPDX-License-Identifier: CC-BY-SA-4.0
-->
[![Build status](https://github.com/curl/curl-for-win/actions/workflows/release.yml/badge.svg)](https://github.com/curl/curl-for-win/actions/workflows/release.yml)
[![Daily status](https://github.com/curl/curl-for-win/actions/workflows/daily.yml/badge.svg)](https://github.com/curl/curl-for-win/actions/workflows/daily.yml)

> [!tip]
> Sponsor these binary builds to support maintenance, fixes and further
> improvements: <https://github.com/sponsors/vszakats>

# Reproducible, static, curl binaries for Linux, macOS and Windows

- [Download](https://curl.se/windows/) our
  `.zip` or `.tar.xz` packages.<br>
  Verify using [sigstore](https://sigstore.dev/), with
  [public key](https://raw.githubusercontent.com/curl/curl-for-win/main/cosign.pub.asc):
  ```
  -----BEGIN PUBLIC KEY-----
  MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOhipUjZMIlG0slqjGgJugAyA3E0v
  6zvAK0vpHlwFsNRjOWnx/a2SSTN05EXwcKG86R6bCnQMglqmzYo3Jfe3VQ==
  -----END PUBLIC KEY-----
  ```
  ```sh
  cosign verify-blob --key cosign.pub.asc --bundle curl-8.17.0-win64-mingw.zip.sigstore curl-8.17.0-win64-mingw.zip
  ```
  or [minisign 2.0.0+](https://jedisct1.github.io/minisign/), with
  [public key](https://raw.githubusercontent.com/curl/curl-for-win/main/minisign2.pub):
  ```sh
  minisign -VP U0w3vo1g7QVRvV08HoI9VE1G2EN6mmw1PkWqzanw5QRjM1zYJMFNWoi4 -m curl-8.24.0_1-win64-mingw.zip
  ```
  or OpenSSH 10.4+, with
  [id](https://raw.githubusercontent.com/curl/curl-for-win/main/id-curl-for-win-sign.id):
  ```sh
  ssh-keygen -Y verify -n file -f id-curl-for-win-sign.id -I id-curl-for-win-sign -s curl-8.23.0_11-win64-mingw.zip.sig < curl-8.23.0_11-win64-mingw.zip
  ```
  or PGP6 (limited to macOS daily builds for now), with:<br>
  [`FBEC B0E5 7B38 A6B6 F336 ADCA 8E32 DCCD  8DC4 7DFA F80D 56BE 9C54 0E20 F540 B315`](https://raw.githubusercontent.com/curl/curl-for-win/main/sign-pkg-public.pgp6.asc)
  ```sh
  sq cert import sign-pkg-public.pgp6.asc
  sq verify --signer FBECB0E57B38A6B6F336ADCA8E32DCCD8DC47DFAF80D56BE9C540E20F540B315 --signature-file curl-8.24.0_2-win64-mingw.zip.pgp6.asc curl-8.24.0_2-win64-mingw.zip
  ```
  or PGP4, with:
  [`EBA0 7894 0BD5 0EFA 4E53 75F2 E4B1 04AE 5C1D C392`](https://raw.githubusercontent.com/curl/curl-for-win/main/sign-pkg-public.asc)
  ```sh
  gpg --import sign-pkg-public.asc
  gpg --verify curl-8.24.0_1-win64-mingw.zip.asc curl-8.24.0_1-win64-mingw.zip
  ```
- Standalone `curl`, `trurl` tools and `libcurl` DLL. Static libraries
  included.
- Required: Windows Vista with
  [Universal CRT](https://support.microsoft.com/topic/update-for-universal-c-runtime-in-windows-322bf30f-4735-bb94-3949-49f5c49f4732)
  (ARM64 or x64), macOS 11.00 Big Sur (arm64 or x86_64),
  Linux [kernel](https://wiki.musl-libc.org/supported-platforms) 2.6.39+
  (amd64, arm64, riscv64) with [MUSL](https://en.wikipedia.org/wiki/Musl)
  builds.
- [HTTP/3](https://en.wikipedia.org/wiki/HTTP/3),
  [HTTP/2](https://en.wikipedia.org/wiki/HTTP/2) support,
  and [more](#features).
- Windows 64-bit builds are
  [Control Flow Guard](https://learn.microsoft.com/windows/win32/secbp/control-flow-guard)
  enabled. Intel builds have
  [CET](https://www.intel.com/content/www/us/en/developer/articles/technical/technical-look-control-flow-enforcement-technology.html)
  enabled. All builds have frame pointers enabled.
- Transparent builds, using open source code, run in
  [public](https://github.com/curl/curl-for-win/actions/workflows/release.yml),
  with auditable [logs](#build-logs).
- [LLVM/Clang](https://clang.llvm.org/) build environment with
  [`mingw-w64`](https://sourceforge.net/p/mingw-w64/) via
  [Debian](https://packages.debian.org/testing/mingw-w64),
  [Homebrew](https://formulae.brew.sh/formula/mingw-w64),
  [MSYS2](https://www.msys2.org/).
  [`llvm-mingw`](https://github.com/mstorsjo/llvm-mingw) for ARM64.
- Cross-built and published via GitHub Actions.
  Using reproducible [container](https://docker.debian.net/) image
  [`debian:testing-slim`](https://github.com/debuerreotype/docker-debian-artifacts/tree/dist-amd64/testing/slim)
  via rootless [podman](https://podman.io/). macOS built via GHA.
- Linux and macOS builds are *not* official curl builds.
- We verify components using SHA-256, and via digital signatures if provided.
- We build [reproducible](https://reproducible-builds.org/) binaries,
  producing the same hash given the same input sources and C compiler.
- Patching policy: No local patches. We may apply patches if already merged
  upstream or &mdash; for showstoppers &mdash; had them submitted with fair
  confidence of getting merged.
- ARM64 host machines are supported and used when available, for efficiency.
- You can look up our package hashes in lines starting with `SHA` in the
  [build log](https://github.com/curl/curl-for-win/actions/workflows/release.yml).
- We code-sign with a self-signed certificate on Windows, and avoid trusted
  timestamps for reproducibility.

# Features

Uses [LibreSSL](https://www.libressl.org/) TLS backend.

feature       | Windows | Linux   | macOS   | nocares | mini    | micro   | nano    | pico    |
--------------|---------|---------|---------|---------|---------|---------|---------|---------|
alt-svc       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |         |
AppleSecTrust | -       | -       | ✓       | ✓¹      | ✓¹      | ✓¹      | ✓¹      | ✓¹      |
asyn-rr       | ✓       | ✓       | ✓       |         |         |         |         |         |
AsynchDNS     | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
brotli        | ✓       | ✓       | ✓       | ✓       |         |         |         |         |
CAcert        |         | ✓       |         | ✓¹      | ✓¹      | ✓¹      | ✓¹      | ✓¹      |
ECH           |         |         |         |         |         |         |         |         |
gsasl         |         |         |         |         |         |         |         |         |
GSS-API       |         |         | ✓       | ✓¹      |         |         |         |         |
HSTS          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
HTTP2         | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |         |
HTTP3         | ✓       | ✓       | ✓       | ✓       |         |         |         |         |
HTTPS-proxy   | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
HTTPSIG²      | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
HTTPSRR²      | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
IDN           | ✓       |         | ✓       | ✓¹      | ✓¹      | ✓¹      | ✓¹      |         |
IPv6          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
Kerberos      | ✓       |         |         | ✓¹      | ✓¹      | ✓¹      | ✓¹      |         |
Largefile     | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
libz          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
MultiSSL      |         |         |         |         |         |         |         |         |
NativeCA      | ✓       | -       | -       | ✓¹      | ✓¹      | ✓¹      | ✓¹      | ✓¹      |
proxy-HTTP3²  | ✓       | ✓       | ✓       |         |         |         |         |         |
PSL           | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
SPNEGO        | ✓       |         |         | ✓¹      | ✓¹      | ✓¹      | ✓¹      |         |
SSL           | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
SSLS-EXPORT²  |         |         |         |         |         |         |         |         |
SSPI          | ✓       | -       | -       | ✓¹      | ✓¹      | ✓¹      | ✓¹      |         |
threadsafe    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
Unicode       | ✓       | -       | -       | ✓¹      | ✓¹      | ✓¹      | ✓¹      | ✓¹      |
UnixSockets   | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
zstd          | ✓       | ✓       | ✓       | ✓       |         |         |         |         |

protocol      | Windows | Linux   | macOS   | nocares | mini    | micro   | nano    | pico    |
--------------|---------|---------|---------|---------|---------|---------|---------|---------|
dict          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
file          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
ftp/ftps      | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
gopher/gophers| ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
http/https    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |
imap/imaps    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
ipfs/ipns     | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
ldap/ldaps    | ✓       |         | ✓       | ✓       | ✓       | ✓       | ✓       |         |
mqtt/mqtts    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
pop3/pop3s    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
rtsp/rtsps³   | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
scp/sftp      | ✓       | ✓       | ✓       | ✓       | ✓       |         |         |         |
smtp/smtps    | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
telnet        | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
tftp          | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |
ws/wss        | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       | ✓       |         |

- ¹: platform-dependent
- ²: experimental
- ³: expected in upcoming release 8.25.0
- noh3: HTTP/2
- mini: without brotli and zstd, with OS TLS backend (Schannel) if available
- micro: without libssh2
- nano: HTTP/1.1
- pico: HTTP/1.1-only

# Downloads

* Latest version for Windows:
  <br><https://curl.se/windows/>
* Specific versions for Windows, back to 8.17.0:<br>
  `https://curl.se/windows/dl-<curl-version>_<build-1-to-N>/curl-<curl-version>_<build-1-to-N>-{win64,win64a}-mingw.zip`
  <br>Example:
  <br><https://curl.se/windows/dl-8.17.0_1/curl-8.17.0_1-win64-mingw.zip>

# Build logs

<https://github.com/curl/curl-for-win/actions/workflows/release.yml>

# Unstable/development daily builds

<https://github.com/curl/curl-for-win/actions/workflows/daily.yml>

# Guarantees and Liability

See [LICENSE](LICENSE.md).

Information in this document is subject to change without notice and does
not represent or imply any future commitment by the participants of the
project.

---
This document &copy; [Viktor Szakats](https://vsz.me/),
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)
