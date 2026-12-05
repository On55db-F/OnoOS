#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Builds Bochs from its release source with the CPU features the CET test
# needs (tools/cet-test.sh): x86-64, CET, AVX and EVEX (for the CET-capable
# CPU models), no GUI. Bochs is LGPL-2.1-or-later; it is a test tool only and
# never part of OnoOS. The tarball is checked against a pinned SHA-256.
#
#   tools/build-bochs.sh PREFIX    -> PREFIX/bin/bochs, PREFIX/share/bochs

set -euo pipefail
PREFIX="${1:?usage: $0 PREFIX}"
VERSION=3.1
SHA256=14aaf78dbe1337987923fffc4e7a962ae56abcf9a87474ace39e593f9f84ee84
URL="https://downloads.sourceforge.net/project/bochs/bochs/$VERSION/bochs-$VERSION.tar.gz"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 4 -o "$work/bochs.tar.gz" "$URL"
echo "$SHA256  $work/bochs.tar.gz" | sha256sum -c -
mkdir "$work/src"
tar -xzf "$work/bochs.tar.gz" -C "$work/src" --strip-components=1
cd "$work/src"
./configure --prefix="$PREFIX" \
    --enable-x86-64 --enable-cet --enable-avx --enable-evex \
    --enable-smp --enable-pci --enable-all-optimizations \
    --with-nogui --disable-docbook > configure.log 2>&1 || { tail -n 40 configure.log; exit 1; }
make -j"$(nproc)" > make.log 2>&1 || { tail -n 60 make.log; exit 1; }
make install > install.log 2>&1 || { tail -n 40 install.log; exit 1; }
"$PREFIX/bin/bochs" --help 2>&1 | head -1 || true
