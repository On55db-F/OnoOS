# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Containerised OnoOS build environment (same packages as CI).
#
#   docker build -t onoos-build tools/docker
#   docker run --rm -v "$PWD":/src -w /src onoos-build \
#       sh -c 'cmake -S . -B build -G Ninja -DONOOS_LLVM_SUFFIX=-18 && cmake --build build --target iso'
#   docker run --rm -v "$PWD":/src -w /src onoos-build tools/smoke-test.sh build/onoos-0.1.0-x86_64-vm-test-only.iso

FROM ubuntu:24.04

RUN apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      clang-18 lld-18 cmake ninja-build mtools dosfstools xorriso \
      qemu-system-x86 ovmf python3 git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN git config --system --add safe.directory /src
