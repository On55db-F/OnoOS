# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The OnoOS crypto provider (lib/crypto, LGPL-2.1-or-later, docs/CRYPTOGRAPHY.md) and the
# vendored libraries it uses (third_party/, docs/LICENSING.md section 6).
# The same sources are built into the boot shim, the loader, the kernel and
# the host tools; each adds its own environment file (CrAllocate, ...).

set(ONOOS_CRYPTO_SOURCES
    ${CMAKE_SOURCE_DIR}/lib/crypto/crcore.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crpk.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/craes.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crhbs.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crmeasure.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crhash.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/craead.c
    ${CMAKE_SOURCE_DIR}/kernel/crypto/crvol.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crtest.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/mldsa.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/mlkem.c
    ${CMAKE_SOURCE_DIR}/third_party/monocypher/src/monocypher.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/sha2.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/ed25519.c
)
set(ONOOS_CRYPTO_INCLUDE_DIRS
    ${CMAKE_SOURCE_DIR}/lib/crypto
    ${CMAKE_SOURCE_DIR}/third_party/mldsa-native/mldsa
    ${CMAKE_SOURCE_DIR}/third_party/mlkem-native/mlkem
    ${CMAKE_SOURCE_DIR}/third_party/monocypher/src
)
set(ONOOS_CRYPTO_DEFINITIONS
    MLD_CONFIG_FILE="onoos_mldsa_config.h"
    MLK_CONFIG_FILE="onoos_mlkem_config.h"
)
# Every header the provider's objects depend on (for host-tool rules).
file(GLOB_RECURSE ONOOS_CRYPTO_HEADERS CONFIGURE_DEPENDS
    ${CMAKE_SOURCE_DIR}/lib/crypto/*.h
    ${CMAKE_SOURCE_DIR}/third_party/mldsa-native/mldsa/*.[ch]
    ${CMAKE_SOURCE_DIR}/third_party/mlkem-native/mlkem/*.[ch]
    ${CMAKE_SOURCE_DIR}/third_party/monocypher/src/*.h
)
list(APPEND ONOOS_CRYPTO_HEADERS
    ${CMAKE_SOURCE_DIR}/include/onoos/cr.h
    ${CMAKE_SOURCE_DIR}/include/onoos/crypto.h
    ${CMAKE_SOURCE_DIR}/include/onoos/cryptalg.h)

# Command-line flags for host tools built with ONOOS_HOST_CC.
set(ONOOS_CRYPTO_HOST_FLAGS
    -DMLD_CONFIG_FILE="onoos_mldsa_config.h" -DMLK_CONFIG_FILE="onoos_mlkem_config.h")
foreach(_dir ${ONOOS_CRYPTO_INCLUDE_DIRS})
    list(APPEND ONOOS_CRYPTO_HOST_FLAGS -I${_dir})
endforeach()

# Adds the provider to a freestanding target (kernel, loader, shim).
function(onoos_add_crypto target)
    target_sources(${target} PRIVATE ${ONOOS_CRYPTO_SOURCES})
    target_include_directories(${target} PRIVATE ${ONOOS_CRYPTO_INCLUDE_DIRS})
    target_compile_definitions(${target} PRIVATE ${ONOOS_CRYPTO_DEFINITIONS})
endfunction()
