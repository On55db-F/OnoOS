# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Code integrity at build time (docs/CODE-INTEGRITY.md):
#   - builds the host tool tools/onosign with the host C compiler;
#   - picks the signing key: ONOOS_SIGNING_KEY (a secret key kept OUTSIDE the
#     source tree, for official builds), or else a throw-away test-signing key
#     generated once in the build tree (CI and developer builds);
#   - generates the trust list compiled into the loader and the kernel;
#   - onoos_sign_image(<target> <usage>) signs an image after it is linked.
# No secret key is ever read from, or written to, the source tree.

find_program(ONOOS_HOST_CC NAMES cc clang gcc clang${ONOOS_LLVM_SUFFIX} REQUIRED
             DOC "Host C compiler for build tools (tools/onosign)")

set(ONOOS_SIGNING_KEY "" CACHE FILEPATH
    "onosign v2 signer secret key (Ed25519 + ML-DSA-65) for the boot loader, kernel and drivers. Empty: test-signing with a signer generated in the build tree.")
set(ONOOS_EXTRA_TRUSTED_KEYS "" CACHE STRING
    "Extra onosign public keys (.pub) the kernel and loader trust, ;-separated (e.g. a vendor driver key)")

set(ONOOS_SECURITY_VERSION 1 CACHE STRING
    "Security version number (SVN) written into every signature (anti-rollback, docs/MEASURED-BOOT.md). Raise it in a release that fixes a security bug: machines that booted it refuse older images.")
set(ONOSIGN ${CMAKE_BINARY_DIR}/host/onosign)
set(_onosign_sources
    ${CMAKE_SOURCE_DIR}/tools/onosign/onosign.c
    ${CMAKE_SOURCE_DIR}/tools/common/crenv_host.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/imgverify.c
    ${ONOOS_CRYPTO_SOURCES})
add_custom_command(
    OUTPUT ${ONOSIGN}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/host
    COMMAND ${ONOOS_HOST_CC} -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -DONOOS_CRYPTO_SIGNING
            -I${CMAKE_SOURCE_DIR}/include -I${CMAKE_SOURCE_DIR}/kernel/include ${ONOOS_CRYPTO_HOST_FLAGS}
            -o ${ONOSIGN} ${_onosign_sources}
    DEPENDS ${_onosign_sources} ${ONOOS_CRYPTO_HEADERS}
            ${CMAKE_SOURCE_DIR}/include/onoos/imagesig.h
            ${CMAKE_SOURCE_DIR}/kernel/include/onoos/imgverify.h
    COMMENT "Building host tool onosign"
    VERBATIM)
add_custom_target(onosign DEPENDS ${ONOSIGN})

set(_signing_dir ${CMAKE_BINARY_DIR}/signing)
if(ONOOS_SIGNING_KEY)
    set(ONOOS_TEST_SIGNING OFF)
    set(ONOOS_SIGNING_SECRET ${ONOOS_SIGNING_KEY})
    set(_signing_public ${_signing_dir}/signing.pub)
    add_custom_command(
        OUTPUT ${_signing_public}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_signing_dir}
        COMMAND ${ONOSIGN} pubkey ${ONOOS_SIGNING_KEY} ${_signing_public}
        DEPENDS onosign ${ONOOS_SIGNING_KEY}
        VERBATIM)
    set(_trust_args ${_signing_public} ${ONOOS_EXTRA_TRUSTED_KEYS})
    message(STATUS "OnoOS code integrity: signing with ${ONOOS_SIGNING_KEY}")
else()
    set(ONOOS_TEST_SIGNING ON)
    # Generated once per build tree. DEPENDS names the onosign TARGET (order
    # only), so rebuilding the tool does not replace the key.
    set(ONOOS_SIGNING_SECRET ${_signing_dir}/test-signing.key)
    set(_signing_public ${_signing_dir}/test-signing.pub)
    add_custom_command(
        OUTPUT ${ONOOS_SIGNING_SECRET} ${_signing_public}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_signing_dir}
        COMMAND ${ONOSIGN} keygen ${ONOOS_SIGNING_SECRET} ${_signing_public}
        DEPENDS onosign
        COMMENT "Generating a test-signing key in the build tree (never commit it)"
        VERBATIM)
    set(_trust_args ${ONOOS_EXTRA_TRUSTED_KEYS} --test ${_signing_public})
    message(STATUS "OnoOS code integrity: TEST-SIGNING build (key generated in ${_signing_dir})")
endif()

set(ONOOS_TRUST_HEADER ${CMAKE_BINARY_DIR}/include/onoos/citrust.h)
add_custom_command(
    OUTPUT ${ONOOS_TRUST_HEADER}
    COMMAND ${ONOSIGN} trust-header ${ONOOS_TRUST_HEADER} ${_trust_args}
    DEPENDS onosign ${_signing_public} ${ONOOS_EXTRA_TRUSTED_KEYS}
    COMMENT "Generating the code integrity trust list"
    VERBATIM)
add_custom_target(onoos_signing DEPENDS ${ONOOS_TRUST_HEADER} ${_signing_public})

# Signs <target>'s output in place right after it is linked.
# usage: kernel, driver (comma-separated for both).
function(onoos_sign_image target usage)
    add_dependencies(${target} onoos_signing)
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${ONOSIGN} sign --key ${ONOOS_SIGNING_SECRET} --usage ${usage} --svn ${ONOOS_SECURITY_VERSION}
                $<TARGET_FILE:${target}>
        COMMENT "Signing $<TARGET_FILE_NAME:${target}> (${usage})"
        VERBATIM)
endfunction()
