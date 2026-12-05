# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Host tool onovol (docs/DISK-ENCRYPTION.md): creates and manages encrypted
# volumes with the same code the loader and kernel use. Needs ONOOS_HOST_CC
# (cmake/signing.cmake).

set(ONOVOL ${CMAKE_BINARY_DIR}/host/onovol)
set(_onovol_sources
    ${CMAKE_SOURCE_DIR}/tools/onovol/onovol.c
    ${CMAKE_SOURCE_DIR}/tools/common/crenv_host.c
    ${ONOOS_CRYPTO_SOURCES})
add_custom_command(
    OUTPUT ${ONOVOL}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/host
    COMMAND ${ONOOS_HOST_CC} -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter
            -I${CMAKE_SOURCE_DIR}/include -I${CMAKE_SOURCE_DIR}/kernel/include ${ONOOS_CRYPTO_HOST_FLAGS}
            -o ${ONOVOL} ${_onovol_sources}
    DEPENDS ${_onovol_sources} ${ONOOS_CRYPTO_HEADERS}
            ${CMAKE_SOURCE_DIR}/include/onoos/volcrypt.h
            ${CMAKE_SOURCE_DIR}/kernel/include/onoos/crvol.h
    COMMENT "Building host tool onovol"
    VERBATIM)
add_custom_target(onovol ALL DEPENDS ${ONOVOL})
