# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# onolsa.exe: the local security authority (docs/SECURITY.md). The kernel
# starts it as SYSTEM before onoinit; it serves \RPC Control\OnoLsa.
add_executable(onolsa
    lsasrv.c lsa.c credstore.c crenv.c
    # The parts of the crypto provider the credential store uses (LGPL).
    ${CMAKE_SOURCE_DIR}/lib/crypto/crcore.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/craes.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/craead.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/crhash.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/sha2.c
    ${CMAKE_SOURCE_DIR}/third_party/monocypher/src/monocypher.c
)
set_target_properties(onolsa PROPERTIES OUTPUT_NAME "ONOLSA" SUFFIX ".EXE")
target_compile_options(onolsa PRIVATE ${ONOOS_USER_FLAGS})
target_include_directories(onolsa PRIVATE ${ONOOS_CRYPTO_INCLUDE_DIRS})
target_compile_definitions(onolsa PRIVATE ${ONOOS_CRYPTO_DEFINITIONS})
target_link_options(onolsa PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:native
    -Wl,/entry:NtProcessStartup
    -Wl,/dynamicbase
    -Wl,/cetcompat
    ${ONOOS_NTDLL_IMPLIB}
)
add_dependencies(onolsa ntdll)
set_property(TARGET onolsa APPEND PROPERTY LINK_DEPENDS $<TARGET_FILE:ntdll>)
target_link_libraries(onolsa PRIVATE onoos_gs)
