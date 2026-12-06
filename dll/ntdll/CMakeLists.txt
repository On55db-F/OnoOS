# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: LGPL-2.1-or-later

# ntdll.dll: system-call stubs, process start-up loader, run-time library.
# Built as a PE32+ DLL with lld-link; the import library NTDLL.lib is used by
# native programs and, later, by the other system DLLs.
add_executable(ntdll
    syscalls.S
    apc.S
    ldr.c
    rtl.c
    rtlsec.c
    rtlpriv.c
    rtlappc.c
    rtlver.c
    ${CMAKE_SOURCE_DIR}/lib/crypto/sha2.c
    print.c
)
set_target_properties(ntdll PROPERTIES OUTPUT_NAME "NTDLL" SUFFIX ".DLL")
target_compile_options(ntdll PRIVATE $<$<COMPILE_LANGUAGE:C>:${ONOOS_USER_FLAGS}>)
set(ONOOS_NTDLL_IMPLIB ${CMAKE_CURRENT_BINARY_DIR}/NTDLL.lib CACHE INTERNAL "ntdll import library")
target_link_options(ntdll PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/dll
    -Wl,/noentry
    -Wl,/subsystem:native
    -Wl,/def:${CMAKE_CURRENT_SOURCE_DIR}/ntdll.def
    -Wl,/implib:${ONOOS_NTDLL_IMPLIB}
    -Wl,/base:${ONOOS_NTDLL_BASE}
)
set_property(TARGET ntdll APPEND PROPERTY LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ntdll.def)
set_property(TARGET ntdll APPEND PROPERTY ADDITIONAL_CLEAN_FILES ${ONOOS_NTDLL_IMPLIB})

# Stack protector support (__security_cookie, its check, the load configuration).
target_link_libraries(ntdll PRIVATE onoos_gs)
