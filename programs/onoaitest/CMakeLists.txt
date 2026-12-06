# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# onoaitst.exe: the local-AI readiness test. The kernel runs it at boot in a
# Performance sandbox (docs/LOCAL-AI.md); it checks vector state, compute
# kernels and large pages, and must exit with STATUS_SUCCESS.
add_executable(onoaitest onoaitest.c)
set_target_properties(onoaitest PROPERTIES OUTPUT_NAME "ONOAITST" SUFFIX ".EXE")
target_compile_options(onoaitest PRIVATE ${ONOOS_USER_FLAGS})
target_link_options(onoaitest PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:native
    -Wl,/entry:NtProcessStartup
    -Wl,/dynamicbase
    ${ONOOS_NTDLL_IMPLIB}
)
add_dependencies(onoaitest ntdll)
set_property(TARGET onoaitest APPEND PROPERTY LINK_DEPENDS $<TARGET_FILE:ntdll>)

# Stack protector support (__security_cookie, its check, the load configuration).
target_link_libraries(onoaitest PRIVATE onoos_gs)
