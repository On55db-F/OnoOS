# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# onosbtst.exe: the App Sandbox test app. The kernel runs it at boot in a
# strict sandbox (docs/APP-SANDBOX.md); it checks its own confinement from
# user mode and must exit with STATUS_SUCCESS.
add_executable(onosbtest onosbtest.c)
set_target_properties(onosbtest PROPERTIES OUTPUT_NAME "ONOSBTST" SUFFIX ".EXE")
target_compile_options(onosbtest PRIVATE ${ONOOS_USER_FLAGS})
target_link_options(onosbtest PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:native
    -Wl,/entry:NtProcessStartup
    -Wl,/dynamicbase
    ${ONOOS_NTDLL_IMPLIB}
)
add_dependencies(onosbtest ntdll)
set_property(TARGET onosbtest APPEND PROPERTY LINK_DEPENDS $<TARGET_FILE:ntdll>)

# Stack protector support (__security_cookie, its check, the load configuration).
target_link_libraries(onosbtest PRIVATE onoos_gs)
