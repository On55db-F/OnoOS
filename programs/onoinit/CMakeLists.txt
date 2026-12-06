# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# onoinit.exe: the first user-mode process (native subsystem), started by the
# kernel at the end of its initialisation.
add_executable(onoinit onoinit.c lsaclient.c sectests.c nt10tests.c)
target_include_directories(onoinit PRIVATE ${CMAKE_SOURCE_DIR}/programs/onolsa)
set_target_properties(onoinit PROPERTIES OUTPUT_NAME "ONOINIT" SUFFIX ".EXE")
target_compile_options(onoinit PRIVATE ${ONOOS_USER_FLAGS})
target_link_options(onoinit PRIVATE
    ${ONOOS_LINK_FLAGS}
    # NT 10.0 native image (PEB ImageSubsystemMajorVersion is checked at boot).
    "SHELL:-Xlinker /subsystem:native,10.0"
    -Wl,/entry:NtProcessStartup
    -Wl,/dynamicbase
    # Runs with a CET shadow stack where the processor has one (ke/amd64/cet.c).
    -Wl,/cetcompat
    ${ONOOS_NTDLL_IMPLIB}
)
add_dependencies(onoinit ntdll)
# Relink when ntdll (and so its import library) changes.
set_property(TARGET onoinit APPEND PROPERTY LINK_DEPENDS $<TARGET_FILE:ntdll>)

# Stack protector support (__security_cookie, its check, the load configuration).
target_link_libraries(onoinit PRIVATE onoos_gs)
