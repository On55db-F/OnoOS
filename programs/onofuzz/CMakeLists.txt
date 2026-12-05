# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# onofuzz.exe: system call fuzzer, shipped only on the fuzzing test ISO
# (target fuzz-iso, tools/syscall-fuzz.sh). The kernel runs it after onoinit
# when it is present.
add_executable(onofuzz onofuzz.c syscall.S)
set_target_properties(onofuzz PROPERTIES OUTPUT_NAME "ONOFUZZ" SUFFIX ".EXE")
target_compile_options(onofuzz PRIVATE $<$<COMPILE_LANGUAGE:C>:${ONOOS_USER_FLAGS}>)
target_link_options(onofuzz PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:native
    -Wl,/entry:NtProcessStartup
    -Wl,/dynamicbase
    ${ONOOS_NTDLL_IMPLIB}
)
add_dependencies(onofuzz ntdll)
set_property(TARGET onofuzz APPEND PROPERTY LINK_DEPENDS $<TARGET_FILE:ntdll>)

# Stack protector support (__security_cookie, its check, the load configuration).
target_link_libraries(onofuzz PRIVATE onoos_gs)
