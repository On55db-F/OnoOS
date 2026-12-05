# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

add_executable(onotest onotest.c)
set_target_properties(onotest PROPERTIES OUTPUT_NAME "ONOTEST" SUFFIX ".SYS")
target_include_directories(onotest PRIVATE ${CMAKE_SOURCE_DIR}/kernel/include)
# Built with control-flow guard, like the kernel: its indirect calls are
# checked by the kernel's routines once the loader has patched it in.
target_compile_options(onotest PRIVATE $<$<COMPILE_LANGUAGE:C>:${ONOOS_FREESTANDING_FLAGS} "SHELL:-Xclang -cfguard" ${ONOOS_IBT_FLAGS}>)
target_link_libraries(onotest PRIVATE onoos_drvguard)
target_link_options(onotest PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/driver
    -Wl,/subsystem:native
    -Wl,/entry:DriverEntry
    -Wl,/dynamicbase
    -Wl,/nxcompat
    -Wl,/guard:cf
    -Wl,/base:0x140000000
    ${ONOOS_KERNEL_IMPLIB}
)
add_dependencies(onotest onokrnl)

# Unsigned copy for the code integrity self-test, made before signing.
set(ONOTEST_UNSIGNED ${CMAKE_CURRENT_BINARY_DIR}/ONOTESTU.SYS CACHE INTERNAL "")
add_custom_command(TARGET onotest POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:onotest> ${ONOTEST_UNSIGNED}
    VERBATIM)
onoos_sign_image(onotest driver)
