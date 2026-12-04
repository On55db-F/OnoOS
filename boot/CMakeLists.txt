# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# UEFI loader: PE32+ EFI application, installed as \EFI\BOOT\BOOTX64.EFI.
add_executable(osloader
    uefi/osloader.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/string.c
)
set_target_properties(osloader PROPERTIES OUTPUT_NAME "BOOTX64" SUFFIX ".EFI")
target_include_directories(osloader PRIVATE ${CMAKE_SOURCE_DIR}/kernel/include)
target_compile_options(osloader PRIVATE ${ONOOS_FREESTANDING_FLAGS} -fshort-wchar)
target_link_options(osloader PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:efi_application
    -Wl,/entry:OnoLoaderMain
)
