# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# UEFI loader: PE32+ EFI application, installed as \EFI\BOOT\BOOTX64.EFI.
add_executable(osloader
    uefi/osloader.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/string.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/sha2.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/ed25519.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/imgverify.c
    ${ONOOS_TRUST_HEADER}
)
add_dependencies(osloader onoos_signing)
set_target_properties(osloader PROPERTIES OUTPUT_NAME "BOOTX64" SUFFIX ".EFI")
target_include_directories(osloader PRIVATE ${CMAKE_SOURCE_DIR}/kernel/include)
target_compile_options(osloader PRIVATE ${ONOOS_FREESTANDING_FLAGS} -fshort-wchar)
target_link_options(osloader PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:efi_application
    -Wl,/entry:OnoLoaderMain
)

# 32-bit UEFI notice (\EFI\BOOT\BOOTIA32.EFI). Not an IA32 port of OnoOS:
# it only tells users of a 32-bit VM to switch to a 64-bit one.
add_executable(ia32notice uefi/ia32stub.c)
set_target_properties(ia32notice PROPERTIES OUTPUT_NAME "BOOTIA32" SUFFIX ".EFI")
target_compile_options(ia32notice PRIVATE ${ONOOS_FREESTANDING_FLAGS} -fshort-wchar --target=i686-unknown-windows)
target_link_options(ia32notice PRIVATE
    ${ONOOS_LINK_FLAGS}
    --target=i686-unknown-windows
    -Wl,/subsystem:efi_application
    -Wl,/entry:OnoIa32Notice
)
