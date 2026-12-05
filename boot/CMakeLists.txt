# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# Secure boot chain (docs/SECURE-BOOT.md):
#   \EFI\BOOT\BOOTX64.EFI  boot shim: Authenticode-signed for the firmware
#                          (optional, ONOOS_SECURE_BOOT_KEY/CERT), verifies
#                          the loader's OnoOS hybrid signature and starts it;
#   \EFI\ONOOS\ONOLDR.EFI  loader: OnoOS-signed (usage "bootloader"),
#                          verifies and starts the kernel.
set(ONOOS_SECURE_BOOT_KEY "" CACHE FILEPATH
    "PEM private key of a UEFI db certificate: the shim is Authenticode-signed with it (sbsign). Keep it outside the tree.")
set(ONOOS_SECURE_BOOT_CERT "" CACHE FILEPATH "PEM certificate matching ONOOS_SECURE_BOOT_KEY")
# A shim signed for the firmware is a release shim: by default it then
# refuses to run when Secure Boot is not enforced, so that a machine whose
# Secure Boot was switched off does not silently lose the firmware check.
if(ONOOS_SECURE_BOOT_KEY AND ONOOS_SECURE_BOOT_CERT)
    set(_require_sb_default ON)
else()
    set(_require_sb_default OFF)
endif()
option(ONOOS_REQUIRE_SECURE_BOOT
       "The shim refuses to start unless the firmware enforces UEFI Secure Boot (default: ON when the shim is signed)"
       ${_require_sb_default})

add_executable(onoshim
    uefi/shim.c
    uefi/bootpolicy.c
    uefi/crenv.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/string.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/imgverify.c
    ${ONOOS_TRUST_HEADER}
)
add_dependencies(onoshim onoos_signing)
onoos_add_crypto(onoshim)
set_target_properties(onoshim PROPERTIES OUTPUT_NAME "BOOTX64" SUFFIX ".EFI")
target_include_directories(onoshim PRIVATE ${CMAKE_SOURCE_DIR}/kernel/include)
target_compile_options(onoshim PRIVATE ${ONOOS_FREESTANDING_FLAGS} -fshort-wchar)
target_compile_definitions(onoshim PRIVATE ONOOS_REQUIRE_SECURE_BOOT=$<BOOL:${ONOOS_REQUIRE_SECURE_BOOT}>)
target_link_options(onoshim PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:efi_application
    -Wl,/entry:OnoShimMain
)
if(ONOOS_SECURE_BOOT_KEY AND ONOOS_SECURE_BOOT_CERT)
    find_program(ONOOS_SBSIGN sbsign REQUIRED DOC "sbsign (sbsigntools), for the Authenticode signature of the shim")
    add_custom_command(TARGET onoshim POST_BUILD
        COMMAND ${ONOOS_SBSIGN} --key ${ONOOS_SECURE_BOOT_KEY} --cert ${ONOOS_SECURE_BOOT_CERT}
                --output $<TARGET_FILE:onoshim> $<TARGET_FILE:onoshim>
        COMMENT "Authenticode-signing the boot shim for UEFI Secure Boot"
        VERBATIM)
endif()

# UEFI loader: PE32+ EFI application, installed as \EFI\ONOOS\ONOLDR.EFI.
add_executable(osloader
    uefi/osloader.c
    uefi/volunlock.c
    uefi/bootpolicy.c
    uefi/crenv.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/string.c
    ${CMAKE_SOURCE_DIR}/kernel/rtl/imgverify.c
    ${ONOOS_TRUST_HEADER}
)
add_dependencies(osloader onoos_signing)
onoos_add_crypto(osloader)
set_target_properties(osloader PROPERTIES OUTPUT_NAME "ONOLDR" SUFFIX ".EFI")
target_include_directories(osloader PRIVATE ${CMAKE_SOURCE_DIR}/kernel/include)
target_compile_options(osloader PRIVATE ${ONOOS_FREESTANDING_FLAGS} -fshort-wchar)
target_link_options(osloader PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:efi_application
    -Wl,/entry:OnoLoaderMain
)
onoos_sign_image(osloader bootloader)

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
