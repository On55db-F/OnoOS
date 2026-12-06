# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

cmake_minimum_required(VERSION 3.20)

if(NOT CMAKE_TOOLCHAIN_FILE)
    set(CMAKE_TOOLCHAIN_FILE "${CMAKE_CURRENT_SOURCE_DIR}/cmake/toolchain-x86_64-onoos.cmake"
        CACHE FILEPATH "OnoOS cross toolchain")
endif()

project(OnoOS VERSION 0.1.0 LANGUAGES C ASM)

# LLVM version used by CI and tools/docker (see cmake/toolchain-x86_64-onoos.cmake).
set(ONOOS_PINNED_LLVM_MAJOR 18)
string(REGEX MATCH "^[0-9]+" _onoos_llvm_major "${CMAKE_C_COMPILER_VERSION}")
if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "OnoOS must be built with Clang (found ${CMAKE_C_COMPILER_ID})")
elseif(NOT _onoos_llvm_major EQUAL ONOOS_PINNED_LLVM_MAJOR)
    message(WARNING "OnoOS is tested with LLVM ${ONOOS_PINNED_LLVM_MAJOR}; found Clang ${CMAKE_C_COMPILER_VERSION}")
endif()

# The Generic platform gives no dependency-file flags, so header changes did
# not trigger rebuilds. Ask Clang for Makefile-style depfiles explicitly.
foreach(_lang C ASM)
    set(CMAKE_DEPFILE_FLAGS_${_lang} "-MD -MT <DEP_TARGET> -MF <DEP_FILE>")
    set(CMAKE_${_lang}_DEPFILE_FORMAT gcc)
    set(CMAKE_${_lang}_DEPENDS_USE_COMPILER TRUE)
endforeach()

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(ONOOS_ISO_NAME "onoos-${PROJECT_VERSION}-x86_64-vm-test-only.iso")

# Flags shared by every freestanding image (loader and kernel).
set(ONOOS_FREESTANDING_FLAGS
    -ffreestanding
    -nostdlibinc
    -fno-builtin
    -fno-stack-protector
    -fno-strict-aliasing
    -fno-asynchronous-unwind-tables
    -mno-stack-arg-probe
    -mno-red-zone
    -mgeneral-regs-only
    -Wall -Wextra -Werror=implicit-function-declaration
    -Wno-unused-parameter
)

# Exploit mitigations of the kernel (docs/HARDENING.md has the costs):
#   - stack protector on functions with arrays or address-taken locals,
#     random cookie per boot (kernel/ke/gs.c);
#   - every local variable zeroed when not initialised: no kernel stack
#     contents can leak through padding or forgotten fields.
#   - no function may use more than 2 KiB of kernel stack (build error):
#     large buffers go to the pool, so deep call chains cannot overflow the
#     kernel stack (recursion is bounded by hand: see docs/HARDENING.md).
#   - control-flow guard (-cfguard, linked with /guard:cf): every indirect
#     call goes through KiGuardDispatch, which accepts only the valid call
#     targets of the kernel and of the loaded drivers (ke/guard.c).
#   - CET indirect branch tracking (ke/amd64/cet.c): ENDBR64 at the start of
#     every function whose address can be taken (a 4-byte NOP on processors
#     without CET), and no switch jump tables (they would need NOTRACK
#     jumps, which would let any NOTRACK gadget bypass the check).
# Not KCFI (-fsanitize=kcfi): its checks need a type hash in front of every
# called function, which drivers built elsewhere (Windows drivers) never
# have, and the kernel calls driver code through many callbacks.
# CET indirect branch tracking landing pads, for the kernel and the drivers
# (tools/check-endbr.py checks the result).
set(ONOOS_IBT_FLAGS -fcf-protection=branch -fno-jump-tables)

set(ONOOS_KERNEL_MITIGATION_FLAGS
    -fstack-protector-strong
    -ftrivial-auto-var-init=zero
    -Wframe-larger-than=2048
    -Werror=frame-larger-than
    "SHELL:-Xclang -cfguard"
    ${ONOOS_IBT_FLAGS}
)

# Flags for user-mode images (ntdll, system DLLs, system programs). Unlike the
# kernel they may use SSE (the x64 ABI requires it) and keep unwind data.
set(ONOOS_USER_FLAGS
    -ffreestanding
    -nostdlibinc
    -fno-builtin
    -fstack-protector-strong
    -fno-strict-aliasing
    -mno-stack-arg-probe
    -Wall -Wextra -Werror=implicit-function-declaration
    -Wno-unused-parameter
)

# Preferred base of ntdll.dll, in the top part of the user address space.
set(ONOOS_NTDLL_BASE 0x7FFC00000000)

# CMake does not forward CMAKE_<LANG>_COMPILER_TARGET for a Generic system; be explicit.
add_compile_options(--target=x86_64-unknown-windows)

# lld-link flags shared by every image.
set(ONOOS_LINK_FLAGS
    --target=x86_64-unknown-windows
    -nostdlib
    -fuse-ld=lld
    -Wl,/nodefaultlib
    -Wl,/Brepro
    -Wl,/debug:none
)

include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/include
)

configure_file(include/onoos/version.h.in ${CMAKE_BINARY_DIR}/include/onoos/version.h @ONLY)

# Crypto provider (post-quantum signatures and KEMs, AES, Argon2id).
include(cmake/crypto.cmake)

# Code integrity: onosign, signing key, trust list, onoos_sign_image().
include(cmake/signing.cmake)
include(cmake/volume.cmake)

add_subdirectory(boot)
add_subdirectory(kernel)
add_subdirectory(drivers)
add_subdirectory(dll)
add_subdirectory(programs)

# ---------------------------------------------------------------------------
# Bootable ISO (VM / test only) and QEMU helpers.
# ---------------------------------------------------------------------------
set(ONOOS_ISO ${CMAKE_BINARY_DIR}/${ONOOS_ISO_NAME})

# Signed driver images. Test-signing builds also ship an unsigned copy that
# the kernel must refuse (code integrity self-test).
set(ONOOS_ISO_DRIVERS --driver $<TARGET_FILE:onotest>)
if(ONOOS_TEST_SIGNING)
    list(APPEND ONOOS_ISO_DRIVERS --driver ${ONOTEST_UNSIGNED})
endif()

add_custom_command(
    OUTPUT ${ONOOS_ISO}
    COMMAND ${CMAKE_SOURCE_DIR}/tools/mkiso.sh
            --shim $<TARGET_FILE:onoshim>
            --loader $<TARGET_FILE:osloader>
            --ia32-notice $<TARGET_FILE:ia32notice>
            --kernel $<TARGET_FILE:onokrnl>
            --system-file $<TARGET_FILE:ntdll>
            --system-file $<TARGET_FILE:onoinit>
            --system-file $<TARGET_FILE:onolsa>
            --system-file $<TARGET_FILE:onosbtest>
            --system-file $<TARGET_FILE:onoaitest>
            ${ONOOS_ISO_DRIVERS}
            --warning ${CMAKE_SOURCE_DIR}/tools/iso/WARNING.txt
            --version ${PROJECT_VERSION}
            --work ${CMAKE_BINARY_DIR}/iso
            --output ${ONOOS_ISO}
    DEPENDS onoshim osloader onokrnl ia32notice ntdll onoinit onolsa onosbtest onoaitest onotest
            ${CMAKE_SOURCE_DIR}/tools/mkiso.sh
            ${CMAKE_SOURCE_DIR}/tools/iso/WARNING.txt
    COMMENT "Building ${ONOOS_ISO_NAME}"
    VERBATIM)

add_custom_target(iso ALL DEPENDS ${ONOOS_ISO})

# Fuzzing test ISO: the regular one plus ONOFUZZ.EXE, which the kernel runs
# several times after onoinit (tools/syscall-fuzz.sh). Not for release.
string(REPLACE "-vm-test-only.iso" "-syscall-fuzz.iso" ONOOS_FUZZ_ISO_NAME "${ONOOS_ISO_NAME}")
set(ONOOS_FUZZ_ISO ${CMAKE_BINARY_DIR}/${ONOOS_FUZZ_ISO_NAME})
add_custom_command(
    OUTPUT ${ONOOS_FUZZ_ISO}
    COMMAND ${CMAKE_SOURCE_DIR}/tools/mkiso.sh
            --shim $<TARGET_FILE:onoshim>
            --loader $<TARGET_FILE:osloader>
            --ia32-notice $<TARGET_FILE:ia32notice>
            --kernel $<TARGET_FILE:onokrnl>
            --system-file $<TARGET_FILE:ntdll>
            --system-file $<TARGET_FILE:onoinit>
            --system-file $<TARGET_FILE:onolsa>
            --system-file $<TARGET_FILE:onosbtest>
            --system-file $<TARGET_FILE:onoaitest>
            --system-file $<TARGET_FILE:onofuzz>
            ${ONOOS_ISO_DRIVERS}
            --warning ${CMAKE_SOURCE_DIR}/tools/iso/WARNING.txt
            --version ${PROJECT_VERSION}
            --work ${CMAKE_BINARY_DIR}/iso-fuzz
            --output ${ONOOS_FUZZ_ISO}
    DEPENDS onoshim osloader onokrnl ia32notice ntdll onoinit onolsa onosbtest onoaitest onofuzz onotest
            ${CMAKE_SOURCE_DIR}/tools/mkiso.sh
            ${CMAKE_SOURCE_DIR}/tools/iso/WARNING.txt
    COMMENT "Building ${ONOOS_FUZZ_ISO_NAME}"
    VERBATIM)
add_custom_target(fuzz-iso DEPENDS ${ONOOS_FUZZ_ISO})

add_custom_target(syscall-fuzz
    COMMAND ${CMAKE_SOURCE_DIR}/tools/syscall-fuzz.sh ${ONOOS_FUZZ_ISO}
    DEPENDS fuzz-iso
    USES_TERMINAL)

add_custom_target(run
    COMMAND ${CMAKE_SOURCE_DIR}/tools/run-qemu.sh ${ONOOS_ISO}
    DEPENDS iso
    USES_TERMINAL)

add_custom_target(smoke-test
    COMMAND ${CMAKE_SOURCE_DIR}/tools/smoke-test.sh ${ONOOS_ISO}
    DEPENDS iso
    USES_TERMINAL)
