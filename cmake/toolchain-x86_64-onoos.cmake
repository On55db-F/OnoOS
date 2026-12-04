# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Cross toolchain for OnoOS x86-64: Clang + lld-link, producing PE32+ images
# with the Microsoft x64 calling convention. No host C library is used.

set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

# The LLVM version is pinned in one place. Leave ONOOS_LLVM_SUFFIX empty to use
# the unversioned "clang" from PATH, or set e.g. "-18" for clang-18.
set(ONOOS_LLVM_SUFFIX "" CACHE STRING "Suffix of the LLVM tools (e.g. -18)")

set(CMAKE_C_COMPILER   clang${ONOOS_LLVM_SUFFIX})
set(CMAKE_ASM_COMPILER clang${ONOOS_LLVM_SUFFIX})
set(CMAKE_C_COMPILER_TARGET   x86_64-unknown-windows)
set(CMAKE_ASM_COMPILER_TARGET x86_64-unknown-windows)

# Compiler checks would try to link a hosted program; build a static library instead.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
