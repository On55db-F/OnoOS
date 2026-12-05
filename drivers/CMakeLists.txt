# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# Built-in (boot) drivers, linked into the kernel image until the kernel can
# load driver images (.sys) itself.
target_sources(onokrnl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/storage/ata/ata.c
    ${CMAKE_CURRENT_SOURCE_DIR}/storage/ahci/ahci.c
    ${CMAKE_CURRENT_SOURCE_DIR}/storage/pciide/pciide.c
    ${CMAKE_CURRENT_SOURCE_DIR}/fs/fat/fat.c
    ${CMAKE_CURRENT_SOURCE_DIR}/input/i8042/i8042.c
)

# Loadable driver images (.sys), each signed after linking.
add_subdirectory(lib/guard)
add_subdirectory(sample/onotest)
