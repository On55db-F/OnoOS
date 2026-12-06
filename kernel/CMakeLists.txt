# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# OnoOS kernel: PE32+ native image, loaded by the OnoOS UEFI loader at its
# preferred base in the upper half of the address space.
add_executable(onokrnl
    ke/amd64/start.S
    ke/amd64/trap.S
    ke/amd64/cpu.c
    ke/amd64/cet.c
    ke/amd64/trap.c
    ke/init.c
    ke/debug.c
    ke/irql.c
    ke/interrupt.c
    ke/clock.c
    ke/sched.c
    ke/wait.c
    ke/selftest.c
    ke/syscall.c
    ke/amd64/syscall.S
    ke/amd64/apstart.S
    ke/mp.c
    ke/apc.c
    ke/xstate.c
    ke/smptest.c
    ke/random.c
    ke/measure.c
    ke/gs.c
    ke/guard.c
    ke/amd64/guard.S
    hal/serial.c
    hal/pic.c
    hal/apic.c
    hal/ioapic.c
    mm/mminit.c
    mm/pfn.c
    mm/paging.c
    mm/sysva.c
    mm/fault.c
    mm/usercopy.S
    mm/largepage.c
    mm/virtual.c
    mm/image.c
    mm/vmsvc.c
    mm/section.c
    mm/pagefile.c
    mm/sectsvc.c
    mm/wsmgr.c
    mm/mmtest.c
    mm/userdata.c
    ex/pool.c
    ex/worker.c
    ex/exobj.c
    ob/obinit.c
    ob/obhandle.c
    ob/obtest.c
    ob/obsec.c
    se/sd.c
    se/prompt.c
    se/access.c
    se/token.c
    se/tokensvc.c
    se/logon.c
    se/impersonate.c
    se/impsvc.c
    se/logonsvc.c
    se/appcontainer.c
    lpc/alpc.c
    se/claims.c
    se/condexpr.c
    se/setest.c
    sb/sandbox.c
    sb/aitest.c
    sb/sbtest.c
    ${CMAKE_SOURCE_DIR}/dll/ntdll/rtlsec.c
    rtl/unicode.c
    ex/display.c
    ex/obsvc.c
    ex/shareddata.c
    ex/sysinfo.c
    ps/create.c
    ps/psmgr.c
    ps/sysfile.c
    ps/psquery.c
    ps/psapc.c
    rtl/string.c
    rtl/print.c
    rtl/imgverify.c
    ci/ci.c
    crypto/crenv.c
    crypto/crsvc.c
    mm/sysload.c
    io/ioload.c
    vid/fbcon.c
    vid/font.c
)
onoos_add_crypto(onokrnl)
# The vendored post-quantum and Argon2 code keeps some large temporaries on
# the stack (up to ~5 KiB, unchanged upstream sources). It runs on ordinary
# 32 KiB kernel stacks, so it gets a higher frame limit than the 2 KiB of
# the rest of the kernel (ONOOS_KERNEL_MITIGATION_FLAGS).
set_source_files_properties(${ONOOS_CRYPTO_SOURCES} PROPERTIES COMPILE_OPTIONS "-Wframe-larger-than=8192")
set_target_properties(onokrnl PROPERTIES OUTPUT_NAME "ONOKRNL" SUFFIX ".EXE")

# Test build only: the local APIC's DISPATCH_LEVEL and APC_LEVEL self-IPIs
# are held back until the next interrupt, the way VirtualBox on Hyper-V
# delivers them late. CI boots such a kernel so that no code relies on the
# hypervisor delivering them the moment the IRQL drops.
option(ONOOS_DEBUG_LAZY_SELF_IPI "Test kernel: deliver software interrupts late, like some hypervisors" OFF)
if(ONOOS_DEBUG_LAZY_SELF_IPI)
    target_compile_definitions(onokrnl PRIVATE ONOOS_DEBUG_LAZY_SELF_IPI=1)
endif()
target_include_directories(onokrnl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(onokrnl PRIVATE $<$<COMPILE_LANGUAGE:C>:${ONOOS_FREESTANDING_FLAGS} ${ONOOS_KERNEL_MITIGATION_FLAGS}>)
target_link_options(onokrnl PRIVATE
    ${ONOOS_LINK_FLAGS}
    -Wl,/subsystem:native
    -Wl,/entry:KiSystemStartup
    -Wl,/base:0xFFFFF80000000000
    -Wl,/dynamicbase:no
    -Wl,/guard:cf
    -Wl,/def:${CMAKE_CURRENT_SOURCE_DIR}/onokrnl.def
    -Wl,/implib:${CMAKE_CURRENT_BINARY_DIR}/ONOKRNL.lib
)
set_property(TARGET onokrnl APPEND PROPERTY LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/onokrnl.def)
set(ONOOS_KERNEL_IMPLIB ${CMAKE_CURRENT_BINARY_DIR}/ONOKRNL.lib CACHE INTERNAL "Kernel import library for drivers")

# Code integrity: the trust list is generated; the loader checks the kernel's
# own signature (usage "kernel") before starting it.
target_sources(onokrnl PRIVATE ${ONOOS_TRUST_HEADER})
onoos_sign_image(onokrnl kernel)

# I/O system: ACPI tables, PCI, I/O manager. Built-in drivers are added by
# drivers/CMakeLists.txt.
target_sources(onokrnl PRIVATE
    hal/acpi.c
    hal/pci.c
    io/iomgr.c
    io/partition.c
    io/volcrypt.c
    io/file.c
    io/filesvc.c
    io/console.c
    io/ioinit.c
)
