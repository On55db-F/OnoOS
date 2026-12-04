// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Section system services: NtCreateSection, NtOpenSection,
// NtMapViewOfSection, NtUnmapViewOfSection, NtQuerySection. Arguments and
// results follow the Microsoft Learn documentation of the matching Zw*
// routines. User mode has no file handles yet, so sections created from
// user mode are memory-backed (FileHandle must be NULL); the kernel maps
// files and images itself (MmCreateSection, MmCreateImageSection).

#include "mi.h"
#include <onoos/ex.h>
#include <onoos/ps.h>

static NTSTATUS ReferenceProcess(HANDLE Handle, ACCESS_MASK Access, KPROCESS **Process)
{
    EPROCESS *P;
    NTSTATUS Status = ObReferenceObjectByHandle(Handle, Access, PsProcessType, UserMode, (void **)&P, NULL);
    if (NT_SUCCESS(Status))
        *Process = &P->Pcb;
    return Status;
}

NTSTATUS NtCreateSection(HANDLE *UserHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes,
                         const LARGE_INTEGER *UserMaximumSize, ULONG PageProtection, ULONG AllocationAttributes,
                         HANDLE FileHandle)
{
    NTSTATUS Status = MmProbeForWrite(UserHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (FileHandle)
        return STATUS_NOT_IMPLEMENTED;      // no file objects in user mode yet
    if (AllocationAttributes & SEC_IMAGE)
        return STATUS_INVALID_FILE_FOR_SECTION;
    LARGE_INTEGER MaximumSize = { .QuadPart = 0 };
    if (UserMaximumSize && !NT_SUCCESS(Status = MmCopyFromUser(&MaximumSize, UserMaximumSize, sizeof(MaximumSize))))
        return Status;
    if (MaximumSize.QuadPart <= 0)
        return STATUS_INVALID_PARAMETER;

    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    SECTION *Section;
    Status = MmCreateSection(UserMode, Attributes, (uint64_t)MaximumSize.QuadPart, PageProtection,
                             AllocationAttributes, NULL, &Section);
    if (!NT_SUCCESS(Status))
        goto Out;
    HANDLE Handle;
    Status = ObInsertObject(Section, DesiredAccess, UserMode, &Handle);   // frees the section on failure
    if (NT_SUCCESS(Status))
        Status = ExReturnHandle(UserHandle, Handle, Status);
Out:
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

NTSTATUS NtOpenSection(HANDLE *UserHandle, ACCESS_MASK DesiredAccess, const OBJECT_ATTRIBUTES *UserAttributes)
{
    NTSTATUS Status = MmProbeForWrite(UserHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    if (!Attributes || !Attributes->ObjectName) {
        Status = STATUS_OBJECT_NAME_INVALID;
        goto Out;
    }
    HANDLE Handle;
    Status = ObOpenObjectByName(Attributes, MmSectionObjectType, UserMode, DesiredAccess, NULL, &Handle);
    if (NT_SUCCESS(Status))
        Status = ExReturnHandle(UserHandle, Handle, Status);
Out:
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

// Section rights a view with this protection needs.
static ACCESS_MASK MapAccess(uint32_t Protect)
{
    switch (Protect & 0xFF) {
    case PAGE_READWRITE:          return SECTION_MAP_READ | SECTION_MAP_WRITE;
    case PAGE_EXECUTE:            return SECTION_MAP_EXECUTE;
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_WRITECOPY:  return SECTION_MAP_EXECUTE | SECTION_MAP_READ;
    case PAGE_EXECUTE_READWRITE:  return SECTION_MAP_EXECUTE | SECTION_MAP_READ | SECTION_MAP_WRITE;
    default:                      return SECTION_MAP_READ;   // NOACCESS, READONLY, WRITECOPY
    }
}

NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, void **UserBase, ULONG_PTR ZeroBits,
                            SIZE_T CommitSize, LARGE_INTEGER *UserOffset, SIZE_T *UserViewSize,
                            SECTION_INHERIT InheritDisposition, ULONG AllocationType, ULONG Win32Protect)
{
    void *Base;
    SIZE_T ViewSize;
    LARGE_INTEGER Offset = { .QuadPart = 0 };
    NTSTATUS Status;

    if (ZeroBits)
        return STATUS_INVALID_PARAMETER;    // not supported yet
    if (InheritDisposition != ViewShare && InheritDisposition != ViewUnmap)
        return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&Base, UserBase, sizeof(Base))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&ViewSize, UserViewSize, sizeof(ViewSize))))
        return Status;
    if (UserOffset && !NT_SUCCESS(Status = MmCopyFromUser(&Offset, UserOffset, sizeof(Offset))))
        return Status;
    if (Offset.QuadPart < 0 || (uint64_t)Base > MM_HIGHEST_USER_ADDRESS)
        return STATUS_INVALID_PARAMETER;
    (void)CommitSize;                       // views are committed as a whole

    SECTION *Section;
    if (!NT_SUCCESS(Status = ObReferenceObjectByHandle(SectionHandle, MapAccess(Win32Protect),
                                                       MmSectionObjectType, UserMode, (void **)&Section, NULL)))
        return Status;
    KPROCESS *Process;
    if (!NT_SUCCESS(Status = ReferenceProcess(ProcessHandle, PROCESS_VM_OPERATION, &Process))) {
        ObDereferenceObject(Section);
        return Status;
    }
    uint64_t SectionOffset = (uint64_t)Offset.QuadPart;
    size_t Size = ViewSize;
    Status = MmMapViewOfSection(Section, Process, &Base, &SectionOffset, &Size, AllocationType, Win32Protect);
    if (NT_SUCCESS(Status)) {
        NTSTATUS Copy;
        ViewSize = Size;
        Offset.QuadPart = (int64_t)SectionOffset;
        if (!NT_SUCCESS(Copy = MmCopyToUser(UserBase, &Base, sizeof(Base))) ||
            !NT_SUCCESS(Copy = MmCopyToUser(UserViewSize, &ViewSize, sizeof(ViewSize))) ||
            (UserOffset && !NT_SUCCESS(Copy = MmCopyToUser(UserOffset, &Offset, sizeof(Offset))))) {
            MmUnmapViewOfSection(Process, Base);
            Status = Copy;
        }
    }
    ObDereferenceObject(Process);
    ObDereferenceObject(Section);
    return Status;
}

NTSTATUS NtUnmapViewOfSection(HANDLE ProcessHandle, void *BaseAddress)
{
    KPROCESS *Process;
    NTSTATUS Status = ReferenceProcess(ProcessHandle, PROCESS_VM_OPERATION, &Process);
    if (!NT_SUCCESS(Status))
        return Status;
    Status = MmUnmapViewOfSection(Process, BaseAddress);
    ObDereferenceObject(Process);
    return Status;
}

NTSTATUS NtQuerySection(HANDLE SectionHandle, ULONG InformationClass, void *UserBuffer, SIZE_T Length,
                        SIZE_T *UserReturnLength)
{
    if (InformationClass != SectionBasicInformation)
        return STATUS_INVALID_INFO_CLASS;
    SECTION_BASIC_INFORMATION Info;
    if (Length < sizeof(Info))
        return STATUS_INFO_LENGTH_MISMATCH;
    SECTION *Section;
    NTSTATUS Status = ObReferenceObjectByHandle(SectionHandle, SECTION_QUERY, MmSectionObjectType, UserMode,
                                                (void **)&Section, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    memset(&Info, 0, sizeof(Info));
    Info.AllocationAttributes = Section->AllocationAttributes;
    Info.MaximumSize.QuadPart = (int64_t)Section->Size;
    ObDereferenceObject(Section);
    if (!NT_SUCCESS(Status = MmCopyToUser(UserBuffer, &Info, sizeof(Info))))
        return Status;
    if (UserReturnLength) {
        SIZE_T Returned = sizeof(Info);
        return MmCopyToUser(UserReturnLength, &Returned, sizeof(Returned));
    }
    return STATUS_SUCCESS;
}
