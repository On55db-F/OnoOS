// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Security descriptors kept by the kernel: counted self-relative blocks,
// capture from callers, security of new objects (owner, group, DACL and
// SACL inheritance, default DACL, integrity label) and the parts read or
// changed by NtQuerySecurityObject / NtSetSecurityObject.
//
// Inheritance follows the documented "ACE Inheritance Rules" (Microsoft
// Learn): OBJECT_INHERIT_ACE / CONTAINER_INHERIT_ACE /
// NO_PROPAGATE_INHERIT_ACE / INHERIT_ONLY_ACE, CREATOR OWNER and CREATOR
// GROUP replaced by the new object's owner and group, generic rights mapped
// in the effective ACEs.

#include <onoos/se.h>
#include <onoos/mm.h>

#define SD_TAG    POOL_TAG('S', 'e', 'S', 'd')
#define SDTMP_TAG POOL_TAG('S', 'e', 'S', 't')
#define SD_MAGIC  0x44536553u   // "SeSD"

typedef struct {
    volatile int64_t RefCount;
    uint32_t Length;
    uint32_t Magic;
} SEP_SD_HEADER;

_Static_assert(sizeof(SEP_SD_HEADER) % 8 == 0, "descriptor alignment");

static SEP_SD_HEADER *SdHeader(PSECURITY_DESCRIPTOR Sd)
{
    SEP_SD_HEADER *H = (SEP_SD_HEADER *)Sd - 1;
    if (H->Magic != SD_MAGIC)
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, (uint64_t)Sd, 1, H->Magic, 0);
    return H;
}

PSECURITY_DESCRIPTOR SepAllocateSecurityDescriptor(uint32_t Length)
{
    SEP_SD_HEADER *H = ExAllocatePoolZero(sizeof(SEP_SD_HEADER) + Length, SD_TAG);
    if (!H)
        return NULL;
    H->RefCount = 1;
    H->Length = Length;
    H->Magic = SD_MAGIC;
    return H + 1;
}

void SeReferenceSecurityDescriptor(PSECURITY_DESCRIPTOR Sd)
{
    if (Sd)
        __atomic_add_fetch(&SdHeader(Sd)->RefCount, 1, __ATOMIC_RELAXED);
}

void SeReleaseSecurityDescriptor(PSECURITY_DESCRIPTOR Sd)
{
    if (!Sd)
        return;
    SEP_SD_HEADER *H = SdHeader(Sd);
    int64_t Left = __atomic_sub_fetch(&H->RefCount, 1, __ATOMIC_ACQ_REL);
    if (Left < 0)
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, (uint64_t)Sd, 2, (uint64_t)Left, 0);
    if (Left == 0) {
        H->Magic = 0;
        ExFreePoolWithTag(H, SD_TAG);
    }
}

NTSTATUS SepMakeCountedDescriptor(SECURITY_DESCRIPTOR *Absolute, PSECURITY_DESCRIPTOR *Result)
{
    ULONG Length = 0;
    NTSTATUS Status = RtlAbsoluteToSelfRelativeSD(Absolute, NULL, &Length);
    if (Status != STATUS_BUFFER_TOO_SMALL)
        return NT_SUCCESS(Status) ? STATUS_INVALID_SECURITY_DESCR : Status;
    PSECURITY_DESCRIPTOR Sd = SepAllocateSecurityDescriptor(Length);
    if (!Sd)
        return STATUS_INSUFFICIENT_RESOURCES;
    Status = RtlAbsoluteToSelfRelativeSD(Absolute, Sd, &Length);
    if (!NT_SUCCESS(Status)) {
        SeReleaseSecurityDescriptor(Sd);
        return Status;
    }
    *Result = Sd;
    return STATUS_SUCCESS;
}

// Parts of a descriptor (absolute or self-relative).
typedef struct {
    SECURITY_DESCRIPTOR_CONTROL Control;
    PSID Owner, Group;
    ACL *Dacl, *Sacl;           // NULL also when present (NULL ACL)
    bool DaclPresent, SaclPresent;
} SD_PARTS;

static void GetParts(PSECURITY_DESCRIPTOR Sd, SD_PARTS *P)
{
    memset(P, 0, sizeof(*P));
    if (!Sd)
        return;
    BOOLEAN Defaulted, Present;
    ULONG Revision;
    RtlGetControlSecurityDescriptor(Sd, &P->Control, &Revision);
    RtlGetOwnerSecurityDescriptor(Sd, &P->Owner, &Defaulted);
    RtlGetGroupSecurityDescriptor(Sd, &P->Group, &Defaulted);
    RtlGetDaclSecurityDescriptor(Sd, &Present, &P->Dacl, &Defaulted);
    P->DaclPresent = Present;
    if (!Present)
        P->Dacl = NULL;
    RtlGetSaclSecurityDescriptor(Sd, &Present, &P->Sacl, &Defaulted);
    P->SaclPresent = Present;
    if (!Present)
        P->Sacl = NULL;
}

static NTSTATUS BuildFromParts(const SD_PARTS *P, SECURITY_DESCRIPTOR_CONTROL Keep, PSECURITY_DESCRIPTOR *Result)
{
    SECURITY_DESCRIPTOR Abs;
    RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION);
    Abs.Control = P->Control & Keep & ~(SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT);
    Abs.Owner = P->Owner;
    Abs.Group = P->Group;
    if (P->DaclPresent) {
        Abs.Control |= SE_DACL_PRESENT;
        Abs.Dacl = P->Dacl;
    }
    if (P->SaclPresent) {
        Abs.Control |= SE_SACL_PRESENT;
        Abs.Sacl = P->Sacl;
    }
    return SepMakeCountedDescriptor(&Abs, Result);
}

// --- Capture -------------------------------------------------------------------

typedef NTSTATUS (*SEP_READER)(void *Destination, const void *Source, size_t Length);

static NTSTATUS KernelRead(void *Destination, const void *Source, size_t Length)
{
    memcpy(Destination, Source, Length);
    return STATUS_SUCCESS;
}

static NTSTATUS SidLength(SEP_READER Read, const uint8_t *Sid, uint32_t *Length)
{
    uint8_t Head[8];
    NTSTATUS Status = Read(Head, Sid, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head[0] != SID_REVISION || Head[1] > SID_MAX_SUB_AUTHORITIES)
        return STATUS_INVALID_SID;
    *Length = 8 + Head[1] * 4u;
    return STATUS_SUCCESS;
}

static NTSTATUS AclLength(SEP_READER Read, const uint8_t *Acl, uint32_t *Length)
{
    ACL Head;
    NTSTATUS Status = Read(&Head, Acl, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head.AclSize < sizeof(ACL))
        return STATUS_INVALID_ACL;
    *Length = Head.AclSize;
    return STATUS_SUCCESS;
}

NTSTATUS SeCaptureSecurityDescriptor(PSECURITY_DESCRIPTOR Source, KPROCESSOR_MODE Mode,
                                     PSECURITY_DESCRIPTOR *Captured)
{
    if (!Source)
        return STATUS_INVALID_PARAMETER;
    SEP_READER Read = Mode == UserMode ? MmCopyFromUser : KernelRead;

    uint8_t Head[4];
    NTSTATUS Status = Read(Head, Source, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head[0] != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_UNKNOWN_REVISION;
    SECURITY_DESCRIPTOR_CONTROL Control;
    memcpy(&Control, Head + 2, sizeof(Control));

    // Where the four parts are in the caller's memory: owner, group, SACL, DACL.
    const uint8_t *Where[4] = { 0 };
    const uint8_t *Base = Source;
    if (Control & SE_SELF_RELATIVE) {
        SECURITY_DESCRIPTOR_RELATIVE R;
        if (!NT_SUCCESS(Status = Read(&R, Source, sizeof(R))))
            return Status;
        Where[0] = R.Owner ? Base + R.Owner : NULL;
        Where[1] = R.Group ? Base + R.Group : NULL;
        Where[2] = (Control & SE_SACL_PRESENT) && R.Sacl ? Base + R.Sacl : NULL;
        Where[3] = (Control & SE_DACL_PRESENT) && R.Dacl ? Base + R.Dacl : NULL;
    } else {
        SECURITY_DESCRIPTOR A;
        if (!NT_SUCCESS(Status = Read(&A, Source, sizeof(A))))
            return Status;
        Where[0] = A.Owner;
        Where[1] = A.Group;
        Where[2] = (Control & SE_SACL_PRESENT) ? (const uint8_t *)A.Sacl : NULL;
        Where[3] = (Control & SE_DACL_PRESENT) ? (const uint8_t *)A.Dacl : NULL;
    }

    uint32_t Length[4] = { 0 };
    uint32_t Total = 0;
    for (int i = 0; i < 4; i++) {
        if (!Where[i])
            continue;
        Status = i < 2 ? SidLength(Read, Where[i], &Length[i]) : AclLength(Read, Where[i], &Length[i]);
        if (!NT_SUCCESS(Status))
            return Status;
        Total += (Length[i] + 7) & ~7u;
    }

    uint8_t *Copy = NULL;
    if (Total) {
        Copy = ExAllocatePoolWithTag(Total, SDTMP_TAG);
        if (!Copy)
            return STATUS_INSUFFICIENT_RESOURCES;
    }
    void *Part[4] = { 0 };
    uint32_t Offset = 0;
    for (int i = 0; i < 4; i++) {
        if (!Where[i])
            continue;
        Part[i] = Copy + Offset;
        if (!NT_SUCCESS(Status = Read(Part[i], Where[i], Length[i])))
            goto Out;
        Offset += (Length[i] + 7) & ~7u;
    }
    // Re-check what was copied (the caller may have changed it meanwhile).
    if ((Part[0] && (!RtlValidSid(Part[0]) || RtlLengthSid(Part[0]) != Length[0])) ||
        (Part[1] && (!RtlValidSid(Part[1]) || RtlLengthSid(Part[1]) != Length[1]))) {
        Status = STATUS_INVALID_SID;
        goto Out;
    }
    if ((Part[2] && (((ACL *)Part[2])->AclSize != Length[2] || !RtlValidAcl(Part[2]))) ||
        (Part[3] && (((ACL *)Part[3])->AclSize != Length[3] || !RtlValidAcl(Part[3])))) {
        Status = STATUS_INVALID_ACL;
        goto Out;
    }

    SD_PARTS P = { 0 };
    P.Control = Control;
    P.Owner = Part[0];
    P.Group = Part[1];
    P.Sacl = Part[2];
    P.Dacl = Part[3];
    P.SaclPresent = (Control & SE_SACL_PRESENT) != 0;
    P.DaclPresent = (Control & SE_DACL_PRESENT) != 0;
    Status = BuildFromParts(&P, SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED | SE_DACL_DEFAULTED | SE_SACL_DEFAULTED |
                                    SE_DACL_PROTECTED | SE_SACL_PROTECTED | SE_DACL_AUTO_INHERIT_REQ |
                                    SE_SACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED,
                            Captured);
Out:
    if (Copy)
        ExFreePoolWithTag(Copy, SDTMP_TAG);
    return Status;
}

// --- ACL building ------------------------------------------------------------

// ACE types the kernel copies, inherits and evaluates: the plain ones, the
// object ACEs, the callback ACEs (conditional expressions, kept with their
// application data) and resource attributes. Others are dropped when a
// descriptor is rebuilt.
static bool CommonLayout(uint8_t Type)
{
    return Type == ACCESS_ALLOWED_ACE_TYPE || Type == ACCESS_DENIED_ACE_TYPE || Type == SYSTEM_AUDIT_ACE_TYPE ||
           Type == SYSTEM_ALARM_ACE_TYPE || Type == SYSTEM_MANDATORY_LABEL_ACE_TYPE || RtlIsObjectAceType(Type) ||
           RtlIsCallbackAceType(Type);
}

#define ACE_AT(Acl, Off) ((ACE_HEADER *)((uint8_t *)(Acl) + (Off)))

// Growable list of ACEs, turned into an ACL at the end.
typedef struct {
    uint8_t *Buffer;
    uint32_t Size, Capacity;
    uint16_t Count;
    bool HasObjectAces;         // the ACL needs revision ACL_REVISION_DS
    NTSTATUS Status;
} ACE_LIST;

// Appends an ACE. Object ACEs take their object flags and GUIDs from Like
// (an ACE of the same type), except the inherited object type GUID when
// DropInheritedType is set.
static void ListAppendLike(ACE_LIST *L, uint8_t Type, uint8_t Flags, ACCESS_MASK Mask, PSID Sid,
                           const ACE_HEADER *Like, bool DropInheritedType)
{
    if (!NT_SUCCESS(L->Status))
        return;
    uint32_t ObjectFlags = 0;
    const SE_GUID *ObjectType = NULL, *InheritedType = NULL;
    if (RtlIsObjectAceType(Type) && Like) {
        ObjectType = RtlAceObjectType(Like);
        InheritedType = DropInheritedType ? NULL : RtlAceInheritedObjectType(Like);
        ObjectFlags = (ObjectType ? ACE_OBJECT_TYPE_PRESENT : 0) | (InheritedType ? ACE_INHERITED_OBJECT_TYPE_PRESENT : 0);
    }
    uint32_t At = RtlAceSidOffset(Type, ObjectFlags);
    uint32_t AppLength = 0;
    const uint8_t *AppData = NULL;
    if (RtlIsCallbackAceType(Type) && Like)
        AppData = RtlAceApplicationData(Like, &AppLength);
    uint32_t Size = At + RtlLengthSid(Sid) + AppLength;
    if (L->Size + Size + sizeof(ACL) > 0xFFFC) {
        L->Status = STATUS_ALLOTTED_SPACE_EXCEEDED;
        return;
    }
    if (L->Size + Size > L->Capacity) {
        uint32_t Capacity = L->Capacity ? L->Capacity * 2 : 256;
        while (Capacity < L->Size + Size)
            Capacity *= 2;
        uint8_t *New = ExAllocatePoolWithTag(Capacity, SDTMP_TAG);
        if (!New) {
            L->Status = STATUS_INSUFFICIENT_RESOURCES;
            return;
        }
        if (L->Buffer) {
            memcpy(New, L->Buffer, L->Size);
            ExFreePoolWithTag(L->Buffer, SDTMP_TAG);
        }
        L->Buffer = New;
        L->Capacity = Capacity;
    }
    ACCESS_ALLOWED_OBJECT_ACE *Ace = (ACCESS_ALLOWED_OBJECT_ACE *)(L->Buffer + L->Size);
    Ace->Header.AceType = Type;
    Ace->Header.AceFlags = Flags;
    Ace->Header.AceSize = (uint16_t)Size;
    Ace->Mask = Mask;
    if (RtlIsObjectAceType(Type)) {
        uint8_t *P = (uint8_t *)Ace + 12;
        Ace->Flags = ObjectFlags;
        if (ObjectType) {
            memcpy(P, ObjectType, sizeof(SE_GUID));
            P += sizeof(SE_GUID);
        }
        if (InheritedType)
            memcpy(P, InheritedType, sizeof(SE_GUID));
        L->HasObjectAces = true;
    }
    memcpy((uint8_t *)Ace + At, Sid, RtlLengthSid(Sid));
    if (AppLength)
        memcpy((uint8_t *)Ace + At + RtlLengthSid(Sid), AppData, AppLength);
    L->Size += Size;
    L->Count++;
}

static void ListAppend(ACE_LIST *L, uint8_t Type, uint8_t Flags, ACCESS_MASK Mask, PSID Sid)
{
    ListAppendLike(L, Type, Flags, Mask, Sid, NULL, false);
}

static void ListFree(ACE_LIST *L)
{
    if (L->Buffer)
        ExFreePoolWithTag(L->Buffer, SDTMP_TAG);
    L->Buffer = NULL;
}

// A pool ACL with the listed ACEs (free with ExFreePoolWithTag(.., SDTMP_TAG)).
static NTSTATUS ListToAcl(ACE_LIST *L, ACL **Acl)
{
    if (!NT_SUCCESS(L->Status))
        return L->Status;
    ACL *A = ExAllocatePoolWithTag(sizeof(ACL) + L->Size, SDTMP_TAG);
    if (!A)
        return STATUS_INSUFFICIENT_RESOURCES;
    RtlCreateAcl(A, sizeof(ACL) + L->Size, L->HasObjectAces ? ACL_REVISION_DS : ACL_REVISION);
    if (L->Size)
        memcpy(A + 1, L->Buffer, L->Size);
    A->AceCount = L->Count;
    *Acl = A;
    return STATUS_SUCCESS;
}

static ACCESS_MASK MapAce(uint8_t Type, ACCESS_MASK Mask, const GENERIC_MAPPING *Mapping)
{
    if (Type != SYSTEM_MANDATORY_LABEL_ACE_TYPE && Type != SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE)
        RtlMapGenericMask(&Mask, Mapping);
    return Mask;
}

// Appends to L what a new object inherits from the parent's ACL. With
// LabelsOnly / NoLabels, only (or no) mandatory label ACEs are considered.
static void Inherit(ACE_LIST *L, ACL *Parent, bool IsContainer, PSID Owner, PSID Group,
                    const GENERIC_MAPPING *Mapping)
{
    if (!Parent)
        return;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Parent->AceCount; i++, Off += ACE_AT(Parent, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Parent, Off);
        if (!CommonLayout(H->AceType))
            continue;
        ACCESS_ALLOWED_ACE *Ace = (ACCESS_ALLOWED_ACE *)H;
        PSID Sid = RtlAceSid(Ace);
        uint8_t F = H->AceFlags;
        // An object ACE meant for children of one object type: the kernel
        // assigns security without an object type, so the ACE never applies
        // to the new object itself; a container passes it on, inherit-only.
        if (RtlAceInheritedObjectType(H)) {
            if (IsContainer && (F & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)) && !(F & NO_PROPAGATE_INHERIT_ACE))
                ListAppendLike(L, H->AceType,
                               (F & (SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG)) | INHERITED_ACE |
                                   INHERIT_ONLY_ACE | (F & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)),
                               Ace->Mask, Sid, H, false);
            continue;
        }
        uint8_t Audit = F & (SUCCESSFUL_ACCESS_ACE_FLAG | FAILED_ACCESS_ACE_FLAG);
        bool ObjectInherit = F & OBJECT_INHERIT_ACE, ContainerInherit = F & CONTAINER_INHERIT_ACE;
        bool NoPropagate = F & NO_PROPAGATE_INHERIT_ACE;
        bool Creator = RtlEqualSid(Sid, SeCreatorOwnerSid) || RtlEqualSid(Sid, SeCreatorGroupSid);
        PSID Effective = RtlEqualSid(Sid, SeCreatorOwnerSid) ? Owner
                         : RtlEqualSid(Sid, SeCreatorGroupSid) ? Group : Sid;
        ACCESS_MASK Mapped = MapAce(H->AceType, Ace->Mask, Mapping);

        if (!IsContainer) {
            if (ObjectInherit)
                ListAppendLike(L, H->AceType, Audit | INHERITED_ACE, Mapped, Effective, H, false);
            continue;
        }
        if (ContainerInherit) {
            if (NoPropagate) {
                ListAppendLike(L, H->AceType, Audit | INHERITED_ACE, Mapped, Effective, H, false);
            } else if (Creator || Mapped != Ace->Mask) {
                // An effective ACE for the container itself, and the original
                // (inherit-only) for its own children.
                ListAppendLike(L, H->AceType, Audit | INHERITED_ACE, Mapped, Effective, H, false);
                ListAppendLike(L, H->AceType,
                           Audit | INHERITED_ACE | INHERIT_ONLY_ACE | (F & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)),
                           Ace->Mask, Sid, H, false);
            } else {
                ListAppendLike(L, H->AceType, Audit | INHERITED_ACE | (F & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)),
                           Mapped, Sid, H, false);
            }
        } else if (ObjectInherit && !NoPropagate) {
            ListAppendLike(L, H->AceType, Audit | INHERITED_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE, Ace->Mask, Sid, H, false);
        }
    }
}

static bool HasInheritable(ACL *Parent, bool IsContainer)
{
    if (!Parent)
        return false;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Parent->AceCount; i++, Off += ACE_AT(Parent, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Parent, Off);
        if (!CommonLayout(H->AceType) || H->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE)
            continue;
        if (H->AceFlags & (IsContainer ? (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) : OBJECT_INHERIT_ACE))
            return true;
    }
    return false;
}

// Copies the ACEs of Acl to L: all, only those of Type, or all but those.
enum { COPY_ALL, COPY_ONLY, COPY_ALL_BUT };
#define COPY_LABELS     COPY_ONLY, SYSTEM_MANDATORY_LABEL_ACE_TYPE
#define COPY_NO_LABELS  COPY_ALL_BUT, SYSTEM_MANDATORY_LABEL_ACE_TYPE
#define COPY_RESOURCES  COPY_ONLY, SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
#define COPY_NO_RESOURCES COPY_ALL_BUT, SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
static void CopyAces(ACE_LIST *L, ACL *Acl, int Which, uint8_t Type)
{
    if (!Acl)
        return;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Acl->AceCount; i++, Off += ACE_AT(Acl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Acl, Off);
        if (!CommonLayout(H->AceType))
            continue;
        bool Same = H->AceType == Type;
        if ((Which == COPY_ONLY && !Same) || (Which == COPY_ALL_BUT && Same))
            continue;
        ListAppendLike(L, H->AceType, H->AceFlags, ((ACCESS_ALLOWED_ACE *)H)->Mask, RtlAceSid(H), H, false);
    }
}

// Copies the ACEs of Acl that were not inherited (no INHERITED_ACE).
static void CopyExplicitAces(ACE_LIST *L, ACL *Acl)
{
    if (!Acl)
        return;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Acl->AceCount; i++, Off += ACE_AT(Acl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Acl, Off);
        if (!CommonLayout(H->AceType) || (H->AceFlags & INHERITED_ACE))
            continue;
        ListAppendLike(L, H->AceType, H->AceFlags, ((ACCESS_ALLOWED_ACE *)H)->Mask, RtlAceSid(H), H, false);
    }
}

// Integrity RID of the first label ACE that applies to the object itself.
static bool FindLabel(ACL *Sacl, uint32_t *Rid, ACCESS_MASK *Policy)
{
    if (!Sacl)
        return false;
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Sacl->AceCount; i++, Off += ACE_AT(Sacl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Sacl, Off);
        if (H->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE || (H->AceFlags & INHERIT_ONLY_ACE))
            continue;
        SID *Sid = RtlAceSid(H);
        if (Sid->SubAuthorityCount < 1)
            continue;
        *Rid = Sid->SubAuthority[Sid->SubAuthorityCount - 1];
        if (Policy)
            *Policy = ((ACCESS_ALLOWED_ACE *)H)->Mask;
        return true;
    }
    return false;
}

bool SepFindMandatoryLabel(PSECURITY_DESCRIPTOR Sd, uint32_t *Rid, ACCESS_MASK *Policy)
{
    SD_PARTS P;
    GetParts(Sd, &P);
    return P.SaclPresent && FindLabel(P.Sacl, Rid, Policy);
}

// Labels of an explicit SACL: none above the caller's level (unless it holds
// SeRelabelPrivilege); other ACEs need SeSecurityPrivilege.
static NTSTATUS CheckCallerSacl(ACL *Sacl, TOKEN *Token, KPROCESSOR_MODE Mode, bool LabelsOnly)
{
    if (Mode == KernelMode || !Sacl)
        return STATUS_SUCCESS;
    uint32_t Mine = SeTokenIntegrityLevel(Token);
    uint32_t Off = sizeof(ACL);
    for (uint16_t i = 0; i < Sacl->AceCount; i++, Off += ACE_AT(Sacl, Off)->AceSize) {
        ACE_HEADER *H = ACE_AT(Sacl, Off);
        if (H->AceType == SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE) {
            continue;                   // resource attributes: WRITE_DAC is enough
        } else if (H->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
            SID *Sid = RtlAceSid(H);
            uint32_t Rid = Sid->SubAuthorityCount ? Sid->SubAuthority[Sid->SubAuthorityCount - 1] : 0;
            if (Rid > Mine && !SePrivilegeEnabled(Token, SeLuid(SE_RELABEL_PRIVILEGE), Mode))
                return STATUS_ACCESS_DENIED;
        } else if (!LabelsOnly && !SePrivilegeEnabled(Token, SeLuid(SE_SECURITY_PRIVILEGE), Mode)) {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
    }
    return STATUS_SUCCESS;
}

// True if Sid may be set as an owner by Token's holder.
static bool ValidOwner(TOKEN *Token, PSID Sid, KPROCESSOR_MODE Mode)
{
    if (Mode == KernelMode || SePrivilegeEnabled(Token, SeLuid(SE_RESTORE_PRIVILEGE), Mode))
        return true;
    bool Ok = false;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    for (uint32_t i = 0; i < Token->UserAndGroupCount && !Ok; i++) {
        uint32_t A = Token->UserAndGroups[i].Attributes;
        bool Usable = i == 0 ? !(A & SE_GROUP_USE_FOR_DENY_ONLY)
                             : (A & SE_GROUP_OWNER) && (A & SE_GROUP_ENABLED) && !(A & SE_GROUP_USE_FOR_DENY_ONLY);
        Ok = Usable && RtlEqualSid(Token->UserAndGroups[i].Sid, Sid);
    }
    KeReleaseSpinLock(&Token->Lock, Old);
    return Ok;
}

// --- Security of new objects ----------------------------------------------------

typedef struct {
    uint8_t Owner[SECURITY_MAX_SID_SIZE];
    uint8_t Group[SECURITY_MAX_SID_SIZE];
    uint8_t Label[SECURITY_MAX_SID_SIZE];
    uint32_t IntegrityRid;
    ACL *DefaultDacl;           // pool copy (SDTMP_TAG) or NULL
} TOKEN_DEFAULTS;

static NTSTATUS ReadTokenDefaults(TOKEN *Token, TOKEN_DEFAULTS *D)
{
    memset(D, 0, sizeof(*D));
    KIRQL Old;
    for (;;) {
        KeAcquireSpinLock(&Token->Lock, &Old);
        uint32_t Size = Token->DefaultDacl ? Token->DefaultDacl->AclSize : 0;
        if (!Size || (D->DefaultDacl && D->DefaultDacl->AclSize >= Size))
            break;
        KeReleaseSpinLock(&Token->Lock, Old);
        if (D->DefaultDacl)
            ExFreePoolWithTag(D->DefaultDacl, SDTMP_TAG);
        D->DefaultDacl = ExAllocatePoolWithTag(Size, SDTMP_TAG);
        if (!D->DefaultDacl)
            return STATUS_INSUFFICIENT_RESOURCES;
        D->DefaultDacl->AclSize = (uint16_t)Size;
    }
    RtlCopySid(sizeof(D->Owner), D->Owner, Token->UserAndGroups[Token->DefaultOwnerIndex].Sid);
    RtlCopySid(sizeof(D->Group), D->Group, Token->UserAndGroups[Token->PrimaryGroupIndex].Sid);
    if (Token->IntegrityLevelIndex != UINT32_MAX)
        RtlCopySid(sizeof(D->Label), D->Label, Token->UserAndGroups[Token->IntegrityLevelIndex].Sid);
    if (Token->DefaultDacl)
        memcpy(D->DefaultDacl, Token->DefaultDacl, Token->DefaultDacl->AclSize);
    else if (D->DefaultDacl) {
        ExFreePoolWithTag(D->DefaultDacl, SDTMP_TAG);
        D->DefaultDacl = NULL;
    }
    KeReleaseSpinLock(&Token->Lock, Old);
    D->IntegrityRid = SeTokenIntegrityLevel(Token);
    return STATUS_SUCCESS;
}

NTSTATUS SeAssignSecurity(PSECURITY_DESCRIPTOR ParentDescriptor, PSECURITY_DESCRIPTOR ExplicitDescriptor,
                          PSECURITY_DESCRIPTOR *NewDescriptor, bool IsContainer, TOKEN *Token,
                          const GENERIC_MAPPING *GenericMapping, KPROCESSOR_MODE Mode)
{
    SD_PARTS Parent, Explicit, New;
    GetParts(ParentDescriptor, &Parent);
    GetParts(ExplicitDescriptor, &Explicit);
    memset(&New, 0, sizeof(New));

    TOKEN_DEFAULTS D;
    NTSTATUS Status = ReadTokenDefaults(Token, &D);
    if (!NT_SUCCESS(Status))
        return Status;
    ACE_LIST DaclList = { 0 }, SaclList = { 0 };
    ACL *BuiltDacl = NULL, *BuiltSacl = NULL;

    // Owner and group.
    if (Explicit.Owner) {
        if (!ValidOwner(Token, Explicit.Owner, Mode)) {
            Status = STATUS_INVALID_OWNER;
            goto Out;
        }
        New.Owner = Explicit.Owner;
    } else {
        New.Owner = D.Owner;
    }
    New.Group = Explicit.Group ? Explicit.Group : (PSID)D.Group;

    // DACL: explicit (not defaulted), else inherited, else explicit
    // defaulted, else the token's default DACL, else none.
    if (Explicit.DaclPresent && !(Explicit.Control & SE_DACL_DEFAULTED) && Explicit.Dacl &&
        (Explicit.Control & SE_DACL_AUTO_INHERIT_REQ) && !(Explicit.Control & SE_DACL_PROTECTED)) {
        // Auto-inheritance requested: the creator's own ACEs, then what the
        // parent passes on (marked inherited, so a later change of the
        // parent can replace them).
        CopyExplicitAces(&DaclList, Explicit.Dacl);
        if (Parent.DaclPresent)
            Inherit(&DaclList, Parent.Dacl, IsContainer, New.Owner, New.Group, GenericMapping);
        if (!NT_SUCCESS(Status = ListToAcl(&DaclList, &BuiltDacl)))
            goto Out;
        New.DaclPresent = true;
        New.Dacl = BuiltDacl;
        New.Control |= SE_DACL_AUTO_INHERITED;
    } else if (Explicit.DaclPresent && !(Explicit.Control & SE_DACL_DEFAULTED)) {
        New.DaclPresent = true;
        New.Dacl = Explicit.Dacl;
        New.Control |= Explicit.Control & SE_DACL_PROTECTED;
    } else if (Parent.DaclPresent && HasInheritable(Parent.Dacl, IsContainer)) {
        Inherit(&DaclList, Parent.Dacl, IsContainer, New.Owner, New.Group, GenericMapping);
        if (!NT_SUCCESS(Status = ListToAcl(&DaclList, &BuiltDacl)))
            goto Out;
        New.DaclPresent = true;
        New.Dacl = BuiltDacl;
        New.Control |= SE_DACL_AUTO_INHERITED;
    } else if (Explicit.DaclPresent) {
        New.DaclPresent = true;
        New.Dacl = Explicit.Dacl;
    } else if (D.DefaultDacl) {
        New.DaclPresent = true;
        New.Dacl = D.DefaultDacl;
    }

    // SACL: explicit, plus inheritable ACEs of the parent's SACL (audit and
    // label); a creator below medium integrity labels what it creates.
    if (Explicit.SaclPresent) {
        if (!NT_SUCCESS(Status = CheckCallerSacl(Explicit.Sacl, Token, Mode, false)))
            goto Out;
        CopyAces(&SaclList, Explicit.Sacl, COPY_ALL, 0);
    }
    if (Parent.SaclPresent && !(Explicit.Control & SE_SACL_PROTECTED))
        Inherit(&SaclList, Parent.Sacl, IsContainer, New.Owner, New.Group, GenericMapping);
    New.Control |= Explicit.Control & SE_SACL_PROTECTED;
    if (!(Explicit.Control & SE_SACL_PROTECTED))
        New.Control |= SE_SACL_AUTO_INHERITED;
    uint32_t Rid;
    bool Labelled = false;
    if (SaclList.Count) {
        if (!NT_SUCCESS(Status = ListToAcl(&SaclList, &BuiltSacl)))
            goto Out;
        Labelled = FindLabel(BuiltSacl, &Rid, NULL);
    }
    if (!Labelled && D.IntegrityRid < SECURITY_MANDATORY_MEDIUM_RID && RtlValidSid(D.Label)) {
        ListAppend(&SaclList, SYSTEM_MANDATORY_LABEL_ACE_TYPE, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, D.Label);
        if (BuiltSacl)
            ExFreePoolWithTag(BuiltSacl, SDTMP_TAG);
        BuiltSacl = NULL;
        if (!NT_SUCCESS(Status = ListToAcl(&SaclList, &BuiltSacl)))
            goto Out;
    }
    if (BuiltSacl) {
        New.SaclPresent = true;
        New.Sacl = BuiltSacl;
    } else if (Explicit.SaclPresent) {
        New.SaclPresent = true;      // explicit empty or NULL SACL
        New.Sacl = Explicit.Sacl;
    }

    Status = BuildFromParts(&New, SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_SACL_PROTECTED | SE_SACL_AUTO_INHERITED,
                            NewDescriptor);
Out:
    ListFree(&DaclList);
    ListFree(&SaclList);
    if (BuiltDacl)
        ExFreePoolWithTag(BuiltDacl, SDTMP_TAG);
    if (BuiltSacl)
        ExFreePoolWithTag(BuiltSacl, SDTMP_TAG);
    if (D.DefaultDacl)
        ExFreePoolWithTag(D.DefaultDacl, SDTMP_TAG);
    return Status;
}

// --- Query and set ---------------------------------------------------------------

ACCESS_MASK SeQuerySecurityAccessMask(SECURITY_INFORMATION Information)
{
    ACCESS_MASK A = 0;
    if (Information & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                       LABEL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION))
        A |= READ_CONTROL;
    if (Information & SACL_SECURITY_INFORMATION)
        A |= ACCESS_SYSTEM_SECURITY;
    return A;
}

ACCESS_MASK SeSetSecurityAccessMask(SECURITY_INFORMATION Information)
{
    ACCESS_MASK A = 0;
    if (Information & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION))
        A |= WRITE_OWNER;
    if (Information & (DACL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION))
        A |= WRITE_DAC;
    if (Information & SACL_SECURITY_INFORMATION)
        A |= ACCESS_SYSTEM_SECURITY;
    return A;
}

NTSTATUS SeQuerySecurityDescriptorInfo(PSECURITY_DESCRIPTOR ObjectDescriptor, SECURITY_INFORMATION Information,
                                       PSECURITY_DESCRIPTOR *Result)
{
    SD_PARTS P, Out;
    GetParts(ObjectDescriptor, &P);
    memset(&Out, 0, sizeof(Out));
    Out.Control = P.Control;
    if (Information & OWNER_SECURITY_INFORMATION)
        Out.Owner = P.Owner;
    if (Information & GROUP_SECURITY_INFORMATION)
        Out.Group = P.Group;
    if (Information & DACL_SECURITY_INFORMATION) {
        // An object without security behaves as if it had a NULL DACL.
        Out.DaclPresent = ObjectDescriptor ? P.DaclPresent : true;
        Out.Dacl = P.Dacl;
    }
    ACE_LIST Labels = { 0 };
    ACL *LabelAcl = NULL;
    if (Information & SACL_SECURITY_INFORMATION) {
        Out.SaclPresent = P.SaclPresent;
        Out.Sacl = P.Sacl;
    } else if (Information & (LABEL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION)) {
        if (Information & LABEL_SECURITY_INFORMATION)
            CopyAces(&Labels, P.Sacl, COPY_LABELS);
        if (Information & ATTRIBUTE_SECURITY_INFORMATION)
            CopyAces(&Labels, P.Sacl, COPY_RESOURCES);
        if (Labels.Count) {
            NTSTATUS Status = ListToAcl(&Labels, &LabelAcl);
            ListFree(&Labels);
            if (!NT_SUCCESS(Status))
                return Status;
            Out.SaclPresent = true;
            Out.Sacl = LabelAcl;
        }
    }
    NTSTATUS Status = BuildFromParts(&Out, SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED | SE_DACL_DEFAULTED |
                                               SE_SACL_DEFAULTED | SE_DACL_PROTECTED | SE_SACL_PROTECTED |
                                               SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED,
                                     Result);
    ListFree(&Labels);
    if (LabelAcl)
        ExFreePoolWithTag(LabelAcl, SDTMP_TAG);
    return Status;
}

NTSTATUS SeSetSecurityDescriptorInfo(PSECURITY_DESCRIPTOR ObjectDescriptor, SECURITY_INFORMATION Information,
                                     PSECURITY_DESCRIPTOR ModificationDescriptor, TOKEN *Token,
                                     const GENERIC_MAPPING *GenericMapping, KPROCESSOR_MODE Mode,
                                     PSECURITY_DESCRIPTOR *Result)
{
    SD_PARTS Cur, Mod;
    GetParts(ObjectDescriptor, &Cur);
    GetParts(ModificationDescriptor, &Mod);
    NTSTATUS Status = STATUS_SUCCESS;
    TOKEN_DEFAULTS D;
    bool HaveDefaults = false;
    ACE_LIST List = { 0 };
    ACL *NewSacl = NULL;

    // An object that had no security gets the caller's owner and group.
    if (!ObjectDescriptor) {
        if (!NT_SUCCESS(Status = ReadTokenDefaults(Token, &D)))
            return Status;
        HaveDefaults = true;
        Cur.Owner = D.Owner;
        Cur.Group = D.Group;
        Cur.DaclPresent = true;        // NULL DACL: same meaning as no security
        Cur.Dacl = NULL;
    }

    if (Information & OWNER_SECURITY_INFORMATION) {
        if (!Mod.Owner || !ValidOwner(Token, Mod.Owner, Mode)) {
            Status = STATUS_INVALID_OWNER;
            goto Out;
        }
        Cur.Owner = Mod.Owner;
    }
    if (Information & GROUP_SECURITY_INFORMATION) {
        if (!Mod.Group) {
            Status = STATUS_INVALID_PRIMARY_GROUP;
            goto Out;
        }
        Cur.Group = Mod.Group;
    }
    if (Information & DACL_SECURITY_INFORMATION) {
        Cur.DaclPresent = Mod.DaclPresent;
        Cur.Dacl = Mod.Dacl;
        Cur.Control &= ~(SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED);
        if (Information & PROTECTED_DACL_SECURITY_INFORMATION)
            Cur.Control |= SE_DACL_PROTECTED;
        else if (Information & UNPROTECTED_DACL_SECURITY_INFORMATION)
            Cur.Control &= ~SE_DACL_PROTECTED;
    }
    if (Information & SACL_SECURITY_INFORMATION) {
        if (!NT_SUCCESS(Status = CheckCallerSacl(Mod.Sacl, Token, Mode, true)))
            goto Out;
        Cur.SaclPresent = Mod.SaclPresent;
        Cur.Sacl = Mod.Sacl;
        if (Information & PROTECTED_SACL_SECURITY_INFORMATION)
            Cur.Control |= SE_SACL_PROTECTED;
        else if (Information & UNPROTECTED_SACL_SECURITY_INFORMATION)
            Cur.Control &= ~SE_SACL_PROTECTED;
    } else if (Information & (LABEL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION)) {
        // Replace the label and/or resource attribute ACEs, keep the rest
        // of the SACL.
        if (!NT_SUCCESS(Status = CheckCallerSacl(Mod.Sacl, Token, Mode, true)))
            goto Out;
        bool Labels = Information & LABEL_SECURITY_INFORMATION;
        bool Resources = Information & ATTRIBUTE_SECURITY_INFORMATION;
        if (Cur.Sacl) {
            uint32_t Off = sizeof(ACL);
            for (uint16_t i = 0; i < Cur.Sacl->AceCount; i++, Off += ACE_AT(Cur.Sacl, Off)->AceSize) {
                ACE_HEADER *H = ACE_AT(Cur.Sacl, Off);
                if ((Labels && H->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) ||
                    (Resources && H->AceType == SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE) || !CommonLayout(H->AceType))
                    continue;
                ListAppendLike(&List, H->AceType, H->AceFlags, ((ACCESS_ALLOWED_ACE *)H)->Mask, RtlAceSid(H), H,
                               false);
            }
        }
        if (Labels)
            CopyAces(&List, Mod.Sacl, COPY_LABELS);
        if (Resources)
            CopyAces(&List, Mod.Sacl, COPY_RESOURCES);
        if (!NT_SUCCESS(Status = ListToAcl(&List, &NewSacl)))
            goto Out;
        Cur.SaclPresent = true;
        Cur.Sacl = NewSacl;
    }
    (void)GenericMapping;
    Status = BuildFromParts(&Cur, SE_DACL_PROTECTED | SE_SACL_PROTECTED | SE_DACL_AUTO_INHERITED |
                                      SE_SACL_AUTO_INHERITED | SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED,
                            Result);
Out:
    ListFree(&List);
    if (NewSacl)
        ExFreePoolWithTag(NewSacl, SDTMP_TAG);
    if (HaveDefaults && D.DefaultDacl)
        ExFreePoolWithTag(D.DefaultDacl, SDTMP_TAG);
    return Status;
}

// --- Auto-inheritance --------------------------------------------------------------

NTSTATUS SeComputeInheritedSecurity(PSECURITY_DESCRIPTOR ParentDescriptor, PSECURITY_DESCRIPTOR ChildDescriptor,
                                    bool IsContainer, bool Force, const GENERIC_MAPPING *GenericMapping,
                                    PSECURITY_DESCRIPTOR *NewDescriptor)
{
    *NewDescriptor = NULL;
    if (!ChildDescriptor)
        return STATUS_SUCCESS;
    SD_PARTS Parent, Child;
    GetParts(ParentDescriptor, &Parent);
    GetParts(ChildDescriptor, &Child);
    ACE_LIST DaclList = { 0 }, SaclList = { 0 };
    ACL *BuiltDacl = NULL, *BuiltSacl = NULL;
    NTSTATUS Status = STATUS_SUCCESS;
    bool Changed = false;

    // DACL: a present, non-NULL, unprotected DACL that takes part in
    // auto-inheritance (or Force) gets its inherited ACEs recomputed.
    if (Child.DaclPresent && Child.Dacl && !(Child.Control & SE_DACL_PROTECTED) &&
        ((Child.Control & SE_DACL_AUTO_INHERITED) || Force)) {
        CopyExplicitAces(&DaclList, Child.Dacl);
        if (Parent.DaclPresent)
            Inherit(&DaclList, Parent.Dacl, IsContainer, Child.Owner, Child.Group, GenericMapping);
        if (!NT_SUCCESS(Status = ListToAcl(&DaclList, &BuiltDacl)))
            goto Out;
        Child.Dacl = BuiltDacl;
        Child.Control |= SE_DACL_AUTO_INHERITED;
        Changed = true;
    }
    // SACL: the same, with labels and resource attributes.
    if (!(Child.Control & SE_SACL_PROTECTED) && (Child.Control & SE_SACL_AUTO_INHERITED)) {
        CopyExplicitAces(&SaclList, Child.Sacl);
        if (Parent.SaclPresent)
            Inherit(&SaclList, Parent.Sacl, IsContainer, Child.Owner, Child.Group, GenericMapping);
        if (SaclList.Count || Child.SaclPresent) {
            if (!NT_SUCCESS(Status = ListToAcl(&SaclList, &BuiltSacl)))
                goto Out;
            Child.SaclPresent = true;
            Child.Sacl = BuiltSacl;
            Child.Control |= SE_SACL_AUTO_INHERITED;
            Changed = true;
        }
    }
    if (!Changed) {
        SeReferenceSecurityDescriptor(ChildDescriptor);
        *NewDescriptor = ChildDescriptor;
        goto Out;
    }
    Status = BuildFromParts(&Child, SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED | SE_DACL_DEFAULTED | SE_SACL_DEFAULTED |
                                        SE_DACL_PROTECTED | SE_SACL_PROTECTED | SE_DACL_AUTO_INHERITED |
                                        SE_SACL_AUTO_INHERITED,
                            NewDescriptor);
Out:
    ListFree(&DaclList);
    ListFree(&SaclList);
    if (BuiltDacl)
        ExFreePoolWithTag(BuiltDacl, SDTMP_TAG);
    if (BuiltSacl)
        ExFreePoolWithTag(BuiltSacl, SDTMP_TAG);
    return Status;
}

bool SeSameSecurityDescriptor(PSECURITY_DESCRIPTOR A, PSECURITY_DESCRIPTOR B)
{
    if (A == B)
        return true;
    if (!A || !B)
        return false;
    ULONG La = RtlLengthSecurityDescriptor(A), Lb = RtlLengthSecurityDescriptor(B);
    return La == Lb && memcmp(A, B, La) == 0;
}
