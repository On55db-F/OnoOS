// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Object manager and security reference monitor glue: each object's
// security descriptor (OBJECT_HEADER.SecurityDescriptor), access checks
// when a handle is created, security of new objects, and the security of
// the built-in namespace.
//
// As documented for NT (Microsoft Learn "Securable Objects", "Object
// Security"): unnamed objects of types that do not require security have
// no descriptor and can be opened with any valid right; named objects, and
// objects of types that require security (processes, threads, tokens,
// directories, symbolic links), get one when they are inserted.

#include <onoos/se.h>

extern KSPIN_LOCK ObpNamespaceLock;

// Guards OBJECT_HEADER.SecurityDescriptor and OB_FLAG_SECURITY_EXPLICIT.
static KSPIN_LOCK ObpSecurityLock;

PSECURITY_DESCRIPTOR ObGetObjectSecurity(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    KIRQL Old;
    KeAcquireSpinLock(&ObpSecurityLock, &Old);
    PSECURITY_DESCRIPTOR Sd = (H->Flags & OB_FLAG_SECURITY_EXPLICIT) ? NULL : H->SecurityDescriptor;
    SeReferenceSecurityDescriptor(Sd);
    KeReleaseSpinLock(&ObpSecurityLock, Old);
    return Sd;
}

void ObSetObjectSecurity(void *Object, PSECURITY_DESCRIPTOR NewDescriptor)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    KIRQL Old;
    KeAcquireSpinLock(&ObpSecurityLock, &Old);
    PSECURITY_DESCRIPTOR Previous = H->SecurityDescriptor;
    H->SecurityDescriptor = NewDescriptor;
    H->Flags &= ~OB_FLAG_SECURITY_EXPLICIT;
    KeReleaseSpinLock(&ObpSecurityLock, Old);
    SeReleaseSecurityDescriptor(Previous);
}

// Keeps the descriptor the creator passed in OBJECT_ATTRIBUTES (kernel
// memory) until the object is inserted.
NTSTATUS ObpCaptureCreationSecurity(void *Object, PSECURITY_DESCRIPTOR Explicit)
{
    PSECURITY_DESCRIPTOR Captured;
    NTSTATUS Status = SeCaptureSecurityDescriptor(Explicit, KernelMode, &Captured);
    if (!NT_SUCCESS(Status))
        return Status;
    OBJECT_HEADER *H = ObpHeader(Object);
    H->SecurityDescriptor = Captured;
    H->Flags |= OB_FLAG_SECURITY_EXPLICIT;
    return STATUS_SUCCESS;
}

void ObpDeleteObjectSecurity(OBJECT_HEADER *H)
{
    SeReleaseSecurityDescriptor(H->SecurityDescriptor);
    H->SecurityDescriptor = NULL;
}

bool ObpNeedsSecurity(void *Object)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    if (H->SecurityDescriptor && !(H->Flags & OB_FLAG_SECURITY_EXPLICIT))
        return false;                       // already assigned (ObAssignObjectSecurity)
    return H->Name.Length || (H->Flags & OB_FLAG_SECURITY_EXPLICIT) || H->Type->TypeInfo.SecurityRequired;
}

// Assigns the final descriptor, inheriting from Parent (a directory, or NULL).
NTSTATUS ObpAssignSecurity(void *Object, void *Parent, PSECURITY_DESCRIPTOR Explicit, TOKEN *Token,
                           KPROCESSOR_MODE Mode)
{
    if (!SeTokenObjectType)
        return STATUS_SUCCESS;              // before SeInitSystem: ObpSecureNamespace handles these
    OBJECT_HEADER *H = ObpHeader(Object);
    PSECURITY_DESCRIPTOR Pending = NULL;
    KIRQL Old;
    KeAcquireSpinLock(&ObpSecurityLock, &Old);
    if (H->Flags & OB_FLAG_SECURITY_EXPLICIT) {
        Pending = H->SecurityDescriptor;
        H->SecurityDescriptor = NULL;
        H->Flags &= ~OB_FLAG_SECURITY_EXPLICIT;
    }
    KeReleaseSpinLock(&ObpSecurityLock, Old);

    PSECURITY_DESCRIPTOR ParentSd = Parent ? ObGetObjectSecurity(Parent) : NULL;
    PSECURITY_DESCRIPTOR New;
    TOKEN *Creator = Token;
    if (!Creator)
        Creator = SeReferenceEffectiveToken();  // the client's, when impersonating
    NTSTATUS Status = SeAssignSecurity(ParentSd, Explicit ? Explicit : Pending, &New,
                                       H->Type == ObpDirectoryObjectType, Creator,
                                       &H->Type->TypeInfo.GenericMapping, Mode);
    if (!Token)
        ObDereferenceObject(Creator);
    SeReleaseSecurityDescriptor(ParentSd);
    SeReleaseSecurityDescriptor(Pending);
    if (!NT_SUCCESS(Status))
        return Status;
    ObSetObjectSecurity(Object, New);
    return STATUS_SUCCESS;
}

NTSTATUS ObAssignObjectSecurity(void *Object, PSECURITY_DESCRIPTOR ExplicitDescriptor, TOKEN *Token,
                                KPROCESSOR_MODE Mode)
{
    return ObpAssignSecurity(Object, ObpHeader(Object)->Directory, ExplicitDescriptor, Token, Mode);
}

ACCESS_MASK ObpMapAccess(OBJECT_TYPE *Type, ACCESS_MASK Desired);

NTSTATUS ObCheckObjectAccess(void *Object, ACCESS_MASK DesiredAccess, KPROCESSOR_MODE Mode, TOKEN *Token,
                             ACCESS_MASK *GrantedAccess)
{
    OBJECT_TYPE *Type = ObGetObjectType(Object);
    if (Mode == KernelMode || !SeTokenObjectType) {
        *GrantedAccess = ObpMapAccess(Type, DesiredAccess);
        return STATUS_SUCCESS;
    }
    TOKEN *Subject = Token;
    if (!Subject) {
        bool Impersonating;
        SECURITY_IMPERSONATION_LEVEL Level;
        Subject = SeReferenceEffectiveTokenEx(&Impersonating, &Level);
        if (Impersonating && Level < SecurityImpersonation) {
            // Identification and anonymous tokens only say who the client
            // is; they cannot be used to open objects.
            ObDereferenceObject(Subject);
            return STATUS_BAD_IMPERSONATION_LEVEL;
        }
    }
    PSECURITY_DESCRIPTOR Sd = ObGetObjectSecurity(Object);
    ACCESS_MASK Granted;
    NTSTATUS Status;
    bool Ok = SeAccessCheck(Sd, Subject, DesiredAccess, 0, &Type->TypeInfo.GenericMapping, UserMode, &Granted,
                            &Status, NULL);
    SeReleaseSecurityDescriptor(Sd);
    if (!Token)
        ObDereferenceObject(Subject);
    if (!Ok)
        return Status;
    if (Type->TypeInfo.ValidAccessMask)
        Granted &= Type->TypeInfo.ValidAccessMask | ACCESS_SYSTEM_SECURITY;
    *GrantedAccess = Granted;
    return STATUS_SUCCESS;
}

// --- Security of the built-in namespace ------------------------------------------

// Owner Administrators, group SYSTEM. Everyone: read and execute (query and
// traverse), plus the given rights. SYSTEM and Administrators: everything.
static PSECURITY_DESCRIPTOR NamespaceDescriptor(ACCESS_MASK WorldExtra)
{
    uint8_t Buffer[256];
    ACL *Dacl = (ACL *)Buffer;
    RtlCreateAcl(Dacl, sizeof(Buffer), ACL_REVISION);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_READ | GENERIC_EXECUTE | WorldExtra, SeWorldSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeLocalSystemSid);
    RtlAddAccessAllowedAce(Dacl, ACL_REVISION, GENERIC_ALL, SeAliasAdminsSid);
    SECURITY_DESCRIPTOR Abs;
    RtlCreateSecurityDescriptor(&Abs, SECURITY_DESCRIPTOR_REVISION);
    RtlSetOwnerSecurityDescriptor(&Abs, SeAliasAdminsSid, false);
    RtlSetGroupSecurityDescriptor(&Abs, SeLocalSystemSid, false);
    RtlSetDaclSecurityDescriptor(&Abs, true, Dacl, false);
    PSECURITY_DESCRIPTOR Sd;
    if (!NT_SUCCESS(SepMakeCountedDescriptor(&Abs, &Sd)))
        KeBugCheck(KE_STOP_SECURITY_SYSTEM, 0, 20, 0, 0);
    return Sd;
}

// Gives Sd to Object and to everything below it that has no descriptor yet.
static void SecureTree(void *Object, PSECURITY_DESCRIPTOR Sd, int Depth)
{
    OBJECT_HEADER *H = ObpHeader(Object);
    if (!H->SecurityDescriptor) {
        SeReferenceSecurityDescriptor(Sd);
        ObSetObjectSecurity(Object, Sd);
    }
    if (H->Type != ObpDirectoryObjectType || Depth > 8)
        return;
    OBJECT_DIRECTORY *Dir = Object;
    for (unsigned b = 0; b < OB_DIRECTORY_BUCKETS; b++) {
        // Boot time, single thread: the namespace does not change under us,
        // but take the lock to read the chains anyway.
        unsigned Index = 0;
        for (;;) {
            KIRQL Old;
            KeAcquireSpinLock(&ObpNamespaceLock, &Old);
            OBJECT_HEADER *C = Dir->Buckets[b];
            for (unsigned i = 0; C && i < Index; i++)
                C = C->NextInBucket;
            if (C)
                ObReferenceObject(C + 1);
            KeReleaseSpinLock(&ObpNamespaceLock, Old);
            if (!C)
                break;
            SecureTree(C + 1, Sd, Depth + 1);
            ObDereferenceObject(C + 1);
            Index++;
        }
    }
}

void ObpSecureNamespace(void)
{
    // \BaseNamedObjects: everyone may create objects and subdirectories.
    UNICODE_STRING Name = RTL_CONSTANT_STRING(u"\\BaseNamedObjects");
    void *Bno;
    if (NT_SUCCESS(ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, 0, ObpDirectoryObjectType, KernelMode,
                                           NULL, &Bno))) {
        ObSetObjectSecurity(Bno, NamespaceDescriptor(DIRECTORY_CREATE_OBJECT | DIRECTORY_CREATE_SUBDIRECTORY));
        ObDereferenceObject(Bno);
    }
    // Everything else: read-only for everyone.
    PSECURITY_DESCRIPTOR Sd = NamespaceDescriptor(0);
    SecureTree(ObpRootDirectoryObject, Sd, 0);
    SeReleaseSecurityDescriptor(Sd);
}
