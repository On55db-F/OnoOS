// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Security system services: NtOpenProcessToken(Ex), NtOpenThreadToken(Ex),
// NtQueryInformationToken, NtSetInformationToken, NtAdjustTokenPrivileges,
// NtDuplicateToken, NtAccessCheck, NtPrivilegeCheck, NtQuerySecurityObject
// and NtSetSecurityObject. Semantics follow the Microsoft Learn
// documentation of the matching Nt*/Zw* routines and of the Win32 functions
// built on them (OpenProcessToken, GetTokenInformation, AdjustTokenPrivileges,
// AccessCheck, PrivilegeCheck, Get/SetKernelObjectSecurity).
//
// Every user pointer is accessed with MmCopyFromUser / MmCopyToUser; data
// is captured into kernel memory before it is checked.

#include "sep.h"

NTSTATUS SepSetTokenDefaultDacl(TOKEN *Token, const ACL *Dacl);

NTSTATUS SepReturnHandle(HANDLE *UserHandle, HANDLE Handle)
{
    NTSTATUS Status = MmCopyToUser(UserHandle, &Handle, sizeof(Handle));
    if (!NT_SUCCESS(Status))
        ObCloseHandle(Handle, UserMode);
    return Status;
}

NTSTATUS SepReferenceToken(HANDLE Handle, ACCESS_MASK Access, TOKEN **Token)
{
    return ObReferenceObjectByHandle(Handle, Access, SeTokenObjectType, UserMode, (void **)Token, NULL);
}

NTSTATUS SepCaptureSid(const void *User, uint8_t Buffer[SECURITY_MAX_SID_SIZE])
{
    NTSTATUS Status = MmCopyFromUser(Buffer, User, 8);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!RtlValidSid(Buffer))
        return STATUS_INVALID_SID;
    uint32_t Length = RtlLengthSid(Buffer);
    if (!NT_SUCCESS(Status = MmCopyFromUser(Buffer, User, Length)))
        return Status;
    return RtlValidSid(Buffer) && RtlLengthSid(Buffer) == Length ? STATUS_SUCCESS : STATUS_INVALID_SID;
}

NTSTATUS SepCaptureAcl(const void *User, ACL **Acl)
{
    ACL Head;
    NTSTATUS Status = MmCopyFromUser(&Head, User, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head.AclSize < sizeof(ACL))
        return STATUS_INVALID_ACL;
    ACL *Copy = ExAllocatePoolWithTag(Head.AclSize, SVC_TAG);
    if (!Copy)
        return STATUS_INSUFFICIENT_RESOURCES;
    if (!NT_SUCCESS(Status = MmCopyFromUser(Copy, User, Head.AclSize)) ||
        (Copy->AclSize != Head.AclSize && (Status = STATUS_INVALID_ACL)) ||
        (!RtlValidAcl(Copy) && (Status = STATUS_INVALID_ACL))) {
        ExFreePoolWithTag(Copy, SVC_TAG);
        return Status;
    }
    *Acl = Copy;
    return STATUS_SUCCESS;
}

NTSTATUS SepCaptureGroups(const TOKEN_GROUPS *User, bool Optional, SEP_CAPTURED_GROUPS *Groups)
{
    memset(Groups, 0, sizeof(*Groups));
    if (!User)
        return Optional ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    uint32_t Count;
    NTSTATUS Status = MmCopyFromUser(&Count, User, sizeof(Count));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Count > MAX_GROUPS)
        return STATUS_INVALID_PARAMETER;
    if (!Count)
        return STATUS_SUCCESS;
    size_t Size = Count * (sizeof(SID_AND_ATTRIBUTES) + SECURITY_MAX_SID_SIZE);
    uint8_t *Block = ExAllocatePoolZero(Size, SVC_TAG);
    if (!Block)
        return STATUS_INSUFFICIENT_RESOURCES;
    SID_AND_ATTRIBUTES *Entries = (SID_AND_ATTRIBUTES *)Block;
    uint8_t (*Sids)[SECURITY_MAX_SID_SIZE] = (void *)(Entries + Count);
    // The entries first (as one copy), then each SID they point to.
    Status = MmCopyFromUser(Entries, (const uint8_t *)User + offsetof(TOKEN_GROUPS, Groups),
                            Count * sizeof(SID_AND_ATTRIBUTES));
    for (uint32_t i = 0; NT_SUCCESS(Status) && i < Count; i++) {
        Status = SepCaptureSid(Entries[i].Sid, Sids[i]);
        Entries[i].Sid = Sids[i];
    }
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Block, SVC_TAG);
        return Status;
    }
    Groups->Count = Count;
    Groups->Entries = Entries;
    Groups->Block = Block;
    return STATUS_SUCCESS;
}

void SepReleaseGroups(SEP_CAPTURED_GROUPS *Groups)
{
    if (Groups->Block)
        ExFreePoolWithTag(Groups->Block, SVC_TAG);
    memset(Groups, 0, sizeof(*Groups));
}

NTSTATUS SepCapturePrivileges(const TOKEN_PRIVILEGES *User, uint32_t Max, uint32_t *Count,
                              LUID_AND_ATTRIBUTES **Privileges)
{
    *Count = 0;
    *Privileges = NULL;
    if (!User)
        return STATUS_SUCCESS;
    uint32_t N;
    NTSTATUS Status = MmCopyFromUser(&N, User, sizeof(N));
    if (!NT_SUCCESS(Status))
        return Status;
    if (N > Max)
        return STATUS_INVALID_PARAMETER;
    if (!N)
        return STATUS_SUCCESS;
    LUID_AND_ATTRIBUTES *P = ExAllocatePoolWithTag(N * sizeof(LUID_AND_ATTRIBUTES), SVC_TAG);
    if (!P)
        return STATUS_INSUFFICIENT_RESOURCES;
    Status = MmCopyFromUser(P, (const uint8_t *)User + offsetof(TOKEN_PRIVILEGES, Privileges),
                            N * sizeof(LUID_AND_ATTRIBUTES));
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(P, SVC_TAG);
        return Status;
    }
    *Count = N;
    *Privileges = P;
    return STATUS_SUCCESS;
}

// --- Opening tokens -----------------------------------------------------------

NTSTATUS NtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes,
                              HANDLE *TokenHandle)
{
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (HandleAttributes & ~(OBJ_INHERIT | OBJ_FORCE_ACCESS_CHECK))
        return STATUS_INVALID_PARAMETER;
    EPROCESS *Process;
    Status = ObReferenceObjectByHandle(ProcessHandle, PROCESS_QUERY_LIMITED_INFORMATION, PsProcessType, UserMode,
                                       (void **)&Process, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN *Token = Process->Token;
    if (Token)
        ObReferenceObject(Token);
    ObDereferenceObject(Process);
    if (!Token)
        return STATUS_NO_TOKEN;

    HANDLE Handle;
    Status = ObOpenObjectByPointer(Token, HandleAttributes, DesiredAccess, SeTokenObjectType, UserMode, &Handle);
    ObDereferenceObject(Token);
    if (!NT_SUCCESS(Status))
        return Status;
    return SepReturnHandle(TokenHandle, Handle);
}

NTSTATUS NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, HANDLE *TokenHandle)
{
    return NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, 0, TokenHandle);
}

NTSTATUS NtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf,
                             ULONG HandleAttributes, HANDLE *TokenHandle)
{
    NTSTATUS Status = MmProbeForWrite(TokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    if (HandleAttributes & ~(OBJ_INHERIT | OBJ_FORCE_ACCESS_CHECK))
        return STATUS_INVALID_PARAMETER;
    ETHREAD *Thread;
    Status = ObReferenceObjectByHandle(ThreadHandle, THREAD_QUERY_LIMITED_INFORMATION, PsThreadType, UserMode,
                                       (void **)&Thread, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    SECURITY_IMPERSONATION_LEVEL Level;
    bool Dynamic;
    TOKEN *Token = SeReferenceThreadTokenEx(Thread, &Level, &Dynamic);
    ObDereferenceObject(Thread);
    if (!Token)
        return STATUS_NO_TOKEN;
    if (Level == SecurityAnonymous) {
        ObDereferenceObject(Token);
        return STATUS_CANT_OPEN_ANONYMOUS;
    }
    if (Dynamic) {
        // A dynamically tracked client's live token is never handed out:
        // the caller gets a copy at the level the thread acts at, under the
        // live token's own descriptor.
        TOKEN *Copy;
        Status = SeDuplicateToken(Token, TokenImpersonation, Level, false, &Copy);
        if (NT_SUCCESS(Status))
            ObSetObjectSecurity(Copy, ObGetObjectSecurity(Token));
        ObDereferenceObject(Token);
        if (!NT_SUCCESS(Status))
            return Status;
        Token = Copy;
    }
    // OpenAsSelf: the check is made with the process's own token, not with
    // the client's the thread may be impersonating.
    TOKEN *Subject = OpenAsSelf ? SeReferencePrimaryToken() : NULL;
    HANDLE Handle;
    Status = ObOpenObjectByPointerAs(Token, HandleAttributes, DesiredAccess, SeTokenObjectType, UserMode, Subject,
                                     &Handle);
    if (Subject)
        ObDereferenceObject(Subject);
    ObDereferenceObject(Token);
    if (!NT_SUCCESS(Status))
        return Status;
    return SepReturnHandle(TokenHandle, Handle);
}

NTSTATUS NtOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, HANDLE *TokenHandle)
{
    return NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, 0, TokenHandle);
}

// --- Querying -----------------------------------------------------------------

// Writes a TOKEN_GROUPS-like array of SID_AND_ATTRIBUTES at Out (Count
// entries), the SIDs after it. Pointers are user addresses (UserBase is the
// user address of Base). Returns the bytes needed from Offset on.
typedef struct {
    uint8_t *Base;              // kernel buffer
    uint64_t UserBase;
    uint32_t Length;            // kernel buffer size
    uint32_t Needed;
} INFO_OUT;

static void *Reserve(INFO_OUT *O, uint32_t Bytes, uint32_t Align)
{
    O->Needed = (O->Needed + Align - 1) & ~(Align - 1);
    uint32_t At = O->Needed;
    O->Needed += Bytes;
    return O->Needed <= O->Length ? O->Base + At : NULL;
}

static void *PutSid(INFO_OUT *O, PSID Sid)
{
    uint32_t L = RtlLengthSid(Sid);
    uint8_t *P = Reserve(O, L, 4);
    if (!P)
        return NULL;
    memcpy(P, Sid, L);
    return (void *)(O->UserBase + (uint64_t)(P - O->Base));
}

static void PutValue(INFO_OUT *O, const void *Value, uint32_t Size)
{
    void *P = Reserve(O, Size, 4);
    if (P)
        memcpy(P, Value, Size);
}

static void *UserAddress(INFO_OUT *O, void *Kernel)
{
    return Kernel ? (void *)(O->UserBase + (uint64_t)((uint8_t *)Kernel - O->Base)) : NULL;
}

// An array of SID_AND_ATTRIBUTES and the SIDs after it. Returns the array
// (kernel address, NULL if it does not fit).
static SID_AND_ATTRIBUTES *PutSidArray(INFO_OUT *O, const SID_AND_ATTRIBUTES *List, uint32_t Count)
{
    SID_AND_ATTRIBUTES *Entries = Reserve(O, Count * sizeof(SID_AND_ATTRIBUTES), 8);
    for (uint32_t i = 0; i < Count; i++) {
        void *UserSid = PutSid(O, List[i].Sid);
        if (Entries) {
            Entries[i].Sid = UserSid;
            Entries[i].Attributes = List[i].Attributes;
        }
    }
    return Entries;
}

// A TOKEN_GROUPS.
static void PutSidList(INFO_OUT *O, const SID_AND_ATTRIBUTES *List, uint32_t Count)
{
    uint32_t *Header = Reserve(O, 8, 8);
    if (Header)
        Header[0] = Count, Header[1] = 0;
    PutSidArray(O, List, Count);
}

// Token lock held.
static void PutGroups(INFO_OUT *O, TOKEN *T, uint32_t First, uint32_t Count)
{
    PutSidList(O, T->UserAndGroups + First, Count);
}

// A CLAIM_SECURITY_ATTRIBUTES_INFORMATION from the token's block. Token
// lock held.
static void PutClaims(INFO_OUT *O, const SEP_CLAIMS *Claims)
{
    uint32_t Count = Claims ? Claims->Count : 0;
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION *Info = Reserve(O, sizeof(*Info), 8);
    CLAIM_SECURITY_ATTRIBUTE_V1 *A = Reserve(O, Count * sizeof(*A), 8);
    if (Info) {
        Info->Version = CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1;
        Info->Reserved = 0;
        Info->AttributeCount = Count;
        Info->pAttributeV1 = Count ? UserAddress(O, A) : NULL;
    }
    const uint8_t *Base = (const uint8_t *)Claims;
    for (uint32_t i = 0; i < Count; i++) {
        const SEP_CLAIM *C = &Claims->Claims[i];
        uint8_t *Name = Reserve(O, C->NameBytes + 2, 2);
        if (Name) {
            memcpy(Name, Base + C->NameOffset, C->NameBytes);
            Name[C->NameBytes] = Name[C->NameBytes + 1] = 0;
        }
        bool Inline = C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64 || C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64 ||
                      C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN;
        // Values: inline integers, or an array of pointers / octet string
        // descriptors followed by the data.
        uint32_t Entry = Inline ? 8 : C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING ? sizeof(void *)
                                                                                     : sizeof(CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE);
        uint8_t *Values = Reserve(O, C->ValueCount * Entry, 8);
        for (uint32_t v = 0; v < C->ValueCount; v++) {
            const uint8_t *Slot = Base + C->ValuesOffset + 8 * v;
            if (Inline) {
                if (Values)
                    memcpy(Values + 8 * v, Slot, 8);
                continue;
            }
            uint32_t Off, Len;
            memcpy(&Off, Slot, 4);
            memcpy(&Len, Slot + 4, 4);
            bool String = C->Type == CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING;
            uint8_t *Data = Reserve(O, Len + (String ? 2 : 0), String ? 2 : 4);
            if (Data) {
                memcpy(Data, Base + Off, Len);
                if (String)
                    Data[Len] = Data[Len + 1] = 0;
            }
            if (!Values)
                continue;
            if (String) {
                void *P = UserAddress(O, Data);
                memcpy(Values + Entry * v, &P, sizeof(P));
            } else {
                CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE Ov = { UserAddress(O, Data), Len };
                memcpy(Values + Entry * v, &Ov, sizeof(Ov));
            }
        }
        if (A) {
            A[i].Name = UserAddress(O, Name);
            A[i].ValueType = C->Type;
            A[i].Reserved = 0;
            A[i].Flags = C->Flags;
            A[i].ValueCount = C->ValueCount;
            A[i].Values.pUint64 = UserAddress(O, Values);
        }
    }
}

// Token lock held.
static NTSTATUS BuildInformation(TOKEN *T, TOKEN_INFORMATION_CLASS Class, INFO_OUT *O)
{
    uint32_t U32;
    switch (Class) {
    case TokenUser: {
        SID_AND_ATTRIBUTES *E = Reserve(O, sizeof(TOKEN_USER), 8);
        void *Sid = PutSid(O, T->UserAndGroups[0].Sid);
        if (E)
            E->Sid = Sid, E->Attributes = T->UserAndGroups[0].Attributes;
        return STATUS_SUCCESS;
    }
    case TokenGroups:
        PutGroups(O, T, 1, T->UserAndGroupCount - 1);
        return STATUS_SUCCESS;
    case TokenRestrictedSids:
        PutSidList(O, T->RestrictedSids, T->RestrictedSidCount);
        return STATUS_SUCCESS;
    case TokenGroupsAndPrivileges: {
        TOKEN_GROUPS_AND_PRIVILEGES *G = Reserve(O, sizeof(*G), 8);
        uint32_t Start = O->Needed;
        SID_AND_ATTRIBUTES *Sids = PutSidArray(O, T->UserAndGroups, T->UserAndGroupCount);
        uint32_t SidLength = O->Needed - Start;
        Start = O->Needed;
        SID_AND_ATTRIBUTES *Restricted = PutSidArray(O, T->RestrictedSids, T->RestrictedSidCount);
        uint32_t RestrictedLength = O->Needed - Start;
        uint32_t N = 0;
        for (uint32_t i = 0; i < T->PrivilegeCount; i++)
            N += !(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED);
        LUID_AND_ATTRIBUTES *P = Reserve(O, N * sizeof(LUID_AND_ATTRIBUTES), 4);
        for (uint32_t i = 0, j = 0; P && i < T->PrivilegeCount; i++)
            if (!(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED))
                P[j++] = T->Privileges[i];
        if (G) {
            G->SidCount = T->UserAndGroupCount;
            G->SidLength = SidLength;
            G->Sids = UserAddress(O, Sids);
            G->RestrictedSidCount = T->RestrictedSidCount;
            G->RestrictedSidLength = RestrictedLength;
            G->RestrictedSids = T->RestrictedSidCount ? UserAddress(O, Restricted) : NULL;
            G->PrivilegeCount = N;
            G->PrivilegeLength = N * (uint32_t)sizeof(LUID_AND_ATTRIBUTES);
            G->Privileges = N ? UserAddress(O, P) : NULL;
            G->AuthenticationId = T->AuthenticationId;
        }
        return STATUS_SUCCESS;
    }
    case TokenOrigin:
        PutValue(O, &T->OriginatingLogonSession, sizeof(LUID));
        return STATUS_SUCCESS;
    case TokenLogonSid: {
        // The logon SID groups (S-1-5-5-X-Y, SE_GROUP_LOGON_ID).
        uint32_t N = 0, First = 0;
        for (uint32_t i = 1; i < T->UserAndGroupCount; i++)
            if ((T->UserAndGroups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID && !N++)
                First = i;
        if (!N)
            return STATUS_NOT_FOUND;
        uint32_t *Header = Reserve(O, 8, 8);
        SID_AND_ATTRIBUTES *Entries = Reserve(O, N * sizeof(SID_AND_ATTRIBUTES), 8);
        if (Header)
            Header[0] = N, Header[1] = 0;
        for (uint32_t i = First, j = 0; j < N; i++) {
            if ((T->UserAndGroups[i].Attributes & SE_GROUP_LOGON_ID) != SE_GROUP_LOGON_ID)
                continue;
            void *Sid = PutSid(O, T->UserAndGroups[i].Sid);
            if (Entries)
                Entries[j].Sid = Sid, Entries[j].Attributes = T->UserAndGroups[i].Attributes;
            j++;
        }
        return STATUS_SUCCESS;
    }
    case TokenPrivileges: {
        uint32_t N = 0;
        for (uint32_t i = 0; i < T->PrivilegeCount; i++)
            N += !(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED);
        uint32_t *Count = Reserve(O, 4, 4);
        LUID_AND_ATTRIBUTES *E = Reserve(O, N * sizeof(LUID_AND_ATTRIBUTES), 4);
        if (Count)
            *Count = N;
        for (uint32_t i = 0, j = 0; E && i < T->PrivilegeCount; i++)
            if (!(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED))
                E[j++] = T->Privileges[i];
        return STATUS_SUCCESS;
    }
    case TokenOwner:
    case TokenPrimaryGroup: {
        void **P = Reserve(O, sizeof(void *), 8);
        void *Sid = PutSid(O, T->UserAndGroups[Class == TokenOwner ? T->DefaultOwnerIndex : T->PrimaryGroupIndex].Sid);
        if (P)
            *P = Sid;
        return STATUS_SUCCESS;
    }
    case TokenDefaultDacl: {
        void **P = Reserve(O, sizeof(void *), 8);
        void *Acl = NULL;
        if (T->DefaultDacl) {
            uint8_t *A = Reserve(O, T->DefaultDacl->AclSize, 4);
            if (A) {
                memcpy(A, T->DefaultDacl, T->DefaultDacl->AclSize);
                Acl = (void *)(O->UserBase + (uint64_t)(A - O->Base));
            }
        }
        if (P)
            *P = Acl;
        return STATUS_SUCCESS;
    }
    case TokenSource:
        PutValue(O, &T->Source, sizeof(T->Source));
        return STATUS_SUCCESS;
    case TokenType:
        U32 = T->TokenType;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenImpersonationLevel:
        if (T->TokenType != TokenImpersonation)
            return STATUS_INVALID_INFO_CLASS;
        U32 = T->ImpersonationLevel;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenStatistics: {
        TOKEN_STATISTICS S = { 0 };
        S.TokenId = T->TokenId;
        S.AuthenticationId = T->AuthenticationId;
        S.ExpirationTime.QuadPart = INT64_MAX;
        S.TokenType = T->TokenType;
        S.ImpersonationLevel = T->ImpersonationLevel;
        S.GroupCount = T->UserAndGroupCount - 1;
        for (uint32_t i = 0; i < T->PrivilegeCount; i++)
            S.PrivilegeCount += !(T->Privileges[i].Attributes & SE_PRIVILEGE_REMOVED);
        S.ModifiedId = T->ModifiedId;
        PutValue(O, &S, sizeof(S));
        return STATUS_SUCCESS;
    }
    case TokenSessionId:
        PutValue(O, &T->SessionId, 4);
        return STATUS_SUCCESS;
    case TokenElevationType:
        U32 = T->ElevationType;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenElevation: {
        U32 = 0;
        for (uint32_t i = 1; i < T->UserAndGroupCount; i++)
            if ((T->UserAndGroups[i].Attributes & SE_GROUP_ENABLED) &&
                RtlEqualSid(T->UserAndGroups[i].Sid, SeAliasAdminsSid))
                U32 = 1;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    }
    case TokenIntegrityLevel: {
        if (T->IntegrityLevelIndex == UINT32_MAX)
            return STATUS_INVALID_PARAMETER;
        SID_AND_ATTRIBUTES *E = Reserve(O, sizeof(TOKEN_MANDATORY_LABEL), 8);
        void *Sid = PutSid(O, T->UserAndGroups[T->IntegrityLevelIndex].Sid);
        if (E)
            E->Sid = Sid, E->Attributes = T->UserAndGroups[T->IntegrityLevelIndex].Attributes;
        return STATUS_SUCCESS;
    }
    case TokenMandatoryPolicy:
        PutValue(O, &T->MandatoryPolicy, 4);
        return STATUS_SUCCESS;
    case TokenHasRestrictions:
        U32 = (T->TokenFlags & SEP_TOKEN_FILTERED) != 0;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenSandBoxInert:
        U32 = (T->TokenFlags & SEP_TOKEN_SANDBOX_INERT) != 0;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenIsAppContainer:
        U32 = T->AppContainerSid != NULL;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    case TokenAppContainerNumber:
        PutValue(O, &T->AppContainerNumber, 4);
        return STATUS_SUCCESS;
    case TokenSecurityAttributes:
        PutClaims(O, T->Claims);
        return STATUS_SUCCESS;
    case TokenCapabilities:
        PutSidList(O, T->Capabilities, T->CapabilityCount);
        return STATUS_SUCCESS;
    case TokenAppContainerSid: {
        PSID *E = Reserve(O, sizeof(TOKEN_APPCONTAINER_INFORMATION), 8);
        void *Sid = T->AppContainerSid ? PutSid(O, T->AppContainerSid) : NULL;
        if (E)
            *E = Sid;
        return STATUS_SUCCESS;
    }
    case TokenVirtualizationAllowed:
    case TokenVirtualizationEnabled:
    case TokenUIAccess:
        U32 = 0;
        PutValue(O, &U32, 4);
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

// TokenLinkedToken: a handle to the other token of an elevation pair. A
// caller with SeTcbPrivilege gets the token itself; others get an
// identification-level copy, enough to look at it but not to act as it
// (Microsoft Learn, TOKEN_LINKED_TOKEN).
static NTSTATUS QueryLinkedToken(TOKEN *Token, void *Information, ULONG Length, ULONG *ReturnLength)
{
    ULONG Needed = sizeof(TOKEN_LINKED_TOKEN);
    NTSTATUS Status = MmCopyToUser(ReturnLength, &Needed, sizeof(Needed));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Length < Needed)
        return STATUS_BUFFER_TOO_SMALL;
    TOKEN *Linked = SeReferenceLinkedToken(Token);
    if (!Linked)
        return STATUS_NO_SUCH_LOGON_SESSION;
    HANDLE Handle;
    // The token itself only to a trusted caller (SeTcbPrivilege) that is not
    // itself restricted. Going from a limited token up to its full token is
    // otherwise never more than an identification-level copy.
    TOKEN *Caller = SeReferenceEffectiveToken();
    bool Trusted = !SeTokenIsRestricted(Caller) && !(Caller->TokenFlags & SEP_TOKEN_FILTERED) &&
                   SePrivilegeEnabled(Caller, SeLuid(SE_TCB_PRIVILEGE), UserMode);
    ObDereferenceObject(Caller);
    if (Trusted) {
        Status = ObOpenObjectByPointer(Linked, 0, MAXIMUM_ALLOWED, SeTokenObjectType, UserMode, &Handle);
    } else {
        TOKEN *Copy;
        Status = SeDuplicateToken(Linked, TokenImpersonation, SecurityIdentification, false, &Copy);
        if (NT_SUCCESS(Status)) {
            TOKEN *Caller = SeReferenceEffectiveToken();
            Status = ObAssignObjectSecurity(Copy, NULL, Caller, KernelMode);
            ObDereferenceObject(Caller);
            if (NT_SUCCESS(Status))
                Status = ObInsertObject(Copy, MAXIMUM_ALLOWED, UserMode, &Handle);   // consumes the reference
            else
                ObDereferenceObject(Copy);
        }
    }
    ObDereferenceObject(Linked);
    if (!NT_SUCCESS(Status))
        return Status;
    TOKEN_LINKED_TOKEN Result = { Handle };
    if (!NT_SUCCESS(Status = MmCopyToUser(Information, &Result, sizeof(Result))))
        ObCloseHandle(Handle, UserMode);
    return Status;
}

NTSTATUS NtQueryInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS Class, void *Information,
                                 ULONG Length, ULONG *ReturnLength)
{
    NTSTATUS Status = MmProbeForWrite(ReturnLength, sizeof(ULONG), sizeof(ULONG));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Length > MAX_INFO_BYTES)
        Length = MAX_INFO_BYTES;
    if (Length && !NT_SUCCESS(Status = MmProbeForWrite(Information, Length, 4)))
        return Status;
    TOKEN *Token;
    Status = SepReferenceToken(TokenHandle, Class == TokenSource ? TOKEN_QUERY_SOURCE : TOKEN_QUERY, &Token);
    if (!NT_SUCCESS(Status))
        return Status;
    if (Class == TokenLinkedToken) {
        Status = QueryLinkedToken(Token, Information, Length, ReturnLength);
        ObDereferenceObject(Token);
        return Status;
    }

    INFO_OUT O = { 0 };
    O.UserBase = (uint64_t)Information;
    O.Length = Length;
    if (Length && !(O.Base = ExAllocatePoolZero(Length, SVC_TAG))) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    Status = BuildInformation(Token, Class, &O);
    KeReleaseSpinLock(&Token->Lock, Old);
    ObDereferenceObject(Token);

    if (NT_SUCCESS(Status)) {
        NTSTATUS CopyStatus = MmCopyToUser(ReturnLength, &O.Needed, sizeof(ULONG));
        if (O.Needed > Length)
            Status = STATUS_BUFFER_TOO_SMALL;
        else
            CopyStatus = NT_SUCCESS(CopyStatus) ? MmCopyToUser(Information, O.Base, O.Needed) : CopyStatus;
        if (!NT_SUCCESS(CopyStatus))
            Status = CopyStatus;
    }
    if (O.Base)
        ExFreePoolWithTag(O.Base, SVC_TAG);
    return Status;
}

// --- Changing tokens --------------------------------------------------------------

// Index of Sid in the token's user and groups (not the integrity label), or -1.
static int32_t FindTokenSid(TOKEN *T, PSID Sid, bool OwnerCapable)
{
    for (uint32_t i = 0; i < T->UserAndGroupCount; i++) {
        uint32_t A = T->UserAndGroups[i].Attributes;
        if ((A & SE_GROUP_INTEGRITY) || (OwnerCapable && i && !(A & SE_GROUP_OWNER)))
            continue;
        if (RtlEqualSid(T->UserAndGroups[i].Sid, Sid))
            return (int32_t)i;
    }
    return -1;
}

NTSTATUS NtSetInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS Class, void *Information, ULONG Length)
{
    ACCESS_MASK Access = TOKEN_ADJUST_DEFAULT;
    if (Class == TokenSessionId)
        Access |= TOKEN_ADJUST_SESSIONID;
    TOKEN *Token;
    NTSTATUS Status = SepReferenceToken(TokenHandle, Access, &Token);
    if (!NT_SUCCESS(Status))
        return Status;
    uint8_t Sid[SECURITY_MAX_SID_SIZE];
    void *Pointer = NULL;
    uint32_t Value = 0;
    KIRQL Old;

    switch (Class) {
    case TokenOwner:
    case TokenPrimaryGroup: {
        if (Length < sizeof(void *)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Pointer, Information, sizeof(Pointer))) ||
            !NT_SUCCESS(Status = SepCaptureSid(Pointer, Sid)))
            break;
        KeAcquireSpinLock(&Token->Lock, &Old);
        int32_t Index = FindTokenSid(Token, Sid, Class == TokenOwner);
        if (Index < 0) {
            Status = Class == TokenOwner ? STATUS_INVALID_OWNER : STATUS_INVALID_PRIMARY_GROUP;
        } else {
            if (Class == TokenOwner)
                Token->DefaultOwnerIndex = (uint32_t)Index;
            else
                Token->PrimaryGroupIndex = (uint32_t)Index;
            Token->ModifiedId = SeAllocateLuid();
        }
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    }
    case TokenDefaultDacl: {
        if (Length < sizeof(void *)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Pointer, Information, sizeof(Pointer))))
            break;
        ACL *Acl = NULL;
        if (Pointer && !NT_SUCCESS(Status = SepCaptureAcl(Pointer, &Acl)))
            break;
        Status = SepSetTokenDefaultDacl(Token, Acl);
        if (Acl)
            ExFreePoolWithTag(Acl, SVC_TAG);
        break;
    }
    case TokenIntegrityLevel: {
        TOKEN_MANDATORY_LABEL Label;
        if (Length < sizeof(Label)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Label, Information, sizeof(Label))) ||
            !NT_SUCCESS(Status = SepCaptureSid(Label.Label.Sid, Sid)))
            break;
        static const SID_IDENTIFIER_AUTHORITY Mandatory = SECURITY_MANDATORY_LABEL_AUTHORITY;
        SID *New = (SID *)Sid;
        if (New->SubAuthorityCount != 1 || memcmp(&New->IdentifierAuthority, &Mandatory, sizeof(Mandatory))) {
            Status = STATUS_INVALID_SID;
            break;
        }
        // Lowering is always allowed; raising needs SeTcbPrivilege.
        bool Tcb = SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode);
        KeAcquireSpinLock(&Token->Lock, &Old);
        if (Token->IntegrityLevelIndex == UINT32_MAX) {
            Status = STATUS_INVALID_PARAMETER;
        } else {
            SID *Current = Token->UserAndGroups[Token->IntegrityLevelIndex].Sid;
            if (New->SubAuthority[0] > Current->SubAuthority[0] && !Tcb) {
                Status = STATUS_PRIVILEGE_NOT_HELD;
            } else {
                Current->SubAuthority[0] = New->SubAuthority[0];
                Token->ModifiedId = SeAllocateLuid();
            }
        }
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    }
    case TokenLinkedToken: {
        // Makes this token the full token of an elevation pair whose
        // limited token is the one given (SeCreateTokenPrivilege, as the
        // logon process that builds both).
        TOKEN_LINKED_TOKEN Linked;
        TOKEN *Limited;
        if (Length < sizeof(Linked)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!SeSinglePrivilegeCheck(SeLuid(SE_CREATE_TOKEN_PRIVILEGE), UserMode)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Linked, Information, sizeof(Linked))) ||
            !NT_SUCCESS(Status = SepReferenceToken(Linked.LinkedToken, TOKEN_QUERY, &Limited)))
            break;
        Status = SeLinkTokens(Token, Limited);       // refused unless Limited is a reduction of Token
        ObDereferenceObject(Limited);
        break;
    }
    case TokenOrigin: {
        TOKEN_ORIGIN Origin;
        if (Length < sizeof(Origin)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Origin, Information, sizeof(Origin))))
            break;
        if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        KeAcquireSpinLock(&Token->Lock, &Old);
        // Set once: a token keeps the session of whoever first created it.
        if (!Token->OriginatingLogonSession.LowPart && !Token->OriginatingLogonSession.HighPart)
            Token->OriginatingLogonSession = Origin.OriginatingLogonSession;
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    }
    case TokenSecurityAttributes: {
        // Replaces the whole set (SeTcbPrivilege): the attributes are
        // facts the system asserts about the user, like groups.
        if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (Length < sizeof(CLAIM_SECURITY_ATTRIBUTES_INFORMATION)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        SEP_CLAIMS *Claims;
        if (NT_SUCCESS(Status = SepCaptureClaims(Information, UserMode, &Claims)))
            SepSetTokenClaims(Token, Claims);
        break;
    }
    case TokenMandatoryPolicy:
    case TokenSessionId:
        if (Length < sizeof(uint32_t)) {
            Status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Value, Information, sizeof(Value))))
            break;
        if (!SeSinglePrivilegeCheck(SeLuid(SE_TCB_PRIVILEGE), UserMode)) {
            Status = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (Class == TokenMandatoryPolicy && (Value & ~TOKEN_MANDATORY_POLICY_VALID_MASK)) {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }
        KeAcquireSpinLock(&Token->Lock, &Old);
        if (Class == TokenMandatoryPolicy)
            Token->MandatoryPolicy = Value;
        else
            Token->SessionId = Value;
        Token->ModifiedId = SeAllocateLuid();
        KeReleaseSpinLock(&Token->Lock, Old);
        break;
    default:
        Status = STATUS_INVALID_INFO_CLASS;
        break;
    }
    ObDereferenceObject(Token);
    return Status;
}

NTSTATUS NtAdjustTokenPrivileges(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges, TOKEN_PRIVILEGES *NewState,
                                 ULONG BufferLength, TOKEN_PRIVILEGES *PreviousState, ULONG *ReturnLength)
{
    // Capture the request.
    static const uint32_t Header = offsetof(TOKEN_PRIVILEGES, Privileges);
    uint32_t Count = 0;
    LUID_AND_ATTRIBUTES *Wanted = NULL;
    NTSTATUS Status;
    if (!DisableAllPrivileges) {
        if (!NewState)
            return STATUS_INVALID_PARAMETER;
        if (!NT_SUCCESS(Status = MmCopyFromUser(&Count, NewState, sizeof(Count))))
            return Status;
        if (Count > MAX_PRIVILEGES)
            return STATUS_INVALID_PARAMETER;
    }
    if (PreviousState && !ReturnLength)
        return STATUS_INVALID_PARAMETER;

    TOKEN *Token;
    Status = SepReferenceToken(TokenHandle, TOKEN_ADJUST_PRIVILEGES | (PreviousState ? TOKEN_QUERY : 0), &Token);
    if (!NT_SUCCESS(Status))
        return Status;
    uint32_t Max = Token->PrivilegeCount;
    size_t Bytes = (Count + Max) * sizeof(LUID_AND_ATTRIBUTES) + Header + 16;
    uint8_t *Work = ExAllocatePoolZero(Bytes, SVC_TAG);
    if (!Work) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Wanted = (LUID_AND_ATTRIBUTES *)Work;
    TOKEN_PRIVILEGES *Previous = (TOKEN_PRIVILEGES *)(Wanted + Count);
    if (Count && !NT_SUCCESS(Status = MmCopyFromUser(Wanted, (uint8_t *)NewState + Header,
                                                     Count * sizeof(LUID_AND_ATTRIBUTES))))
        goto Out;
    for (uint32_t i = 0; i < Count; i++)
        if (Wanted[i].Attributes & ~(SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED | SE_PRIVILEGE_ENABLED_BY_DEFAULT |
                                     SE_PRIVILEGE_USED_FOR_ACCESS)) {
            Status = STATUS_INVALID_PARAMETER;
            goto Out;
        }

    // First pass: what changes (for the size of PreviousState). Second pass:
    // apply. Both under the lock, so the result is consistent.
    bool NotAll = false;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    uint32_t Changes = 0;
    for (int Pass = 0; Pass < 2; Pass++) {
        for (uint32_t p = 0; p < Token->PrivilegeCount; p++) {
            LUID_AND_ATTRIBUTES *Held = &Token->Privileges[p];
            if (Held->Attributes & SE_PRIVILEGE_REMOVED)
                continue;
            uint32_t New = Held->Attributes;
            if (DisableAllPrivileges) {
                New &= ~SE_PRIVILEGE_ENABLED;
            } else {
                for (uint32_t i = 0; i < Count; i++) {
                    if (Wanted[i].Luid.LowPart != Held->Luid.LowPart || Wanted[i].Luid.HighPart != Held->Luid.HighPart)
                        continue;
                    if (Wanted[i].Attributes & SE_PRIVILEGE_REMOVED)
                        New = SE_PRIVILEGE_REMOVED;
                    else if (Wanted[i].Attributes & SE_PRIVILEGE_ENABLED)
                        New = (New | SE_PRIVILEGE_ENABLED);
                    else
                        New &= ~SE_PRIVILEGE_ENABLED;
                }
            }
            if ((New & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED)) ==
                (Held->Attributes & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED)))
                continue;
            if (Pass == 0) {
                Changes++;
            } else {
                Previous->Privileges[Previous->PrivilegeCount++] = *Held;
                Held->Attributes = New;
            }
        }
        if (Pass == 0) {
            if (PreviousState && BufferLength < Header + Changes * sizeof(LUID_AND_ATTRIBUTES)) {
                Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            Status = STATUS_SUCCESS;
        }
    }
    if (NT_SUCCESS(Status)) {
        // Privileges asked for that the token does not hold.
        for (uint32_t i = 0; i < Count; i++) {
            bool Found = false;
            for (uint32_t p = 0; p < Token->PrivilegeCount && !Found; p++)
                Found = Token->Privileges[p].Luid.LowPart == Wanted[i].Luid.LowPart &&
                        Token->Privileges[p].Luid.HighPart == Wanted[i].Luid.HighPart &&
                        !(Token->Privileges[p].Attributes & SE_PRIVILEGE_REMOVED &&
                          !(Wanted[i].Attributes & SE_PRIVILEGE_REMOVED));
            NotAll |= !Found;
        }
        if (Changes)
            Token->ModifiedId = SeAllocateLuid();
    }
    KeReleaseSpinLock(&Token->Lock, Old);

    uint32_t Needed = Header + Changes * (uint32_t)sizeof(LUID_AND_ATTRIBUTES);
    if (ReturnLength) {
        NTSTATUS CopyStatus = MmCopyToUser(ReturnLength, &Needed, sizeof(Needed));
        if (!NT_SUCCESS(CopyStatus) && NT_SUCCESS(Status))
            Status = CopyStatus;
    }
    if (NT_SUCCESS(Status) && PreviousState) {
        NTSTATUS CopyStatus = MmCopyToUser(PreviousState, Previous, Needed);
        if (!NT_SUCCESS(CopyStatus))
            Status = CopyStatus;
    }
    if (Status == STATUS_SUCCESS && NotAll)
        Status = STATUS_NOT_ALL_ASSIGNED;
Out:
    ExFreePoolWithTag(Work, SVC_TAG);
    ObDereferenceObject(Token);
    return Status;
}

// Microsoft Learn, AdjustTokenGroups: mandatory groups cannot be disabled,
// deny-only groups cannot be enabled, the integrity label is not a group
// that can be adjusted. The change is all or nothing.
NTSTATUS NtAdjustGroupsToken(HANDLE TokenHandle, BOOLEAN ResetToDefault, TOKEN_GROUPS *NewState, ULONG BufferLength,
                             TOKEN_GROUPS *PreviousState, ULONG *ReturnLength)
{
    if (PreviousState && !ReturnLength)
        return STATUS_INVALID_PARAMETER;
    SEP_CAPTURED_GROUPS Wanted = { 0 };
    NTSTATUS Status;
    if (!ResetToDefault && !NT_SUCCESS(Status = SepCaptureGroups(NewState, false, &Wanted)))
        return Status;
    if (PreviousState && BufferLength > MAX_INFO_BYTES)
        BufferLength = MAX_INFO_BYTES;
    if (PreviousState && BufferLength && !NT_SUCCESS(Status = MmProbeForWrite(PreviousState, BufferLength, 4))) {
        SepReleaseGroups(&Wanted);
        return Status;
    }
    TOKEN *Token;
    if (!NT_SUCCESS(Status = SepReferenceToken(TokenHandle, TOKEN_ADJUST_GROUPS | (PreviousState ? TOKEN_QUERY : 0),
                                               &Token))) {
        SepReleaseGroups(&Wanted);
        return Status;
    }
    uint32_t Count = Token->UserAndGroupCount;     // never changes
    uint32_t *NewAttributes = ExAllocatePoolZero(Count * sizeof(uint32_t), SVC_TAG);
    INFO_OUT O = { 0 };
    O.UserBase = (uint64_t)PreviousState;
    O.Length = PreviousState ? BufferLength : 0;
    if (!NewAttributes || (O.Length && !(O.Base = ExAllocatePoolZero(O.Length, SVC_TAG)))) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Out;
    }

    bool NotAll = false;
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    // Work out the new attributes of every group, and refuse the whole
    // request on the first group that cannot change as asked.
    Status = STATUS_SUCCESS;
    for (uint32_t g = 1; g < Count; g++) {
        uint32_t A = Token->UserAndGroups[g].Attributes;
        NewAttributes[g] = A;
        if (A & (SE_GROUP_INTEGRITY | SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_MANDATORY))
            continue;
        if (ResetToDefault)
            NewAttributes[g] = (A & SE_GROUP_ENABLED_BY_DEFAULT) ? A | SE_GROUP_ENABLED : A & ~SE_GROUP_ENABLED;
    }
    for (uint32_t i = 0; i < Wanted.Count && NT_SUCCESS(Status); i++) {
        bool Found = false;
        bool Enable = Wanted.Entries[i].Attributes & SE_GROUP_ENABLED;
        for (uint32_t g = 1; g < Count; g++) {
            uint32_t A = Token->UserAndGroups[g].Attributes;
            if ((A & SE_GROUP_INTEGRITY) || !RtlEqualSid(Token->UserAndGroups[g].Sid, Wanted.Entries[i].Sid))
                continue;
            Found = true;
            if (A & SE_GROUP_USE_FOR_DENY_ONLY) {
                if (Enable)
                    Status = STATUS_CANT_ENABLE_DENY_ONLY;
            } else if (A & SE_GROUP_MANDATORY) {
                if (!Enable)
                    Status = STATUS_CANT_DISABLE_MANDATORY;
            } else {
                NewAttributes[g] = Enable ? A | SE_GROUP_ENABLED : A & ~SE_GROUP_ENABLED;
            }
        }
        NotAll |= !Found;
    }
    // PreviousState: the groups that change, as they were.
    uint32_t Changes = 0;
    for (uint32_t g = 1; g < Count; g++)
        Changes += NewAttributes[g] != Token->UserAndGroups[g].Attributes;
    if (NT_SUCCESS(Status) && PreviousState) {
        uint32_t *Header = Reserve(&O, 8, 8);
        SID_AND_ATTRIBUTES *Entries = Reserve(&O, Changes * sizeof(SID_AND_ATTRIBUTES), 8);
        if (Header)
            Header[0] = Changes, Header[1] = 0;
        for (uint32_t g = 1, j = 0; g < Count; g++) {
            if (NewAttributes[g] == Token->UserAndGroups[g].Attributes)
                continue;
            void *Sid = PutSid(&O, Token->UserAndGroups[g].Sid);
            if (Entries) {
                Entries[j].Sid = Sid;
                Entries[j].Attributes = Token->UserAndGroups[g].Attributes;
            }
            j++;
        }
        if (O.Needed > O.Length)
            Status = STATUS_BUFFER_TOO_SMALL;
    }
    if (NT_SUCCESS(Status) && Changes) {
        for (uint32_t g = 1; g < Count; g++)
            Token->UserAndGroups[g].Attributes = NewAttributes[g];
        Token->ModifiedId = SeAllocateLuid();
    }
    KeReleaseSpinLock(&Token->Lock, Old);

    if (ReturnLength && (NT_SUCCESS(Status) || Status == STATUS_BUFFER_TOO_SMALL)) {
        uint32_t Needed = PreviousState ? O.Needed : 0;
        NTSTATUS CopyStatus = MmCopyToUser(ReturnLength, &Needed, sizeof(Needed));
        if (!NT_SUCCESS(CopyStatus) && NT_SUCCESS(Status))
            Status = CopyStatus;
    }
    if (NT_SUCCESS(Status) && PreviousState && O.Needed) {
        NTSTATUS CopyStatus = MmCopyToUser(PreviousState, O.Base, O.Needed);
        if (!NT_SUCCESS(CopyStatus))
            Status = CopyStatus;
    }
    if (Status == STATUS_SUCCESS && NotAll)
        Status = STATUS_NOT_ALL_ASSIGNED;
Out:
    if (O.Base)
        ExFreePoolWithTag(O.Base, SVC_TAG);
    if (NewAttributes)
        ExFreePoolWithTag(NewAttributes, SVC_TAG);
    ObDereferenceObject(Token);
    SepReleaseGroups(&Wanted);
    return Status;
}

NTSTATUS NtDuplicateToken(HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
                          const OBJECT_ATTRIBUTES *UserAttributes, BOOLEAN EffectiveOnly, TOKEN_TYPE Type,
                          HANDLE *NewTokenHandle)
{
    if (Type != TokenPrimary && Type != TokenImpersonation)
        return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = MmProbeForWrite(NewTokenHandle, sizeof(HANDLE), sizeof(HANDLE));
    if (!NT_SUCCESS(Status))
        return Status;
    EX_CAPTURED_ATTRIBUTES Captured;
    const OBJECT_ATTRIBUTES *Attributes;
    TOKEN *Source = NULL, *Token = NULL;
    if (!NT_SUCCESS(Status = ExCaptureObjectAttributes(UserAttributes, &Captured, &Attributes)))
        goto Out;
    if (Attributes && Attributes->ObjectName && Attributes->ObjectName->Length) {
        Status = STATUS_INVALID_PARAMETER;          // tokens have no names
        goto Out;
    }
    if (!NT_SUCCESS(Status = SepReferenceToken(ExistingTokenHandle, TOKEN_DUPLICATE, &Source)))
        goto Out;

    SECURITY_IMPERSONATION_LEVEL Level = Source->TokenType == TokenImpersonation ? Source->ImpersonationLevel
                                                                                   : SecurityAnonymous;
    if (Attributes && Attributes->SecurityQualityOfService)
        Level = ((SECURITY_QUALITY_OF_SERVICE *)Attributes->SecurityQualityOfService)->ImpersonationLevel;
    if (Source->TokenType == TokenImpersonation) {
        // Never more than the source allows.
        if ((Type == TokenImpersonation && Level > Source->ImpersonationLevel) ||
            (Type == TokenPrimary && Source->ImpersonationLevel < SecurityImpersonation)) {
            Status = STATUS_BAD_IMPERSONATION_LEVEL;
            goto Out;
        }
    }
    if (!NT_SUCCESS(Status = SeDuplicateToken(Source, Type, Level, EffectiveOnly != 0, &Token)))
        goto Out;
    if (Attributes) {
        ObpHeader(Token)->Attributes = Attributes->Attributes & OBJ_INHERIT;
        if (Attributes->SecurityDescriptor &&
            !NT_SUCCESS(Status = ObpCaptureCreationSecurity(Token, Attributes->SecurityDescriptor))) {
            ObDereferenceObject(Token);
            goto Out;
        }
    }
    HANDLE Handle;
    Status = ObInsertObject(Token, DesiredAccess, UserMode, &Handle);   // consumes the reference
    if (NT_SUCCESS(Status))
        Status = SepReturnHandle(NewTokenHandle, Handle);
Out:
    if (Source)
        ObDereferenceObject(Source);
    ExReleaseObjectAttributes(&Captured);
    return Status;
}

// --- Checks for servers -------------------------------------------------------

// A client token for NtAccessCheck / NtPrivilegeCheck: an impersonation
// token at identification level or above.
static NTSTATUS ReferenceClientToken(HANDLE Handle, TOKEN **Token)
{
    NTSTATUS Status = SepReferenceToken(Handle, TOKEN_QUERY, Token);
    if (!NT_SUCCESS(Status))
        return Status;
    if ((*Token)->TokenType != TokenImpersonation) {
        ObDereferenceObject(*Token);
        return STATUS_NO_IMPERSONATION_TOKEN;
    }
    if ((*Token)->ImpersonationLevel < SecurityIdentification) {
        ObDereferenceObject(*Token);
        return STATUS_BAD_IMPERSONATION_LEVEL;
    }
    return STATUS_SUCCESS;
}

// NtAccessCheck and NtAccessCheckByType(ResultList): the access check a
// server makes for a client, with the client's impersonation token.
static NTSTATUS AccessCheckService(PSECURITY_DESCRIPTOR UserDescriptor, PSID UserPrincipalSelf, HANDLE ClientToken,
                                   ACCESS_MASK DesiredAccess, const OBJECT_TYPE_LIST *UserTypes, ULONG TypeCount,
                                   const GENERIC_MAPPING *UserMapping, PRIVILEGE_SET *PrivilegeSet,
                                   ULONG *PrivilegeSetLength, ACCESS_MASK *UserGranted, NTSTATUS *UserStatus,
                                   bool ResultList)
{
    GENERIC_MAPPING Mapping;
    ULONG SetLength;
    NTSTATUS Status;
    if (TypeCount > SE_MAX_OBJECT_TYPES || (UserTypes && !TypeCount) || (ResultList && !UserTypes))
        return STATUS_INVALID_PARAMETER;
    uint32_t Results = ResultList ? TypeCount : 1;
    if (!NT_SUCCESS(Status = MmCopyFromUser(&Mapping, UserMapping, sizeof(Mapping))) ||
        !NT_SUCCESS(Status = MmCopyFromUser(&SetLength, PrivilegeSetLength, sizeof(SetLength))) ||
        !NT_SUCCESS(Status = MmProbeForWrite(UserGranted, Results * sizeof(ACCESS_MASK), 4)) ||
        !NT_SUCCESS(Status = MmProbeForWrite(UserStatus, Results * sizeof(NTSTATUS), 4)))
        return Status;
    if (DesiredAccess & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL))
        return STATUS_GENERIC_NOT_MAPPED;

    uint8_t Self[SECURITY_MAX_SID_SIZE];
    if (UserPrincipalSelf && !NT_SUCCESS(Status = SepCaptureSid(UserPrincipalSelf, Self)))
        return Status;

    // The object type tree, with its GUIDs, and the result arrays.
    SE_OBJECT_TYPE_NODE *Nodes = NULL;
    ACCESS_MASK *Granted = NULL;
    NTSTATUS *Statuses = NULL;
    size_t WorkSize = (UserTypes ? TypeCount * sizeof(SE_OBJECT_TYPE_NODE) : 0) +
                      Results * (sizeof(ACCESS_MASK) + sizeof(NTSTATUS));
    uint8_t *Work = ExAllocatePoolZero(WorkSize, SVC_TAG);
    if (!Work)
        return STATUS_INSUFFICIENT_RESOURCES;
    Granted = (ACCESS_MASK *)Work;
    Statuses = (NTSTATUS *)(Granted + Results);
    if (UserTypes) {
        Nodes = (SE_OBJECT_TYPE_NODE *)(Statuses + Results);
        for (uint32_t i = 0; i < TypeCount; i++) {
            OBJECT_TYPE_LIST Entry;
            if (!NT_SUCCESS(Status = MmCopyFromUser(&Entry, &UserTypes[i], sizeof(Entry))) ||
                !NT_SUCCESS(Status = MmCopyFromUser(&Nodes[i].Guid, Entry.ObjectType, sizeof(SE_GUID)))) {
                ExFreePoolWithTag(Work, SVC_TAG);
                return Status;
            }
            Nodes[i].Level = Entry.Level;
        }
        if (!SepValidObjectTypeList(Nodes, TypeCount)) {
            ExFreePoolWithTag(Work, SVC_TAG);
            return STATUS_INVALID_PARAMETER;
        }
    }

    TOKEN *Token;
    PSECURITY_DESCRIPTOR Sd = NULL;
    if (!NT_SUCCESS(Status = ReferenceClientToken(ClientToken, &Token))) {
        ExFreePoolWithTag(Work, SVC_TAG);
        return Status;
    }
    if (!NT_SUCCESS(Status = SeCaptureSecurityDescriptor(UserDescriptor, UserMode, &Sd)))
        goto Out;
    PSID Owner, Group;
    BOOLEAN Defaulted;
    RtlGetOwnerSecurityDescriptor(Sd, &Owner, &Defaulted);
    RtlGetGroupSecurityDescriptor(Sd, &Group, &Defaulted);
    if (!Owner || !Group) {
        Status = STATUS_INVALID_SECURITY_DESCR;
        goto Out;
    }

    uint32_t Used;
    if (!NT_SUCCESS(Status = SeAccessCheckByType(Sd, UserPrincipalSelf ? (PSID)Self : NULL, Token, DesiredAccess, 0,
                                                 Nodes, TypeCount, &Mapping, UserMode, ResultList, Granted, Statuses,
                                                 &Used)))
        goto Out;

    // The privileges used to grant access.
    struct {
        PRIVILEGE_SET Set;
        LUID_AND_ATTRIBUTES More[1];
    } Privileges = { 0 };
    uint32_t N = 0;
    if (Used & SE_USED_SECURITY_PRIVILEGE)
        Privileges.Set.Privilege[N++] = (LUID_AND_ATTRIBUTES){ SeLuid(SE_SECURITY_PRIVILEGE), SE_PRIVILEGE_USED_FOR_ACCESS };
    if (Used & SE_USED_TAKE_OWNERSHIP_PRIVILEGE)
        Privileges.Set.Privilege[N++] =
            (LUID_AND_ATTRIBUTES){ SeLuid(SE_TAKE_OWNERSHIP_PRIVILEGE), SE_PRIVILEGE_USED_FOR_ACCESS };
    Privileges.Set.PrivilegeCount = N;
    ULONG Needed = (ULONG)(offsetof(PRIVILEGE_SET, Privilege) + (N ? N : 1) * sizeof(LUID_AND_ATTRIBUTES));
    if (SetLength < Needed) {
        MmCopyToUser(PrivilegeSetLength, &Needed, sizeof(Needed));
        Status = STATUS_BUFFER_TOO_SMALL;
        goto Out;
    }
    if (!NT_SUCCESS(Status = MmCopyToUser(PrivilegeSet, &Privileges, Needed)) ||
        !NT_SUCCESS(Status = MmCopyToUser(UserGranted, Granted, Results * sizeof(ACCESS_MASK))) ||
        !NT_SUCCESS(Status = MmCopyToUser(UserStatus, Statuses, Results * sizeof(NTSTATUS))))
        goto Out;
    Status = STATUS_SUCCESS;
Out:
    SeReleaseSecurityDescriptor(Sd);
    ObDereferenceObject(Token);
    ExFreePoolWithTag(Work, SVC_TAG);
    return Status;
}

NTSTATUS NtAccessCheck(PSECURITY_DESCRIPTOR UserDescriptor, HANDLE ClientToken, ACCESS_MASK DesiredAccess,
                       const GENERIC_MAPPING *UserMapping, PRIVILEGE_SET *PrivilegeSet, ULONG *PrivilegeSetLength,
                       ACCESS_MASK *GrantedAccess, NTSTATUS *AccessStatus)
{
    return AccessCheckService(UserDescriptor, NULL, ClientToken, DesiredAccess, NULL, 0, UserMapping, PrivilegeSet,
                              PrivilegeSetLength, GrantedAccess, AccessStatus, false);
}

NTSTATUS NtAccessCheckByType(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID PrincipalSelfSid, HANDLE ClientToken,
                             ACCESS_MASK DesiredAccess, const OBJECT_TYPE_LIST *ObjectTypeList,
                             ULONG ObjectTypeListLength, const GENERIC_MAPPING *GenericMapping,
                             PRIVILEGE_SET *PrivilegeSet, ULONG *PrivilegeSetLength, ACCESS_MASK *GrantedAccess,
                             NTSTATUS *AccessStatus)
{
    return AccessCheckService(SecurityDescriptor, PrincipalSelfSid, ClientToken, DesiredAccess, ObjectTypeList,
                              ObjectTypeListLength, GenericMapping, PrivilegeSet, PrivilegeSetLength, GrantedAccess,
                              AccessStatus, false);
}

NTSTATUS NtAccessCheckByTypeResultList(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID PrincipalSelfSid,
                                       HANDLE ClientToken, ACCESS_MASK DesiredAccess,
                                       const OBJECT_TYPE_LIST *ObjectTypeList, ULONG ObjectTypeListLength,
                                       const GENERIC_MAPPING *GenericMapping, PRIVILEGE_SET *PrivilegeSet,
                                       ULONG *PrivilegeSetLength, ACCESS_MASK *GrantedAccessList,
                                       NTSTATUS *AccessStatusList)
{
    return AccessCheckService(SecurityDescriptor, PrincipalSelfSid, ClientToken, DesiredAccess, ObjectTypeList,
                              ObjectTypeListLength, GenericMapping, PrivilegeSet, PrivilegeSetLength,
                              GrantedAccessList, AccessStatusList, true);
}

NTSTATUS NtPrivilegeCheck(HANDLE ClientToken, PRIVILEGE_SET *RequiredPrivileges, BOOLEAN *Result)
{
    uint32_t Head[2];
    NTSTATUS Status = MmCopyFromUser(Head, RequiredPrivileges, sizeof(Head));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Head[0] > MAX_PRIVILEGES || (Head[1] & ~PRIVILEGE_SET_ALL_NECESSARY))
        return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(Status = MmProbeForWrite(Result, sizeof(BOOLEAN), 1)))
        return Status;
    TOKEN *Token;
    if (!NT_SUCCESS(Status = ReferenceClientToken(ClientToken, &Token)))
        return Status;
    size_t Size = offsetof(PRIVILEGE_SET, Privilege) + (Head[0] ? Head[0] : 1) * sizeof(LUID_AND_ATTRIBUTES);
    PRIVILEGE_SET *Set = ExAllocatePoolZero(Size, SVC_TAG);
    if (!Set) {
        ObDereferenceObject(Token);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    size_t Used = offsetof(PRIVILEGE_SET, Privilege) + Head[0] * sizeof(LUID_AND_ATTRIBUTES);
    if (NT_SUCCESS(Status = MmCopyFromUser(Set, RequiredPrivileges, Used))) {
        Set->PrivilegeCount = Head[0];          // as checked, whatever the caller changed meanwhile
        Set->Control = Head[1];
        BOOLEAN Held = SePrivilegeCheck(Set, Token, UserMode);
        if (NT_SUCCESS(Status = MmCopyToUser(RequiredPrivileges, Set, Used)))
            Status = MmCopyToUser(Result, &Held, sizeof(Held));
    }
    ExFreePoolWithTag(Set, SVC_TAG);
    ObDereferenceObject(Token);
    return Status;
}

// --- Object security ----------------------------------------------------------------

NTSTATUS NtQuerySecurityObject(HANDLE Handle, SECURITY_INFORMATION Information, PSECURITY_DESCRIPTOR UserDescriptor,
                               ULONG Length, ULONG *LengthNeeded)
{
    NTSTATUS Status = MmProbeForWrite(LengthNeeded, sizeof(ULONG), sizeof(ULONG));
    if (!NT_SUCCESS(Status))
        return Status;
    void *Object;
    Status = ObReferenceObjectByHandle(Handle, SeQuerySecurityAccessMask(Information), NULL, UserMode, &Object, NULL);
    if (!NT_SUCCESS(Status))
        return Status;
    PSECURITY_DESCRIPTOR Current = ObGetObjectSecurity(Object);
    PSECURITY_DESCRIPTOR Result;
    Status = SeQuerySecurityDescriptorInfo(Current, Information, &Result);
    SeReleaseSecurityDescriptor(Current);
    ObDereferenceObject(Object);
    if (!NT_SUCCESS(Status))
        return Status;
    ULONG Needed = RtlLengthSecurityDescriptor(Result);
    Status = MmCopyToUser(LengthNeeded, &Needed, sizeof(Needed));
    if (NT_SUCCESS(Status))
        Status = Needed > Length ? STATUS_BUFFER_TOO_SMALL : MmCopyToUser(UserDescriptor, Result, Needed);
    SeReleaseSecurityDescriptor(Result);
    return Status;
}

NTSTATUS NtSetSecurityObject(HANDLE Handle, SECURITY_INFORMATION Information, PSECURITY_DESCRIPTOR UserDescriptor)
{
    ACCESS_MASK Access = SeSetSecurityAccessMask(Information);
    if (!Access)
        return STATUS_INVALID_PARAMETER;
    PSECURITY_DESCRIPTOR Modification;
    NTSTATUS Status = SeCaptureSecurityDescriptor(UserDescriptor, UserMode, &Modification);
    if (!NT_SUCCESS(Status))
        return Status;
    void *Object;
    Status = ObReferenceObjectByHandle(Handle, Access, NULL, UserMode, &Object, NULL);
    if (NT_SUCCESS(Status)) {
        TOKEN *Subject = SeReferenceEffectiveToken();
        Status = ObSetSecurityObjectEx(Object, Information, Modification, Subject, UserMode);
        ObDereferenceObject(Subject);
        ObDereferenceObject(Object);
    }
    SeReleaseSecurityDescriptor(Modification);
    return Status;
}
