// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Token security attributes (claims): the values conditional ACEs test with
// local and user attribute operands.
//
// The caller's description is the documented CLAIM_SECURITY_ATTRIBUTES_
// INFORMATION (version 1) with CLAIM_SECURITY_ATTRIBUTE_V1 entries (Microsoft
// Learn). It is copied once into one immutable pool block (SEP_CLAIMS, see
// sep.h) and checked there; tokens copied from one another share the block.
// Fully qualified binary names (FQBN values) are not supported.
//
// Limits (OnoOS): 64 attributes, 64 values each, names of 1 to 256 UTF-16
// code units (unique, compared without ASCII case), strings up to 1024
// code units, octet strings up to 4096 bytes, 64 KiB for the whole block.

#include "sep.h"

#define CLAIMS_TAG POOL_TAG('S', 'e', 'C', 'l')

void SepReferenceClaims(SEP_CLAIMS *Claims)
{
    if (Claims)
        __atomic_add_fetch(&Claims->RefCount, 1, __ATOMIC_RELAXED);
}

void SepReleaseClaims(SEP_CLAIMS *Claims)
{
    if (Claims && __atomic_sub_fetch(&Claims->RefCount, 1, __ATOMIC_ACQ_REL) == 0)
        ExFreePoolWithTag(Claims, CLAIMS_TAG);
}

void SepSetTokenClaims(TOKEN *Token, SEP_CLAIMS *Claims)
{
    KIRQL Old;
    KeAcquireSpinLock(&Token->Lock, &Old);
    SEP_CLAIMS *Previous = Token->Claims;
    Token->Claims = Claims;
    Token->ModifiedId = SeAllocateLuid();
    KeReleaseSpinLock(&Token->Lock, Old);
    SepReleaseClaims(Previous);     // readers hold the token lock: none is left
}

// --- Building a block -----------------------------------------------------------------

typedef struct {
    KPROCESSOR_MODE Mode;
    uint8_t *Block;                     // SEP_MAX_CLAIMS_BLOCK bytes
    uint32_t Used;
    NTSTATUS Status;
} BUILDER;

static NTSTATUS Read(BUILDER *B, void *Destination, const void *Source, size_t Length)
{
    if (!Length)
        return STATUS_SUCCESS;
    if (!Source)
        return STATUS_INVALID_PARAMETER;
    if (B->Mode == KernelMode) {
        memcpy(Destination, Source, Length);
        return STATUS_SUCCESS;
    }
    return MmCopyFromUser(Destination, Source, Length);
}

// Reserves Bytes (8-aligned) in the block; 0 when full.
static uint32_t Reserve(BUILDER *B, uint32_t Bytes)
{
    uint32_t At = (B->Used + 7) & ~7u;
    if (At > SEP_MAX_CLAIMS_BLOCK || Bytes > SEP_MAX_CLAIMS_BLOCK - At) {
        B->Status = STATUS_INVALID_PARAMETER;
        return 0;
    }
    B->Used = At + Bytes;
    return At;
}

// Copies a NUL-terminated UTF-16 string of 1..Max code units into the
// block. Returns its offset; *Bytes its length without the terminator.
static uint32_t CopyString(BUILDER *B, const WCHAR *Source, uint32_t Max, uint32_t *Bytes)
{
    uint32_t At = Reserve(B, 0);
    if (!NT_SUCCESS(B->Status))
        return 0;
    for (uint32_t n = 0;; n++) {
        WCHAR C;
        if (!NT_SUCCESS(B->Status = Read(B, &C, Source + n, sizeof(C))))
            return 0;
        if (!C) {
            *Bytes = n * 2;
            return n ? At : (B->Status = STATUS_INVALID_PARAMETER, 0);
        }
        if (n == Max || B->Used + 2 > SEP_MAX_CLAIMS_BLOCK) {
            B->Status = STATUS_INVALID_PARAMETER;
            return 0;
        }
        memcpy(B->Block + B->Used, &C, 2);
        B->Used += 2;
    }
}

static uint32_t CopyBytes(BUILDER *B, const void *Source, uint32_t Length)
{
    uint32_t At = Reserve(B, Length);
    if (NT_SUCCESS(B->Status))
        B->Status = Read(B, B->Block + At, Source, Length);
    return At;
}

static uint16_t FoldUnit(const uint8_t *P)
{
    uint16_t C = (uint16_t)(P[0] | (P[1] << 8));
    return (C >= 'a' && C <= 'z') ? (uint16_t)(C - 32) : C;
}

static bool SameName(const uint8_t *Base, const SEP_CLAIM *A, const SEP_CLAIM *B)
{
    if (A->NameBytes != B->NameBytes)
        return false;
    for (uint32_t i = 0; i < A->NameBytes; i += 2)
        if (FoldUnit(Base + A->NameOffset + i) != FoldUnit(Base + B->NameOffset + i))
            return false;
    return true;
}

NTSTATUS SepCaptureClaims(const CLAIM_SECURITY_ATTRIBUTES_INFORMATION *UserInfo, KPROCESSOR_MODE Mode,
                          SEP_CLAIMS **Result)
{
    *Result = NULL;
    BUILDER B = { Mode, NULL, 0, STATUS_SUCCESS };
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION Info;
    NTSTATUS Status = Read(&B, &Info, UserInfo, sizeof(Info));
    if (!NT_SUCCESS(Status))
        return Status;
    if (Info.Version != CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1 || Info.AttributeCount > SEP_MAX_CLAIMS)
        return STATUS_INVALID_PARAMETER;
    if (!Info.AttributeCount)
        return STATUS_SUCCESS;
    if (!(B.Block = ExAllocatePoolZero(SEP_MAX_CLAIMS_BLOCK, CLAIMS_TAG)))
        return STATUS_INSUFFICIENT_RESOURCES;
    uint32_t Count = Info.AttributeCount;
    B.Used = sizeof(SEP_CLAIMS) + Count * sizeof(SEP_CLAIM);
    // Claims[] lives in the block: index it, never keep pointers across
    // CopyString (the block does not move, but be explicit).
    for (uint32_t i = 0; i < Count && NT_SUCCESS(B.Status); i++) {
        CLAIM_SECURITY_ATTRIBUTE_V1 A;
        if (!NT_SUCCESS(B.Status = Read(&B, &A, Info.pAttributeV1 + i, sizeof(A))))
            break;
        SEP_CLAIM C = { 0 };
        C.Type = A.ValueType;
        C.Flags = A.Flags;
        C.ValueCount = A.ValueCount;
        if ((A.Flags & ~CLAIM_SECURITY_ATTRIBUTE_VALID_FLAGS) || !A.ValueCount ||
            A.ValueCount > SEP_MAX_CLAIM_VALUES) {
            B.Status = STATUS_INVALID_PARAMETER;
            break;
        }
        C.NameOffset = CopyString(&B, A.Name, SEP_MAX_CLAIM_NAME, &C.NameBytes);
        if (!NT_SUCCESS(B.Status))
            break;
        C.ValuesOffset = Reserve(&B, 8 * A.ValueCount);
        if (!NT_SUCCESS(B.Status))
            break;
        for (uint32_t v = 0; v < A.ValueCount && NT_SUCCESS(B.Status); v++) {
            uint8_t *Slot = B.Block + C.ValuesOffset + 8 * v;
            switch (A.ValueType) {
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64:
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64:
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN: {
                uint64_t V;
                if (NT_SUCCESS(B.Status = Read(&B, &V, A.Values.pUint64 + v, 8))) {
                    if (A.ValueType == CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN && V > 1)
                        B.Status = STATUS_INVALID_PARAMETER;
                    memcpy(Slot, &V, 8);
                }
                break;
            }
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING: {
                WCHAR *S;
                uint32_t Bytes = 0, At;
                if (NT_SUCCESS(B.Status = Read(&B, &S, A.Values.ppString + v, sizeof(S))) &&
                    (At = CopyString(&B, S, SEP_MAX_CLAIM_STRING, &Bytes), NT_SUCCESS(B.Status))) {
                    memcpy(Slot, &At, 4);
                    memcpy(Slot + 4, &Bytes, 4);
                }
                break;
            }
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_SID:
            case CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING: {
                CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE O;
                if (!NT_SUCCESS(B.Status = Read(&B, &O, A.Values.pOctetString + v, sizeof(O))))
                    break;
                if (O.ValueLength > SEP_MAX_CLAIM_OCTETS ||
                    (A.ValueType == CLAIM_SECURITY_ATTRIBUTE_TYPE_SID && O.ValueLength > SECURITY_MAX_SID_SIZE)) {
                    B.Status = STATUS_INVALID_PARAMETER;
                    break;
                }
                uint32_t At = CopyBytes(&B, O.pValue, O.ValueLength);
                if (!NT_SUCCESS(B.Status))
                    break;
                if (A.ValueType == CLAIM_SECURITY_ATTRIBUTE_TYPE_SID &&
                    (O.ValueLength < 8 || !RtlValidSid(B.Block + At) || RtlLengthSid(B.Block + At) != O.ValueLength)) {
                    B.Status = STATUS_INVALID_SID;
                    break;
                }
                memcpy(Slot, &At, 4);
                memcpy(Slot + 4, &O.ValueLength, 4);
                break;
            }
            default:
                B.Status = STATUS_NOT_SUPPORTED;   // FQBN and unknown types
                break;
            }
        }
        if (!NT_SUCCESS(B.Status))
            break;
        SEP_CLAIMS *Head = (SEP_CLAIMS *)B.Block;
        Head->Claims[i] = C;
        for (uint32_t j = 0; j < i; j++)
            if (SameName(B.Block, &Head->Claims[j], &Head->Claims[i]))
                B.Status = STATUS_INVALID_PARAMETER;   // names are unique
    }
    if (!NT_SUCCESS(B.Status)) {
        ExFreePoolWithTag(B.Block, CLAIMS_TAG);
        return B.Status;
    }
    // Exactly sized copy.
    uint32_t Size = (B.Used + 7) & ~7u;
    SEP_CLAIMS *Claims = ExAllocatePoolWithTag(Size, CLAIMS_TAG);
    if (!Claims) {
        ExFreePoolWithTag(B.Block, CLAIMS_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memcpy(Claims, B.Block, Size);
    ExFreePoolWithTag(B.Block, CLAIMS_TAG);
    Claims->RefCount = 1;
    Claims->Size = Size;
    Claims->Count = Count;
    *Result = Claims;
    return STATUS_SUCCESS;
}
