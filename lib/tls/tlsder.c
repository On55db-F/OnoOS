// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoTLS: the little DER it needs (ITU-T X.690). It walks an X.509
// certificate (RFC 5280) down to its SubjectPublicKeyInfo and reads or
// writes the SubjectPublicKeyInfo of an Ed25519 (RFC 8410) or ML-DSA-65
// (draft-ietf-lamps-dilithium-certificates) key. Nothing else of the
// certificate is interpreted: trust comes from pinned keys (include/onoos/tls.h).

#include <onoos/tls.h>

typedef struct {
    const uint8_t *P;
    size_t N;
} DER;

// Reads one TLV with the given tag (definite length, at most 4 length bytes,
// minimal encoding). Out gets the contents, Whole (optional) the whole TLV.
static bool DerGet(DER *D, uint8_t Tag, DER *Out, DER *Whole)
{
    if (D->N < 2 || D->P[0] != Tag)
        return false;
    size_t Len = D->P[1], Hdr = 2;
    if (Len & 0x80) {
        size_t Bytes = Len & 0x7F;
        if (Bytes == 0 || Bytes > 4 || D->N < 2 + Bytes || D->P[2] == 0)
            return false;
        Len = 0;
        for (size_t i = 0; i < Bytes; i++)
            Len = (Len << 8) | D->P[2 + i];
        if (Len < 0x80)
            return false;
        Hdr += Bytes;
    }
    if (Len > D->N - Hdr)
        return false;
    if (Out) {
        Out->P = D->P + Hdr;
        Out->N = Len;
    }
    if (Whole) {
        Whole->P = D->P;
        Whole->N = Hdr + Len;
    }
    D->P += Hdr + Len;
    D->N -= Hdr + Len;
    return true;
}

static bool SameBytes(const uint8_t *A, const uint8_t *B, size_t N)
{
    for (size_t i = 0; i < N; i++)
        if (A[i] != B[i])
            return false;
    return true;
}

static const uint8_t OidEd25519[] = { 0x2B, 0x65, 0x70 };   // 1.3.101.112
static const uint8_t OidMlDsa65[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };   // 2.16.840.1.101.3.4.3.18

int OnoTlsParseSpki(const uint8_t *Der, size_t Size, ONO_TLS_PUBLIC_KEY *Key)
{
    DER All = { Der, Size }, Spki, AlgId, Oid, Bits;
    if (!Der || !Key || !DerGet(&All, 0x30, &Spki, NULL) || All.N != 0)
        return ONO_TLS_BAD_CERTIFICATE;
    if (!DerGet(&Spki, 0x30, &AlgId, NULL) || !DerGet(&AlgId, 0x06, &Oid, NULL) || AlgId.N != 0)
        return ONO_TLS_BAD_CERTIFICATE;   // both algorithms forbid parameters
    if (!DerGet(&Spki, 0x03, &Bits, NULL) || Spki.N != 0 || Bits.N < 1 || Bits.P[0] != 0)
        return ONO_TLS_BAD_CERTIFICATE;
    const uint8_t *K = Bits.P + 1;
    size_t KN = Bits.N - 1;
    if (Oid.N == sizeof(OidEd25519) && SameBytes(Oid.P, OidEd25519, Oid.N) && KN == ONO_ED25519_PUBLIC_KEY_SIZE) {
        *Key = (ONO_TLS_PUBLIC_KEY){ ONO_ALG_ED25519, K, KN };
        return ONO_TLS_OK;
    }
    if (Oid.N == sizeof(OidMlDsa65) && SameBytes(Oid.P, OidMlDsa65, Oid.N) && KN == ONO_ML_DSA_65_PUBLIC_KEY_SIZE) {
        *Key = (ONO_TLS_PUBLIC_KEY){ ONO_ALG_ML_DSA_65, K, KN };
        return ONO_TLS_OK;
    }
    return ONO_TLS_BAD_CERTIFICATE;
}

int OnoTlsCertificateKey(const uint8_t *Der, size_t Size, ONO_TLS_PUBLIC_KEY *Key)
{
    DER All = { Der, Size }, Cert, Tbs, Skip, Spki;
    if (!Der || !Key || !DerGet(&All, 0x30, &Cert, NULL) || All.N != 0 || !DerGet(&Cert, 0x30, &Tbs, NULL))
        return ONO_TLS_BAD_CERTIFICATE;
    DerGet(&Tbs, 0xA0, NULL, NULL);                     // [0] version (optional)
    if (!DerGet(&Tbs, 0x02, NULL, NULL) ||               // serialNumber
        !DerGet(&Tbs, 0x30, NULL, NULL) ||               // signature
        !DerGet(&Tbs, 0x30, NULL, NULL) ||               // issuer
        !DerGet(&Tbs, 0x30, NULL, NULL) ||               // validity
        !DerGet(&Tbs, 0x30, NULL, NULL) ||               // subject
        !DerGet(&Tbs, 0x30, &Skip, &Spki))               // subjectPublicKeyInfo
        return ONO_TLS_BAD_CERTIFICATE;
    return OnoTlsParseSpki(Spki.P, Spki.N, Key);
}

int OnoTlsEncodeSpki(const ONO_TLS_PUBLIC_KEY *Key, uint8_t *Out, size_t OutSize)
{
    const uint8_t *Oid;
    size_t OidN;
    if (!Key || !Key->Key || !Out)
        return ONO_TLS_INVALID_PARAMETER;
    if (Key->Alg == ONO_ALG_ED25519 && Key->KeySize == ONO_ED25519_PUBLIC_KEY_SIZE) {
        Oid = OidEd25519;
        OidN = sizeof(OidEd25519);
    } else if (Key->Alg == ONO_ALG_ML_DSA_65 && Key->KeySize == ONO_ML_DSA_65_PUBLIC_KEY_SIZE) {
        Oid = OidMlDsa65;
        OidN = sizeof(OidMlDsa65);
    } else {
        return ONO_TLS_INVALID_PARAMETER;
    }
    // SEQUENCE { SEQUENCE { OID }, BIT STRING { 0, key } }; lengths < 64 KiB.
    size_t Bits = 1 + Key->KeySize, AlgId = 2 + OidN;
    size_t BitsHdr = Bits < 0x80 ? 2 : Bits < 0x100 ? 3 : 4;
    size_t Inner = 2 + AlgId + BitsHdr + Bits;
    size_t OuterHdr = Inner < 0x80 ? 2 : Inner < 0x100 ? 3 : 4;
    size_t Total = OuterHdr + Inner;
    if (Total > OutSize)
        return ONO_TLS_INVALID_PARAMETER;
    uint8_t *P = Out;
    *P++ = 0x30;
    if (Inner < 0x80) {
        *P++ = (uint8_t)Inner;
    } else if (Inner < 0x100) {
        *P++ = 0x81;
        *P++ = (uint8_t)Inner;
    } else {
        *P++ = 0x82;
        *P++ = (uint8_t)(Inner >> 8);
        *P++ = (uint8_t)Inner;
    }
    *P++ = 0x30;
    *P++ = (uint8_t)AlgId;
    *P++ = 0x06;
    *P++ = (uint8_t)OidN;
    for (size_t i = 0; i < OidN; i++)
        *P++ = Oid[i];
    *P++ = 0x03;
    if (Bits < 0x80) {
        *P++ = (uint8_t)Bits;
    } else if (Bits < 0x100) {
        *P++ = 0x81;
        *P++ = (uint8_t)Bits;
    } else {
        *P++ = 0x82;
        *P++ = (uint8_t)(Bits >> 8);
        *P++ = (uint8_t)Bits;
    }
    *P++ = 0;
    for (size_t i = 0; i < Key->KeySize; i++)
        *P++ = Key->Key[i];
    return (int)Total;
}
