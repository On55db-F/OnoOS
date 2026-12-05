// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Public-key algorithms behind one dispatch: signatures (Ed25519, ML-DSA-65,
// ML-DSA-87) and key encapsulation (ML-KEM-768, ML-KEM-1024, X25519MLKEM768).
// Every length is checked against the algorithm before any byte is read.

#include <onoos/cr.h>

#include "crpq.h"
#include "monocypher.h"

static bool ValidContext(const void *Context, size_t ContextLength)
{
    return ContextLength <= 255 && (Context || !ContextLength);
}

// Ed25519 has no context input: the signed message is len || ctx || msg.
static uint8_t *Ed25519Message(const void *Context, size_t ContextLength, const void *Message, size_t Length,
                               size_t *Total)
{
    if (Length > ((size_t)1 << 30))
        return NULL;
    *Total = 1 + ContextLength + Length;
    uint8_t *M = CrAllocate(*Total);
    if (!M)
        return NULL;
    M[0] = (uint8_t)ContextLength;
    for (size_t i = 0; i < ContextLength; i++)
        M[1 + i] = ((const uint8_t *)Context)[i];
    for (size_t i = 0; i < Length; i++)
        M[1 + ContextLength + i] = ((const uint8_t *)Message)[i];
    return M;
}

CR_STATUS CrSignatureVerify(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize,
                            const void *Context, size_t ContextLength, const void *Message, size_t Length,
                            const uint8_t *Signature, size_t SignatureSize)
{
    const CR_ALG_INFO *Info = CrGetAlgorithmInfo(Alg);
    if (!Info || !Info->PublicKeySize || Info->SharedSecretSize)
        return CR_NOT_SUPPORTED;
    if (PublicKeySize != Info->PublicKeySize || SignatureSize != Info->OutputSize ||
        !ValidContext(Context, ContextLength) || (!Message && Length))
        return CR_INVALID_PARAMETER;
    int Rc;
    switch (Alg) {
    case ONO_ALG_ED25519: {
        size_t Total;
        uint8_t *M = Ed25519Message(Context, ContextLength, Message, Length, &Total);
        if (!M)
            return CR_NO_MEMORY;
        Rc = RtlEd25519Verify(PublicKey, M, Total, Signature) ? 0 : -1;
        CrFree(M, Total);
        break;
    }
    case ONO_ALG_ML_DSA_65:
        Rc = OnoMldsa65_verify(Signature, Message, Length, Context, ContextLength, PublicKey);
        break;
    case ONO_ALG_ML_DSA_87:
        Rc = OnoMldsa87_verify(Signature, Message, Length, Context, ContextLength, PublicKey);
        break;
    default:
        return CR_NOT_SUPPORTED;
    }
    return Rc == 0 ? CR_OK : CR_BAD_SIGNATURE;
}

#ifdef ONOOS_CRYPTO_SIGNING
CR_STATUS CrSignatureKeyPairFromSeed(ONO_CRYPT_ALG Alg, const uint8_t Seed[32], uint8_t *PublicKey,
                                     size_t PublicKeySize, uint8_t *SecretKey, size_t SecretKeySize)
{
    const CR_ALG_INFO *Info = CrGetAlgorithmInfo(Alg);
    if (!Info || !Info->PublicKeySize || Info->SharedSecretSize)
        return CR_NOT_SUPPORTED;
    if (PublicKeySize != Info->PublicKeySize || SecretKeySize != Info->SecretKeySize)
        return CR_INVALID_PARAMETER;
    int Rc;
    switch (Alg) {
    case ONO_ALG_ED25519:
        for (int i = 0; i < 32; i++)
            SecretKey[i] = Seed[i];
        RtlEd25519PublicKey(Seed, PublicKey);
        return CR_OK;
    case ONO_ALG_ML_DSA_65:
        Rc = OnoMldsa65_keypair_internal(PublicKey, SecretKey, Seed);
        break;
    case ONO_ALG_ML_DSA_87:
        Rc = OnoMldsa87_keypair_internal(PublicKey, SecretKey, Seed);
        break;
    default:
        return CR_NOT_SUPPORTED;
    }
    return Rc == 0 ? CR_OK : CR_NO_MEMORY;
}

CR_STATUS CrSignatureSign(ONO_CRYPT_ALG Alg, const uint8_t *SecretKey, size_t SecretKeySize,
                          const void *Context, size_t ContextLength, const void *Message, size_t Length,
                          bool Deterministic, uint8_t *Signature, size_t SignatureSize)
{
    const CR_ALG_INFO *Info = CrGetAlgorithmInfo(Alg);
    if (!Info || !Info->PublicKeySize || Info->SharedSecretSize)
        return CR_NOT_SUPPORTED;
    if (SecretKeySize != Info->SecretKeySize || SignatureSize != Info->OutputSize ||
        !ValidContext(Context, ContextLength) || (!Message && Length))
        return CR_INVALID_PARAMETER;
    int Rc;
    switch (Alg) {
    case ONO_ALG_ED25519: {
        size_t Total;
        uint8_t *M = Ed25519Message(Context, ContextLength, Message, Length, &Total);
        if (!M)
            return CR_NO_MEMORY;
        RtlEd25519Sign(SecretKey, M, Total, Signature);
        CrFree(M, Total);
        return CR_OK;
    }
    default:
        break;
    }
    // FIPS 204 algorithm 2: M' = 0 || len(ctx) || ctx || M, rnd fresh (hedged)
    // or zero (deterministic variant).
    uint8_t Pre[2 + 255], Rnd[32] = { 0 };
    Pre[0] = 0;
    Pre[1] = (uint8_t)ContextLength;
    for (size_t i = 0; i < ContextLength; i++)
        Pre[2 + i] = ((const uint8_t *)Context)[i];
    if (!Deterministic && CrRandomBytes(Rnd, sizeof(Rnd)) != CR_OK)
        return CR_NO_ENTROPY;
    if (Alg == ONO_ALG_ML_DSA_65)
        Rc = OnoMldsa65_signature_internal(Signature, Message, Length, Pre, 2 + ContextLength, Rnd, SecretKey, 0);
    else if (Alg == ONO_ALG_ML_DSA_87)
        Rc = OnoMldsa87_signature_internal(Signature, Message, Length, Pre, 2 + ContextLength, Rnd, SecretKey, 0);
    else
        return CR_NOT_SUPPORTED;
    CrZeroize(Rnd, sizeof(Rnd));
    return Rc == 0 ? CR_OK : CR_NO_MEMORY;
}
#endif

// ---------------------------------------------------------------------------
// Key encapsulation
// ---------------------------------------------------------------------------

static bool KemSizes(ONO_CRYPT_ALG Alg, size_t PublicKeySize, size_t SecretKeySize, size_t CiphertextSize,
                     size_t SecretSize)
{
    const CR_ALG_INFO *I = CrGetAlgorithmInfo(Alg);
    return (PublicKeySize == (size_t)-1 || PublicKeySize == I->PublicKeySize) &&
           (SecretKeySize == (size_t)-1 || SecretKeySize == I->SecretKeySize) &&
           (CiphertextSize == (size_t)-1 || CiphertextSize == I->OutputSize) &&
           (SecretSize == (size_t)-1 || SecretSize == I->SharedSecretSize);
}

static bool IsKem(ONO_CRYPT_ALG Alg)
{
    return Alg == ONO_ALG_ML_KEM_768 || Alg == ONO_ALG_ML_KEM_1024 || Alg == ONO_ALG_X25519_ML_KEM_768;
}

// RFC 7748 section 6.1: an all-zero X25519 output means the peer sent a
// low-order point; refuse it (constant time over the 32 bytes).
static bool X25519Ok(const uint8_t Shared[32])
{
    uint8_t Acc = 0;
    for (int i = 0; i < 32; i++)
        Acc |= Shared[i];
    return Acc != 0;
}

CR_STATUS CrKemKeyPair(ONO_CRYPT_ALG Alg, uint8_t *PublicKey, size_t PublicKeySize,
                       uint8_t *SecretKey, size_t SecretKeySize)
{
    if (!IsKem(Alg))
        return CR_NOT_SUPPORTED;
    if (!KemSizes(Alg, PublicKeySize, SecretKeySize, (size_t)-1, (size_t)-1))
        return CR_INVALID_PARAMETER;
    int Rc;
    switch (Alg) {
    case ONO_ALG_ML_KEM_768:
        Rc = OnoMlkem768_keypair(PublicKey, SecretKey);
        break;
    case ONO_ALG_ML_KEM_1024:
        Rc = OnoMlkem1024_keypair(PublicKey, SecretKey);
        break;
    default: {   // X25519MLKEM768: pk = ML-KEM pk || X25519 pk, sk = ML-KEM sk || X25519 sk
        Rc = OnoMlkem768_keypair(PublicKey, SecretKey);
        if (Rc == 0) {
            uint8_t *XSecret = SecretKey + ONO_ML_KEM_768_SECRET_KEY_SIZE;
            if (CrRandomBytes(XSecret, 32) != CR_OK)
                Rc = -1;
            else
                crypto_x25519_public_key(PublicKey + ONO_ML_KEM_768_PUBLIC_KEY_SIZE, XSecret);
        }
        break;
    }
    }
    if (Rc != 0) {
        CrZeroize(SecretKey, SecretKeySize);
        return CR_NO_ENTROPY;
    }
    return CR_OK;
}

CR_STATUS CrKemEncapsulate(ONO_CRYPT_ALG Alg, const uint8_t *PublicKey, size_t PublicKeySize,
                           uint8_t *Ciphertext, size_t CiphertextSize, uint8_t *SharedSecret, size_t SecretSize)
{
    if (!IsKem(Alg))
        return CR_NOT_SUPPORTED;
    if (!KemSizes(Alg, PublicKeySize, (size_t)-1, CiphertextSize, SecretSize))
        return CR_INVALID_PARAMETER;
    int Rc;
    switch (Alg) {
    case ONO_ALG_ML_KEM_768:
        Rc = OnoMlkem768_enc(Ciphertext, SharedSecret, PublicKey);
        break;
    case ONO_ALG_ML_KEM_1024:
        Rc = OnoMlkem1024_enc(Ciphertext, SharedSecret, PublicKey);
        break;
    default: {
        // Client side of X25519MLKEM768: ct = ML-KEM ct || ephemeral X25519
        // public key; secret = ML-KEM secret || X25519 secret.
        Rc = OnoMlkem768_enc(Ciphertext, SharedSecret, PublicKey);
        if (Rc == 0) {
            uint8_t Eph[32];
            if (CrRandomBytes(Eph, sizeof(Eph)) != CR_OK) {
                Rc = -2;
            } else {
                crypto_x25519_public_key(Ciphertext + ONO_ML_KEM_768_CIPHERTEXT_SIZE, Eph);
                crypto_x25519(SharedSecret + 32, Eph, PublicKey + ONO_ML_KEM_768_PUBLIC_KEY_SIZE);
                if (!X25519Ok(SharedSecret + 32))
                    Rc = -1;
            }
            CrZeroize(Eph, sizeof(Eph));
        }
        break;
    }
    }
    if (Rc != 0) {
        CrZeroize(SharedSecret, SecretSize);
        return Rc == -2 ? CR_NO_ENTROPY : CR_INVALID_PARAMETER;   // ML-KEM: bad public key (modulus check)
    }
    return CR_OK;
}

CR_STATUS CrKemDecapsulate(ONO_CRYPT_ALG Alg, const uint8_t *SecretKey, size_t SecretKeySize,
                           const uint8_t *Ciphertext, size_t CiphertextSize, uint8_t *SharedSecret,
                           size_t SecretSize)
{
    if (!IsKem(Alg))
        return CR_NOT_SUPPORTED;
    if (!KemSizes(Alg, (size_t)-1, SecretKeySize, CiphertextSize, SecretSize))
        return CR_INVALID_PARAMETER;
    // ML-KEM decapsulation never fails on a forged ciphertext: it returns an
    // implicit-rejection secret (FIPS 203), so the caller learns nothing.
    int Rc;
    switch (Alg) {
    case ONO_ALG_ML_KEM_768:
        Rc = OnoMlkem768_dec(SharedSecret, Ciphertext, SecretKey);
        break;
    case ONO_ALG_ML_KEM_1024:
        Rc = OnoMlkem1024_dec(SharedSecret, Ciphertext, SecretKey);
        break;
    default:
        Rc = OnoMlkem768_dec(SharedSecret, Ciphertext, SecretKey);
        if (Rc == 0) {
            crypto_x25519(SharedSecret + 32, SecretKey + ONO_ML_KEM_768_SECRET_KEY_SIZE,
                          Ciphertext + ONO_ML_KEM_768_CIPHERTEXT_SIZE);
            if (!X25519Ok(SharedSecret + 32))
                Rc = -1;
        }
        break;
    }
    if (Rc != 0) {
        CrZeroize(SharedSecret, SecretSize);
        return CR_INVALID_PARAMETER;
    }
    return CR_OK;
}
