// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for the hash-based signature verifiers (HSS/LMS and XMSS,
// lib/crypto/crhbs.c), which parse attacker-supplied signatures and keys.
//
// Input: byte 0 bit 0 selects XMSS (1) or HSS (0), bit 1 uses the fuzzer's
// public key instead of the valid one; then the public key (if bit 1) and the
// signature. Starting points are the valid boot KAT signatures, which the
// seed corpus holds. Property besides ASan/UBSan: a signature accepted under
// the KAT key must be the KAT signature itself (no second valid signature
// can be found by mutation).

#include <onoos/cr.h>
#include "crhbs_kat.h"

void abort(void);
int memcmp(const void *A, const void *B, size_t Count);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (Size < 1)
        return 0;
    bool Xmss = Data[0] & 1, OwnKey = Data[0] & 2;
    Data++;
    Size--;
    const uint8_t *Pk = Xmss ? XmssKatPublicKey : HssKatPublicKey;
    size_t PkSize = Xmss ? sizeof(XmssKatPublicKey) : sizeof(HssKatPublicKey);
    if (OwnKey) {
        if (Size < PkSize)
            return 0;
        Pk = Data;
        Data += PkSize;
        Size -= PkSize;
    }
    static const char Msg[] = HBS_KAT_MESSAGE;
    CR_STATUS S = CrSignatureVerify(Xmss ? ONO_ALG_XMSS_SHA2_256 : ONO_ALG_HSS_LMS_SHA256, Pk, PkSize, "kat", 3,
                                    Msg, sizeof(Msg) - 1, Data, Size);
    if (S == CR_OK && !OwnKey) {
        const uint8_t *Kat = Xmss ? XmssKatSignature : HssKatSignature;
        size_t KatSize = Xmss ? sizeof(XmssKatSignature) : sizeof(HssKatSignature);
        if (Size != KatSize || memcmp(Data, Kat, KatSize) != 0)
            abort();
    }
    return 0;
}
