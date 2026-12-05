// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Measurement log helpers (include/onoos/measure.h, docs/MEASURED-BOOT.md),
// shared by the boot shim, the loader and the kernel.

#include <onoos/cr.h>
#include <onoos/measure.h>

void CrMeasureInitialize(ONO_MEASUREMENT_LOG *Log)
{
    static const char Magic[8] = ONO_MEASURE_MAGIC;
    uint8_t *P = (uint8_t *)Log;
    for (size_t i = 0; i < sizeof(*Log); i++)
        P[i] = 0;
    for (int i = 0; i < 8; i++)
        Log->Magic[i] = Magic[i];
    Log->Version = ONO_MEASURE_VERSION;
    Log->HashAlg = ONO_ALG_SHA2_512;
}

bool CrMeasureValid(const ONO_MEASUREMENT_LOG *Log)
{
    static const char Magic[8] = ONO_MEASURE_MAGIC;
    for (int i = 0; i < 8; i++)
        if (Log->Magic[i] != Magic[i])
            return false;
    return Log->Version == ONO_MEASURE_VERSION && Log->HashAlg == ONO_ALG_SHA2_512 &&
           Log->Count <= ONO_MEASURE_MAX_EVENTS;
}

void CrMeasureExtendDigest(ONO_MEASUREMENT_LOG *Log, uint32_t Type, uint32_t SecurityVersion,
                           const uint8_t Digest[64], const char *Description)
{
    uint8_t In[64 + 4 + 64];
    for (int i = 0; i < 64; i++)
        In[i] = Log->Aggregate[i];
    for (int i = 0; i < 4; i++)
        In[64 + i] = (uint8_t)(Type >> (8 * i));
    for (int i = 0; i < 64; i++)
        In[68 + i] = Digest[i];
    CrHash(ONO_ALG_SHA2_512, In, sizeof(In), Log->Aggregate, 64);
    if (Log->Count >= ONO_MEASURE_MAX_EVENTS) {
        Log->Dropped++;
        return;
    }
    ONO_MEASUREMENT *E = &Log->Events[Log->Count++];
    E->Type = Type;
    E->SecurityVersion = SecurityVersion;
    for (int i = 0; i < 64; i++)
        E->Digest[i] = Digest[i];
    size_t n = 0;
    for (; Description && Description[n] && n < ONO_MEASURE_DESC_LENGTH - 1; n++)
        E->Description[n] = Description[n];
    for (; n < ONO_MEASURE_DESC_LENGTH; n++)
        E->Description[n] = 0;
}

void CrMeasureExtend(ONO_MEASUREMENT_LOG *Log, uint32_t Type, uint32_t SecurityVersion, const void *Data,
                     size_t Length, const char *Description)
{
    uint8_t Digest[64];
    CrHash(ONO_ALG_SHA2_512, Data, Length, Digest, sizeof(Digest));
    CrMeasureExtendDigest(Log, Type, SecurityVersion, Digest, Description);
}

// Boot fingerprint: the first 8 bytes of the aggregate, as 4 groups of 4
// hexadecimal digits ("1A2B-3C4D-5E6F-7081"), 19 characters + NUL.
void CrMeasureFingerprint(const ONO_MEASUREMENT_LOG *Log, char Out[20])
{
    static const char Digits[] = "0123456789ABCDEF";
    size_t n = 0;
    for (int i = 0; i < 8; i++) {
        if (i && (i & 1) == 0)
            Out[n++] = '-';
        Out[n++] = Digits[Log->Aggregate[i] >> 4];
        Out[n++] = Digits[Log->Aggregate[i] & 15];
    }
    Out[n] = 0;
}
