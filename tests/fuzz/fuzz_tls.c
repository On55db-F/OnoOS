// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// libFuzzer target for OnoTLS (lib/tls): everything a peer sends before any
// key is shared, and the DER parsers.
//
// Byte 0 selects the mode:
//   0  client: the rest is what the "server" sends (ServerHello, alerts,
//      CCS, records of any type and length)
//   1  server: the rest is what the "client" sends (ClientHello ...)
//   2  OnoTlsCertificateKey on the rest
//   3  OnoTlsParseSpki on the rest
// Everything the library sends is discarded. Encrypted flights cannot be
// reached without the keys; the interop tests (tools/tls-test.sh) cover them.

#include <onoos/cr.h>
#include <onoos/crypto.h>
#include <onoos/tls.h>

typedef struct {
    const uint8_t *P;
    size_t N;
} FEED;

static int FeedSend(void *Ctx, const void *Data, size_t Length)
{
    (void)Ctx;
    (void)Data;
    return (int)(Length > 0x7FFFFFFF ? 0x7FFFFFFF : Length);
}

static int FeedRecv(void *Ctx, void *Data, size_t Length)
{
    FEED *F = Ctx;
    if (!F->N)
        return 0;
    size_t N = Length < F->N ? Length : F->N;
    uint8_t *D = Data;
    for (size_t i = 0; i < N; i++)
        D[i] = F->P[i];
    F->P += N;
    F->N -= N;
    return (int)N;
}

static uint8_t Pk[32], Sk[32];

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (Size < 1)
        return 0;
    if (!Pk[0] && !Pk[1]) {
        for (int i = 0; i < 32; i++)
            Sk[i] = (uint8_t)(i + 1);
        RtlEd25519PublicKey(Sk, Pk);
    }
    unsigned Mode = Data[0] & 3;
    FEED F = { Data + 1, Size - 1 };
    ONO_TLS_PUBLIC_KEY Key = { ONO_ALG_ED25519, Pk, 32 }, Out;
    if (Mode == 2) {
        OnoTlsCertificateKey(F.P, F.N, &Out);
        return 0;
    }
    if (Mode == 3) {
        OnoTlsParseSpki(F.P, F.N, &Out);
        return 0;
    }
    ONO_TLS_CONFIG Cfg = { 0 };
    Cfg.Server = Mode == 1;
    Cfg.Flags = ONO_TLS_ALLOW_CLASSICAL | ONO_TLS_RAW_PUBLIC_KEY;
    Cfg.Send = FeedSend;
    Cfg.Recv = FeedRecv;
    Cfg.IoContext = &F;
    Cfg.PinnedKeys = &Key;
    Cfg.PinnedKeyCount = 1;
    Cfg.ServerName = "onoos.test";
    Cfg.ServerKey = Key;
    Cfg.ServerSecretKey = Sk;
    Cfg.ServerSecretKeySize = 32;
    ONO_TLS *T = OnoTlsCreate(&Cfg);
    if (!T)
        return 0;
    if (OnoTlsHandshake(T) == ONO_TLS_OK) {
        uint8_t Buf[256];
        while (OnoTlsRead(T, Buf, sizeof(Buf)) > 0) {
        }
    }
    OnoTlsFree(T);
    return 0;
}
