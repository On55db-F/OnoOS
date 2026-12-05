// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoTLS: TLS 1.3 (RFC 8446) client and server, written from the RFC, on top
// of the OnoOS crypto provider. Scope and policy: include/onoos/tls.h and
// docs/TLS.md.
//
// Layout of this file: byte readers/writers, record layer (RFC 8446 section
// 5), key schedule (section 7), client handshake, server handshake,
// application data and post-handshake messages, public calls.

#include <onoos/cr.h>
#include <onoos/crypto.h>
#include <onoos/tls.h>

#include "monocypher.h"

// Wire constants.
#define CT_CHANGE_CIPHER_SPEC 20
#define CT_ALERT              21
#define CT_HANDSHAKE          22
#define CT_APPLICATION_DATA   23

#define HS_CLIENT_HELLO        1
#define HS_SERVER_HELLO        2
#define HS_NEW_SESSION_TICKET  4
#define HS_ENCRYPTED_EXTENSIONS 8
#define HS_CERTIFICATE        11
#define HS_CERTIFICATE_REQUEST 13
#define HS_CERTIFICATE_VERIFY 15
#define HS_FINISHED           20
#define HS_KEY_UPDATE         24
#define HS_MESSAGE_HASH      254

#define EXT_SERVER_NAME           0
#define EXT_SUPPORTED_GROUPS     10
#define EXT_SIGNATURE_ALGORITHMS 13
#define EXT_SERVER_CERT_TYPE     20
#define EXT_PRE_SHARED_KEY       41
#define EXT_SUPPORTED_VERSIONS   43
#define EXT_PSK_MODES            45
#define EXT_KEY_SHARE            51

#define SUITE_AES_256_GCM_SHA384       0x1302
#define SUITE_CHACHA20_POLY1305_SHA256 0x1303
#define GROUP_X25519                   0x001D
#define GROUP_X25519MLKEM768           0x11EC
#define SIG_ED25519                    0x0807
#define SIG_MLDSA65                    0x0905
#define CERT_TYPE_X509                 0
#define CERT_TYPE_RAW_PUBLIC_KEY       2

#define ALERT_CLOSE_NOTIFY        0
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_BAD_RECORD_MAC     20
#define ALERT_RECORD_OVERFLOW    22
#define ALERT_HANDSHAKE_FAILURE  40
#define ALERT_BAD_CERTIFICATE    42
#define ALERT_ILLEGAL_PARAMETER  47
#define ALERT_DECODE_ERROR       50
#define ALERT_DECRYPT_ERROR      51
#define ALERT_PROTOCOL_VERSION   70
#define ALERT_INTERNAL_ERROR     80
#define ALERT_MISSING_EXTENSION 109
#define ALERT_UNSUPPORTED_EXTENSION 110

#define MAX_PLAIN       16384u
#define MAX_CIPHER      (MAX_PLAIN + 256u)
#define MAX_HS_MESSAGE  (64u * 1024u)
#define HYBRID_SHARE    ONO_X25519_ML_KEM_768_PUBLIC_KEY_SIZE      // 1216
#define HYBRID_REPLY    ONO_X25519_ML_KEM_768_CIPHERTEXT_SIZE      // 1120
#define HYBRID_SK       (ONO_ML_KEM_768_SECRET_KEY_SIZE + ONO_X25519_KEY_SIZE)

// SHA-256("HelloRetryRequest"): the ServerHello random of a HelloRetryRequest.
static const uint8_t HrrRandom[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

enum { ST_NEW, ST_CONNECTED, ST_CLOSED, ST_FAILED };

typedef struct {
    uint8_t Key[32];
    uint8_t Iv[12];
    uint8_t Secret[48];     // traffic secret (for KeyUpdate)
    uint64_t Seq;
    bool On;
} DIRECTION;

struct ONO_TLS {
    ONO_TLS_CONFIG Cfg;
    int State;
    int Error;
    int LastAlert;
    bool PeerClosed;

    // Negotiated.
    uint16_t Suite, Group, SigScheme;
    bool Rpk;
    ONO_CRYPT_ALG Hash, Aead;
    size_t HashLen;
    CR_HASH_CTX Transcript;

    DIRECTION Rd, Wr;
    uint8_t HsSecret[48];       // handshake secret
    uint8_t ClientHs[48], ServerHs[48];

    // Record input: the decrypted content of the current record.
    uint8_t In[5 + MAX_CIPHER];
    uint8_t Plain[MAX_CIPHER];
    size_t PlainOff, PlainLen;
    uint8_t PlainType;

    // Handshake reassembly.
    uint8_t *Hs;
    size_t HsLen;

    uint8_t Out[5 + MAX_CIPHER];

    // Client key shares.
    uint8_t HybridSk[HYBRID_SK];
    uint8_t HybridPk[HYBRID_SHARE];
    uint8_t X25519Sk[32];
    uint8_t SessionId[32];
    size_t SessionIdLen;
    bool CertRequested;
    uint8_t CertReqContext[255];
    size_t CertReqContextLen;
    bool OfferRpk;
};

// ---------------------------------------------------------------------------
// Small helpers (no libc: the library also runs in freestanding images).
// ---------------------------------------------------------------------------

static void Copy(void *D, const void *S, size_t N)
{
    uint8_t *d = D;
    const uint8_t *s = S;
    while (N--)
        *d++ = *s++;
}

static void Move(void *D, const void *S, size_t N)
{
    uint8_t *d = D;
    const uint8_t *s = S;
    if (d < s) {
        while (N--)
            *d++ = *s++;
    } else {
        d += N;
        s += N;
        while (N--)
            *--d = *--s;
    }
}

static size_t StrLen(const char *S)
{
    size_t N = 0;
    while (S[N])
        N++;
    return N;
}

typedef struct {
    uint8_t *P;
    size_t N, Cap;
    bool Bad;
} WR;

static void Put8(WR *W, unsigned V)
{
    if (W->N + 1 > W->Cap) {
        W->Bad = true;
        return;
    }
    W->P[W->N++] = (uint8_t)V;
}
static void Put16(WR *W, unsigned V) { Put8(W, V >> 8); Put8(W, V); }
static void Put24(WR *W, size_t V) { Put8(W, (unsigned)(V >> 16)); Put8(W, (unsigned)(V >> 8)); Put8(W, (unsigned)V); }
static void PutBytes(WR *W, const void *D, size_t N)
{
    if (W->N + N > W->Cap || W->N + N < W->N) {
        W->Bad = true;
        return;
    }
    Copy(W->P + W->N, D, N);
    W->N += N;
}
// Length-prefixed vectors: Begin reserves the length, End fills it in.
static size_t Begin(WR *W, int Bytes)
{
    size_t At = W->N;
    for (int i = 0; i < Bytes; i++)
        Put8(W, 0);
    return At;
}
static void End(WR *W, size_t At, int Bytes)
{
    if (W->Bad)
        return;
    size_t Len = W->N - At - (size_t)Bytes;
    if (Bytes < 3 && Len >> (8 * Bytes)) {
        W->Bad = true;
        return;
    }
    for (int i = Bytes - 1; i >= 0; i--) {
        W->P[At + (size_t)i] = (uint8_t)Len;
        Len >>= 8;
    }
}

typedef struct {
    const uint8_t *P;
    size_t N;
    bool Bad;
} RD;

static unsigned Get8(RD *R)
{
    if (R->N < 1) {
        R->Bad = true;
        return 0;
    }
    R->N--;
    return *R->P++;
}
static unsigned Get16(RD *R) { unsigned H = Get8(R); return (H << 8) | Get8(R); }
static size_t Get24(RD *R) { size_t H = Get16(R); return (H << 8) | Get8(R); }
static const uint8_t *GetBytes(RD *R, size_t N)
{
    if (R->Bad || R->N < N) {
        R->Bad = true;
        return NULL;
    }
    const uint8_t *P = R->P;
    R->P += N;
    R->N -= N;
    return P;
}
static RD GetVector(RD *R, int Bytes)
{
    size_t Len = Bytes == 1 ? Get8(R) : Bytes == 2 ? Get16(R) : Get24(R);
    RD V = { GetBytes(R, Len), Len, false };
    if (R->Bad) {
        V.Bad = true;
        V.N = 0;
    }
    return V;
}

// ---------------------------------------------------------------------------
// Failure and alerts.
// ---------------------------------------------------------------------------

static int WriteRecord(ONO_TLS *T, uint8_t Type, const void *Data, size_t Length);

static int AlertFor(int Error)
{
    switch (Error) {
    case ONO_TLS_PROTOCOL_ERROR:   return ALERT_DECODE_ERROR;
    case ONO_TLS_HANDSHAKE_FAILED: return ALERT_HANDSHAKE_FAILURE;
    case ONO_TLS_BAD_CERTIFICATE:  return ALERT_BAD_CERTIFICATE;
    case ONO_TLS_BAD_SIGNATURE:    return ALERT_DECRYPT_ERROR;
    case ONO_TLS_DECRYPT_ERROR:    return ALERT_BAD_RECORD_MAC;
    default:                       return ALERT_INTERNAL_ERROR;
    }
}

// Records the first error, sends a fatal alert when the transport still
// works, and refuses every later call.
static int Fail(ONO_TLS *T, int Error, int Alert)
{
    if (T->State == ST_FAILED)
        return T->Error;
    T->State = ST_FAILED;
    T->Error = Error;
    if (Error != ONO_TLS_IO_ERROR && Error != ONO_TLS_ALERT_RECEIVED) {
        uint8_t A[2] = { 2, (uint8_t)(Alert >= 0 ? Alert : AlertFor(Error)) };
        T->LastAlert = A[1];
        WriteRecord(T, CT_ALERT, A, 2);
    }
    return Error;
}

// ---------------------------------------------------------------------------
// Record layer.
// ---------------------------------------------------------------------------

static int SendAll(ONO_TLS *T, const uint8_t *P, size_t N)
{
    while (N) {
        int Sent = T->Cfg.Send(T->Cfg.IoContext, P, N);
        if (Sent <= 0 || (size_t)Sent > N)
            return ONO_TLS_IO_ERROR;
        P += Sent;
        N -= (size_t)Sent;
    }
    return ONO_TLS_OK;
}

static int RecvAll(ONO_TLS *T, uint8_t *P, size_t N)
{
    while (N) {
        int Got = T->Cfg.Recv(T->Cfg.IoContext, P, N);
        if (Got <= 0 || (size_t)Got > N)
            return ONO_TLS_IO_ERROR;
        P += Got;
        N -= (size_t)Got;
    }
    return ONO_TLS_OK;
}

static void Nonce(const DIRECTION *D, uint8_t N[12])
{
    Copy(N, D->Iv, 12);
    for (int i = 0; i < 8; i++)
        N[11 - i] ^= (uint8_t)(D->Seq >> (8 * i));
}

static int WriteRecord(ONO_TLS *T, uint8_t Type, const void *Data, size_t Length)
{
    const uint8_t *P = Data;
    do {
        size_t Chunk = Length > MAX_PLAIN ? MAX_PLAIN : Length;
        uint8_t *H = T->Out;
        size_t Total;
        if (!T->Wr.On) {
            H[0] = Type;
            Copy(H + 5, P, Chunk);
            Total = Chunk;
        } else {
            // TLSInnerPlaintext = content || type (no padding); the
            // header is the associated data.
            Total = Chunk + 1 + CR_AEAD_TAG_SIZE;
            H[0] = CT_APPLICATION_DATA;
            H[1] = 3;
            H[2] = 3;
            H[3] = (uint8_t)(Total >> 8);
            H[4] = (uint8_t)Total;
            Copy(H + 5, P, Chunk);
            H[5 + Chunk] = Type;
            uint8_t N[12];
            Nonce(&T->Wr, N);
            if (T->Wr.Seq == UINT64_MAX ||
                CrAeadSeal(T->Aead, T->Wr.Key, 32, N, 12, H, 5, H + 5, Chunk + 1, H + 5) != CR_OK)
                return ONO_TLS_INVALID_PARAMETER;
            T->Wr.Seq++;
        }
        H[1] = 3;
        H[2] = 3;
        H[3] = (uint8_t)(Total >> 8);
        H[4] = (uint8_t)Total;
        int Rc = SendAll(T, H, 5 + Total);
        if (Rc)
            return Rc;
        P += Chunk;
        Length -= Chunk;
    } while (Length);
    return ONO_TLS_OK;
}

// Reads the next record into Plain/PlainType. Skips the compatibility
// ChangeCipherSpec, handles alerts.
static int ReadRecord(ONO_TLS *T)
{
    for (;;) {
        uint8_t *H = T->In;
        int Rc = RecvAll(T, H, 5);
        if (Rc)
            return Fail(T, Rc, -1);
        size_t Len = ((size_t)H[3] << 8) | H[4];
        uint8_t Type = H[0];
        if (Len == 0 && Type != CT_APPLICATION_DATA)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
        if (Len > (T->Rd.On ? MAX_CIPHER : MAX_PLAIN))
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_RECORD_OVERFLOW);
        if (H[1] != 3)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_PROTOCOL_VERSION);
        Rc = RecvAll(T, H + 5, Len);
        if (Rc)
            return Fail(T, Rc, -1);
        if (Type == CT_CHANGE_CIPHER_SPEC) {
            // RFC 8446 section 5: a one-byte 0x01 CCS during the handshake
            // is ignored (middlebox compatibility).
            if (T->State != ST_NEW || Len != 1 || H[5] != 1)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
            continue;
        }
        if (T->Rd.On && Type == CT_ALERT && T->State == ST_NEW && Len == 2) {
            // A peer that fails before it has our keys alerts in plaintext.
            Copy(T->Plain, H + 5, 2);
        } else if (T->Rd.On) {
            if (Type != CT_APPLICATION_DATA || Len < CR_AEAD_TAG_SIZE + 1)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
            uint8_t N[12];
            Nonce(&T->Rd, N);
            if (T->Rd.Seq == UINT64_MAX ||
                CrAeadOpen(T->Aead, T->Rd.Key, 32, N, 12, H, 5, H + 5, Len, T->Plain) != CR_OK)
                return Fail(T, ONO_TLS_DECRYPT_ERROR, ALERT_BAD_RECORD_MAC);
            T->Rd.Seq++;
            size_t P = Len - CR_AEAD_TAG_SIZE;
            while (P > 0 && T->Plain[P - 1] == 0)   // padding
                P--;
            if (P == 0)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
            Type = T->Plain[--P];
            if (P > MAX_PLAIN)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_RECORD_OVERFLOW);
            Len = P;
            if (Len == 0 && Type != CT_APPLICATION_DATA)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        } else {
            if (Type == CT_APPLICATION_DATA)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
            Copy(T->Plain, H + 5, Len);
        }
        if (Type == CT_ALERT) {
            if (Len != 2)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
            T->LastAlert = T->Plain[1];
            if (T->Plain[1] == ALERT_CLOSE_NOTIFY) {
                T->PeerClosed = true;
                return ONO_TLS_CLOSED;
            }
            return Fail(T, ONO_TLS_ALERT_RECEIVED, -1);
        }
        if (Type != CT_HANDSHAKE && Type != CT_APPLICATION_DATA)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        T->PlainType = Type;
        T->PlainOff = 0;
        T->PlainLen = Len;
        return ONO_TLS_OK;
    }
}

// Next complete handshake message (type, body). The message stays in T->Hs
// until ConsumeHandshake. Application data is refused here.
static int NextHandshake(ONO_TLS *T, uint8_t *Type, const uint8_t **Body, size_t *Length)
{
    for (;;) {
        if (T->HsLen >= 4) {
            size_t Len = ((size_t)T->Hs[1] << 16) | ((size_t)T->Hs[2] << 8) | T->Hs[3];
            if (Len > MAX_HS_MESSAGE - 4)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
            if (T->HsLen >= 4 + Len) {
                *Type = T->Hs[0];
                *Body = T->Hs + 4;
                *Length = Len;
                return ONO_TLS_OK;
            }
        }
        int Rc = ReadRecord(T);
        if (Rc == ONO_TLS_CLOSED)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        if (Rc)
            return Rc;
        if (T->PlainType != CT_HANDSHAKE)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        if (T->PlainLen > MAX_HS_MESSAGE - T->HsLen)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
        Copy(T->Hs + T->HsLen, T->Plain, T->PlainLen);
        T->HsLen += T->PlainLen;
        T->PlainLen = 0;
    }
}

// Adds the current message to the transcript (if asked) and drops it.
static void ConsumeHandshake(ONO_TLS *T, bool Hash)
{
    size_t Len = 4 + (((size_t)T->Hs[1] << 16) | ((size_t)T->Hs[2] << 8) | T->Hs[3]);
    if (Hash)
        CrHashUpdate(&T->Transcript, T->Hs, Len);
    Move(T->Hs, T->Hs + Len, T->HsLen - Len);
    T->HsLen -= Len;
}

// Sends one handshake message (added to the transcript).
static int SendHandshake(ONO_TLS *T, const uint8_t *Message, size_t Length)
{
    CrHashUpdate(&T->Transcript, Message, Length);
    return WriteRecord(T, CT_HANDSHAKE, Message, Length);
}

// ---------------------------------------------------------------------------
// Key schedule (RFC 8446 section 7).
// ---------------------------------------------------------------------------

static int ExpandLabel(ONO_TLS *T, const uint8_t *Secret, const char *Label, const uint8_t *Context,
                       size_t ContextLength, uint8_t *Out, size_t OutLength)
{
    uint8_t Info[2 + 1 + 255 + 1 + 64];
    WR W = { Info, 0, sizeof(Info), false };
    size_t L = StrLen(Label);
    Put16(&W, (unsigned)OutLength);
    Put8(&W, (unsigned)(6 + L));
    PutBytes(&W, "tls13 ", 6);
    PutBytes(&W, Label, L);
    Put8(&W, (unsigned)ContextLength);
    PutBytes(&W, Context, ContextLength);
    if (W.Bad || CrHkdfExpand(T->Hash, Secret, T->HashLen, Info, W.N, Out, OutLength) != CR_OK)
        return ONO_TLS_INVALID_PARAMETER;
    return ONO_TLS_OK;
}

static int DeriveSecret(ONO_TLS *T, const uint8_t *Secret, const char *Label, const uint8_t *Hash, uint8_t *Out)
{
    return ExpandLabel(T, Secret, Label, Hash, T->HashLen, Out, T->HashLen);
}

static void TranscriptHash(ONO_TLS *T, uint8_t *Out)
{
    CrHashPeek(&T->Transcript, Out);
}

static int SetTrafficKeys(ONO_TLS *T, DIRECTION *D, const uint8_t *Secret)
{
    Copy(D->Secret, Secret, T->HashLen);
    D->Seq = 0;
    D->On = true;
    if (ExpandLabel(T, Secret, "key", NULL, 0, D->Key, 32) || ExpandLabel(T, Secret, "iv", NULL, 0, D->Iv, 12))
        return ONO_TLS_INVALID_PARAMETER;
    return ONO_TLS_OK;
}

// Handshake secret from the (EC)DHE / KEM shared secret, then the two
// handshake traffic secrets over ClientHello..ServerHello.
static int HandshakeKeys(ONO_TLS *T, const uint8_t *Shared, size_t SharedLength)
{
    uint8_t Zero[48] = { 0 }, Early[48], Empty[48], Derived[48], H[48];
    CR_HASH_CTX E;
    int Rc = ONO_TLS_INVALID_PARAMETER;
    if (CrHkdfExtract(T->Hash, NULL, 0, Zero, T->HashLen, Early) != CR_OK || CrHashInit(&E, T->Hash) != CR_OK)
        goto Out;
    CrHashFinal(&E, Empty);
    if (DeriveSecret(T, Early, "derived", Empty, Derived) ||
        CrHkdfExtract(T->Hash, Derived, T->HashLen, Shared, SharedLength, T->HsSecret) != CR_OK)
        goto Out;
    TranscriptHash(T, H);
    if (DeriveSecret(T, T->HsSecret, "c hs traffic", H, T->ClientHs) ||
        DeriveSecret(T, T->HsSecret, "s hs traffic", H, T->ServerHs))
        goto Out;
    Rc = ONO_TLS_OK;
Out:
    CrZeroize(Early, sizeof(Early));
    CrZeroize(Derived, sizeof(Derived));
    return Rc;
}

// Application traffic secrets over ClientHello..server Finished.
static int ApplicationSecrets(ONO_TLS *T, uint8_t *ClientAp, uint8_t *ServerAp)
{
    uint8_t Zero[48] = { 0 }, Empty[48], Derived[48], Master[48], H[48];
    CR_HASH_CTX E;
    int Rc = ONO_TLS_INVALID_PARAMETER;
    if (CrHashInit(&E, T->Hash) != CR_OK)
        return Rc;
    CrHashFinal(&E, Empty);
    if (DeriveSecret(T, T->HsSecret, "derived", Empty, Derived) ||
        CrHkdfExtract(T->Hash, Derived, T->HashLen, Zero, T->HashLen, Master) != CR_OK)
        goto Out;
    TranscriptHash(T, H);
    if (DeriveSecret(T, Master, "c ap traffic", H, ClientAp) || DeriveSecret(T, Master, "s ap traffic", H, ServerAp))
        goto Out;
    Rc = ONO_TLS_OK;
Out:
    CrZeroize(Derived, sizeof(Derived));
    CrZeroize(Master, sizeof(Master));
    CrZeroize(T->HsSecret, sizeof(T->HsSecret));
    return Rc;
}

// verify_data = HMAC(finished_key, transcript hash so far).
static int FinishedData(ONO_TLS *T, const uint8_t *BaseSecret, uint8_t *Out)
{
    uint8_t Key[48], H[48];
    int Rc = ExpandLabel(T, BaseSecret, "finished", NULL, 0, Key, T->HashLen);
    TranscriptHash(T, H);
    if (!Rc && CrHmac(T->Hash, Key, T->HashLen, H, T->HashLen, Out) != CR_OK)
        Rc = ONO_TLS_INVALID_PARAMETER;
    CrZeroize(Key, sizeof(Key));
    return Rc;
}

// The signed content of CertificateVerify (RFC 8446 section 4.4.3).
static size_t VerifyContent(ONO_TLS *T, bool Server, uint8_t Out[64 + 34 + 48])
{
    static const char ServerCtx[] = "TLS 1.3, server CertificateVerify";
    static const char ClientCtx[] = "TLS 1.3, client CertificateVerify";
    for (int i = 0; i < 64; i++)
        Out[i] = 0x20;
    Copy(Out + 64, Server ? ServerCtx : ClientCtx, 33);
    Out[97] = 0;
    TranscriptHash(T, Out + 98);
    return 98 + T->HashLen;
}

static bool SelectSuite(ONO_TLS *T, uint16_t Suite)
{
    if (Suite == SUITE_AES_256_GCM_SHA384) {
        T->Hash = ONO_ALG_SHA2_384;
        T->HashLen = 48;
        T->Aead = ONO_ALG_AES_256_GCM;
    } else if (Suite == SUITE_CHACHA20_POLY1305_SHA256) {
        T->Hash = ONO_ALG_SHA2_256;
        T->HashLen = 32;
        T->Aead = ONO_ALG_CHACHA20_POLY1305;
    } else {
        return false;
    }
    T->Suite = Suite;
    return CrHashInit(&T->Transcript, T->Hash) == CR_OK;
}

static bool KeyIsPinned(ONO_TLS *T, const ONO_TLS_PUBLIC_KEY *Key)
{
    bool Found = false;
    for (size_t i = 0; i < T->Cfg.PinnedKeyCount; i++) {
        const ONO_TLS_PUBLIC_KEY *P = &T->Cfg.PinnedKeys[i];
        if (P->Alg == Key->Alg && P->KeySize == Key->KeySize && RtlCryptoEqual(P->Key, Key->Key, Key->KeySize))
            Found = true;
    }
    return Found;
}

static int VerifySignature(uint16_t Scheme, const ONO_TLS_PUBLIC_KEY *Key, const uint8_t *Content, size_t Length,
                           const uint8_t *Sig, size_t SigLength)
{
    if (Scheme == SIG_ED25519 && Key->Alg == ONO_ALG_ED25519 && SigLength == ONO_ED25519_SIGNATURE_SIZE)
        return RtlEd25519Verify(Key->Key, Content, Length, Sig) ? ONO_TLS_OK : ONO_TLS_BAD_SIGNATURE;
    if (Scheme == SIG_MLDSA65 && Key->Alg == ONO_ALG_ML_DSA_65 && SigLength == ONO_ML_DSA_65_SIGNATURE_SIZE)
        return CrSignatureVerify(ONO_ALG_ML_DSA_65, Key->Key, Key->KeySize, NULL, 0, Content, Length, Sig, SigLength) ==
                       CR_OK
                   ? ONO_TLS_OK
                   : ONO_TLS_BAD_SIGNATURE;
    return ONO_TLS_HANDSHAKE_FAILED;   // scheme does not match the key
}

static uint16_t SchemeFor(ONO_CRYPT_ALG Alg)
{
    return Alg == ONO_ALG_ED25519 ? SIG_ED25519 : Alg == ONO_ALG_ML_DSA_65 ? SIG_MLDSA65 : 0;
}

// Extension list sanity: no duplicates among the types we track.
static bool SeenOnce(uint64_t *Seen, unsigned Type)
{
    unsigned Bit = Type == EXT_KEY_SHARE ? 62 : Type == EXT_SUPPORTED_VERSIONS ? 61 : Type < 61 ? Type : 63;
    if (Bit == 63)
        return true;   // untracked types
    if (*Seen & (1ull << Bit))
        return false;
    *Seen |= 1ull << Bit;
    return true;
}

// ---------------------------------------------------------------------------
// Client.
// ---------------------------------------------------------------------------

static int ClientHello(ONO_TLS *T, uint8_t *Buf, size_t Cap, size_t *Length)
{
    bool Classical = (T->Cfg.Flags & ONO_TLS_ALLOW_CLASSICAL) != 0;
    if (CrKemKeyPair(ONO_ALG_X25519_ML_KEM_768, T->HybridPk, sizeof(T->HybridPk), T->HybridSk,
                     sizeof(T->HybridSk)) != CR_OK)
        return ONO_TLS_NO_ENTROPY;
    uint8_t XPub[32], Random[32];
    if (CrRandomBytes(T->X25519Sk, 32) != CR_OK || CrRandomBytes(Random, 32) != CR_OK ||
        CrRandomBytes(T->SessionId, 32) != CR_OK)
        return ONO_TLS_NO_ENTROPY;
    T->SessionIdLen = 32;   // middlebox compatibility mode (RFC 8446 appendix D.4)
    crypto_x25519_public_key(XPub, T->X25519Sk);

    WR W = { Buf, 0, Cap, false };
    Put8(&W, HS_CLIENT_HELLO);
    size_t Msg = Begin(&W, 3);
    Put16(&W, 0x0303);
    PutBytes(&W, Random, 32);
    Put8(&W, (unsigned)T->SessionIdLen);
    PutBytes(&W, T->SessionId, T->SessionIdLen);
    size_t V = Begin(&W, 2);
    if (CrAesHardwareAvailable()) {
        Put16(&W, SUITE_AES_256_GCM_SHA384);
        Put16(&W, SUITE_CHACHA20_POLY1305_SHA256);
    } else {
        Put16(&W, SUITE_CHACHA20_POLY1305_SHA256);
        Put16(&W, SUITE_AES_256_GCM_SHA384);
    }
    End(&W, V, 2);
    Put8(&W, 1);
    Put8(&W, 0);   // null compression
    size_t Exts = Begin(&W, 2);

    if (T->Cfg.ServerName && T->Cfg.ServerName[0]) {
        size_t N = StrLen(T->Cfg.ServerName);
        Put16(&W, EXT_SERVER_NAME);
        size_t E = Begin(&W, 2), L = Begin(&W, 2);
        Put8(&W, 0);   // host_name
        size_t H = Begin(&W, 2);
        PutBytes(&W, T->Cfg.ServerName, N);
        End(&W, H, 2);
        End(&W, L, 2);
        End(&W, E, 2);
    }
    Put16(&W, EXT_SUPPORTED_VERSIONS);
    Put16(&W, 3);
    Put8(&W, 2);
    Put16(&W, 0x0304);

    Put16(&W, EXT_SUPPORTED_GROUPS);
    size_t E = Begin(&W, 2), L = Begin(&W, 2);
    Put16(&W, GROUP_X25519MLKEM768);
    if (Classical)
        Put16(&W, GROUP_X25519);
    End(&W, L, 2);
    End(&W, E, 2);

    Put16(&W, EXT_SIGNATURE_ALGORITHMS);
    E = Begin(&W, 2);
    L = Begin(&W, 2);
    Put16(&W, SIG_MLDSA65);
    Put16(&W, SIG_ED25519);
    End(&W, L, 2);
    End(&W, E, 2);

    if (T->Cfg.Flags & ONO_TLS_RAW_PUBLIC_KEY) {
        T->OfferRpk = true;
        Put16(&W, EXT_SERVER_CERT_TYPE);
        Put16(&W, 3);
        Put8(&W, 2);
        Put8(&W, CERT_TYPE_RAW_PUBLIC_KEY);
        Put8(&W, CERT_TYPE_X509);
    }

    Put16(&W, EXT_KEY_SHARE);
    E = Begin(&W, 2);
    L = Begin(&W, 2);
    Put16(&W, GROUP_X25519MLKEM768);
    Put16(&W, HYBRID_SHARE);
    PutBytes(&W, T->HybridPk, HYBRID_SHARE);
    if (Classical) {
        Put16(&W, GROUP_X25519);
        Put16(&W, 32);
        PutBytes(&W, XPub, 32);
    }
    End(&W, L, 2);
    End(&W, E, 2);

    End(&W, Exts, 2);
    End(&W, Msg, 3);
    if (W.Bad)
        return ONO_TLS_INVALID_PARAMETER;
    *Length = W.N;
    return ONO_TLS_OK;
}

// ServerHello: picks the suite and the group, and computes the shared secret.
static int ClientServerHello(ONO_TLS *T, const uint8_t *Body, size_t Length, uint8_t *Shared, size_t *SharedLength)
{
    RD R = { Body, Length, false };
    if (Get16(&R) != 0x0303)
        return ONO_TLS_HANDSHAKE_FAILED;
    const uint8_t *Random = GetBytes(&R, 32);
    RD Sid = GetVector(&R, 1);
    unsigned Suite = Get16(&R);
    unsigned Compression = Get8(&R);
    RD Exts = GetVector(&R, 2);
    if (R.Bad || R.N != 0 || Exts.Bad)
        return ONO_TLS_PROTOCOL_ERROR;
    bool Hrr = true;
    for (int i = 0; i < 32; i++)
        Hrr = Hrr && Random[i] == HrrRandom[i];
    if (Hrr)   // never needed: both offered groups come with a key share
        return ONO_TLS_HANDSHAKE_FAILED;
    if (Sid.N != T->SessionIdLen || !RtlCryptoEqual(Sid.P, T->SessionId, Sid.N) || Compression != 0)
        return ONO_TLS_PROTOCOL_ERROR;
    if (!SelectSuite(T, (uint16_t)Suite))
        return ONO_TLS_HANDSHAKE_FAILED;
    bool Version = false;
    const uint8_t *Share = NULL;
    size_t ShareLen = 0;
    uint64_t Seen = 0;
    while (Exts.N && !Exts.Bad) {
        unsigned Type = Get16(&Exts);
        RD X = GetVector(&Exts, 2);
        if (Exts.Bad || !SeenOnce(&Seen, Type))
            return ONO_TLS_PROTOCOL_ERROR;
        if (Type == EXT_SUPPORTED_VERSIONS) {
            if (Get16(&X) != 0x0304 || X.N || X.Bad)
                return ONO_TLS_HANDSHAKE_FAILED;
            Version = true;
        } else if (Type == EXT_KEY_SHARE) {
            T->Group = (uint16_t)Get16(&X);
            RD K = GetVector(&X, 2);
            if (X.Bad || X.N || K.Bad)
                return ONO_TLS_PROTOCOL_ERROR;
            Share = K.P;
            ShareLen = K.N;
        } else {
            return ONO_TLS_PROTOCOL_ERROR;   // nothing else was offered
        }
    }
    if (Exts.Bad)
        return ONO_TLS_PROTOCOL_ERROR;
    if (!Version || !Share)
        return ONO_TLS_HANDSHAKE_FAILED;
    if (T->Group == GROUP_X25519MLKEM768 && ShareLen == HYBRID_REPLY) {
        if (CrKemDecapsulate(ONO_ALG_X25519_ML_KEM_768, T->HybridSk, sizeof(T->HybridSk), Share, ShareLen, Shared,
                             64) != CR_OK)
            return ONO_TLS_HANDSHAKE_FAILED;
        *SharedLength = 64;
    } else if (T->Group == GROUP_X25519 && ShareLen == 32 && (T->Cfg.Flags & ONO_TLS_ALLOW_CLASSICAL)) {
        crypto_x25519(Shared, T->X25519Sk, Share);
        uint8_t Or = 0;
        for (int i = 0; i < 32; i++)
            Or |= Shared[i];
        if (!Or)
            return ONO_TLS_HANDSHAKE_FAILED;   // low-order point
        *SharedLength = 32;
    } else {
        return ONO_TLS_HANDSHAKE_FAILED;
    }
    CrZeroize(T->HybridSk, sizeof(T->HybridSk));
    CrZeroize(T->X25519Sk, sizeof(T->X25519Sk));
    return ONO_TLS_OK;
}

static int ClientEncryptedExtensions(ONO_TLS *T, const uint8_t *Body, size_t Length)
{
    RD R = { Body, Length, false };
    RD Exts = GetVector(&R, 2);
    if (R.Bad || R.N)
        return ONO_TLS_PROTOCOL_ERROR;
    uint64_t Seen = 0;
    while (Exts.N && !Exts.Bad) {
        unsigned Type = Get16(&Exts);
        RD X = GetVector(&Exts, 2);
        if (Exts.Bad || !SeenOnce(&Seen, Type))
            return ONO_TLS_PROTOCOL_ERROR;
        if (Type == EXT_SERVER_CERT_TYPE) {
            if (!T->OfferRpk)
                return ONO_TLS_PROTOCOL_ERROR;
            unsigned C = Get8(&X);
            if (X.Bad || X.N || (C != CERT_TYPE_X509 && C != CERT_TYPE_RAW_PUBLIC_KEY))
                return ONO_TLS_PROTOCOL_ERROR;
            T->Rpk = C == CERT_TYPE_RAW_PUBLIC_KEY;
        } else if (Type != EXT_SERVER_NAME && Type != EXT_SUPPORTED_GROUPS) {
            return ONO_TLS_PROTOCOL_ERROR;   // not offered
        }
    }
    return Exts.Bad ? ONO_TLS_PROTOCOL_ERROR : ONO_TLS_OK;
}

static int ClientCertificate(ONO_TLS *T, const uint8_t *Body, size_t Length, ONO_TLS_PUBLIC_KEY *Key)
{
    RD R = { Body, Length, false };
    RD Ctx = GetVector(&R, 1);
    RD List = GetVector(&R, 3);
    if (R.Bad || R.N || Ctx.N)
        return ONO_TLS_PROTOCOL_ERROR;
    RD Entry = GetVector(&List, 3);
    RD Ext = GetVector(&List, 2);   // entry extensions (ignored), then the CA chain (ignored: pinning)
    (void)Ext;
    if (List.Bad || Entry.N == 0)
        return ONO_TLS_BAD_CERTIFICATE;
    int Rc = T->Rpk ? OnoTlsParseSpki(Entry.P, Entry.N, Key) : OnoTlsCertificateKey(Entry.P, Entry.N, Key);
    if (Rc)
        return Rc;
    return KeyIsPinned(T, Key) ? ONO_TLS_OK : ONO_TLS_BAD_CERTIFICATE;
}

static int ClientHandshake(ONO_TLS *T)
{
    uint8_t *Buf = CrAllocate(4096);
    uint8_t Shared[64], Expected[48], Content[64 + 34 + 48], ClientAp[48], ServerAp[48];
    size_t Len = 0, SharedLength = 0;
    uint8_t Type;
    const uint8_t *Body;
    size_t BodyLen;
    ONO_TLS_PUBLIC_KEY Key;
    int Rc;
    if (!Buf)
        return Fail(T, ONO_TLS_NO_MEMORY, -1);

    Rc = ClientHello(T, Buf, 4096, &Len);
    if (Rc)
        goto Fatal;
    Rc = WriteRecord(T, CT_HANDSHAKE, Buf, Len);
    if (Rc)
        goto Fatal;

    // ServerHello (plaintext). The transcript hash is chosen by the suite,
    // so ClientHello is hashed afterwards from the copy in Buf.
    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_SERVER_HELLO) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    Rc = ClientServerHello(T, Body, BodyLen, Shared, &SharedLength);
    if (Rc)
        goto Fatal;
    CrHashUpdate(&T->Transcript, Buf, Len);
    ConsumeHandshake(T, true);
    if (T->HsLen) {   // nothing may follow ServerHello in the plaintext record
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = HandshakeKeys(T, Shared, SharedLength)) || (Rc = SetTrafficKeys(T, &T->Rd, T->ServerHs)))
        goto Fatal;

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_ENCRYPTED_EXTENSIONS) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = ClientEncryptedExtensions(T, Body, BodyLen)))
        goto Fatal;
    ConsumeHandshake(T, true);

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type == HS_CERTIFICATE_REQUEST) {
        // We have no client certificate: we answer with an empty one.
        RD R = { Body, BodyLen, false };
        RD Ctx = GetVector(&R, 1);
        RD Exts = GetVector(&R, 2);
        (void)Exts;
        if (R.Bad || R.N) {
            Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
            goto Out;
        }
        T->CertRequested = true;
        T->CertReqContextLen = Ctx.N;
        Copy(T->CertReqContext, Ctx.P, Ctx.N);
        ConsumeHandshake(T, true);
        if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
            goto Out;
    }
    if (Type != HS_CERTIFICATE) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = ClientCertificate(T, Body, BodyLen, &Key)))
        goto Fatal;
    // Key points into T->Hs: copy it before the message is dropped.
    uint8_t KeyCopy[ONO_ML_DSA_65_PUBLIC_KEY_SIZE];
    Copy(KeyCopy, Key.Key, Key.KeySize);
    Key.Key = KeyCopy;
    ConsumeHandshake(T, true);

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_CERTIFICATE_VERIFY) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    {
        RD R = { Body, BodyLen, false };
        unsigned Scheme = Get16(&R);
        RD Sig = GetVector(&R, 2);
        if (R.Bad || R.N) {
            Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
            goto Out;
        }
        size_t N = VerifyContent(T, true, Content);
        if ((Rc = VerifySignature((uint16_t)Scheme, &Key, Content, N, Sig.P, Sig.N)))
            goto Fatal;
        T->SigScheme = (uint16_t)Scheme;
    }
    ConsumeHandshake(T, true);

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_FINISHED) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = FinishedData(T, T->ServerHs, Expected)))
        goto Fatal;
    if (BodyLen != T->HashLen || !RtlCryptoEqual(Body, Expected, T->HashLen)) {
        Rc = Fail(T, ONO_TLS_BAD_SIGNATURE, ALERT_DECRYPT_ERROR);
        goto Out;
    }
    ConsumeHandshake(T, true);
    if (T->HsLen) {   // the key changes: no message may straddle it
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = ApplicationSecrets(T, ClientAp, ServerAp)) || (Rc = SetTrafficKeys(T, &T->Rd, ServerAp)))
        goto Fatal;

    // Second flight: compatibility CCS, [empty Certificate], Finished.
    {
        uint8_t Ccs = 1;
        if ((Rc = WriteRecord(T, CT_CHANGE_CIPHER_SPEC, &Ccs, 1)))
            goto Fatal;
    }
    if ((Rc = SetTrafficKeys(T, &T->Wr, T->ClientHs)))
        goto Fatal;
    if (T->CertRequested) {
        WR W = { Buf, 0, 4096, false };
        Put8(&W, HS_CERTIFICATE);
        size_t M = Begin(&W, 3);
        Put8(&W, (unsigned)T->CertReqContextLen);
        PutBytes(&W, T->CertReqContext, T->CertReqContextLen);
        Put24(&W, 0);
        End(&W, M, 3);
        if ((Rc = SendHandshake(T, Buf, W.N)))
            goto Fatal;
    }
    {
        uint8_t Fin[4 + 48];
        if ((Rc = FinishedData(T, T->ClientHs, Fin + 4)))
            goto Fatal;
        Fin[0] = HS_FINISHED;
        Fin[1] = 0;
        Fin[2] = 0;
        Fin[3] = (uint8_t)T->HashLen;
        if ((Rc = SendHandshake(T, Fin, 4 + T->HashLen)))
            goto Fatal;
    }
    if ((Rc = SetTrafficKeys(T, &T->Wr, ClientAp)))
        goto Fatal;
    T->State = ST_CONNECTED;
    Rc = ONO_TLS_OK;
    goto Out;

Fatal:
    Rc = Fail(T, Rc, -1);
Out:
    CrZeroize(Shared, sizeof(Shared));
    CrZeroize(ClientAp, sizeof(ClientAp));
    CrZeroize(ServerAp, sizeof(ServerAp));
    CrZeroize(T->ClientHs, sizeof(T->ClientHs));
    CrZeroize(T->ServerHs, sizeof(T->ServerHs));
    CrFree(Buf, 4096);
    return Rc;
}

// ---------------------------------------------------------------------------
// Server.
// ---------------------------------------------------------------------------

#ifdef ONOOS_CRYPTO_SIGNING

typedef struct {
    uint8_t Random[32];
    uint8_t SessionId[32];
    size_t SessionIdLen;
    uint16_t Suite;
    bool Hybrid, Classical, SigOk, Version, OfferedCertType, Rpk, X509;
    const uint8_t *Share;
} CLIENT_HELLO;

static int ServerParseHello(ONO_TLS *T, const uint8_t *Body, size_t Length, CLIENT_HELLO *C)
{
    RD R = { Body, Length, false };
    if (Get16(&R) != 0x0303)
        return ONO_TLS_HANDSHAKE_FAILED;
    const uint8_t *Random = GetBytes(&R, 32);
    RD Sid = GetVector(&R, 1);
    RD Suites = GetVector(&R, 2);
    RD Comp = GetVector(&R, 1);
    RD Exts = GetVector(&R, 2);
    if (R.Bad || R.N || Sid.N > 32 || (Suites.N & 1) || Comp.N != 1 || Comp.P[0] != 0)
        return ONO_TLS_PROTOCOL_ERROR;
    Copy(C->Random, Random, 32);
    Copy(C->SessionId, Sid.P, Sid.N);
    C->SessionIdLen = Sid.N;
    bool Aes = false, ChaCha = false;
    while (Suites.N) {
        unsigned S = Get16(&Suites);
        Aes = Aes || S == SUITE_AES_256_GCM_SHA384;
        ChaCha = ChaCha || S == SUITE_CHACHA20_POLY1305_SHA256;
    }
    // AES-GCM when the processor has AES-NI, ChaCha20 otherwise (faster in
    // software); the client's preference does not override that.
    C->Suite = (Aes && (CrAesHardwareAvailable() || !ChaCha)) ? SUITE_AES_256_GCM_SHA384
               : ChaCha ? SUITE_CHACHA20_POLY1305_SHA256 : 0;
    uint16_t Want = SchemeFor(T->Cfg.ServerKey.Alg);
    uint64_t Seen = 0;
    bool Classical = (T->Cfg.Flags & ONO_TLS_ALLOW_CLASSICAL) != 0;
    const uint8_t *XShare = NULL;
    while (Exts.N && !Exts.Bad) {
        unsigned Type = Get16(&Exts);
        RD X = GetVector(&Exts, 2);
        if (Exts.Bad || !SeenOnce(&Seen, Type))
            return ONO_TLS_PROTOCOL_ERROR;
        if (Type == EXT_SUPPORTED_VERSIONS) {
            RD L = GetVector(&X, 1);
            if (X.Bad || X.N || (L.N & 1))
                return ONO_TLS_PROTOCOL_ERROR;
            while (L.N)
                C->Version = (Get16(&L) == 0x0304) || C->Version;
        } else if (Type == EXT_SIGNATURE_ALGORITHMS) {
            RD L = GetVector(&X, 2);
            if (X.Bad || X.N || (L.N & 1))
                return ONO_TLS_PROTOCOL_ERROR;
            while (L.N)
                C->SigOk = (Get16(&L) == Want) || C->SigOk;
        } else if (Type == EXT_KEY_SHARE) {
            RD L = GetVector(&X, 2);
            if (X.Bad || X.N)
                return ONO_TLS_PROTOCOL_ERROR;
            while (L.N && !L.Bad) {
                unsigned G = Get16(&L);
                RD K = GetVector(&L, 2);
                if (L.Bad)
                    return ONO_TLS_PROTOCOL_ERROR;
                if (G == GROUP_X25519MLKEM768 && K.N == HYBRID_SHARE && !C->Hybrid) {
                    C->Hybrid = true;
                    C->Share = K.P;
                } else if (G == GROUP_X25519 && K.N == 32 && Classical && !XShare) {
                    XShare = K.P;
                }
            }
            if (L.Bad)
                return ONO_TLS_PROTOCOL_ERROR;
        } else if (Type == EXT_SERVER_CERT_TYPE) {
            RD L = GetVector(&X, 1);
            if (X.Bad || X.N || L.N == 0)
                return ONO_TLS_PROTOCOL_ERROR;
            C->OfferedCertType = true;
            while (L.N) {
                unsigned Ct = Get8(&L);
                C->Rpk = C->Rpk || Ct == CERT_TYPE_RAW_PUBLIC_KEY;
                C->X509 = C->X509 || Ct == CERT_TYPE_X509;
            }
        } else if (Type == EXT_PRE_SHARED_KEY && Exts.N) {
            return ONO_TLS_PROTOCOL_ERROR;   // must be the last extension
        }
        // Everything else (SNI, groups, PSK modes, ALPN, ...) is ignored.
    }
    if (Exts.Bad)
        return ONO_TLS_PROTOCOL_ERROR;
    if (!C->Version)
        return ONO_TLS_HANDSHAKE_FAILED;
    if (!C->Hybrid && XShare) {
        C->Classical = true;
        C->Share = XShare;
    }
    if (!C->Suite || !C->SigOk || !C->Share)   // no HelloRetryRequest: see tls.h
        return ONO_TLS_HANDSHAKE_FAILED;
    if (!C->OfferedCertType)
        C->X509 = true;
    if (T->Cfg.Certificate ? !C->X509 : !C->Rpk)
        return ONO_TLS_BAD_CERTIFICATE;
    return ONO_TLS_OK;
}

static int ServerHandshake(ONO_TLS *T)
{
    const size_t Cap = 4096 + (size_t)ONO_ML_DSA_65_SIGNATURE_SIZE + (T->Cfg.CertificateSize ? T->Cfg.CertificateSize : 2048);
    uint8_t *Buf = CrAllocate(Cap);
    uint8_t Shared[64], Reply[HYBRID_REPLY], Content[64 + 34 + 48], Expected[48], ClientAp[48], ServerAp[48];
    size_t SharedLength, ReplyLength;
    uint8_t Type;
    const uint8_t *Body;
    size_t BodyLen;
    CLIENT_HELLO C = { 0 };
    int Rc;
    if (!Buf)
        return Fail(T, ONO_TLS_NO_MEMORY, -1);

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_CLIENT_HELLO) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = ServerParseHello(T, Body, BodyLen, &C)))
        goto Fatal;
    if (!SelectSuite(T, C.Suite)) {
        Rc = ONO_TLS_HANDSHAKE_FAILED;
        goto Fatal;
    }
    T->Rpk = !T->Cfg.Certificate;
    T->SigScheme = SchemeFor(T->Cfg.ServerKey.Alg);
    if (C.Hybrid) {
        T->Group = GROUP_X25519MLKEM768;
        if (CrKemEncapsulate(ONO_ALG_X25519_ML_KEM_768, C.Share, HYBRID_SHARE, Reply, HYBRID_REPLY, Shared, 64) !=
            CR_OK) {
            Rc = ONO_TLS_HANDSHAKE_FAILED;   // ML-KEM public key fails the modulus check, or low-order X25519
            goto Fatal;
        }
        SharedLength = 64;
        ReplyLength = HYBRID_REPLY;
    } else {
        uint8_t Eph[32], Or = 0;
        T->Group = GROUP_X25519;
        if (CrRandomBytes(Eph, 32) != CR_OK) {
            Rc = ONO_TLS_NO_ENTROPY;
            goto Fatal;
        }
        crypto_x25519_public_key(Reply, Eph);
        crypto_x25519(Shared, Eph, C.Share);
        CrZeroize(Eph, sizeof(Eph));
        for (int i = 0; i < 32; i++)
            Or |= Shared[i];
        if (!Or) {
            Rc = ONO_TLS_HANDSHAKE_FAILED;
            goto Fatal;
        }
        SharedLength = 32;
        ReplyLength = 32;
    }
    ConsumeHandshake(T, true);
    if (T->HsLen) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }

    // ServerHello.
    {
        uint8_t Random[32];
        if (CrRandomBytes(Random, 32) != CR_OK) {
            Rc = ONO_TLS_NO_ENTROPY;
            goto Fatal;
        }
        WR W = { Buf, 0, Cap, false };
        Put8(&W, HS_SERVER_HELLO);
        size_t M = Begin(&W, 3);
        Put16(&W, 0x0303);
        PutBytes(&W, Random, 32);
        Put8(&W, (unsigned)C.SessionIdLen);
        PutBytes(&W, C.SessionId, C.SessionIdLen);
        Put16(&W, T->Suite);
        Put8(&W, 0);
        size_t E = Begin(&W, 2);
        Put16(&W, EXT_SUPPORTED_VERSIONS);
        Put16(&W, 2);
        Put16(&W, 0x0304);
        Put16(&W, EXT_KEY_SHARE);
        Put16(&W, (unsigned)(4 + ReplyLength));
        Put16(&W, T->Group);
        Put16(&W, (unsigned)ReplyLength);
        PutBytes(&W, Reply, ReplyLength);
        End(&W, E, 2);
        End(&W, M, 3);
        if (W.Bad || (Rc = SendHandshake(T, Buf, W.N)))
            goto Fatal;
    }
    if (C.SessionIdLen) {   // compatibility mode: CCS after ServerHello
        uint8_t Ccs = 1;
        if ((Rc = WriteRecord(T, CT_CHANGE_CIPHER_SPEC, &Ccs, 1)))
            goto Fatal;
    }
    if ((Rc = HandshakeKeys(T, Shared, SharedLength)) || (Rc = SetTrafficKeys(T, &T->Wr, T->ServerHs)) ||
        (Rc = SetTrafficKeys(T, &T->Rd, T->ClientHs)))
        goto Fatal;

    // EncryptedExtensions, Certificate, CertificateVerify, Finished: one flight.
    {
        WR W = { Buf, 0, Cap, false };
        Put8(&W, HS_ENCRYPTED_EXTENSIONS);
        size_t M = Begin(&W, 3), E = Begin(&W, 2);
        if (C.OfferedCertType) {
            Put16(&W, EXT_SERVER_CERT_TYPE);
            Put16(&W, 1);
            Put8(&W, T->Rpk ? CERT_TYPE_RAW_PUBLIC_KEY : CERT_TYPE_X509);
        }
        End(&W, E, 2);
        End(&W, M, 3);
        if (W.Bad || (Rc = SendHandshake(T, Buf, W.N)))
            goto Fatal;

        W.N = 0;
        Put8(&W, HS_CERTIFICATE);
        M = Begin(&W, 3);
        Put8(&W, 0);   // context
        size_t L = Begin(&W, 3), D = Begin(&W, 3);
        if (T->Cfg.Certificate) {
            PutBytes(&W, T->Cfg.Certificate, T->Cfg.CertificateSize);
        } else {
            int N = W.Bad ? -1 : OnoTlsEncodeSpki(&T->Cfg.ServerKey, W.P + W.N, W.Cap - W.N);
            if (N < 0)
                W.Bad = true;
            else
                W.N += (size_t)N;
        }
        End(&W, D, 3);
        Put16(&W, 0);   // entry extensions
        End(&W, L, 3);
        End(&W, M, 3);
        if (W.Bad || (Rc = SendHandshake(T, Buf, W.N)))
            goto Fatal;

        size_t N = VerifyContent(T, true, Content);
        W.N = 0;
        Put8(&W, HS_CERTIFICATE_VERIFY);
        M = Begin(&W, 3);
        Put16(&W, T->SigScheme);
        if (T->Cfg.ServerKey.Alg == ONO_ALG_ED25519) {
            Put16(&W, ONO_ED25519_SIGNATURE_SIZE);
            if (!W.Bad && W.Cap - W.N >= ONO_ED25519_SIGNATURE_SIZE &&
                T->Cfg.ServerSecretKeySize == ED25519_SECRET_KEY_SIZE) {
                RtlEd25519Sign(T->Cfg.ServerSecretKey, Content, N, W.P + W.N);
                W.N += ONO_ED25519_SIGNATURE_SIZE;
            } else {
                W.Bad = true;
            }
        } else {
            Put16(&W, ONO_ML_DSA_65_SIGNATURE_SIZE);
            if (W.Bad || W.Cap - W.N < ONO_ML_DSA_65_SIGNATURE_SIZE ||
                CrSignatureSign(ONO_ALG_ML_DSA_65, T->Cfg.ServerSecretKey, T->Cfg.ServerSecretKeySize, NULL, 0, Content,
                                N, false, W.P + W.N, ONO_ML_DSA_65_SIGNATURE_SIZE) != CR_OK)
                W.Bad = true;
            else
                W.N += ONO_ML_DSA_65_SIGNATURE_SIZE;
        }
        End(&W, M, 3);
        if (W.Bad) {
            Rc = ONO_TLS_INVALID_PARAMETER;
            goto Fatal;
        }
        if ((Rc = SendHandshake(T, Buf, W.N)))
            goto Fatal;

        uint8_t Fin[4 + 48];
        if ((Rc = FinishedData(T, T->ServerHs, Fin + 4)))
            goto Fatal;
        Fin[0] = HS_FINISHED;
        Fin[1] = 0;
        Fin[2] = 0;
        Fin[3] = (uint8_t)T->HashLen;
        if ((Rc = SendHandshake(T, Fin, 4 + T->HashLen)))
            goto Fatal;
    }
    // The client's Finished covers the transcript up to the server Finished.
    if ((Rc = FinishedData(T, T->ClientHs, Expected)) || (Rc = ApplicationSecrets(T, ClientAp, ServerAp)) ||
        (Rc = SetTrafficKeys(T, &T->Wr, ServerAp)))
        goto Fatal;

    if ((Rc = NextHandshake(T, &Type, &Body, &BodyLen)))
        goto Out;
    if (Type != HS_FINISHED) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if (BodyLen != T->HashLen || !RtlCryptoEqual(Body, Expected, T->HashLen)) {
        Rc = Fail(T, ONO_TLS_BAD_SIGNATURE, ALERT_DECRYPT_ERROR);
        goto Out;
    }
    ConsumeHandshake(T, true);
    if (T->HsLen) {
        Rc = Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        goto Out;
    }
    if ((Rc = SetTrafficKeys(T, &T->Rd, ClientAp)))
        goto Fatal;
    T->State = ST_CONNECTED;
    Rc = ONO_TLS_OK;
    goto Out;

Fatal:
    Rc = Fail(T, Rc, -1);
Out:
    CrZeroize(Shared, sizeof(Shared));
    CrZeroize(ClientAp, sizeof(ClientAp));
    CrZeroize(ServerAp, sizeof(ServerAp));
    CrZeroize(T->ClientHs, sizeof(T->ClientHs));
    CrZeroize(T->ServerHs, sizeof(T->ServerHs));
    CrFree(Buf, Cap);
    return Rc;
}

#endif   // ONOOS_CRYPTO_SIGNING

// ---------------------------------------------------------------------------
// Post-handshake messages and application data.
// ---------------------------------------------------------------------------

static int UpdateKeys(ONO_TLS *T, DIRECTION *D)
{
    uint8_t Next[48];
    int Rc = ExpandLabel(T, D->Secret, "traffic upd", NULL, 0, Next, T->HashLen);
    if (!Rc)
        Rc = SetTrafficKeys(T, D, Next);
    CrZeroize(Next, sizeof(Next));
    return Rc;
}

static int PostHandshake(ONO_TLS *T)
{
    uint8_t Type;
    const uint8_t *Body;
    size_t Len;
    // Every complete message in the buffer; a partial one waits for more
    // records (NextHandshake would block, so check the length here).
    while (T->HsLen >= 4) {
        size_t Need = 4 + (((size_t)T->Hs[1] << 16) | ((size_t)T->Hs[2] << 8) | T->Hs[3]);
        if (Need > MAX_HS_MESSAGE)
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
        if (T->HsLen < Need)
            return ONO_TLS_OK;
        int Rc = NextHandshake(T, &Type, &Body, &Len);
        if (Rc)
            return Rc;
        if (Type == HS_NEW_SESSION_TICKET && !T->Cfg.Server) {
            ConsumeHandshake(T, false);   // no resumption
        } else if (Type == HS_KEY_UPDATE) {
            if (Len != 1 || Body[0] > 1)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_ILLEGAL_PARAMETER);
            bool Requested = Body[0] == 1;
            ConsumeHandshake(T, false);
            if (T->HsLen)   // the key changes after this message
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
            if ((Rc = UpdateKeys(T, &T->Rd)))
                return Fail(T, Rc, -1);
            if (Requested) {
                uint8_t Msg[5] = { HS_KEY_UPDATE, 0, 0, 1, 0 };
                if ((Rc = WriteRecord(T, CT_HANDSHAKE, Msg, 5)) || (Rc = UpdateKeys(T, &T->Wr)))
                    return Fail(T, Rc, -1);
            }
        } else {
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        }
    }
    return ONO_TLS_OK;
}

// ---------------------------------------------------------------------------
// Public calls.
// ---------------------------------------------------------------------------

ONO_TLS *OnoTlsCreate(const ONO_TLS_CONFIG *Config)
{
    if (!Config || !Config->Send || !Config->Recv)
        return NULL;
    if (Config->Server) {
#ifndef ONOOS_CRYPTO_SIGNING
        return NULL;
#else
        if (!SchemeFor(Config->ServerKey.Alg) || !Config->ServerKey.Key || !Config->ServerSecretKey)
            return NULL;
        if (Config->Certificate) {
            ONO_TLS_PUBLIC_KEY K;
            if (OnoTlsCertificateKey(Config->Certificate, Config->CertificateSize, &K) || K.Alg != Config->ServerKey.Alg ||
                K.KeySize != Config->ServerKey.KeySize ||
                !RtlCryptoEqual(K.Key, Config->ServerKey.Key, K.KeySize) || Config->CertificateSize > MAX_HS_MESSAGE / 2)
                return NULL;   // the certificate must carry the signing key
        }
#endif
    } else if (!Config->PinnedKeys || !Config->PinnedKeyCount) {
        return NULL;   // a client with nothing to trust could only be fooled
    }
    if (Config->ServerName && StrLen(Config->ServerName) > 253)
        return NULL;
    ONO_TLS *T = CrAllocate(sizeof(*T));
    if (!T)
        return NULL;
    T->Hs = CrAllocate(MAX_HS_MESSAGE);
    if (!T->Hs) {
        CrFree(T, sizeof(*T));
        return NULL;
    }
    T->Cfg = *Config;
    T->State = ST_NEW;
    T->LastAlert = -1;
    return T;
}

int OnoTlsHandshake(ONO_TLS *T)
{
    if (!T)
        return ONO_TLS_INVALID_PARAMETER;
    if (T->State == ST_CONNECTED)
        return ONO_TLS_OK;
    if (T->State != ST_NEW)
        return T->State == ST_FAILED ? T->Error : ONO_TLS_CLOSED;
#ifdef ONOOS_CRYPTO_SIGNING
    if (T->Cfg.Server)
        return ServerHandshake(T);
#endif
    return ClientHandshake(T);
}

int OnoTlsWrite(ONO_TLS *T, const void *Data, size_t Length)
{
    if (!T || (!Data && Length) || Length > 0x7FFFFFFF)
        return ONO_TLS_INVALID_PARAMETER;
    int Rc = OnoTlsHandshake(T);
    if (Rc)
        return Rc;
    if (T->State != ST_CONNECTED)
        return ONO_TLS_CLOSED;
    if (Length == 0)
        return 0;
    Rc = WriteRecord(T, CT_APPLICATION_DATA, Data, Length);
    if (Rc)
        return Fail(T, Rc, -1);
    return (int)Length;
}

int OnoTlsRead(ONO_TLS *T, void *Data, size_t Length)
{
    if (!T || !Data || Length == 0)
        return ONO_TLS_INVALID_PARAMETER;
    int Rc = OnoTlsHandshake(T);
    if (Rc)
        return Rc;
    for (;;) {
        if (T->PlainType == CT_APPLICATION_DATA && T->PlainOff < T->PlainLen) {
            size_t N = T->PlainLen - T->PlainOff;
            if (N > Length)
                N = Length;
            if (N > 0x7FFFFFFF)
                N = 0x7FFFFFFF;
            Copy(Data, T->Plain + T->PlainOff, N);
            T->PlainOff += N;
            return (int)N;
        }
        if (T->PeerClosed)
            return ONO_TLS_CLOSED;
        if (T->State != ST_CONNECTED)
            return T->State == ST_FAILED ? T->Error : ONO_TLS_CLOSED;
        Rc = ReadRecord(T);
        if (Rc)
            return Rc;
        if (T->PlainType == CT_HANDSHAKE) {
            if (T->PlainLen > MAX_HS_MESSAGE - T->HsLen)
                return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_DECODE_ERROR);
            Copy(T->Hs + T->HsLen, T->Plain, T->PlainLen);
            T->HsLen += T->PlainLen;
            T->PlainLen = 0;
            if ((Rc = PostHandshake(T)))
                return Rc;
        } else if (T->HsLen) {
            // Application data may not interleave with a partial message.
            return Fail(T, ONO_TLS_PROTOCOL_ERROR, ALERT_UNEXPECTED_MESSAGE);
        }
    }
}

int OnoTlsKeyUpdate(ONO_TLS *T, bool RequestPeer)
{
    if (!T)
        return ONO_TLS_INVALID_PARAMETER;
    if (T->State != ST_CONNECTED)
        return T->State == ST_FAILED ? T->Error : ONO_TLS_CLOSED;
    uint8_t Msg[5] = { HS_KEY_UPDATE, 0, 0, 1, RequestPeer ? 1 : 0 };
    int Rc = WriteRecord(T, CT_HANDSHAKE, Msg, 5);
    if (!Rc)
        Rc = UpdateKeys(T, &T->Wr);
    return Rc ? Fail(T, Rc, -1) : ONO_TLS_OK;
}

int OnoTlsClose(ONO_TLS *T)
{
    if (!T)
        return ONO_TLS_INVALID_PARAMETER;
    if (T->State == ST_FAILED)
        return T->Error;
    if (T->State == ST_CLOSED)
        return ONO_TLS_OK;
    uint8_t A[2] = { 1, ALERT_CLOSE_NOTIFY };
    int Rc = WriteRecord(T, CT_ALERT, A, 2);
    T->State = ST_CLOSED;
    return Rc;
}

int OnoTlsGetInfo(const ONO_TLS *T, ONO_TLS_INFO *Info)
{
    if (!T || !Info)
        return ONO_TLS_INVALID_PARAMETER;
    if (T->State != ST_CONNECTED && T->State != ST_CLOSED)
        return ONO_TLS_INVALID_PARAMETER;
    Info->CipherSuite = T->Suite;
    Info->Group = T->Group;
    Info->SignatureScheme = T->SigScheme;
    Info->RawPublicKey = T->Rpk;
    return ONO_TLS_OK;
}

int OnoTlsLastAlert(const ONO_TLS *T)
{
    return T ? T->LastAlert : -1;
}

const char *OnoTlsErrorText(int Error)
{
    switch (Error) {
    case ONO_TLS_OK:                return "success";
    case ONO_TLS_CLOSED:            return "connection closed";
    case ONO_TLS_IO_ERROR:          return "transport error";
    case ONO_TLS_PROTOCOL_ERROR:    return "protocol error";
    case ONO_TLS_HANDSHAKE_FAILED:  return "handshake failed (no common parameters)";
    case ONO_TLS_BAD_CERTIFICATE:   return "server key not trusted";
    case ONO_TLS_BAD_SIGNATURE:     return "signature or Finished check failed";
    case ONO_TLS_DECRYPT_ERROR:     return "record authentication failed";
    case ONO_TLS_NO_MEMORY:         return "out of memory";
    case ONO_TLS_INVALID_PARAMETER: return "invalid parameter";
    case ONO_TLS_ALERT_RECEIVED:    return "the peer sent a fatal alert";
    case ONO_TLS_NO_ENTROPY:        return "no randomness";
    default:                        return "unknown error";
    }
}

void OnoTlsFree(ONO_TLS *T)
{
    if (!T)
        return;
    CrFree(T->Hs, MAX_HS_MESSAGE);
    CrFree(T, sizeof(*T));   // wipes keys, secrets and buffers
}
