// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Host test driver for OnoTLS (lib/tls, tools/tls-test.sh).
//   tls_test loopback [cert.der]       client and server in two processes over a
//                                      socket pair: every policy and failure case
//   tls_test keygen ALG SEED-HEX OUT   OUT.spki (DER SubjectPublicKeyInfo) and,
//                                      for Ed25519, OUT.pk8 (PKCS#8 for openssl)
//   tls_test client HOST PORT PIN [--classical] [--rpk] [--sni NAME] [--send TEXT]
//                                      connects, sends TEXT, prints what comes
//                                      back and the negotiated parameters; PIN is
//                                      a DER certificate or SubjectPublicKeyInfo
//   tls_test mkcert ALG SEED-HEX OUT  OUT.der: self-signed certificate (CN onoos.test);
//                                      for ML-DSA-65 also OUT.pk8 (PKCS#8, seed form)
//   tls_test server PORT ALG SEED-HEX [--cert DER] [--classical]
//                                      serves one connection: echoes one line

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <onoos/cr.h>
#include <onoos/crypto.h>
#include <onoos/tls.h>

static int Failures, LastHs, LastEx, LastSrv;

static void Check(bool Ok, const char *What)
{
    printf("  [%s] %s\n", Ok ? " OK " : "FAIL", What);
    if (!Ok)
        printf("         (client %d / %d, server exit %d)\n", LastHs, LastEx, LastSrv);
    fflush(stdout);
    if (!Ok)
        Failures++;
}

// --- transport ---------------------------------------------------------------

typedef struct {
    int Fd;
    long Corrupt;       // flip a bit in the Nth received byte (test), -1 = never
    long Received;
    FILE *Dump;
} SOCK;

static int SockSend(void *Ctx, const void *Data, size_t Length)
{
    SOCK *S = Ctx;
    ssize_t N = send(S->Fd, Data, Length, MSG_NOSIGNAL);
    return N < 0 ? -1 : (int)N;
}

static int SockRecv(void *Ctx, void *Data, size_t Length)
{
    SOCK *S = Ctx;
    ssize_t N = recv(S->Fd, Data, Length, 0);
    if (N > 0 && S->Corrupt >= S->Received && S->Corrupt < S->Received + N)
        ((uint8_t *)Data)[S->Corrupt - S->Received] ^= 0x01;
    if (N > 0)
        S->Received += N;
    if (N > 0 && S->Dump)   // TLS_TEST_DUMP: seed corpus for tests/fuzz/fuzz_tls.c
        fwrite(Data, 1, (size_t)N, S->Dump);
    return N < 0 ? -1 : (int)N;
}

// --- keys --------------------------------------------------------------------

typedef struct {
    ONO_CRYPT_ALG Alg;
    uint8_t Pk[ONO_ML_DSA_65_PUBLIC_KEY_SIZE];
    uint8_t Sk[ONO_ML_DSA_65_SECRET_KEY_SIZE];
    size_t PkSize, SkSize;
} KEYPAIR;

static bool ParseHex(const char *Hex, uint8_t *Out, size_t N)
{
    if (strlen(Hex) != 2 * N)
        return false;
    for (size_t i = 0; i < N; i++) {
        unsigned V;
        if (sscanf(Hex + 2 * i, "%2x", &V) != 1)
            return false;
        Out[i] = (uint8_t)V;
    }
    return true;
}

static bool MakeKey(const char *Alg, const uint8_t Seed[32], KEYPAIR *K)
{
    if (!strcmp(Alg, "ed25519")) {
        K->Alg = ONO_ALG_ED25519;
        K->PkSize = ONO_ED25519_PUBLIC_KEY_SIZE;
        K->SkSize = 32;
    } else if (!strcmp(Alg, "mldsa65")) {
        K->Alg = ONO_ALG_ML_DSA_65;
        K->PkSize = ONO_ML_DSA_65_PUBLIC_KEY_SIZE;
        K->SkSize = ONO_ML_DSA_65_SECRET_KEY_SIZE;
    } else {
        return false;
    }
    return CrSignatureKeyPairFromSeed(K->Alg, Seed, K->Pk, K->PkSize, K->Sk, K->SkSize) == CR_OK;
}

static uint8_t *ReadFile(const char *Path, size_t *Size)
{
    FILE *F = fopen(Path, "rb");
    if (!F)
        return NULL;
    uint8_t *B = malloc(1 << 20);
    *Size = fread(B, 1, 1 << 20, F);
    fclose(F);
    return B;
}

// --- one connection ----------------------------------------------------------------

typedef struct {
    // client
    const ONO_TLS_PUBLIC_KEY *Pins;
    size_t PinCount;
    uint32_t ClientFlags;
    // server
    const KEYPAIR *Key;
    const uint8_t *Cert;
    size_t CertSize;
    uint32_t ServerFlags;
    // faults
    long CorruptClientRx, CorruptServerRx;
    bool KeyUpdate;
} CASE;

static int RunServer(int Fd, const CASE *C)
{
    SOCK S = { Fd, C->CorruptServerRx, 0, NULL };
    char DumpPath[4096];
    if (getenv("TLS_TEST_DUMP")) {
        snprintf(DumpPath, sizeof(DumpPath), "%s.server-rx", getenv("TLS_TEST_DUMP"));
        S.Dump = fopen(DumpPath, "wb");
        if (S.Dump)
            fputc(1, S.Dump);   // fuzz_tls mode: server
    }
    ONO_TLS_CONFIG Cfg = { 0 };
    Cfg.Server = true;
    Cfg.Flags = C->ServerFlags;
    Cfg.Send = SockSend;
    Cfg.Recv = SockRecv;
    Cfg.IoContext = &S;
    Cfg.ServerKey = (ONO_TLS_PUBLIC_KEY){ C->Key->Alg, C->Key->Pk, C->Key->PkSize };
    Cfg.ServerSecretKey = C->Key->Sk;
    Cfg.ServerSecretKeySize = C->Key->SkSize;
    Cfg.Certificate = C->Cert;
    Cfg.CertificateSize = C->CertSize;
    ONO_TLS *T = OnoTlsCreate(&Cfg);
    if (!T)
        return 100;
    int Rc = OnoTlsHandshake(T);
    char Buf[20000];
    size_t Got = 0;
    while (!Rc) {
        int N = OnoTlsRead(T, Buf + Got, sizeof(Buf) - Got);
        if (N <= 0) {
            Rc = N == ONO_TLS_CLOSED ? 0 : N;
            break;
        }
        Got += (size_t)N;
        if (Got && Buf[Got - 1] == '\n') {
            if (C->KeyUpdate && (Rc = OnoTlsKeyUpdate(T, true)))
                break;
            char Reply[20100];
            int L = snprintf(Reply, sizeof(Reply), "echo %zu: ", Got);
            memcpy(Reply + L, Buf, Got);
            Rc = OnoTlsWrite(T, Reply, (size_t)L + Got) < 0;
            Got = 0;
        }
    }
    OnoTlsClose(T);
    OnoTlsFree(T);
    if (S.Dump)
        fclose(S.Dump);
    return Rc < 0 ? -Rc : Rc;
}

typedef struct {
    int Handshake;
    int Exchange;
    ONO_TLS_INFO Info;
} CLIENT_RESULT;

static void RunClient(int Fd, const CASE *C, const char *Message, CLIENT_RESULT *R)
{
    SOCK S = { Fd, C->CorruptClientRx, 0, NULL };
    char DumpPath[4096];
    if (getenv("TLS_TEST_DUMP")) {
        snprintf(DumpPath, sizeof(DumpPath), "%s.client-rx", getenv("TLS_TEST_DUMP"));
        S.Dump = fopen(DumpPath, "wb");
        if (S.Dump)
            fputc(0, S.Dump);   // fuzz_tls mode: client
    }
    ONO_TLS_CONFIG Cfg = { 0 };
    Cfg.Flags = C->ClientFlags;
    Cfg.Send = SockSend;
    Cfg.Recv = SockRecv;
    Cfg.IoContext = &S;
    Cfg.ServerName = "onoos.test";
    Cfg.PinnedKeys = C->Pins;
    Cfg.PinnedKeyCount = C->PinCount;
    memset(R, 0, sizeof(*R));
    ONO_TLS *T = OnoTlsCreate(&Cfg);
    if (!T) {
        R->Handshake = 100;
        return;
    }
    R->Handshake = OnoTlsHandshake(T);
    R->Exchange = R->Handshake;
    if (!R->Handshake) {
        OnoTlsGetInfo(T, &R->Info);
        size_t Len = strlen(Message);
        char Buf[20100];
        R->Exchange = OnoTlsWrite(T, Message, Len) == (int)Len ? 0 : -1;
        if (C->KeyUpdate && !R->Exchange)
            R->Exchange = OnoTlsKeyUpdate(T, false);
        size_t Got = 0;
        while (!R->Exchange && (Got == 0 || Buf[Got - 1] != '\n')) {
            int N = OnoTlsRead(T, Buf + Got, sizeof(Buf) - Got);
            if (N <= 0) {
                R->Exchange = N;
                break;
            }
            Got += (size_t)N;
        }
        char Expect[64];
        int L = snprintf(Expect, sizeof(Expect), "echo %zu: ", Len);
        if (!R->Exchange && (Got != (size_t)L + Len || memcmp(Buf, Expect, (size_t)L) || memcmp(Buf + L, Message, Len)))
            R->Exchange = -99;
        OnoTlsClose(T);
    }
    OnoTlsFree(T);
    if (S.Dump)
        fclose(S.Dump);
}

// Runs a client and a server over a socket pair; returns the server's exit code.
static int Pair(const CASE *C, const char *Message, CLIENT_RESULT *R)
{
    int Sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, Sv))
        return 101;
    pid_t P = fork();
    if (P == 0) {
        close(Sv[0]);
        _exit(RunServer(Sv[1], C));
    }
    close(Sv[1]);
    RunClient(Sv[0], C, Message, R);
    shutdown(Sv[0], SHUT_RDWR);
    close(Sv[0]);
    int Status = 0;
    waitpid(P, &Status, 0);
    LastHs = R->Handshake;
    LastEx = R->Exchange;
    LastSrv = WIFEXITED(Status) ? WEXITSTATUS(Status) : 102;
    return LastSrv;
}

static int Loopback(const char *CertPath, const char *CertSeedHex)
{
    uint8_t Seed[32];
    KEYPAIR Dsa, Ed, Other;
    for (int i = 0; i < 32; i++)
        Seed[i] = (uint8_t)(i + 1);
    MakeKey("mldsa65", Seed, &Dsa);
    MakeKey("ed25519", Seed, &Ed);
    Seed[0] ^= 0xFF;
    MakeKey("ed25519", Seed, &Other);
    ONO_TLS_PUBLIC_KEY DsaPin = { Dsa.Alg, Dsa.Pk, Dsa.PkSize }, EdPin = { Ed.Alg, Ed.Pk, Ed.PkSize },
                       OtherPin = { Other.Alg, Other.Pk, Other.PkSize };
    static char Big[16000];
    memset(Big, 'x', sizeof(Big) - 2);
    Big[sizeof(Big) - 2] = '\n';
    CLIENT_RESULT R;
    int Srv;
    char What[200];

    printf("OnoTLS loopback tests (AES-NI %s):\n", CrAesHardwareAvailable() ? "present" : "absent");

    CASE C = { &DsaPin, 1, ONO_TLS_RAW_PUBLIC_KEY, &Dsa, NULL, 0, 0, -1, -1, false };
    Srv = Pair(&C, "hello over a post-quantum channel\n", &R);
    snprintf(What, sizeof(What),
             "X25519MLKEM768 + ML-DSA-65 raw public key: handshake, echo (suite %04x, group %04x, sig %04x)",
             R.Info.CipherSuite, R.Info.Group, R.Info.SignatureScheme);
    Check(!R.Handshake && !R.Exchange && !Srv && R.Info.Group == 0x11EC && R.Info.SignatureScheme == 0x0905 &&
              R.Info.RawPublicKey,
          What);

    C = (CASE){ &EdPin, 1, ONO_TLS_RAW_PUBLIC_KEY, &Ed, NULL, 0, 0, -1, -1, true };
    Srv = Pair(&C, Big, &R);
    Check(!R.Handshake && !R.Exchange && !Srv && R.Info.SignatureScheme == 0x0807,
          "Ed25519 raw public key, 16 KB message (two records), KeyUpdate both ways");

    if (CertPath) {
        size_t CertSize;
        uint8_t *Cert = ReadFile(CertPath, &CertSize);
        uint8_t CSeed[32];
        KEYPAIR CertKey;
        bool Ok = Cert && ParseHex(CertSeedHex, CSeed, 32) && MakeKey("ed25519", CSeed, &CertKey);
        ONO_TLS_PUBLIC_KEY CertPin = { CertKey.Alg, CertKey.Pk, CertKey.PkSize };
        C = (CASE){ &CertPin, 1, 0, &CertKey, Cert, CertSize, 0, -1, -1, false };
        Srv = Ok ? Pair(&C, "x509\n", &R) : 1;
        Check(Ok && !R.Handshake && !R.Exchange && !Srv && !R.Info.RawPublicKey,
              "Ed25519 X.509 certificate (made by openssl), key pinned");
        free(Cert);
    }

    C = (CASE){ &OtherPin, 1, ONO_TLS_RAW_PUBLIC_KEY, &Ed, NULL, 0, 0, -1, -1, false };
    Srv = Pair(&C, "x\n", &R);
    // The server sees the alert, or a closed socket if the client gave up
    // while the server was still sending its flight.
    Check(R.Handshake == ONO_TLS_BAD_CERTIFICATE && (Srv == -ONO_TLS_ALERT_RECEIVED || Srv == -ONO_TLS_IO_ERROR),
          "client refuses a key it has not pinned (bad_certificate alert)");

    C = (CASE){ &EdPin, 1, 0, &Ed, NULL, 0, 0, -1, -1, false };
    Srv = Pair(&C, "x\n", &R);
    Check(R.Handshake == ONO_TLS_ALERT_RECEIVED && Srv == -ONO_TLS_BAD_CERTIFICATE,
          "server without a certificate refuses a client that does not take raw public keys");

    C = (CASE){ &EdPin, 1, ONO_TLS_RAW_PUBLIC_KEY | ONO_TLS_ALLOW_CLASSICAL, &Ed, NULL, 0, 0, -1, -1, false };
    Srv = Pair(&C, "x\n", &R);
    Check(!R.Handshake && !Srv && R.Info.Group == 0x11EC,
          "client offering both groups gets the hybrid one");

    C = (CASE){ &EdPin, 1, ONO_TLS_RAW_PUBLIC_KEY | ONO_TLS_ALLOW_CLASSICAL, &Ed, NULL, 0, ONO_TLS_ALLOW_CLASSICAL,
                -1, -1, false };
    Srv = Pair(&C, "x\n", &R);
    Check(!R.Handshake && !Srv && R.Info.Group == 0x11EC, "... even when the server also allows X25519");

    for (int Victim = 0; Victim < 2; Victim++) {
        // Server side: byte 500 is inside the client's hybrid key share
        // (ClientHello is plaintext): the transcripts then differ, Finished fails.
        // Client side: byte 1300 is inside the encrypted server flight.
        C = (CASE){ &EdPin, 1, ONO_TLS_RAW_PUBLIC_KEY, &Ed, NULL, 0, 0, Victim ? 1300 : -1, Victim ? -1 : 500, false };
        Srv = Pair(&C, "x\n", &R);
        Check(R.Handshake != 0 && Srv != 0,
              Victim ? "a flipped bit in an encrypted record is detected (bad_record_mac)"
                     : "a flipped bit in the ClientHello key share breaks the handshake");
    }

    ONO_TLS_CONFIG Bad = { 0 };
    Bad.Send = SockSend;
    Bad.Recv = SockRecv;
    Check(OnoTlsCreate(&Bad) == NULL, "a client with no pinned key cannot be created");

    printf(Failures ? "tls-test: %d loopback test(s) FAILED\n" : "tls-test: loopback tests passed\n", Failures);
    return Failures ? 1 : 0;
}

// --- network modes ----------------------------------------------------------------

static int Connect(const char *Host, const char *Port)
{
    struct addrinfo Hints = { 0 }, *Ai;
    Hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(Host, Port, &Hints, &Ai))
        return -1;
    int Fd = -1;
    for (int Try = 0; Try < 50 && Fd < 0; Try++) {
        Fd = socket(Ai->ai_family, SOCK_STREAM, 0);
        if (connect(Fd, Ai->ai_addr, Ai->ai_addrlen)) {
            close(Fd);
            Fd = -1;
            usleep(100000);
        }
    }
    freeaddrinfo(Ai);
    return Fd;
}

static int Client(int Argc, char **Argv)
{
    if (Argc < 5)
        return 2;
    uint32_t Flags = 0;
    const char *Sni = NULL, *Send = "GET / HTTP/1.0\r\n\r\n";
    for (int i = 5; i < Argc; i++) {
        if (!strcmp(Argv[i], "--classical"))
            Flags |= ONO_TLS_ALLOW_CLASSICAL;
        else if (!strcmp(Argv[i], "--rpk"))
            Flags |= ONO_TLS_RAW_PUBLIC_KEY;
        else if (!strcmp(Argv[i], "--sni") && i + 1 < Argc)
            Sni = Argv[++i];
        else if (!strcmp(Argv[i], "--send") && i + 1 < Argc)
            Send = Argv[++i];
    }
    size_t PinSize;
    uint8_t *PinDer = ReadFile(Argv[4], &PinSize);
    ONO_TLS_PUBLIC_KEY Pin;
    if (!PinDer || (OnoTlsCertificateKey(PinDer, PinSize, &Pin) && OnoTlsParseSpki(PinDer, PinSize, &Pin))) {
        fprintf(stderr, "tls_test: %s is neither a certificate nor a public key\n", Argv[4]);
        return 2;
    }
    int Fd = Connect(Argv[2], Argv[3]);
    if (Fd < 0) {
        fprintf(stderr, "tls_test: cannot connect\n");
        return 2;
    }
    SOCK S = { Fd, -1, 0, NULL };
    ONO_TLS_CONFIG Cfg = { 0 };
    Cfg.Flags = Flags;
    Cfg.Send = SockSend;
    Cfg.Recv = SockRecv;
    Cfg.IoContext = &S;
    Cfg.ServerName = Sni;
    Cfg.PinnedKeys = &Pin;
    Cfg.PinnedKeyCount = 1;
    ONO_TLS *T = OnoTlsCreate(&Cfg);
    int Rc = OnoTlsHandshake(T);
    if (Rc) {
        printf("tls_test: handshake failed: %s (alert %d)\n", OnoTlsErrorText(Rc), OnoTlsLastAlert(T));
        return 1;
    }
    ONO_TLS_INFO I;
    OnoTlsGetInfo(T, &I);
    printf("tls_test: connected: TLS 1.3, suite 0x%04X, group 0x%04X, signature 0x%04X%s\n", I.CipherSuite, I.Group,
           I.SignatureScheme, I.RawPublicKey ? ", raw public key" : "");
    if (OnoTlsWrite(T, Send, strlen(Send)) < 0)
        return 1;
    char Buf[4096];
    int N, Total = 0;
    while ((N = OnoTlsRead(T, Buf, sizeof(Buf))) > 0) {
        fwrite(Buf, 1, (size_t)N, stdout);
        Total += N;
    }
    printf("\ntls_test: received %d bytes, end: %s\n", Total, OnoTlsErrorText(N));
    OnoTlsClose(T);
    OnoTlsFree(T);
    free(PinDer);
    close(Fd);
    return (N == ONO_TLS_CLOSED || N == ONO_TLS_IO_ERROR) && Total > 0 ? 0 : 1;
}

static int Server(int Argc, char **Argv)
{
    if (Argc < 5)
        return 2;
    uint8_t Seed[32];
    KEYPAIR K;
    if (!ParseHex(Argv[4], Seed, 32) || !MakeKey(Argv[3], Seed, &K))
        return 2;
    CASE C = { 0 };
    C.Key = &K;
    C.CorruptClientRx = C.CorruptServerRx = -1;
    for (int i = 5; i < Argc; i++) {
        if (!strcmp(Argv[i], "--cert") && i + 1 < Argc)
            C.Cert = ReadFile(Argv[++i], &C.CertSize);
        else if (!strcmp(Argv[i], "--classical"))
            C.ServerFlags |= ONO_TLS_ALLOW_CLASSICAL;
    }
    int L = socket(AF_INET, SOCK_STREAM, 0), One = 1;
    setsockopt(L, SOL_SOCKET, SO_REUSEADDR, &One, sizeof(One));
    struct sockaddr_in A = { 0 };
    A.sin_family = AF_INET;
    A.sin_port = htons((uint16_t)atoi(Argv[2]));
    A.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(L, (struct sockaddr *)&A, sizeof(A)) || listen(L, 1))
        return 2;
    printf("tls_test: listening\n");
    fflush(stdout);
    int Fd = accept(L, NULL, NULL);
    int Rc = RunServer(Fd, &C);
    printf("tls_test: server done: %s\n", OnoTlsErrorText(-Rc));
    close(Fd);
    close(L);
    return Rc ? 1 : 0;
}

static int Keygen(int Argc, char **Argv)
{
    uint8_t Seed[32], Spki[2048];
    KEYPAIR K;
    char Path[4096];
    if (Argc < 5 || !ParseHex(Argv[3], Seed, 32) || !MakeKey(Argv[2], Seed, &K))
        return 2;
    ONO_TLS_PUBLIC_KEY P = { K.Alg, K.Pk, K.PkSize };
    int N = OnoTlsEncodeSpki(&P, Spki, sizeof(Spki));
    snprintf(Path, sizeof(Path), "%s.spki", Argv[4]);
    FILE *F = fopen(Path, "wb");
    if (N < 0 || !F)
        return 1;
    fwrite(Spki, 1, (size_t)N, F);
    fclose(F);
    if (K.Alg == ONO_ALG_ED25519) {   // PKCS#8 (RFC 8410) for openssl
        static const uint8_t Prefix[16] = { 0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                            0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20 };
        snprintf(Path, sizeof(Path), "%s.pk8", Argv[4]);
        F = fopen(Path, "wb");
        if (!F)
            return 1;
        fwrite(Prefix, 1, 16, F);
        fwrite(Seed, 1, 32, F);
        fclose(F);
    }
    return 0;
}

// --- a self-signed X.509 certificate (for ML-DSA-65 interop with OpenSSL 3.5) ---

typedef struct {
    uint8_t B[16384];
    size_t N;
} DERW;

static void DerRaw(DERW *W, const void *P, size_t N)
{
    memcpy(W->B + W->N, P, N);
    W->N += N;
}

// Wraps W->B[From..] in a TLV with Tag.
static void DerWrap(DERW *W, size_t From, uint8_t Tag)
{
    size_t Len = W->N - From, Hdr = Len < 0x80 ? 2 : Len < 0x100 ? 3 : 4;
    memmove(W->B + From + Hdr, W->B + From, Len);
    W->B[From] = Tag;
    if (Hdr == 2) {
        W->B[From + 1] = (uint8_t)Len;
    } else if (Hdr == 3) {
        W->B[From + 1] = 0x81;
        W->B[From + 2] = (uint8_t)Len;
    } else {
        W->B[From + 1] = 0x82;
        W->B[From + 2] = (uint8_t)(Len >> 8);
        W->B[From + 3] = (uint8_t)Len;
    }
    W->N += Hdr;
}

static void DerAlgId(DERW *W, ONO_CRYPT_ALG Alg)
{
    static const uint8_t Ed[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    static const uint8_t Dsa[] = { 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    if (Alg == ONO_ALG_ED25519)
        DerRaw(W, Ed, sizeof(Ed));
    else
        DerRaw(W, Dsa, sizeof(Dsa));
}

static void DerName(DERW *W, const char *Cn)
{
    static const uint8_t CnOid[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    size_t A = W->N;
    DerRaw(W, CnOid, sizeof(CnOid));
    size_t S = W->N;
    DerRaw(W, Cn, strlen(Cn));
    DerWrap(W, S, 0x0C);
    DerWrap(W, A, 0x30);
    DerWrap(W, A, 0x31);
    DerWrap(W, A, 0x30);
}

static int MakeCert(int Argc, char **Argv)
{
    uint8_t Seed[32];
    KEYPAIR K;
    if (Argc < 5 || !ParseHex(Argv[3], Seed, 32) || !MakeKey(Argv[2], Seed, &K))
        return 2;
    static DERW W;
    static const uint8_t Version[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 }, Serial[] = { 0x02, 0x01, 0x01 };
    static const char NotBefore[] = "260101000000Z", NotAfter[] = "361231235959Z";
    DerRaw(&W, Version, sizeof(Version));
    DerRaw(&W, Serial, sizeof(Serial));
    DerAlgId(&W, K.Alg);
    DerName(&W, "onoos.test");
    size_t V = W.N, T = W.N;
    DerRaw(&W, NotBefore, 13);
    DerWrap(&W, T, 0x17);
    T = W.N;
    DerRaw(&W, NotAfter, 13);
    DerWrap(&W, T, 0x17);
    DerWrap(&W, V, 0x30);
    DerName(&W, "onoos.test");
    ONO_TLS_PUBLIC_KEY P = { K.Alg, K.Pk, K.PkSize };
    int N = OnoTlsEncodeSpki(&P, W.B + W.N, sizeof(W.B) - W.N);
    if (N < 0)
        return 1;
    W.N += (size_t)N;
    DerWrap(&W, 0, 0x30);   // TBSCertificate
    size_t TbsLen = W.N;
    DerAlgId(&W, K.Alg);
    size_t SigLen = K.Alg == ONO_ALG_ED25519 ? 64 : ONO_ML_DSA_65_SIGNATURE_SIZE, B = W.N;
    W.B[W.N++] = 0;
    if (CrSignatureSign(K.Alg, K.Sk, K.SkSize, NULL, 0, W.B, TbsLen, false, W.B + W.N, SigLen) != CR_OK)
        return 1;
    if (K.Alg == ONO_ALG_ED25519)   // pure Ed25519 (the provider prefixes a context)
        RtlEd25519Sign(K.Sk, W.B, TbsLen, W.B + W.N);
    W.N += SigLen;
    DerWrap(&W, B, 0x03);
    DerWrap(&W, 0, 0x30);
    char Path[4096];
    snprintf(Path, sizeof(Path), "%s.der", Argv[4]);
    FILE *F = fopen(Path, "wb");
    if (!F)
        return 1;
    fwrite(W.B, 1, W.N, F);
    fclose(F);
    if (K.Alg == ONO_ALG_ML_DSA_65) {   // PKCS#8, seed form
        static const uint8_t Prefix[] = { 0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
                                          0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20 };
        snprintf(Path, sizeof(Path), "%s.pk8", Argv[4]);
        F = fopen(Path, "wb");
        if (!F)
            return 1;
        fwrite(Prefix, 1, sizeof(Prefix), F);
        fwrite(Seed, 1, 32, F);
        fclose(F);
    }
    return 0;
}

int main(int Argc, char **Argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (Argc >= 2 && !strcmp(Argv[1], "loopback"))
        return Loopback(Argc >= 4 ? Argv[2] : NULL, Argc >= 4 ? Argv[3] : NULL);
    if (Argc >= 2 && !strcmp(Argv[1], "client"))
        return Client(Argc, Argv);
    if (Argc >= 2 && !strcmp(Argv[1], "server"))
        return Server(Argc, Argv);
    if (Argc >= 2 && !strcmp(Argv[1], "keygen"))
        return Keygen(Argc, Argv);
    if (Argc >= 2 && !strcmp(Argv[1], "mkcert"))
        return MakeCert(Argc, Argv);
    fprintf(stderr, "usage: tls_test loopback [CERT SEED] | keygen ALG SEED OUT | client HOST PORT PIN [opts] | "
                    "server PORT ALG SEED [--cert DER] [--classical]\n");
    return 2;
}
