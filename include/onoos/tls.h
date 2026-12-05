// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoTLS: a small TLS 1.3 library (RFC 8446) on top of the OnoOS crypto
// provider (lib/tls, docs/TLS.md).
//
// What it does:
//   - TLS 1.3 only (no 1.2 fallback, no renegotiation, no compression, no
//     0-RTT, no session resumption), client and server;
//   - key exchange: X25519MLKEM768 (hybrid ML-KEM-768 + X25519,
//     draft-ietf-tls-ecdhe-mlkem, group 0x11EC) by default; plain X25519
//     (0x001D) only when the configuration allows it (ONO_TLS_ALLOW_CLASSICAL),
//     for peers that do not speak ML-KEM yet. The client sends both key
//     shares at once, so no HelloRetryRequest round trip is needed;
//   - cipher suites: TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256
//     (AES first when the processor has AES-NI);
//   - server signatures: ML-DSA-65 (0x0905) and Ed25519 (0x0807);
//   - server authentication by PINNED public keys: the client trusts a server
//     whose X.509 certificate or raw public key (RFC 7250) carries one of the
//     configured keys. There is no X.509 chain, name or date validation in
//     this version: it fits OnoOS services, VPNs and update servers whose key
//     is known in advance, not the open web;
//   - transport through two callbacks, so it runs over any byte stream.
//
// The calls are blocking: Recv must return at least one byte, 0 at end of
// stream, or a negative value on error.

#ifndef ONOOS_TLS_H
#define ONOOS_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <onoos/cryptalg.h>

#ifdef __cplusplus
extern "C" {
#endif

// Results (negative values are errors).
#define ONO_TLS_OK                 0
#define ONO_TLS_CLOSED            -1    // the peer closed the connection (close_notify)
#define ONO_TLS_IO_ERROR          -2    // Send or Recv failed, or the stream ended early
#define ONO_TLS_PROTOCOL_ERROR    -3    // malformed or unexpected message
#define ONO_TLS_HANDSHAKE_FAILED  -4    // no common version, group, suite or signature
#define ONO_TLS_BAD_CERTIFICATE   -5    // the server's key is not pinned
#define ONO_TLS_BAD_SIGNATURE     -6    // CertificateVerify or Finished does not verify
#define ONO_TLS_DECRYPT_ERROR     -7    // a record failed authentication
#define ONO_TLS_NO_MEMORY         -8
#define ONO_TLS_INVALID_PARAMETER -9
#define ONO_TLS_ALERT_RECEIVED    -10   // the peer sent a fatal alert (see OnoTlsLastAlert)
#define ONO_TLS_NO_ENTROPY        -11

// Configuration flags.
#define ONO_TLS_ALLOW_CLASSICAL   0x0001u   // also offer / accept plain X25519
#define ONO_TLS_RAW_PUBLIC_KEY    0x0002u   // client: also accept an RFC 7250 raw public key

typedef int (*ONO_TLS_SEND)(void *IoContext, const void *Data, size_t Length);   // bytes sent, < 0 on error
typedef int (*ONO_TLS_RECV)(void *IoContext, void *Data, size_t Length);         // bytes, 0 = end, < 0 error

typedef struct {
    ONO_CRYPT_ALG Alg;              // ONO_ALG_ED25519 or ONO_ALG_ML_DSA_65
    const uint8_t *Key;
    size_t KeySize;
} ONO_TLS_PUBLIC_KEY;

typedef struct {
    bool Server;
    uint32_t Flags;
    ONO_TLS_SEND Send;
    ONO_TLS_RECV Recv;
    void *IoContext;

    // Client.
    const char *ServerName;                 // SNI (optional)
    const ONO_TLS_PUBLIC_KEY *PinnedKeys;   // the server must present one of these
    size_t PinnedKeyCount;

    // Server: its signing key, and either an X.509 certificate (DER) whose
    // subject public key is that key, or no certificate: the server then
    // sends its raw public key, which only clients that set
    // ONO_TLS_RAW_PUBLIC_KEY accept. Signing needs ONOOS_CRYPTO_SIGNING.
    ONO_TLS_PUBLIC_KEY ServerKey;
    const uint8_t *ServerSecretKey;
    size_t ServerSecretKeySize;
    const uint8_t *Certificate;
    size_t CertificateSize;
} ONO_TLS_CONFIG;

typedef struct ONO_TLS ONO_TLS;

typedef struct {
    uint16_t CipherSuite;           // 0x1302 or 0x1303
    uint16_t Group;                 // 0x11EC or 0x001D
    uint16_t SignatureScheme;       // 0x0905 or 0x0807
    bool RawPublicKey;              // the server sent an RFC 7250 raw public key
} ONO_TLS_INFO;

ONO_TLS *OnoTlsCreate(const ONO_TLS_CONFIG *Config);    // the config is copied (not the keys it points to)
int OnoTlsHandshake(ONO_TLS *Tls);
int OnoTlsWrite(ONO_TLS *Tls, const void *Data, size_t Length);   // Length bytes or an error
int OnoTlsRead(ONO_TLS *Tls, void *Data, size_t Length);          // > 0 bytes, ONO_TLS_CLOSED, or an error
int OnoTlsKeyUpdate(ONO_TLS *Tls, bool RequestPeer);              // new sending keys (long connections)
int OnoTlsClose(ONO_TLS *Tls);                                    // sends close_notify
int OnoTlsGetInfo(const ONO_TLS *Tls, ONO_TLS_INFO *Info);
int OnoTlsLastAlert(const ONO_TLS *Tls);                          // last alert sent or received, -1 if none
const char *OnoTlsErrorText(int Error);
void OnoTlsFree(ONO_TLS *Tls);                                    // wipes every secret

// X.509 helper: finds the SubjectPublicKeyInfo of a DER certificate and
// returns its Ed25519 or ML-DSA-65 key (pointing into Der).
int OnoTlsCertificateKey(const uint8_t *Der, size_t Size, ONO_TLS_PUBLIC_KEY *Key);
// The SubjectPublicKeyInfo of a key (for raw public keys), into Out
// (at most 2048 bytes); returns its length or an error.
int OnoTlsEncodeSpki(const ONO_TLS_PUBLIC_KEY *Key, uint8_t *Out, size_t OutSize);
int OnoTlsParseSpki(const uint8_t *Der, size_t Size, ONO_TLS_PUBLIC_KEY *Key);

#ifdef __cplusplus
}
#endif

#endif
