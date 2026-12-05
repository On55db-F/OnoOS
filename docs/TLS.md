<!--
SPDX-FileCopyrightText: 2026 OnoOS contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# OnoTLS: TLS 1.3 with post-quantum key exchange

OnoTLS ([`lib/tls`](../lib/tls), public header
[`include/onoos/tls.h`](../include/onoos/tls.h), LGPL-2.1-or-later) is a
small TLS 1.3 library written from RFC 8446 on top of the OnoOS crypto
provider ([CRYPTOGRAPHY.md](CRYPTOGRAPHY.md)). It is meant for OnoOS's own
services (update server, VPN control channel, remote administration) and
as the base of a future user-mode TLS provider. OnoOS has no network stack
yet: today the library is built and tested on the host, over any byte
stream given as two callbacks.

## What it does

| | |
| --- | --- |
| Versions | TLS 1.3 only. No 1.2 fallback, renegotiation, compression, 0-RTT or resumption (session tickets from a server are ignored). |
| Key exchange | **X25519MLKEM768** (group 0x11EC, draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 + X25519, 64-byte shared secret) by default and only. Plain **X25519** (0x001D) only when the caller sets `ONO_TLS_ALLOW_CLASSICAL`, for peers without ML-KEM. The client sends both key shares in its first flight, so no HelloRetryRequest round trip is ever needed (and none is accepted). |
| Cipher suites | `TLS_AES_256_GCM_SHA384` (first when the processor has AES-NI) and `TLS_CHACHA20_POLY1305_SHA256`. No AES-128. |
| Signatures | **ML-DSA-65** (0x0905, pure, empty context) and **Ed25519** (0x0807). No RSA or ECDSA. |
| Server authentication | **Pinned public keys.** The client is configured with the keys it trusts; the server's X.509 certificate (only its SubjectPublicKeyInfo is read) or RFC 7250 raw public key must carry one of them, and the CertificateVerify signature must verify with it. |
| Client authentication | Not supported: a client asked for a certificate answers with an empty one. |
| Post-handshake | KeyUpdate in both directions (`OnoTlsKeyUpdate`), NewSessionTicket ignored, close_notify. |
| Transport | Blocking `Send`/`Recv` callbacks; records reassembled and fragmented at 16 KiB. |

Not done, and why: X.509 chain building, name and date validation (a pinned
key does not need them; the open web does); HelloRetryRequest (never needed
between OnoOS peers); ALPN; PSK and resumption; client certificates.
These belong to a later "web PKI" layer, together with a trust store.

## Security choices

- **Hybrid by default.** A recorded session stays confidential unless both
  ML-KEM-768 and X25519 are broken ("harvest now, decrypt later"). The
  classical fallback has to be requested by the caller.
- **No downgrade.** Only 1.3 is spoken; a ServerHello without
  `supported_versions` = 1.3, a HelloRetryRequest, a group or suite that was
  not offered, or an unexpected extension ends the handshake with an alert.
- **Strict parsing.** Every length is checked against its container;
  duplicate extensions, trailing bytes, records over 2^14 (+256 when
  encrypted), handshake messages over 64 KiB, plaintext CCS after the
  handshake, application data interleaved with a partial handshake message,
  and handshake messages straddling a key change are refused.
- **Constant-time crypto.** Finished and pinned-key comparisons use
  `RtlCryptoEqual`; AEADs check the tag before releasing plaintext; AES is
  AES-NI or bit-sliced, GHASH masked (no tables).
- **Secrets wiped.** Handshake secrets, KEM secret keys and shared secrets
  are zeroed as soon as they are used; `OnoTlsFree` wipes the whole state.
- **Server keys.** Signing needs `ONOOS_CRYPTO_SIGNING` (host tools, future
  user-mode services); a build without it is client-only.

## Using it

```c
ONO_TLS_PUBLIC_KEY Pin = { ONO_ALG_ML_DSA_65, ServerKey, ONO_ML_DSA_65_PUBLIC_KEY_SIZE };
ONO_TLS_CONFIG Cfg = { .Send = MySend, .Recv = MyRecv, .IoContext = &Socket,
                       .ServerName = "update.onoos.example", .PinnedKeys = &Pin, .PinnedKeyCount = 1 };
ONO_TLS *Tls = OnoTlsCreate(&Cfg);
int Rc = OnoTlsHandshake(Tls);            // ONO_TLS_OK or a negative ONO_TLS_* error
OnoTlsWrite(Tls, Request, RequestLength);
int N = OnoTlsRead(Tls, Buffer, sizeof(Buffer));
OnoTlsClose(Tls);
OnoTlsFree(Tls);
```

A server sets `.Server = true`, `.ServerKey`, `.ServerSecretKey` and either
`.Certificate` (DER, must carry `ServerKey`) or nothing (raw public key, for
clients that set `ONO_TLS_RAW_PUBLIC_KEY`).

## Tests

`tools/tls-test.sh` (CI job `crypto`), built with ASan and UBSan:

| Test | Peer | Checks |
| --- | --- | --- |
| loopback | OnoTLS | X25519MLKEM768 + ML-DSA-65 raw key; Ed25519 raw key, 16 KB message, KeyUpdate both ways; Ed25519 X.509 made by OpenSSL; unpinned key refused (bad_certificate); server without a certificate refuses a client without raw-key support; hybrid preferred when both groups are allowed; a flipped bit in the ClientHello key share or in an encrypted record breaks the connection |
| OpenSSL `s_server` / `s_client` | OpenSSL 3.0+ | AES-256-GCM and ChaCha20-Poly1305 with X25519 and an Ed25519 certificate, both directions; the default policy refuses a server without ML-KEM |
| Go `crypto/tls` | Go 1.24+ | X25519MLKEM768 only, both directions |
| Node.js | OpenSSL 3.5+ | X25519MLKEM768 only with an ML-DSA-65 certificate, both directions (OpenSSL verifies our ML-DSA-65 CertificateVerify and we verify its) |

Peers that are not installed are skipped (`TLS_TEST_REQUIRE_ALL=1` turns
that into a failure). `tests/fuzz/fuzz_tls.c` (libFuzzer, `tools/fuzz-host.sh`)
feeds arbitrary bytes to the client and the server as the peer's first
flight, and to the DER parsers.
