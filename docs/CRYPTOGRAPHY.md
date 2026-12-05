# Cryptography in OnoOS

OnoOS uses cryptography to decide what code may run (code integrity, secure
boot), to protect data at rest (disk encryption) and, later, data in transit
(TLS, VPN). This document fixes the rules all of them follow.

## 1. Principles

1. **Proven implementations, not home-made ones.** Post-quantum algorithms
   come from [mlkem-native and mldsa-native](LICENSING.md#6-third-party-material)
   (PQ Code Package, Linux Foundation), the same code AWS-LC and liboqs use.
   X25519, Argon2id, BLAKE2b and ChaCha20 come from Monocypher. OnoOS writes
   only small, standard-defined pieces itself (SHA-2, Ed25519, HMAC, HKDF,
   AES-NI glue, XTS, key wrap), each checked against the official vectors.
2. **Crypto agility.** Every format names its algorithms with a 16-bit
   identifier from [`include/onoos/cryptalg.h`](../include/onoos/cryptalg.h).
   No structure, no policy and no caller hard-codes an algorithm: moving from
   Ed25519 to ML-DSA, or from ML-DSA-65 to ML-DSA-87 or SLH-DSA, means adding
   an identifier and a provider case, never changing a layout. Identifiers are
   never reused.
3. **Hybrid during the transition.** Until post-quantum algorithms have had
   decades of analysis, everything that must resist a quantum attacker is
   protected by a classical *and* a post-quantum algorithm, so that breaking
   one of them is not enough:
   - signatures of the boot chain, kernel and drivers: **Ed25519 + ML-DSA-65**,
     both required;
   - key exchange (TLS 1.3, VPN): **X25519MLKEM768** (X25519 + ML-KEM-768,
     the IETF hybrid group, TLS code point 0x11EC);
   - disk recovery key: **ML-KEM-1024 + X25519**.
4. **AES-256 by default** for anything stored encrypted (disk encryption,
   key stores, a future password manager): 256-bit keys keep 128-bit security
   against Grover's algorithm.
5. **No side channels by construction.** Every operation on secret data is
   constant time: no branch and no memory index depend on a secret. AES runs
   only on the AES-NI instructions; there is no table-based AES that could
   leak the key through the cache (see section 4). Secrets are wiped
   (`CrZeroize`, `CrFree`) as soon as they are no longer needed, including
   vector registers after AES.
6. **Fail closed.** The kernel runs the known-answer tests of every
   algorithm at each boot and stops (`BOOT_SELF_TEST_FAILED`) if one fails.

## 2. The crypto provider

[`kernel/include/onoos/cr.h`](../kernel/include/onoos/cr.h) is the only
interface callers use. The same sources are linked into the boot shim, the
loader, the kernel and the host tools (`onosign`, `onovol`), so a signature
`onosign` makes is checked by exactly the code that checks it at boot.

| Function | Algorithms |
| --- | --- |
| `CrSignatureVerify`, `CrSignatureSign` (host tools) | Ed25519 (RFC 8032), ML-DSA-65, ML-DSA-87 (FIPS 204) |
| `CrKemKeyPair`, `CrKemKeyPairFromSeed`, `CrKemEncapsulate`, `CrKemDecapsulate` | ML-KEM-768, ML-KEM-1024 (FIPS 203), X25519MLKEM768, X25519MLKEM1024 (storage, recovery keys) |
| `CrXtsEncrypt`, `CrXtsDecrypt` | XTS-AES-256 (IEEE 1619-2018, SP 800-38E) |
| `CrAesKeyWrap`, `CrAesKeyUnwrap` | AES-256 key wrap (RFC 3394, SP 800-38F) |
| `CrArgon2id` | Argon2id (RFC 9106) |
| `CrHkdfSha512`, `CrHmacSha512`, `CrHash` | HKDF (RFC 5869), HMAC (RFC 2104), SHA-2, BLAKE2b |
| `CrRandomBytes` | ChaCha20 generator with fast key erasure, reseeded every MiB |

Each image supplies a small environment: memory (`CrAllocate`/`CrFree`, which
wipes), entropy (`CrGetEntropy`), vector-register save/restore and a lock for
the random generator. In the kernel (`kernel/crypto/crenv.c`) entropy comes
from the loader (UEFI `EFI_RNG_PROTOCOL`), RDSEED/RDRAND and timing jitter,
mixed with BLAKE2b; the provider never uses one source alone.

Large ML-DSA/ML-KEM intermediate values are allocated from the heap, not the
32 KiB kernel stack.

## 3. Tests

- `kernel/crypto/crtest.c`: known-answer tests from FIPS 197, IEEE 1619,
  RFC 3394, RFC 4231, RFC 5869, RFC 7748, RFC 9106 and the upstream
  ML-DSA/ML-KEM vectors; negative tests (forged signature, other context,
  wrong lengths, modified ciphertext, tampered key wrap, XTS with K1 = K2).
  Run by the kernel at every boot.
- `tools/crypto-test.sh`: the same tests plus sign/verify and KEM round trips
  with fresh keys, on the host under ASan and UBSan (CI job `fuzz-host`).

## 4. Side channels and faults: what is and is not covered

| Threat | Mitigation |
| --- | --- |
| Timing / cache attacks on keys | Constant-time code only (upstream libraries are tested for it with Valgrind-based tools); AES only with AES-NI; no secret-dependent branches in OnoOS glue (XTS tweak update, comparisons and checks use masks). |
| Key material left in memory | `CrFree` and `CrZeroize` wipe; vector registers restored with FXRSTOR after AES; the boot entropy seed is wiped after first use. |
| Fault injection on signature checks | Verification result is checked twice in the image verifier (signature, then digest compare in constant time); hybrid signatures mean a single skipped check is not enough. Physical glitching attacks are out of scope (no hardware root of trust in a VM). |
| Processor without AES-NI | Disk encryption refuses to run rather than fall back to table AES. A constant-time bitsliced AES is planned for old Pentium/Celeron parts without AES-NI. |

## 5. Network: hybrid key exchange (design, the network stack does not exist yet)

When OnoOS gets TLS (Schannel-compatible user-mode provider) and a VPN:

- TLS 1.3 only for new code; key share groups offered in order
  **X25519MLKEM768**, then X25519 for compatibility. `CrKemKeyPair(ONO_ALG_X25519_ML_KEM_768)`
  gives the client key share (ML-KEM-768 public key || X25519 public key,
  1216 bytes), `CrKemEncapsulate` the server share (1120 bytes) and the
  64-byte shared secret (ML-KEM secret || X25519 secret), exactly the
  encoding of draft-ietf-tls-ecdhe-mlkem.
- Certificates: classical (ECDSA/RSA) until the Web PKI moves; ML-DSA
  certificate chains are accepted through the same algorithm identifiers.
- VPN (WireGuard-like or IKEv2): the same hybrid KEM for the handshake,
  AES-256-GCM or ChaCha20-Poly1305 for transport.
- The user-mode crypto DLL (BCrypt/NCrypt-compatible) will reuse the vendored
  libraries (permissive licences) behind an LGPL-2.1-or-later dispatch layer.

## 6. Where it is used, and what is next

- Hybrid Ed25519 + ML-DSA-65 signatures (`ONOSIGv2`) on the loader, kernel
  and drivers: [CODE-INTEGRITY.md](CODE-INTEGRITY.md).
- ML-DSA-verifying boot shim under UEFI Secure Boot: [SECURE-BOOT.md](SECURE-BOOT.md).
- Disk encryption (XTS-AES-256; Argon2id passphrases, key files, two factors,
  X25519MLKEM1024 recovery codes and escrow): [DISK-ENCRYPTION.md](DISK-ENCRYPTION.md).

Next: a constant-time bitsliced AES for processors without AES-NI; LMS/XMSS
verification (ids reserved) for firmware-grade signatures; the TLS 1.3 / VPN
stack with X25519MLKEM768 once there is a network stack; an OS keystore and
password manager on top of the volume format (AES-256, Argon2id).
