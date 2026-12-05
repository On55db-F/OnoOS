// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// OnoOS cryptographic algorithm registry (docs/CRYPTOGRAPHY.md).
//
// Every on-disk or on-wire structure that carries a signature, a key, a
// ciphertext or a key derivation names its algorithm with one of these
// 16-bit identifiers. Nothing in a format may assume a fixed algorithm: a new
// identifier can be added, and an old one retired, without changing any
// structure layout. Identifiers are never reused once published.
//
// Groups (high byte):
//   0x00xx  hash functions
//   0x01xx  signatures
//   0x02xx  key encapsulation / key agreement
//   0x03xx  symmetric ciphers and AEADs
//   0x04xx  key derivation and password hashing
//   0x05xx  message authentication

#ifndef ONOOS_CRYPTALG_H
#define ONOOS_CRYPTALG_H

#include <stdint.h>

typedef uint16_t ONO_CRYPT_ALG;

#define ONO_ALG_NONE                0x0000u

// Hashes
#define ONO_ALG_SHA2_256            0x0001u
#define ONO_ALG_SHA2_384            0x0002u   // reserved
#define ONO_ALG_SHA2_512            0x0003u
#define ONO_ALG_SHA3_256            0x0004u   // reserved
#define ONO_ALG_SHA3_512            0x0005u   // reserved
#define ONO_ALG_SHAKE256            0x0006u   // reserved
#define ONO_ALG_BLAKE2B_512         0x0007u

// Signatures
#define ONO_ALG_ED25519             0x0101u   // RFC 8032, pure Ed25519
#define ONO_ALG_ML_DSA_44           0x0102u   // reserved (FIPS 204, category 2)
#define ONO_ALG_ML_DSA_65           0x0103u   // FIPS 204, category 3
#define ONO_ALG_ML_DSA_87           0x0104u   // FIPS 204, category 5
#define ONO_ALG_HSS_LMS_SHA256      0x0110u   // HSS/LMS SHA-256 M32 (RFC 8554 / SP 800-208): firmware;
                                              // tree heights and W are encoded in the key
#define ONO_ALG_XMSS_SHA2_256       0x0111u   // XMSS-SHA2_{10,16,20}_256 (RFC 8391 / SP 800-208): firmware;
                                              // the parameter set is the OID in the key
#define ONO_ALG_LMS_SHA256_M32_H20  ONO_ALG_HSS_LMS_SHA256   // earlier names of the same identifiers
#define ONO_ALG_XMSS_SHA2_20_256    ONO_ALG_XMSS_SHA2_256
#define ONO_ALG_SLH_DSA_SHA2_128S   0x0120u   // reserved: FIPS 205

// Key encapsulation / agreement
#define ONO_ALG_X25519              0x0201u   // RFC 7748
#define ONO_ALG_ML_KEM_512          0x0202u   // reserved (FIPS 203, category 1)
#define ONO_ALG_ML_KEM_768          0x0203u   // FIPS 203, category 3
#define ONO_ALG_ML_KEM_1024         0x0204u   // FIPS 203, category 5
#define ONO_ALG_X25519_ML_KEM_768   0x0210u   // hybrid, TLS group X25519MLKEM768 (0x11EC)
#define ONO_ALG_X25519_ML_KEM_1024  0x0211u   // hybrid, category 5: long-term storage (disk recovery keys)

// Symmetric
#define ONO_ALG_AES_256_XTS         0x0301u   // IEEE 1619 / SP 800-38E, storage
#define ONO_ALG_AES_256_GCM         0x0302u   // SP 800-38D, AEAD
#define ONO_ALG_AES_256_KW          0x0303u   // reserved: SP 800-38F key wrap
#define ONO_ALG_CHACHA20_POLY1305   0x0304u   // reserved: RFC 8439

// Key derivation / password hashing
#define ONO_ALG_ARGON2ID            0x0401u   // RFC 9106
#define ONO_ALG_HKDF_SHA2_256       0x0402u   // RFC 5869
#define ONO_ALG_HKDF_SHA2_512       0x0403u   // RFC 5869

// MAC
#define ONO_ALG_HMAC_SHA2_256       0x0501u
#define ONO_ALG_HMAC_SHA2_512       0x0502u

// Sizes of the algorithms OnoOS implements (bytes).
#define ONO_ED25519_PUBLIC_KEY_SIZE     32
#define ONO_ED25519_SIGNATURE_SIZE      64
#define ONO_ML_DSA_65_PUBLIC_KEY_SIZE   1952
#define ONO_ML_DSA_65_SECRET_KEY_SIZE   4032
#define ONO_ML_DSA_65_SIGNATURE_SIZE    3309
#define ONO_ML_DSA_87_PUBLIC_KEY_SIZE   2592
#define ONO_ML_DSA_87_SECRET_KEY_SIZE   4896
#define ONO_ML_DSA_87_SIGNATURE_SIZE    4627
#define ONO_ML_DSA_SEED_SIZE            32
#define ONO_ML_KEM_768_PUBLIC_KEY_SIZE  1184
#define ONO_ML_KEM_768_SECRET_KEY_SIZE  2400
#define ONO_ML_KEM_768_CIPHERTEXT_SIZE  1088
#define ONO_ML_KEM_1024_PUBLIC_KEY_SIZE 1568
#define ONO_ML_KEM_1024_SECRET_KEY_SIZE 3168
#define ONO_ML_KEM_1024_CIPHERTEXT_SIZE 1568
#define ONO_ML_KEM_SHARED_SECRET_SIZE   32
#define ONO_ML_KEM_SEED_SIZE            64     // d || z (FIPS 203 key generation)
#define ONO_X25519_KEY_SIZE             32
// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): ML-KEM part first.
#define ONO_X25519_ML_KEM_768_PUBLIC_KEY_SIZE  (ONO_ML_KEM_768_PUBLIC_KEY_SIZE + ONO_X25519_KEY_SIZE)
#define ONO_X25519_ML_KEM_768_CIPHERTEXT_SIZE  (ONO_ML_KEM_768_CIPHERTEXT_SIZE + ONO_X25519_KEY_SIZE)
#define ONO_X25519_ML_KEM_768_SHARED_SECRET_SIZE 64
#define ONO_X25519_ML_KEM_1024_PUBLIC_KEY_SIZE  (ONO_ML_KEM_1024_PUBLIC_KEY_SIZE + ONO_X25519_KEY_SIZE)
#define ONO_X25519_ML_KEM_1024_SECRET_KEY_SIZE  (ONO_ML_KEM_1024_SECRET_KEY_SIZE + ONO_X25519_KEY_SIZE)
#define ONO_X25519_ML_KEM_1024_CIPHERTEXT_SIZE  (ONO_ML_KEM_1024_CIPHERTEXT_SIZE + ONO_X25519_KEY_SIZE)
#define ONO_X25519_ML_KEM_1024_SHARED_SECRET_SIZE 64

#define ONO_MAX_PUBLIC_KEY_SIZE         ONO_ML_DSA_87_PUBLIC_KEY_SIZE
#define ONO_MAX_SIGNATURE_SIZE          ONO_ML_DSA_87_SIGNATURE_SIZE

#endif
