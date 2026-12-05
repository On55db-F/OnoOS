// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// Private: public API of the vendored ML-DSA / ML-KEM builds (mldsa.c,
// mlkem.c), one copy of each upstream header per parameter set.

#ifndef ONOOS_CRPQ_H
#define ONOOS_CRPQ_H

#define MLD_CONFIG_PARAMETER_SET 65
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET

#define MLK_CONFIG_PARAMETER_SET 768
#include <mlkem_native.h>
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 1024
#include <mlkem_native.h>
#undef MLK_CONFIG_PARAMETER_SET

#include <onoos/cryptalg.h>

_Static_assert(MLDSA65_PUBLICKEYBYTES == ONO_ML_DSA_65_PUBLIC_KEY_SIZE, "ML-DSA-65 public key");
_Static_assert(MLDSA65_SECRETKEYBYTES == ONO_ML_DSA_65_SECRET_KEY_SIZE, "ML-DSA-65 secret key");
_Static_assert(MLDSA65_BYTES == ONO_ML_DSA_65_SIGNATURE_SIZE, "ML-DSA-65 signature");
_Static_assert(MLDSA87_PUBLICKEYBYTES == ONO_ML_DSA_87_PUBLIC_KEY_SIZE, "ML-DSA-87 public key");
_Static_assert(MLDSA87_SECRETKEYBYTES == ONO_ML_DSA_87_SECRET_KEY_SIZE, "ML-DSA-87 secret key");
_Static_assert(MLDSA87_BYTES == ONO_ML_DSA_87_SIGNATURE_SIZE, "ML-DSA-87 signature");
_Static_assert(MLKEM768_PUBLICKEYBYTES == ONO_ML_KEM_768_PUBLIC_KEY_SIZE, "ML-KEM-768 public key");
_Static_assert(MLKEM768_SECRETKEYBYTES == ONO_ML_KEM_768_SECRET_KEY_SIZE, "ML-KEM-768 secret key");
_Static_assert(MLKEM768_CIPHERTEXTBYTES == ONO_ML_KEM_768_CIPHERTEXT_SIZE, "ML-KEM-768 ciphertext");
_Static_assert(MLKEM1024_PUBLICKEYBYTES == ONO_ML_KEM_1024_PUBLIC_KEY_SIZE, "ML-KEM-1024 public key");
_Static_assert(MLKEM1024_SECRETKEYBYTES == ONO_ML_KEM_1024_SECRET_KEY_SIZE, "ML-KEM-1024 secret key");
_Static_assert(MLKEM1024_CIPHERTEXTBYTES == ONO_ML_KEM_1024_CIPHERTEXT_SIZE, "ML-KEM-1024 ciphertext");

#endif
