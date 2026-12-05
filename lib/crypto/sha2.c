// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// SHA-256 and SHA-512, written from FIPS 180-4 ("Secure Hash Standard").
// The round constants are the first bits of the fractional parts of the cube
// roots (K) and square roots (initial state) of the first prime numbers, as
// the standard defines them; they were generated, not copied.

#include <onoos/crypto.h>

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint32_t H256[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static const uint64_t H512[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

// SHA-384 (FIPS 180-4 5.3.4): SHA-512 with its own initial value, truncated.
static const uint64_t H384[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
};

static inline uint32_t Ror32(uint32_t X, unsigned N) { return (X >> N) | (X << (32 - N)); }
static inline uint64_t Ror64(uint64_t X, unsigned N) { return (X >> N) | (X << (64 - N)); }

static inline uint32_t LoadBe32(const uint8_t *P)
{
    return ((uint32_t)P[0] << 24) | ((uint32_t)P[1] << 16) | ((uint32_t)P[2] << 8) | P[3];
}

static inline uint64_t LoadBe64(const uint8_t *P)
{
    return ((uint64_t)LoadBe32(P) << 32) | LoadBe32(P + 4);
}

static inline void StoreBe32(uint8_t *P, uint32_t V)
{
    P[0] = (uint8_t)(V >> 24); P[1] = (uint8_t)(V >> 16); P[2] = (uint8_t)(V >> 8); P[3] = (uint8_t)V;
}

static inline void StoreBe64(uint8_t *P, uint64_t V)
{
    StoreBe32(P, (uint32_t)(V >> 32));
    StoreBe32(P + 4, (uint32_t)V);
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

static void Sha256Block(uint32_t S[8], const uint8_t *Block)
{
    uint32_t W[64];
    for (int t = 0; t < 16; t++)
        W[t] = LoadBe32(Block + 4 * t);
    for (int t = 16; t < 64; t++) {
        uint32_t S0 = Ror32(W[t - 15], 7) ^ Ror32(W[t - 15], 18) ^ (W[t - 15] >> 3);
        uint32_t S1 = Ror32(W[t - 2], 17) ^ Ror32(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = W[t - 16] + S0 + W[t - 7] + S1;
    }
    uint32_t a = S[0], b = S[1], c = S[2], d = S[3], e = S[4], f = S[5], g = S[6], h = S[7];
    for (int t = 0; t < 64; t++) {
        uint32_t T1 = h + (Ror32(e, 6) ^ Ror32(e, 11) ^ Ror32(e, 25)) + ((e & f) ^ (~e & g)) + K256[t] + W[t];
        uint32_t T2 = (Ror32(a, 2) ^ Ror32(a, 13) ^ Ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + T1; d = c; c = b; b = a; a = T1 + T2;
    }
    S[0] += a; S[1] += b; S[2] += c; S[3] += d; S[4] += e; S[5] += f; S[6] += g; S[7] += h;
}

void RtlSha256Init(SHA256_CONTEXT *Ctx)
{
    for (int i = 0; i < 8; i++)
        Ctx->State[i] = H256[i];
    Ctx->Length = 0;
    Ctx->Used = 0;
}

void RtlSha256Update(SHA256_CONTEXT *Ctx, const void *Data, size_t Length)
{
    const uint8_t *P = Data;
    Ctx->Length += Length;
    while (Length) {
        if (Ctx->Used == 0 && Length >= 64) {
            Sha256Block(Ctx->State, P);
            P += 64;
            Length -= 64;
            continue;
        }
        Ctx->Buffer[Ctx->Used++] = *P++;
        Length--;
        if (Ctx->Used == 64) {
            Sha256Block(Ctx->State, Ctx->Buffer);
            Ctx->Used = 0;
        }
    }
}

void RtlSha256Final(SHA256_CONTEXT *Ctx, uint8_t Digest[SHA256_DIGEST_SIZE])
{
    uint64_t Bits = Ctx->Length * 8;
    Ctx->Buffer[Ctx->Used++] = 0x80;
    if (Ctx->Used > 56) {
        while (Ctx->Used < 64)
            Ctx->Buffer[Ctx->Used++] = 0;
        Sha256Block(Ctx->State, Ctx->Buffer);
        Ctx->Used = 0;
    }
    while (Ctx->Used < 56)
        Ctx->Buffer[Ctx->Used++] = 0;
    StoreBe64(Ctx->Buffer + 56, Bits);
    Sha256Block(Ctx->State, Ctx->Buffer);
    for (int i = 0; i < 8; i++)
        StoreBe32(Digest + 4 * i, Ctx->State[i]);
    for (size_t i = 0; i < sizeof(*Ctx); i++)
        ((volatile uint8_t *)Ctx)[i] = 0;
}

void RtlSha256(const void *Data, size_t Length, uint8_t Digest[SHA256_DIGEST_SIZE])
{
    SHA256_CONTEXT Ctx;
    RtlSha256Init(&Ctx);
    RtlSha256Update(&Ctx, Data, Length);
    RtlSha256Final(&Ctx, Digest);
}

// ---------------------------------------------------------------------------
// SHA-512
// ---------------------------------------------------------------------------

static void Sha512Block(uint64_t S[8], const uint8_t *Block)
{
    uint64_t W[80];
    for (int t = 0; t < 16; t++)
        W[t] = LoadBe64(Block + 8 * t);
    for (int t = 16; t < 80; t++) {
        uint64_t S0 = Ror64(W[t - 15], 1) ^ Ror64(W[t - 15], 8) ^ (W[t - 15] >> 7);
        uint64_t S1 = Ror64(W[t - 2], 19) ^ Ror64(W[t - 2], 61) ^ (W[t - 2] >> 6);
        W[t] = W[t - 16] + S0 + W[t - 7] + S1;
    }
    uint64_t a = S[0], b = S[1], c = S[2], d = S[3], e = S[4], f = S[5], g = S[6], h = S[7];
    for (int t = 0; t < 80; t++) {
        uint64_t T1 = h + (Ror64(e, 14) ^ Ror64(e, 18) ^ Ror64(e, 41)) + ((e & f) ^ (~e & g)) + K512[t] + W[t];
        uint64_t T2 = (Ror64(a, 28) ^ Ror64(a, 34) ^ Ror64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + T1; d = c; c = b; b = a; a = T1 + T2;
    }
    S[0] += a; S[1] += b; S[2] += c; S[3] += d; S[4] += e; S[5] += f; S[6] += g; S[7] += h;
}

void RtlSha512Init(SHA512_CONTEXT *Ctx)
{
    for (int i = 0; i < 8; i++)
        Ctx->State[i] = H512[i];
    Ctx->Length = 0;
    Ctx->Used = 0;
}

void RtlSha512Update(SHA512_CONTEXT *Ctx, const void *Data, size_t Length)
{
    const uint8_t *P = Data;
    Ctx->Length += Length;
    while (Length) {
        if (Ctx->Used == 0 && Length >= 128) {
            Sha512Block(Ctx->State, P);
            P += 128;
            Length -= 128;
            continue;
        }
        Ctx->Buffer[Ctx->Used++] = *P++;
        Length--;
        if (Ctx->Used == 128) {
            Sha512Block(Ctx->State, Ctx->Buffer);
            Ctx->Used = 0;
        }
    }
}

void RtlSha512Final(SHA512_CONTEXT *Ctx, uint8_t Digest[SHA512_DIGEST_SIZE])
{
    uint64_t Bits = Ctx->Length * 8;
    Ctx->Buffer[Ctx->Used++] = 0x80;
    if (Ctx->Used > 112) {
        while (Ctx->Used < 128)
            Ctx->Buffer[Ctx->Used++] = 0;
        Sha512Block(Ctx->State, Ctx->Buffer);
        Ctx->Used = 0;
    }
    while (Ctx->Used < 120)          // high 64 bits of the 128-bit length are 0
        Ctx->Buffer[Ctx->Used++] = 0;
    StoreBe64(Ctx->Buffer + 120, Bits);
    Sha512Block(Ctx->State, Ctx->Buffer);
    for (int i = 0; i < 8; i++)
        StoreBe64(Digest + 8 * i, Ctx->State[i]);
    for (size_t i = 0; i < sizeof(*Ctx); i++)
        ((volatile uint8_t *)Ctx)[i] = 0;
}

void RtlSha384Init(SHA512_CONTEXT *Ctx)
{
    for (int i = 0; i < 8; i++)
        Ctx->State[i] = H384[i];
    Ctx->Length = 0;
    Ctx->Used = 0;
}

void RtlSha384Final(SHA512_CONTEXT *Ctx, uint8_t Digest[SHA384_DIGEST_SIZE])
{
    uint8_t Full[SHA512_DIGEST_SIZE];
    RtlSha512Final(Ctx, Full);
    for (int i = 0; i < SHA384_DIGEST_SIZE; i++)
        Digest[i] = Full[i];
    for (size_t i = 0; i < sizeof(Full); i++)
        ((volatile uint8_t *)Full)[i] = 0;
}
