// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// onoaitst.exe: the local-AI readiness test (docs/LOCAL-AI.md). The kernel
// runs it at boot in a Performance sandbox "org.onoos.aitest", the profile
// meant for AI runtimes, games and pro apps, and stops the boot unless it
// exits with STATUS_SUCCESS. It checks, from user mode, what an inference
// engine (llama.cpp, ONNX Runtime, ...) relies on:
//   - the vector extensions the CPU has are enabled by the OS (CPUID OSXSAVE
//     and XGETBV, as every runtime tests before choosing its kernels);
//   - AVX2/FMA (and AVX-512 when present) compute gives the exact expected
//     results, the typical inner loops of LLM inference: an f32 matrix
//     product and an int8 dot product;
//   - the vector registers survive system calls and preemption;
//   - AMX tiles work on first use when the CPU has them;
//   - large pages (MEM_LARGE_PAGES) for model weights, when the privilege
//     is granted, or a clean refusal when it is not.

#include <onoos/ntapi.h>
#include <onoos/ntseapi.h>
#include <onoos/appsandbox.h>
#include <immintrin.h>
// For an MSVC-style target, clang's immintrin.h includes the AVX headers
// only when the whole file is built for AVX; this program picks the
// extensions per function (target attributes), so include them here.
#if !defined(__AVX__)
#include <smmintrin.h>
#include <avxintrin.h>
#include <avx2intrin.h>
#include <fmaintrin.h>
#include <avx512fintrin.h>
#endif

// The compiler references it from code that uses floating point (MSVC
// convention); no C runtime here to define it.
int _fltused = 0;

static void Print(const char *Format, ...)
{
    char Text[256];
    WCHAR Wide[256];
    va_list Args;
    va_start(Args, Format);
    int Length = _vsnprintf(Text, sizeof(Text) - 1, Format, Args);
    va_end(Args);
    if (Length < 0)
        Length = sizeof(Text) - 1;
    for (int i = 0; i < Length; i++)
        Wide[i] = (uint8_t)Text[i];
    UNICODE_STRING String = { (USHORT)(Length * 2), (USHORT)(Length * 2), 0, Wide };
    NtDisplayString(&String);
}

static int Failures;

static void Expect(bool Ok, const char *What)
{
    if (!Ok)
        Failures++;
    Print("onoaitst: [%s] %s\n", Ok ? " OK " : "FAIL", What);
}

static void Cpuid(uint32_t Leaf, uint32_t Sub, uint32_t R[4])
{
    __asm__ volatile("cpuid" : "=a"(R[0]), "=b"(R[1]), "=c"(R[2]), "=d"(R[3]) : "a"(Leaf), "c"(Sub));
}

static uint64_t XGetBv(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("xgetbv" : "=a"(Lo), "=d"(Hi) : "c"(0));
    return Lo | ((uint64_t)Hi << 32);
}

static uint64_t Rdtsc(void)
{
    uint32_t Lo, Hi;
    __asm__ volatile("rdtsc" : "=a"(Lo), "=d"(Hi));
    return Lo | ((uint64_t)Hi << 32);
}

static struct {
    bool Avx, Avx2, Fma, Avx512, AvxVnni, Avx512Vnni, Amx;
    uint64_t Xcr0;
} Cpu;

// --- What the OS reports -----------------------------------------------------

static void CheckFeatures(void)
{
    uint32_t R[4];
    Cpuid(1, 0, R);
    bool HwXsave = R[2] & (1u << 26), OsXsave = R[2] & (1u << 27), HwAvx = R[2] & (1u << 28);
    Cpu.Fma = R[2] & (1u << 12);
    Cpuid(7, 0, R);
    bool HwAvx2 = R[1] & (1u << 5), HwAvx512 = R[1] & (1u << 16);
    Cpu.Avx512Vnni = R[2] & (1u << 11);
    bool HwAmx = (R[3] & (1u << 24)) && (R[3] & (1u << 25));    // AMX-TILE, AMX-INT8
    Cpuid(7, 1, R);
    bool HwAvxVnni = R[0] & (1u << 4);

    if (HwXsave)
        Expect(OsXsave, "the OS enabled XSAVE (CPUID.1:ECX.OSXSAVE)");
    Cpu.Xcr0 = OsXsave ? XGetBv() : 3;
    Cpu.Avx = HwAvx && (Cpu.Xcr0 & 6) == 6;
    Cpu.Avx2 = Cpu.Avx && HwAvx2;
    Cpu.Fma &= Cpu.Avx;
    Cpu.AvxVnni = Cpu.Avx2 && HwAvxVnni;
    Cpu.Avx512 = HwAvx512 && (Cpu.Xcr0 & 0xE6) == 0xE6;
    Cpu.Avx512Vnni &= Cpu.Avx512;
    Cpu.Amx = HwAmx && (Cpu.Xcr0 & (3ULL << 17)) == (3ULL << 17);
    if (HwAvx)
        Expect(Cpu.Avx, "AVX state enabled in XCR0 (YMM upper halves)");
    if (HwAvx512)
        Expect(Cpu.Avx512, "AVX-512 state enabled in XCR0 (opmask, ZMM)");
    if (HwAmx)
        Expect(Cpu.Amx, "AMX state enabled in XCR0 (tile configuration and data)");
    Print("onoaitst: CPU kernels available: SSE2%s%s%s%s%s%s%s (XCR0 %llx)\n", Cpu.Avx ? " AVX" : "",
          Cpu.Avx2 ? " AVX2" : "", Cpu.Fma ? " FMA" : "", Cpu.AvxVnni ? " AVX-VNNI" : "",
          Cpu.Avx512 ? " AVX-512" : "", Cpu.Avx512Vnni ? " AVX512-VNNI" : "", Cpu.Amx ? " AMX" : "",
          (unsigned long long)Cpu.Xcr0);
}

// --- Compute kernels -----------------------------------------------------------

#define N 64
static float A[N * N] __attribute__((aligned(64)));
static float B[N * N] __attribute__((aligned(64)));
static float C[N * N] __attribute__((aligned(64)));
static float Ref[N * N] __attribute__((aligned(64)));
static int8_t Qa[4096] __attribute__((aligned(64)));
static uint8_t Qb[4096] __attribute__((aligned(64)));

static void FillInputs(void)
{
    // Small integers: every product and sum is exact in f32, so SIMD and
    // scalar orders must agree bit for bit.
    for (int i = 0; i < N * N; i++) {
        A[i] = (float)((i * 7) % 9 - 4);
        B[i] = (float)((i * 5) % 7 - 3);
    }
    for (int i = 0; i < 4096; i++) {
        Qa[i] = (int8_t)((i * 37) % 255 - 127);
        Qb[i] = (uint8_t)((i * 11) % 256);
    }
}

static void MatMulScalar(float *Out)
{
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++) {
            float S = 0;
            for (int k = 0; k < N; k++)
                S += A[i * N + k] * B[k * N + j];
            Out[i * N + j] = S;
        }
}

__attribute__((target("avx2,fma"))) static void MatMulAvx2(float *Out)
{
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j += 8) {
            __m256 S = _mm256_setzero_ps();
            for (int k = 0; k < N; k++)
                S = _mm256_fmadd_ps(_mm256_set1_ps(A[i * N + k]), _mm256_loadu_ps(&B[k * N + j]), S);
            _mm256_storeu_ps(&Out[i * N + j], S);
        }
}

__attribute__((target("avx512f"))) static void MatMulAvx512(float *Out)
{
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j += 16) {
            __m512 S = _mm512_setzero_ps();
            for (int k = 0; k < N; k++)
                S = _mm512_fmadd_ps(_mm512_set1_ps(A[i * N + k]), _mm512_loadu_ps(&B[k * N + j]), S);
            _mm512_storeu_ps(&Out[i * N + j], S);
        }
}

// u8 x s8 dot product, the core of quantised (Q8/Q4) LLM inference.
static int32_t DotScalar(void)
{
    int32_t S = 0;
    for (int i = 0; i < 4096; i++)
        S += (int32_t)Qb[i] * Qa[i];
    return S;
}

__attribute__((target("avx2"))) static int32_t DotAvx2(void)
{
    __m256i Acc = _mm256_setzero_si256();
    const __m256i Ones = _mm256_set1_epi16(1);
    for (int i = 0; i < 4096; i += 32) {
        __m256i U = _mm256_loadu_si256((const __m256i *)&Qb[i]);
        __m256i S = _mm256_loadu_si256((const __m256i *)&Qa[i]);
        // u8*s8 pairs widened to s16 without saturation: split the unsigned
        // operand into halves (vpmaddubsw saturates on 255*-128 + 255*-128).
        __m256i Lo = _mm256_and_si256(U, _mm256_set1_epi16(0x00FF));
        __m256i Hi = _mm256_srli_epi16(U, 8);
        __m256i SLo = _mm256_srai_epi16(_mm256_slli_epi16(S, 8), 8);
        __m256i SHi = _mm256_srai_epi16(S, 8);
        Acc = _mm256_add_epi32(Acc, _mm256_madd_epi16(_mm256_mullo_epi16(Lo, SLo), Ones));
        Acc = _mm256_add_epi32(Acc, _mm256_madd_epi16(_mm256_mullo_epi16(Hi, SHi), Ones));
    }
    __m128i X = _mm_add_epi32(_mm256_castsi256_si128(Acc), _mm256_extracti128_si256(Acc, 1));
    X = _mm_add_epi32(X, _mm_shuffle_epi32(X, 0x4E));
    X = _mm_add_epi32(X, _mm_shuffle_epi32(X, 0xB1));
    return _mm_cvtsi128_si32(X);
}

static bool SameFloats(const float *X, const float *Y)
{
    return memcmp(X, Y, sizeof(float) * N * N) == 0;
}

static void CheckCompute(void)
{
    FillInputs();
    uint64_t T0 = Rdtsc();
    MatMulScalar(Ref);
    uint64_t Scalar = Rdtsc() - T0;
    if (Cpu.Avx2 && Cpu.Fma) {
        T0 = Rdtsc();
        MatMulAvx2(C);
        uint64_t Vector = Rdtsc() - T0;
        Expect(SameFloats(C, Ref), "AVX2/FMA f32 matrix product matches the scalar result");
        Print("onoaitst: 64x64 f32 matrix product: scalar %llu cycles, AVX2/FMA %llu cycles (meaningless under an emulator)\n",
              (unsigned long long)Scalar, (unsigned long long)Vector);
    }
    if (Cpu.Avx512) {
        MatMulAvx512(C);
        Expect(SameFloats(C, Ref), "AVX-512 f32 matrix product matches the scalar result");
    }
    if (Cpu.Avx2)
        Expect(DotAvx2() == DotScalar(), "AVX2 u8 x s8 dot product (quantised inference) matches");
}

// --- Vector registers across system calls and preemption --------------------

static uint8_t VecIn[16 * 32] __attribute__((aligned(64)));
static uint8_t VecOut[16 * 32] __attribute__((aligned(64)));

#define YLOAD(n)  "vmovdqu " #n "*32(%0), %%ymm" #n "\n"
#define YSTORE(n) "vmovdqu %%ymm" #n ", " #n "*32(%0)\n"
#define X16(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)

static void CheckRegistersSurvive(void)
{
    if (!Cpu.Avx)
        return;
    for (unsigned i = 0; i < sizeof(VecIn); i++)
        VecIn[i] = (uint8_t)(i * 29 + 3);
    LARGE_INTEGER Sleep = { .QuadPart = -20 * 10000LL };    // 20 ms: other threads run
    bool Ok = true;
    for (int Round = 0; Round < 8 && Ok; Round++) {
        // The system call stubs only touch RAX, RCX, R10, R11 and the stack;
        // the kernel must give every vector register back untouched.
        __asm__ volatile(X16(YLOAD) : : "r"(VecIn) : "memory");
        if (Round & 1)
            NtDelayExecution(false, &Sleep);
        else
            NtYieldExecution();
        __asm__ volatile(X16(YSTORE) : : "r"(VecOut) : "memory");
        Ok = memcmp(VecIn, VecOut, sizeof(VecIn)) == 0;
    }
    __asm__ volatile("vzeroupper");
    Expect(Ok, "YMM0-15 kept across system calls, waits and other threads");
}

// --- AMX -----------------------------------------------------------------------

static uint8_t TileConfig[64] __attribute__((aligned(64)));
static int32_t TileOut[16 * 16] __attribute__((aligned(64)));

static void CheckAmx(void)
{
    if (!Cpu.Amx)
        return;
    // Palette 1, tile 0: 16 rows of 64 bytes. The first AMX instruction
    // faults (#NM, IA32_XFD); the kernel gives the thread its tile area and
    // the instruction is retried.
    memset(TileConfig, 0, sizeof(TileConfig));
    TileConfig[0] = 1;
    *(uint16_t *)&TileConfig[16] = 64;
    TileConfig[48] = 16;
    for (unsigned i = 0; i < 16 * 16; i++)
        TileOut[i] = -1;
    __asm__ volatile("ldtilecfg (%0)" : : "r"(TileConfig) : "memory");
    __asm__ volatile("tilezero %%tmm0" : : : "memory");
    __asm__ volatile("tilestored %%tmm0, (%0,%1,1)" : : "r"(TileOut), "r"((uint64_t)64) : "memory");
    __asm__ volatile("tilerelease" : : : "memory");
    bool Zero = true;
    for (unsigned i = 0; i < 16 * 16; i++)
        Zero &= TileOut[i] == 0;
    Expect(Zero, "AMX tiles usable on first use (tile area allocated on demand)");
}

// --- Large pages -----------------------------------------------------------------

static void CheckLargePages(void)
{
    void *Base = NULL;
    SIZE_T Size = 2 * 1024 * 1024;
    NTSTATUS S = NtAllocateVirtualMemory(NtCurrentProcess(), &Base, 0, &Size,
                                         MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE);
    if (S == STATUS_PRIVILEGE_NOT_HELD) {
        Expect(true, "large pages refused without SeLockMemoryPrivilege");
        return;
    }
    Expect(NT_SUCCESS(S) && ((uintptr_t)Base & (Size - 1)) == 0, "2 MiB large page allocated and aligned");
    if (!NT_SUCCESS(S))
        return;
    volatile uint8_t *P = Base;
    bool Ok = true;
    for (SIZE_T i = 0; i < Size; i += 4096)
        Ok &= P[i] == 0;
    for (SIZE_T i = 0; i < Size; i += 4096)
        P[i] = (uint8_t)(i >> 12);
    for (SIZE_T i = 0; i < Size; i += 4096)
        Ok &= P[i] == (uint8_t)(i >> 12);
    Expect(Ok, "large page zeroed, writable and readable");
    MEMORY_BASIC_INFORMATION Info;
    SIZE_T Length = 0;
    S = NtQueryVirtualMemory(NtCurrentProcess(), Base, MemoryBasicInformation, &Info, sizeof(Info), &Length);
    Expect(NT_SUCCESS(S) && Info.RegionSize == Size && Info.State == MEM_COMMIT && Info.Type == MEM_PRIVATE,
           "NtQueryVirtualMemory reports the large page region");
    Size = 0;
    S = NtFreeVirtualMemory(NtCurrentProcess(), &Base, &Size, MEM_RELEASE);
    Expect(NT_SUCCESS(S), "large page released");
}

NTSTATUS NtProcessStartup(ONOOS_PEB *Peb)
{
    (void)Peb;
    Print("onoaitst: local-AI readiness test (vector state, compute kernels, large pages)\n");
    ONO_APP_SANDBOX_INFORMATION Info;
    ULONG Length = 0;
    NTSTATUS S = NtQueryInformationProcess(NtCurrentProcess(), ProcessOnoAppSandboxInformation, &Info,
                                           sizeof(Info), &Length);
    Expect(NT_SUCCESS(S) && Info.Profile == OnoSandboxPerformance, "running in a Performance sandbox");
    CheckFeatures();
    CheckCompute();
    CheckRegistersSurvive();
    CheckAmx();
    CheckLargePages();
    if (Failures) {
        Print("onoaitst: %d check(s) failed\n", Failures);
        return STATUS_UNSUCCESSFUL;
    }
    Print("onoaitst: all local-AI checks passed\n");
    return STATUS_SUCCESS;
}
