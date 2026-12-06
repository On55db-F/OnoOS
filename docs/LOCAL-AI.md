<!--
SPDX-FileCopyrightText: 2026 OnoOS contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Local AI on OnoOS

Running AI models **on the user's own machine** (LLM chat and coding assistants, speech-to-text, image generation, embeddings) is one of the heaviest and most security-sensitive workloads a desktop OS now carries. OnoOS's goal is that the Windows builds of the common inference runtimes run **unchanged**, **at least as fast as on Windows 11** on the same hardware, and **better isolated**, with nothing leaving the machine.

This note says what inference runtimes need from the OS, what OnoOS already provides, how it is tested, and what comes next. It is tracked in [ROADMAP.md, section 20](../ROADMAP.md#20-local-ai-track-across-phases).

## Principles

1. **Compatible first.** The target is the unmodified Windows x64 builds of llama.cpp, Ollama, LM Studio, ONNX Runtime (with DirectML), PyTorch, whisper.cpp and Stable Diffusion front-ends. They detect CPU and GPU features through documented Windows interfaces (CPUID + `XGETBV`, `IsProcessorFeaturePresent`, `GetEnabledXStateFeatures`, DXGI/D3D12, Vulkan, CUDA), so OnoOS must answer those the same way Windows does.
2. **Fast by construction.** Model weights are gigabytes read again and again; the bottlenecks are memory bandwidth, TLB misses, vector width and GPU submission. Every OS feature below exists to remove one of those costs, and none adds a per-instruction or per-access cost.
3. **Secure without slowing down.** Inference runtimes parse untrusted files (models downloaded from the internet) and untrusted input (prompts, documents, audio). They run inside the [App Sandbox](APP-SANDBOX.md), with checks paid at open time, never per token.
4. **Private.** No telemetry, no cloud fallback, no "AI features" that send prompts anywhere. The OS itself never logs prompts or outputs.
5. **Measured.** Claims come from published, reproducible runs (`llama-bench`, `onnxruntime_perf_test`) against Windows 11 on the same machine.

## What inference runtimes need, and where OnoOS stands

✅ done · 🟡 in progress · ⬜ not started

### CPU path

| Need | Windows interface | OnoOS |
| --- | --- | --- |
| AVX/AVX2/FMA, AVX-512, AVX-VNNI, AMX usable from user mode (the OS must enable their register state) | CPUID.OSXSAVE + `XGETBV(0)` | ✅ `XCR0` enables x87, SSE, AVX, AVX-512 (opmask, ZMM) and AMX (tile config + data); per-thread XSAVE state ([kernel/ke/xstate.c](../kernel/ke/xstate.c)) |
| AMX tiles without making every thread pay 8 KiB | (Windows: XFD) | ✅ `IA32_XFD` arms a #NM on a thread's first AMX instruction; only then does the thread get a pool area for its tiles |
| Vector registers preserved across preemption, system calls and waits, never visible to another thread | — | ✅ checked at every boot (kernel self-test and `ONOAITST.EXE`) |
| Feature reporting for libraries that do not use CPUID themselves | `IsProcessorFeaturePresent(PF_AVX2...)`, `GetEnabledXStateFeatures`, `KUSER_SHARED_DATA.XState` | ✅ `KUSER_SHARED_DATA` (kernel/ex/shareddata.c) reports what `XCR0` enables; ⬜ `GetEnabledXStateFeatures` in kernel32 |
| Extended state in thread contexts (debuggers, exception handlers, `RtlCaptureContext2`) | `CONTEXT_XSTATE`, `InitializeContext2`, `CONTEXT_EX` | ⬜ (today `NtContinue`/`NtGetContextThread` carry the x87/SSE part; AVX upper halves stay as they are, which is what the x64 calling convention allows across calls) |
| Many compute threads, pinned and prioritised | `CreateThread`, `SetThreadAffinityMask`, `SetThreadGroupAffinity`, CPU sets | 🟡 user threads are being added (Phase 3-4 work); per-processor ready queues in progress |
| Hybrid CPUs (P-cores / E-cores): heavy threads on P-cores, background on E-cores | `GetLogicalProcessorInformationEx` (`EfficiencyClass`), `SetThreadInformation(ThreadPowerThrottling)` (EcoQoS) | ⬜ core type from CPUID leaf 0x1A per processor; scheduler preference; EcoQoS honoured |

### Memory path

| Need | Windows interface | OnoOS |
| --- | --- | --- |
| 2 MiB pages for weights and KV cache (one TLB entry instead of 512) | `VirtualAlloc(MEM_LARGE_PAGES)`, `GetLargePageMinimum`, `SeLockMemoryPrivilege` | ✅ [kernel/mm/largepage.c](../kernel/mm/largepage.c): private, zeroed, resident, aligned, never executable, released as a whole; privilege checked as on Windows |
| Who gets `SeLockMemoryPrivilege` | Local security policy | ⬜ decision: grant it to apps in the Performance profile when the user allows "keep model in memory" (recommendation), never to strict apps by default |
| Memory-mapped model files (GGUF, safetensors, ONNX): load in seconds, share pages between processes | `CreateFileMapping` / `MapViewOfFile` | ✅ file sections, image/data sharing, read-on-demand ([docs/KERNEL.md](KERNEL.md)); ⬜ files over 4 GiB on a writable file system (NTFS, Phase 4), read-ahead, `PrefetchVirtualMemory` |
| Large file-backed mappings on large pages | (Windows: not for file views) | ⬜ research: 2 MiB file-cache pages for read-only model views |
| Keep weights resident | `VirtualLock`, working-set quotas | ⬜ `NtLockVirtualMemory`; large pages are already never trimmed |
| NUMA placement on multi-socket / multi-die machines | `VirtualAllocExNuma`, `GetNumaNodeProcessorMaskEx`, `VirtualAlloc2` + `MEM_EXTENDED_PARAMETER` | ⬜ ACPI SRAT/SLIT parsing, per-node page lists, first-touch policy |
| Fast loading of models from NVMe | unbuffered, overlapped I/O, DirectStorage | ⬜ NVMe driver, asynchronous I/O, I/O completion ports (Phase 3-4 work) |

### GPU and NPU path

Most local-AI performance comes from the GPU. Vendors ship their compute stacks only for their own Windows drivers, so the plan follows the graphics plan ([ROADMAP Phase 5](../ROADMAP.md#9-phase-5--apps-and-games)): a **WDDM implementation that loads the vendors' x64 Windows drivers**, inside the driver trust boundary of [ROADMAP 19.3](../ROADMAP.md#193-trust-boundary-of-windows-drivers-wdmkmdf).

| Stack | What it needs from OnoOS | Status |
| --- | --- | --- |
| **Vulkan compute** (llama.cpp Vulkan backend, many image tools) | WDDM 2.x kernel side (`dxgkrnl` equivalent), the vendor's Vulkan ICD loaded through the Khronos loader | ⬜ (Phase 5) |
| **D3D12 compute + DirectML** (ONNX Runtime DirectML EP, Windows ML) | D3D12 runtime and DXGI; DirectML is a redistributable DLL on top of D3D12 | ⬜ (Phase 5); D3D12 itself: OnoOS-written or VKD3D-Proton under the third-party policy |
| **CUDA** (PyTorch, llama.cpp CUDA build, Ollama) | NVIDIA's own driver: kernel-mode WDDM driver + `nvcuda.dll`; OnoOS provides WDDM, GPU virtual memory, hardware GPU scheduling | ⬜ (Phase 5) |
| **ROCm / HIP SDK for Windows** (AMD) | AMD's WDDM driver and HIP runtime | ⬜ (Phase 5) |
| **OpenCL** | ICD loader + vendor ICD | ⬜ |
| **NPUs** (Intel NPU, AMD XDNA) | **MCDM** (Microsoft Compute Driver Model), the compute-only subset of WDDM; runtimes: OpenVINO, ONNX Runtime with vendor EPs | ⬜ (after WDDM) |

Kernel features the GPU path needs, independent of the vendor: IOMMU-backed GPU virtual address spaces (also a security boundary, see below), hardware-accelerated GPU scheduling, large pinned shared allocations between CPU and GPU, and resizable BAR.

## Security model

An inference runtime is a large native program parsing hostile data. OnoOS treats it like any other app, with a profile that keeps the speed:

- **Sandbox profile.** AI runtimes run in the **Performance** profile of the App Sandbox (own app SID, restricted token, own named objects and data folder, full GPU). A dedicated **AI** profile is planned: Performance minus network by default (a model download goes through a broker the user approves), plus `SeLockMemoryPrivilege` when the user allows it. Strict-profile apps can still use CPU inference without any extra permission.
- **Models are data.** Weights are mapped read-only; large pages are never executable. Runtimes that JIT their CPU kernels (oneDNN, XNNPACK) need code generation: they get it under the sandbox's dynamic-code policy (write, then flip to execute-only; never W+X).
- **No leaks between threads or apps.** Every thread starts with its vector and AMX state in the initial state; the state is switched with the thread, never shared, and an AMX area is freed with its thread. Large pages are zeroed before they are mapped.
- **Files the user did not choose stay out of reach.** Documents to summarise or audio to transcribe come through the picker, as for any sandboxed app.
- **GPU isolation.** Each process's GPU work runs in its own GPU virtual address space; with the IOMMU, a compromised GPU driver or device cannot read arbitrary memory (planned with WDDM, ROADMAP 19.3).
- **Model provenance (optional).** A runtime or a store can check a model against a signed manifest (SHA-256 + ML-DSA, the same provider as code signing); the OS offers the primitives, it does not decide which models are allowed.
- **Privacy.** The OS has no telemetry, no cloud assistant and no prompt logging; network access for a runtime is a permission the user sees.

## Performance notes

- **XSAVE cost model.** The switch uses `XSAVEOPT` when present, which skips components still in their initial state or unchanged since the last restore: a thread that never touched AVX-512 does not copy 2 KiB of ZMM state. The state lives in the `KTHREAD` (832 bytes with AVX, 2 752 with AVX-512 and the AMX tile configuration); the 8 KiB of AMX tiles only for threads that use AMX. No lazy-FPU trick (`CR0.TS`), which would cost a fault per switch and has leaked state across processes on some CPUs.
- **Large pages.** Allocation zeroes 2 MiB frames outside the address-space lock; mapping is one page-directory entry per 2 MiB. No page fault ever happens on a large page.
- **Benchmarks to publish** (when user mode can run the runtimes): `llama-bench` prompt processing and generation tokens/s (Q4_K_M and Q8_0 models, CPU AVX2, CPU AVX-512, Vulkan, CUDA), `whisper.cpp` real-time factor, ONNX Runtime with DirectML, each against Windows 11 on the same machine and the same build of the runtime.

## Tests

| Test | Where | What it checks |
| --- | --- | --- |
| `xstate:` boot self-tests | `kernel/ke/xstate.c`, every boot | `CR4.OSXSAVE` and `XCR0`; two threads on one processor keep their own YMM (and, with AVX-512, ZMM and opmask) registers across preemption; IA32_XFD armed when AMX is present |
| `mm: large pages` boot self-tests | `kernel/mm/largepage.c`, every boot | alignment, contiguity, PS mapping, zeroing, read/write, query, refused protection change and decommit, release, re-allocation at a chosen base, teardown with the process |
| `ONOAITST.EXE` | `programs/onoaitest`, run at boot in a Performance sandbox | from user mode: OS feature reporting, AVX2/FMA f32 matrix product and AVX2 u8×s8 dot product against scalar results, AVX-512 product, YMM registers across system calls and waits, AMX first use, large pages (or their refusal without the privilege) |
| CI | QEMU (TCG, `-cpu max`): AVX/AVX2/FMA paths; Bochs 3.1 (`cet-bochs` job, Tiger Lake model): the AVX-512 paths of the same boot | — |

AMX has no emulator in CI yet (QEMU TCG does not implement it); its code path is exercised on hardware (Sapphire Rapids or later) with KVM.

## Next steps

1. `CONTEXT_XSTATE` / `CONTEXT_EX` in thread contexts and exception dispatch; `GetEnabledXStateFeatures` in kernel32.
2. Hybrid CPU topology (CPUID 0x1A, `EfficiencyClass`) and a scheduler preference for compute threads; EcoQoS.
3. `NtLockVirtualMemory`, `PrefetchVirtualMemory`, and the policy for `SeLockMemoryPrivilege` in the AI profile.
4. NUMA (SRAT/SLIT, per-node allocation, `VirtualAllocExNuma`).
5. The AI sandbox profile and the model-download broker.
6. GPU compute through WDDM (Vulkan, D3D12/DirectML, CUDA, ROCm), then MCDM for NPUs (Phase 5).
7. Published benchmarks against Windows 11.

## References

Public documentation only (clean-room, see [CONTRIBUTING.md](../CONTRIBUTING.md)): Intel 64 and IA-32 Architectures Software Developer's Manual (vol. 1 ch. 13 "Managing State Using the XSAVE Feature Set"; vol. 3 "Extended Feature Disable", paging with 2 MiB pages), Intel Architecture Instruction Set Extensions Programming Reference (AMX), AMD64 Architecture Programmer's Manual vol. 2 and 3, Microsoft Learn ("Large-Page Support", `VirtualAlloc`, `GetEnabledXStateFeatures`, "Working with XState Context", WDDM and MCDM overviews).
