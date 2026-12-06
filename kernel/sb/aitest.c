// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Local-AI boot test (docs/LOCAL-AI.md): ONOAITST.EXE runs in a Performance
// sandbox, the profile meant for inference runtimes, games and pro apps,
// and checks from user mode what an inference engine relies on (vector
// extensions enabled by the OS, AVX2/AVX-512 compute, vector registers kept
// across system calls, AMX on first use, large pages).

#include <onoos/sb.h>
#include <onoos/ps.h>

void KiSelfTestCheck(bool Ok, const char *What);

void SbRunLocalAiTest(void)
{
    SB_SANDBOX *Sb;
    NTSTATUS S = SbCreateSandbox("org.onoos.aitest", OnoSandboxPerformance, 0, &Sb);
    KiSelfTestCheck(NT_SUCCESS(S), "ai: Performance sandbox for ONOAITST.EXE");
    if (!NT_SUCCESS(S))
        return;
    S = PsRunSandboxedProgram("ONOAITST.EXE", Sb);
    SbDereferenceSandbox(Sb);
    if (S == STATUS_OBJECT_NAME_NOT_FOUND) {
        KdPrint("ai: ONOAITST.EXE not on this image, local-AI test skipped\n");
        return;
    }
    KiSelfTestCheck(S == STATUS_SUCCESS, "ai: local-AI readiness checks passed (ONOAITST.EXE)");
}
