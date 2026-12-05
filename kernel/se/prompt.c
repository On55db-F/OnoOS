// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// NtSecurePrompt: the consent and credential prompts of User Account
// Control, asked by the kernel itself on the console (docs/SECURITY.md
// "Consent prompts"). Model: Microsoft Learn, "How User Account Control
// works" (consent prompt, credential prompt, secure desktop); the
// implementation is OnoOS's own.
//
// Why it can be trusted:
//   - only the kernel reads the keyboard: no program can open it, and the
//     prompt owns it (io/console.c IoAcquireSecureConsole), so no program
//     can answer for the person or read what they type;
//   - while a prompt shows, NtDisplayString waits, so no program can draw
//     over it; keys typed before it appeared are thrown away;
//   - the program named is the one that sent the pending request, found
//     by the kernel from the port, not a name the asker supplies;
//   - only a caller with SeTcbPrivilege enabled (the LSA), not restricted,
//     not filtered and not sandboxed, may ask;
//   - no answer in time is a refusal.

#include <onoos/kernel.h>
#include <onoos/mm.h>
#include <onoos/ps.h>
#include <onoos/se.h>
#include <onoos/io.h>
#include <onoos/ntlpcapi.h>
#include <onoos/alpc.h>

#define PROMPT_BG 0x14304A

static void Wipe(void *P, size_t N)
{
    volatile uint8_t *V = P;
    while (N--)
        *V++ = 0;
}

static bool CallerMayPrompt(void)
{
    if (PsGetCurrentProcess()->Sandbox)
        return false;
    TOKEN *Caller = SeReferenceEffectiveToken();
    bool Ok = !SeTokenIsRestricted(Caller) && !(Caller->TokenFlags & SEP_TOKEN_FILTERED) &&
              SePrivilegeEnabled(Caller, SeLuid(SE_TCB_PRIVILEGE), UserMode);
    ObDereferenceObject(Caller);
    return Ok;
}

static void Sanitise(char *Text, size_t Size)
{
    Text[Size - 1] = 0;
    for (size_t i = 0; i < Size && Text[i]; i++)
        if (Text[i] < 0x20 || Text[i] >= 0x7F)
            Text[i] = '?';
}

// Reads a line: echoed, or shown as '*' when Hidden. Returns the answer
// (ALLOWED once Enter is pressed on a non-empty line).
static uint32_t ReadLine(char *Line, size_t Size, uint32_t *Length, bool Hidden, uint64_t Deadline)
{
    size_t N = 0;
    for (;;) {
        int C = IoSecureConsoleReadChar(Deadline);
        if (!C)
            return ONO_PROMPT_TIMED_OUT;
        if (C == 0x1B)
            return ONO_PROMPT_DENIED;
        if (C == '\n') {
            if (!N)
                continue;
            *Length = (uint32_t)N;
            return ONO_PROMPT_ALLOWED;
        }
        if (C == '\b') {
            if (N) {
                N--;
                KdPrint("\b \b");
            }
        } else if (C >= 0x20 && C < 0x7F && N < Size) {
            Line[N++] = (char)C;
            KdPrint("%c", Hidden ? '*' : C);
        }
    }
}

static uint32_t Ask(ONO_SECURE_PROMPT *P, const EPROCESS *Requester, uint64_t Deadline, uint32_t Seconds)
{
    VidSetColor(VID_COLOR_TITLE, PROMPT_BG);
    KdPrint("\n\n  ===== OnoOS secure prompt =====================================\n");
    VidSetColor(VID_COLOR_TEXT, PROMPT_BG);
    KdPrint("  Program : %s (process %llu)\n", Requester->ImageFileName,
            (unsigned long long)Requester->UniqueProcessId);
    if (P->Reason[0])
        KdPrint("  Request : %s\n", P->Reason);
    KdPrint("  Only the system can show this prompt and read your answer.\n");
    VidSetColor(VID_COLOR_WARNING, PROMPT_BG);
    uint32_t Answer;
    if (P->Kind == ONO_PROMPT_CONSENT) {
        KdPrint("  Allow it to run with full administrator rights?\n"
                "  Y = allow, N or Esc = deny (denied in %u s without an answer) ", Seconds);
        for (;;) {
            int C = IoSecureConsoleReadChar(Deadline);
            if (!C) {
                Answer = ONO_PROMPT_TIMED_OUT;
                break;
            }
            if (C == 'y' || C == 'Y') {
                Answer = ONO_PROMPT_ALLOWED;
                break;
            }
            if (C == 'n' || C == 'N' || C == 0x1B) {
                Answer = ONO_PROMPT_DENIED;
                break;
            }
        }
    } else {
        KdPrint("  An administrator must approve it (Esc = deny, %u s to answer).\n", Seconds);
        VidSetColor(VID_COLOR_TEXT, PROMPT_BG);
        uint32_t NameLength = 0;
        KdPrint("  Administrator name: ");
        Answer = ReadLine(P->UserName, ONO_PROMPT_NAME_LENGTH, &NameLength, false, Deadline);
        P->UserName[NameLength] = 0;
        if (Answer == ONO_PROMPT_ALLOWED) {
            KdPrint("\n  Password: ");
            Answer = ReadLine(P->Password, ONO_PROMPT_SECRET_LENGTH, &P->PasswordLength, true, Deadline);
        }
    }
    VidSetColor(Answer == ONO_PROMPT_ALLOWED ? VID_COLOR_OK : VID_COLOR_WARNING, PROMPT_BG);
    KdPrint("\n  %s\n", Answer == ONO_PROMPT_ALLOWED  ? (P->Kind == ONO_PROMPT_CONSENT ? "Allowed." : "Sent.")
                        : Answer == ONO_PROMPT_DENIED ? "Denied."
                                                      : "Denied: no answer in time.");
    VidSetColor(VID_COLOR_TITLE, PROMPT_BG);
    KdPrint("  ===============================================================\n\n");
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    return Answer;
}

NTSTATUS NtSecurePrompt(HANDLE PortHandle, PORT_MESSAGE *Request, ONO_SECURE_PROMPT *UserPrompt)
{
    if (!CallerMayPrompt())
        return STATUS_PRIVILEGE_NOT_HELD;
    ONO_SECURE_PROMPT P;
    NTSTATUS Status = MmCopyFromUser(&P, UserPrompt, sizeof(P));
    if (!NT_SUCCESS(Status))
        return Status;
    if (P.Kind != ONO_PROMPT_CONSENT && P.Kind != ONO_PROMPT_CREDENTIALS)
        return STATUS_INVALID_PARAMETER;
    uint32_t Timeout = P.TimeoutMs ? P.TimeoutMs : ONO_PROMPT_DEFAULT_TIMEOUT;
    if (Timeout > ONO_PROMPT_MAX_TIMEOUT)
        Timeout = ONO_PROMPT_MAX_TIMEOUT;
    Sanitise(P.Reason, sizeof(P.Reason));
    // Outputs start empty: nothing of the caller's comes back as an answer.
    P.Answer = ONO_PROMPT_DENIED;
    P.PasswordLength = 0;
    memset(P.UserName, 0, sizeof(P.UserName));
    memset(P.Password, 0, sizeof(P.Password));

    ETHREAD *Sender;
    if (!NT_SUCCESS(Status = AlpcReferenceRequestSender(PortHandle, Request, &Sender)))
        return Status;
    EPROCESS *Requester = Sender->Process;
    ObReferenceObject(Requester);
    ObDereferenceObject(Sender);

    if (!IoAcquireSecureConsole()) {
        Status = STATUS_DEVICE_NOT_READY;          // nobody to ask: the caller must refuse
    } else {
        uint64_t Deadline = KeQueryInterruptTime() + (uint64_t)Timeout * 10000u;
        P.Answer = Ask(&P, Requester, Deadline, (Timeout + 999) / 1000);
        IoReleaseSecureConsole();
        if (P.Answer != ONO_PROMPT_ALLOWED) {
            memset(P.UserName, 0, sizeof(P.UserName));
            Wipe(P.Password, sizeof(P.Password));
            P.PasswordLength = 0;
        }
        KdPrint("se: secure prompt (%s) for %s: %s\n", P.Kind == ONO_PROMPT_CONSENT ? "consent" : "credentials",
                Requester->ImageFileName,
                P.Answer == ONO_PROMPT_ALLOWED ? "answered" : P.Answer == ONO_PROMPT_DENIED ? "denied" : "timed out");
        Status = MmCopyToUser(UserPrompt, &P, sizeof(P));
    }
    ObDereferenceObject(Requester);
    Wipe(&P, sizeof(P));
    return Status;
}
