// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Console input: reads KEYBOARD_INPUT_DATA from "\Device\KeyboardClass0"
// and turns scan code set 1 make codes into characters with a keyboard
// layout. Layouts: French AZERTY (default) and US QWERTY ("kbd=us" on the
// loader command line). The boot font is ASCII only, so accented letters
// are shown without their accent.

#include <onoos/iop.h>
#include <onoos/ke.h>

// Scan code set 1, codes 0x00-0x39 and 0x56 (the extra ISO key).
typedef struct {
    const char *Name;
    char Normal[0x3A];
    char Shift[0x3A];
    char AltGr[0x3A];
    char Iso[2];               // 0x56: normal, shift
} KBD_LAYOUT;

static const KBD_LAYOUT LayoutUs = {
    "us",
    "\0\033" "1234567890-=" "\b\t" "qwertyuiop[]" "\n\0" "asdfghjkl;'`" "\0\\" "zxcvbnm,./" "\0*\0 ",
    "\0\033" "!@#$%^&*()_+" "\b\t" "QWERTYUIOP{}" "\n\0" "ASDFGHJKL:\"~" "\0|" "ZXCVBNM<>?" "\0*\0 ",
    { 0 },
    { '\\', '|' },
};

static const KBD_LAYOUT LayoutFr = {
    "fr",
    "\0\033" "&e\"'(-e_ca)=" "\b\t" "azertyuiop^$" "\n\0" "qsdfghjklmu2" "\0*" "wxcvbn,;:!" "\0*\0 ",
    "\0\033" "1234567890?+" "\b\t" "AZERTYUIOP\"#" "\n\0" "QSDFGHJKLM%?" "\0u" "WXCVBN?./?" "\0*\0 ",
    "\0\0" "\0~#{[|`\\^@]}" "\0\0" "\0\0\0\0\0\0\0\0\0\0\0\0" "\0\0" "\0\0\0\0\0\0\0\0\0\0\0\0" "\0\0" "\0\0\0\0\0\0\0\0\0\0" "\0\0\0\0",
    { '<', '>' },
};

static const KBD_LAYOUT *Layout = &LayoutFr;
static DEVICE_OBJECT *Keyboard;
static KEVENT InputEvent;

// The secure prompt (kernel/se/prompt.c) owns the keyboard and the screen
// while it asks the person at the console: ReadLock makes "is a prompt
// active?" and the read that follows one step, so no key typed during a
// prompt reaches anyone else; ConsoleFree holds back NtDisplayString.
static KMUTEX ReadLock;
static KMUTEX SecureConsoleLock;
static KEVENT ConsoleFree;
static volatile bool SecurePromptActive;
static bool ShiftL, ShiftR, Ctrl, AltGr, CapsLock;

void IopConsoleInitialize(const char *CommandLine)
{
    for (const char *P = CommandLine; *P; P++) {
        if (IopCompareNoCase(P, "kbd=us", 6) == 0)
            Layout = &LayoutUs;
        else if (IopCompareNoCase(P, "kbd=fr", 6) == 0)
            Layout = &LayoutFr;
    }
    KeInitializeEvent(&InputEvent, SynchronizationEvent, false);
    KeInitializeMutex(&ReadLock, 0);
    KeInitializeMutex(&SecureConsoleLock, 0);
    KeInitializeEvent(&ConsoleFree, NotificationEvent, true);
    Keyboard = IoGetDeviceByName("\\Device\\KeyboardClass0");
    if (Keyboard)
        KdPrint("io: console input from %s, layout \"%s\" (kbd=us / kbd=fr on the command line)\n",
                Keyboard->Name, Layout->Name);
}

static bool IsLetter(char C)
{
    return (C >= 'a' && C <= 'z') || (C >= 'A' && C <= 'Z');
}

// Returns a character (or IO_KEY_*), or 0 if the event produces nothing.
static int Translate(const KEYBOARD_INPUT_DATA *K)
{
    bool Break = K->Flags & KEY_BREAK;
    uint16_t Code = K->MakeCode;

    if (K->Flags & KEY_E0) {
        switch (Code) {
        case 0x1D: Ctrl = !Break; return 0;
        case 0x38: AltGr = !Break; return 0;
        }
        if (Break)
            return 0;
        switch (Code) {
        case 0x1C: return '\n';
        case 0x35: return '/';
        case 0x47: return IO_KEY_HOME;
        case 0x48: return IO_KEY_UP;
        case 0x49: return IO_KEY_PGUP;
        case 0x4B: return IO_KEY_LEFT;
        case 0x4D: return IO_KEY_RIGHT;
        case 0x4F: return IO_KEY_END;
        case 0x50: return IO_KEY_DOWN;
        case 0x51: return IO_KEY_PGDN;
        case 0x53: return IO_KEY_DELETE;
        default:   return 0;
        }
    }

    switch (Code) {
    case 0x2A: ShiftL = !Break; return 0;
    case 0x36: ShiftR = !Break; return 0;
    case 0x1D: Ctrl = !Break; return 0;
    case 0x3A: if (!Break) CapsLock = !CapsLock; return 0;
    }
    if (Break)
        return 0;
    if (Code >= 0x3B && Code <= 0x44)
        return IO_KEY_F1 + (Code - 0x3B);
    if (Code == 0x57 || Code == 0x58)
        return IO_KEY_F1 + 10 + (Code - 0x57);
    if (Code >= 0x47 && Code <= 0x53) {            // keypad, NumLock assumed on
        static const char Pad[] = "789-456+1230.";
        return Pad[Code - 0x47];
    }

    bool Shift = ShiftL || ShiftR;
    char C;
    if (Code == 0x56) {
        C = Layout->Iso[Shift ? 1 : 0];
    } else if (Code < sizeof(Layout->Normal)) {
        if (AltGr && Layout->AltGr[Code])
            return Layout->AltGr[Code];
        C = Shift ? Layout->Shift[Code] : Layout->Normal[Code];
        char Base = Layout->Normal[Code];
        if (CapsLock && IsLetter(Base))
            C = Shift ? Base : (char)(Base - 'a' + 'A');
    } else {
        return 0;
    }
    if (Ctrl && IsLetter(C))
        return (IopUpper(C) - 'A') + 1;          // Ctrl+A = 1, ...
    return (unsigned char)C;
}

// One key from the keyboard, or 0. Secure: the caller owns the console.
static int ReadOne(bool Secure)
{
    int C = 0;
    KeWaitForSingleObject(&ReadLock, Executive, KernelMode, false, NULL);
    if (Secure || !SecurePromptActive) {
        for (;;) {
            KEYBOARD_INPUT_DATA K;
            uint32_t Got = 0;
            if (!NT_SUCCESS(IoSynchronousRead(Keyboard, &K, sizeof(K), 0, &Got)) || Got != sizeof(K))
                break;
            if ((C = Translate(&K)) != 0)
                break;
        }
    }
    KeReleaseMutex(&ReadLock, false);
    return C;
}

static void WaitForInput(uint64_t Milliseconds)
{
    // Woken by the keyboard DPC; the timeout covers polled keyboards.
    LARGE_INTEGER Timeout;
    Timeout.QuadPart = -(int64_t)Milliseconds * 10000LL;
    KeWaitForSingleObject(&InputEvent, Executive, KernelMode, false, &Timeout);
}

int IoConsoleReadChar(bool Wait)
{
    if (!Keyboard)
        return 0;
    for (;;) {
        int C = ReadOne(false);
        if (C)
            return C;
        if (!Wait)
            return 0;
        WaitForInput(20);
    }
}

bool IoAcquireSecureConsole(void)
{
    if (!Keyboard)
        return false;
    KeWaitForSingleObject(&SecureConsoleLock, Executive, KernelMode, false, NULL);
    KeWaitForSingleObject(&ReadLock, Executive, KernelMode, false, NULL);
    SecurePromptActive = true;
    KeResetEvent(&ConsoleFree);
    KeReleaseMutex(&ReadLock, false);
    // Keys typed before the prompt appeared never answer it.
    while (ReadOne(true))
        ;
    return true;
}

void IoReleaseSecureConsole(void)
{
    while (ReadOne(true))
        ;
    KeWaitForSingleObject(&ReadLock, Executive, KernelMode, false, NULL);
    SecurePromptActive = false;
    KeSetEvent(&ConsoleFree, 0, false);
    KeReleaseMutex(&ReadLock, false);
    KeReleaseMutex(&SecureConsoleLock, false);
}

int IoSecureConsoleReadChar(uint64_t Deadline)
{
    for (;;) {
        int C = ReadOne(true);
        if (C)
            return C;
        uint64_t Now = KeQueryInterruptTime();
        if (Now >= Deadline)
            return 0;
        uint64_t Left = (Deadline - Now) / 10000;
        WaitForInput(Left < 20 ? (Left ? Left : 1) : 20);
    }
}

void IoWaitForConsole(void)
{
    if (SecurePromptActive)
        KeWaitForSingleObject(&ConsoleFree, Executive, KernelMode, false, NULL);
}

void IopNotifyConsoleInput(void)
{
    KeSetEvent(&InputEvent, 0, false);
}

// Simple line echo so that the keyboard can be tried before there is a shell.
static void EchoThread(void *Context)
{
    KdPrint("\nKeyboard ready: type a line and press Enter.\n> ");
    char Line[128];
    size_t N = 0;
    for (;;) {
        int C = IoConsoleReadChar(true);
        if (C == '\n') {
            Line[N] = 0;
            KdPrint("\nkbd: line: %s\n> ", Line);
            N = 0;
        } else if (C == '\b') {
            if (N) {
                N--;
                KdPrint("\b \b");
            }
        } else if (C >= 0x20 && C < 0x7F && N + 1 < sizeof(Line)) {
            Line[N++] = (char)C;
            KdPrint("%c", C);
        }
    }
}

void IoStartConsoleEcho(void)
{
    if (Keyboard)
        KeCreateSystemThread(EchoThread, NULL, 8, "ConsoleEcho", NULL);
}
