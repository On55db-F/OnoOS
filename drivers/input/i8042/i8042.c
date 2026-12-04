// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// i8042 PS/2 controller and keyboard port driver. Creates
// "\Device\KeyboardClass0"; IRP_MJ_READ returns KEYBOARD_INPUT_DATA records
// (scan code set 1 make codes, as produced by the controller's set 2 -> set 1
// translation).
//
// References: the IBM PC/AT and PS/2 technical reference documentation of
// the 8042 keyboard controller (command bytes 0x20/0x60/0xA7/0xAA/0xAB/
// 0xAD/0xAE, status register bits), the PS/2 keyboard command set (reset
// 0xFF, enable scanning 0xF4) and the public scan code set 1 tables.

#include <onoos/iop.h>
#include <onoos/acpi.h>
#include <onoos/hal.h>
#include <onoos/ioaccess.h>

#define I8042_DATA    0x60
#define I8042_STATUS  0x64     // read
#define I8042_COMMAND 0x64     // write

#define STATUS_OUTPUT_FULL 0x01
#define STATUS_INPUT_FULL  0x02
#define STATUS_AUX_DATA    0x20

#define CMD_READ_CONFIG    0x20
#define CMD_WRITE_CONFIG   0x60
#define CMD_DISABLE_AUX    0xA7
#define CMD_SELF_TEST      0xAA
#define CMD_TEST_PORT1     0xAB
#define CMD_DISABLE_PORT1  0xAD
#define CMD_ENABLE_PORT1   0xAE

#define CONFIG_PORT1_IRQ   0x01
#define CONFIG_PORT2_IRQ   0x02
#define CONFIG_PORT1_CLOCK_OFF 0x10
#define CONFIG_TRANSLATE   0x40

#define KBD_RESET          0xFF
#define KBD_ENABLE_SCAN    0xF4
#define KBD_ACK            0xFA
#define KBD_RESEND         0xFE
#define KBD_SELF_TEST_OK   0xAA

#define RING_SIZE 256          // bytes from the controller, power of two

typedef struct {
    volatile uint8_t Ring[RING_SIZE];
    volatile uint32_t Head;    // written by the ISR (or the poller)
    volatile uint32_t Tail;    // read by the dispatch routine
    KINTERRUPT *Interrupt;
    KDPC Dpc;
    // Decoder state.
    uint16_t PrefixFlags;      // KEY_E0 / KEY_E1 pending
    uint8_t E1Remaining;
} I8042_EXTENSION;

static bool WaitInputEmpty(void)
{
    for (int i = 0; i < 100000; i++) {
        if (!(READ_PORT_UCHAR(I8042_STATUS) & STATUS_INPUT_FULL))
            return true;
        IopStall(10);
    }
    return false;
}

static bool ReadData(uint8_t *Value, uint32_t TimeoutUs)
{
    for (uint32_t t = 0; t < TimeoutUs; t += 10) {
        if (READ_PORT_UCHAR(I8042_STATUS) & STATUS_OUTPUT_FULL) {
            *Value = READ_PORT_UCHAR(I8042_DATA);
            return true;
        }
        IopStall(10);
    }
    return false;
}

static bool Command(uint8_t Cmd)
{
    if (!WaitInputEmpty())
        return false;
    WRITE_PORT_UCHAR(I8042_COMMAND, Cmd);
    return true;
}

static bool CommandWithData(uint8_t Cmd, uint8_t Data)
{
    return Command(Cmd) && WaitInputEmpty() && (WRITE_PORT_UCHAR(I8042_DATA, Data), true);
}

static void Flush(void)
{
    for (int i = 0; i < 64 && (READ_PORT_UCHAR(I8042_STATUS) & STATUS_OUTPUT_FULL); i++) {
        (void)READ_PORT_UCHAR(I8042_DATA);
        IopStall(50);
    }
}

// Sends a byte to the keyboard and waits for its ACK (with resends).
static bool KeyboardCommand(uint8_t Byte)
{
    for (int Try = 0; Try < 3; Try++) {
        if (!WaitInputEmpty())
            return false;
        WRITE_PORT_UCHAR(I8042_DATA, Byte);
        uint8_t Reply;
        if (!ReadData(&Reply, 100000))
            return false;
        if (Reply == KBD_ACK)
            return true;
        if (Reply != KBD_RESEND)
            return false;
    }
    return false;
}

// Moves every byte waiting in the controller into the ring. Mouse bytes
// (port 2) are dropped: there is no mouse driver yet.
static void Drain(I8042_EXTENSION *Ext)
{
    for (int i = 0; i < 32; i++) {
        uint8_t Status = READ_PORT_UCHAR(I8042_STATUS);
        if (!(Status & STATUS_OUTPUT_FULL))
            return;
        uint8_t Byte = READ_PORT_UCHAR(I8042_DATA);
        if (Status & STATUS_AUX_DATA)
            continue;
        uint32_t Head = Ext->Head;
        if (Head - Ext->Tail < RING_SIZE) {
            Ext->Ring[Head % RING_SIZE] = Byte;
            Ext->Head = Head + 1;
        }
    }
}

static bool KeyboardIsr(KINTERRUPT *Interrupt, void *Context)
{
    I8042_EXTENSION *Ext = Context;
    if (!(READ_PORT_UCHAR(I8042_STATUS) & STATUS_OUTPUT_FULL))
        return false;
    Drain(Ext);
    KeInsertQueueDpc(&Ext->Dpc, NULL, NULL);
    return true;
}

static void KeyboardDpc(KDPC *Dpc, void *Context, void *Arg1, void *Arg2)
{
    IopNotifyConsoleInput();
}

// Turns the next raw byte(s) into one KEYBOARD_INPUT_DATA; false if none.
static bool Decode(I8042_EXTENSION *Ext, KEYBOARD_INPUT_DATA *Out)
{
    while (Ext->Tail != Ext->Head) {
        uint8_t B = Ext->Ring[Ext->Tail % RING_SIZE];
        Ext->Tail++;

        if (Ext->E1Remaining) {                 // Pause: E1 1D 45 E1 9D C5
            if (--Ext->E1Remaining == 0 && (B & 0x7F) == 0x45) {
                memset(Out, 0, sizeof(*Out));
                Out->MakeCode = 0x1D;
                Out->Flags = KEY_E1 | ((B & 0x80) ? KEY_BREAK : KEY_MAKE);
                return true;
            }
            continue;
        }
        if (B == 0xE0) {
            Ext->PrefixFlags = KEY_E0;
            continue;
        }
        if (B == 0xE1) {
            Ext->E1Remaining = 2;
            continue;
        }
        if (B == 0x00 || B == 0xFF || B == KBD_ACK || B == KBD_RESEND)
            continue;                           // overrun / controller replies
        uint16_t Flags = Ext->PrefixFlags;
        Ext->PrefixFlags = 0;
        if ((Flags & KEY_E0) && (B & 0x7F) == 0x2A)
            continue;                           // fake shifts around E0 keys
        memset(Out, 0, sizeof(*Out));
        Out->MakeCode = B & 0x7F;
        Out->Flags = Flags | ((B & 0x80) ? KEY_BREAK : KEY_MAKE);
        return true;
    }
    return false;
}

static NTSTATUS KbdRead(DEVICE_OBJECT *Device, IRP *Irp)
{
    I8042_EXTENSION *Ext = Device->DeviceExtension;
    IO_STACK_LOCATION *Sp = IoGetCurrentIrpStackLocation(Irp);
    uint32_t Max = Sp->Parameters.Read.Length / sizeof(KEYBOARD_INPUT_DATA);
    if (Max == 0) {
        Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!Ext->Interrupt)
        Drain(Ext);                             // polled mode
    KEYBOARD_INPUT_DATA *Out = Irp->UserBuffer;
    uint32_t N = 0;
    while (N < Max && Decode(Ext, &Out[N]))
        N++;
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = N * sizeof(KEYBOARD_INPUT_DATA);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS I8042DriverEntry(DRIVER_OBJECT *Driver)
{
    const ACPI_FADT_INFO *Fadt = HalAcpiGetFadtInfo();
    if (Fadt && Fadt->Revision >= 2 && !Fadt->Has8042)
        KdPrint("i8042: ACPI says there is no 8042; probing anyway\n");
    if (READ_PORT_UCHAR(I8042_STATUS) == 0xFF) {
        KdPrint("i8042: no PS/2 controller\n");
        return STATUS_NO_SUCH_DEVICE;
    }

    // Quiesce both ports, then set a known configuration: no IRQs yet,
    // keyboard clock on, set 2 -> set 1 translation on.
    Command(CMD_DISABLE_PORT1);
    Command(CMD_DISABLE_AUX);
    Flush();
    uint8_t Config = 0;
    if (!Command(CMD_READ_CONFIG) || !ReadData(&Config, 100000)) {
        KdPrint("i8042: controller does not answer\n");
        return STATUS_NO_SUCH_DEVICE;
    }
    Config &= (uint8_t)~(CONFIG_PORT1_IRQ | CONFIG_PORT2_IRQ | CONFIG_PORT1_CLOCK_OFF);
    Config |= CONFIG_TRANSLATE;
    CommandWithData(CMD_WRITE_CONFIG, Config);

    uint8_t Reply = 0;
    if (Command(CMD_SELF_TEST) && ReadData(&Reply, 500000) && Reply != 0x55)
        KdPrint("i8042: controller self-test returned %02x\n", Reply);
    CommandWithData(CMD_WRITE_CONFIG, Config);   // some controllers reset it on self-test
    if (Command(CMD_TEST_PORT1) && ReadData(&Reply, 100000) && Reply != 0x00)
        KdPrint("i8042: keyboard port test returned %02x\n", Reply);
    Command(CMD_ENABLE_PORT1);
    Flush();

    bool Keyboard = false;
    if (KeyboardCommand(KBD_RESET)) {
        Keyboard = ReadData(&Reply, 1000000) && Reply == KBD_SELF_TEST_OK;
        Flush();
    }
    if (!Keyboard) {
        KdPrint("i8042: no keyboard answers on the first port\n");
        return STATUS_NO_SUCH_DEVICE;
    }
    KeyboardCommand(KBD_ENABLE_SCAN);

    DEVICE_OBJECT *Dev;
    NTSTATUS Status = IoCreateDevice(Driver, sizeof(I8042_EXTENSION), "\\Device\\KeyboardClass0",
                                     FILE_DEVICE_KEYBOARD, 0, &Dev);
    if (!NT_SUCCESS(Status))
        return Status;
    Driver->MajorFunction[IRP_MJ_READ] = KbdRead;
    I8042_EXTENSION *Ext = Dev->DeviceExtension;

    KeInitializeDpc(&Ext->Dpc, KeyboardDpc, Ext);
    // IRQ 1 through the IOAPIC; fall back to polling if it cannot be connected.
    Status = HalConnectIsaInterrupt(1, KeyboardIsr, Ext, &Ext->Interrupt);
    if (NT_SUCCESS(Status)) {
        Flush();
        CommandWithData(CMD_WRITE_CONFIG, Config | CONFIG_PORT1_IRQ);
    } else {
        Ext->Interrupt = NULL;
    }
    KdPrint("i8042: PS/2 keyboard ready (%s) -> %s\n", Ext->Interrupt ? "IRQ 1" : "polled", Dev->Name);
    return STATUS_SUCCESS;
}
