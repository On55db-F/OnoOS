// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Boot video console on the linear framebuffer left by UEFI GOP.
// 32-bit pixels only (RGBX or BGRX). Text is drawn with the 5x7 OnoOS font,
// scaled up, and scrolls when the screen is full.

#include <onoos/kernel.h>

extern const uint8_t VidFont5x7[95][7];

#define GLYPH_W 5
#define GLYPH_H 7
#define CELL_W  6    // one column of spacing
#define CELL_H  10   // three rows of line spacing

static struct {
    volatile uint32_t *Pixels;
    uint32_t Width, Height, Pitch;   // Pitch in pixels
    bool Bgr;
    uint32_t Scale;
    uint32_t Columns, Rows;
    uint32_t Col, Row;
    uint32_t Fg, Bg;                 // native pixel values
    bool Ready;
} Vid;

static uint32_t ToNative(uint32_t Rgb)
{
    uint32_t R = (Rgb >> 16) & 0xFF, G = (Rgb >> 8) & 0xFF, B = Rgb & 0xFF;
    // BGRX in memory = 0x00RRGGBB as a little-endian 32-bit value.
    return Vid.Bgr ? (R << 16) | (G << 8) | B : (B << 16) | (G << 8) | R;
}

void VidSetColor(uint32_t Foreground, uint32_t Background)
{
    Vid.Fg = ToNative(Foreground);
    Vid.Bg = ToNative(Background);
}

static void FillRect(uint32_t X, uint32_t Y, uint32_t W, uint32_t H, uint32_t Color)
{
    for (uint32_t y = Y; y < Y + H && y < Vid.Height; y++) {
        volatile uint32_t *Line = Vid.Pixels + (uint64_t)y * Vid.Pitch;
        for (uint32_t x = X; x < X + W && x < Vid.Width; x++)
            Line[x] = Color;
    }
}

void VidClear(void)
{
    if (!Vid.Ready)
        return;
    FillRect(0, 0, Vid.Width, Vid.Height, Vid.Bg);
    Vid.Col = Vid.Row = 0;
}

void VidInitialize(const LB_FRAMEBUFFER *Fb)
{
    if (!Fb->Base || Fb->PixelFormat == LbPixelNone || Fb->Width < 320 || Fb->Height < 200)
        return;
    Vid.Pixels = MmPhysToVirt(Fb->Base);
    Vid.Width = Fb->Width;
    Vid.Height = Fb->Height;
    Vid.Pitch = Fb->PixelsPerScanLine;
    Vid.Bgr = Fb->PixelFormat == LbPixelBgrx;
    Vid.Scale = Fb->Width >= 640 ? 2 : 1;
    Vid.Columns = Vid.Width / (CELL_W * Vid.Scale) - 2;   // one-cell margin each side
    Vid.Rows = Vid.Height / (CELL_H * Vid.Scale) - 2;
    Vid.Ready = true;
    VidSetColor(VID_COLOR_TEXT, VID_COLOR_BG);
    VidClear();
}

bool VidIsAvailable(void)
{
    return Vid.Ready;
}

static uint32_t CellX(uint32_t Col) { return (Col + 1) * CELL_W * Vid.Scale; }
static uint32_t CellY(uint32_t Row) { return (Row + 1) * CELL_H * Vid.Scale; }

static void DrawGlyph(uint32_t Col, uint32_t Row, char Ch)
{
    uint32_t S = Vid.Scale;
    uint32_t X0 = CellX(Col), Y0 = CellY(Row);
    FillRect(X0, Y0, CELL_W * S, CELL_H * S, Vid.Bg);
    if (Ch < 0x20 || Ch > 0x7E)
        Ch = '?';
    const uint8_t *Glyph = VidFont5x7[Ch - 0x20];
    // Glyphs sit one scaled row below the top of the cell.
    for (uint32_t gy = 0; gy < GLYPH_H; gy++)
        for (uint32_t gx = 0; gx < GLYPH_W; gx++)
            if (Glyph[gy] & (0x10 >> gx))
                FillRect(X0 + gx * S, Y0 + (gy + 1) * S, S, S, Vid.Fg);
}

static void Scroll(void)
{
    uint32_t LineH = CELL_H * Vid.Scale;
    uint32_t Top = CellY(0);
    uint32_t Bottom = CellY(Vid.Rows);
    for (uint32_t y = Top; y + LineH < Bottom; y++) {
        volatile uint32_t *Dst = Vid.Pixels + (uint64_t)y * Vid.Pitch;
        volatile uint32_t *Src = Dst + (uint64_t)LineH * Vid.Pitch;
        for (uint32_t x = 0; x < Vid.Width; x++)
            Dst[x] = Src[x];
    }
    FillRect(0, Bottom - LineH, Vid.Width, LineH, Vid.Bg);
}

static void NewLine(void)
{
    Vid.Col = 0;
    if (++Vid.Row >= Vid.Rows) {
        Scroll();
        Vid.Row = Vid.Rows - 1;
    }
}

void VidPutChar(char Ch)
{
    if (!Vid.Ready)
        return;
    switch (Ch) {
    case '\n':
        NewLine();
        return;
    case '\r':
        Vid.Col = 0;
        return;
    case '\t':
        do VidPutChar(' '); while (Vid.Col % 4);
        return;
    case '\b':
        if (Vid.Col)
            Vid.Col--;
        return;
    default:
        if (Vid.Col >= Vid.Columns)
            NewLine();
        DrawGlyph(Vid.Col++, Vid.Row, Ch);
        return;
    }
}
