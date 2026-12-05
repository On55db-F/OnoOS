// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// PE32+ image preparation for user-mode processes: header validation, the
// in-memory layout of the sections, base relocations, the list of imported
// DLLs and export lookup. Written from the Microsoft "PE Format"
// specification.
//
// Processes map images through image sections (mm/section.c): the pages
// are shared by every process that maps the image at its preferred base.
// When that base is taken, the view is relocated in place
// (MiRelocateImageView): the pages holding fixups become private copies.

#include <onoos/mm.h>
#include <onoos/image.h>
#include <onoos/pe.h>

static bool RangeOk(uint64_t Offset, uint64_t Length, uint64_t Limit)
{
    return Offset <= Limit && Length <= Limit - Offset;
}

NTSTATUS MiValidateImage(const void *File, uint64_t FileSize, const PE_NT_HEADERS64 **NtOut)
{
    return MiValidateImageHeaders(File, FileSize, FileSize, NtOut);
}

// Checks the headers of an image whose first HeaderBytes bytes (all of it,
// or at least its headers) are at Headers, the file being FileSize bytes.
NTSTATUS MiValidateImageHeaders(const void *Headers, uint64_t HeaderBytes, uint64_t FileSize,
                                const PE_NT_HEADERS64 **NtOut)
{
    const uint8_t *Bytes = Headers;
    const PE_DOS_HEADER *Dos = Headers;

    if (HeaderBytes < sizeof(*Dos) || Dos->Magic != PE_DOS_SIGNATURE)
        return STATUS_INVALID_IMAGE_NOT_MZ;
    if (!RangeOk(Dos->PeHeaderOffset, sizeof(PE_NT_HEADERS64), HeaderBytes) || (Dos->PeHeaderOffset & 3))
        return STATUS_INVALID_IMAGE_FORMAT;

    const PE_NT_HEADERS64 *Nt = (const PE_NT_HEADERS64 *)(Bytes + Dos->PeHeaderOffset);
    if (Nt->Signature != PE_NT_SIGNATURE)
        return STATUS_INVALID_IMAGE_FORMAT;
    if (Nt->FileHeader.Machine == PE_MACHINE_I386 || Nt->OptionalHeader.Magic == PE_OPT_MAGIC_PE32) {
        // x86-64 only: 32-bit images need the future WoW64-like layer.
        KdPrint("mm: 32-bit (x86) images are not supported; OnoOS runs x86-64 programs only\n");
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    if (Nt->FileHeader.Machine != PE_MACHINE_AMD64 || Nt->OptionalHeader.Magic != PE_OPT_MAGIC_PE32PLUS ||
        !(Nt->FileHeader.Characteristics & PE_FILE_EXECUTABLE_IMAGE))
        return STATUS_INVALID_IMAGE_FORMAT;

    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    if (Opt->SectionAlignment < PAGE_SIZE || (Opt->SectionAlignment & (Opt->SectionAlignment - 1)) ||
        (Opt->ImageBase & 0xFFFF) || !Opt->SizeOfImage || Opt->SizeOfImage > MI_MAX_IMAGE_SIZE ||
        Opt->SizeOfHeaders > Opt->SizeOfImage || Opt->SizeOfHeaders > FileSize ||
        Opt->SizeOfHeaders > HeaderBytes ||
        Opt->NumberOfRvaAndSizes > 16 ||
        Nt->FileHeader.SizeOfOptionalHeader < __builtin_offsetof(PE_OPTIONAL_HEADER64, DataDirectory))
        return STATUS_INVALID_IMAGE_FORMAT;

    uint64_t SectionTable = Dos->PeHeaderOffset + 4 + sizeof(PE_FILE_HEADER) + Nt->FileHeader.SizeOfOptionalHeader;
    if (!RangeOk(SectionTable, (uint64_t)Nt->FileHeader.NumberOfSections * sizeof(PE_SECTION_HEADER),
                 Opt->SizeOfHeaders))
        return STATUS_INVALID_IMAGE_FORMAT;

    const PE_SECTION_HEADER *Sec = PeFirstSection((PE_NT_HEADERS64 *)Nt);
    uint64_t Previous = ALIGN_UP(Opt->SizeOfHeaders, Opt->SectionAlignment);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        uint64_t VirtualSize = Sec->VirtualSize ? Sec->VirtualSize : Sec->SizeOfRawData;
        if (Sec->VirtualAddress < Previous || (Sec->VirtualAddress & (Opt->SectionAlignment - 1)) ||
            !RangeOk(Sec->VirtualAddress, VirtualSize, Opt->SizeOfImage))
            return STATUS_INVALID_IMAGE_FORMAT;
        if (Sec->SizeOfRawData && !RangeOk(Sec->PointerToRawData, Sec->SizeOfRawData, FileSize))
            return STATUS_INVALID_IMAGE_FORMAT;
        Previous = Sec->VirtualAddress + ALIGN_UP(VirtualSize, Opt->SectionAlignment);
    }

    for (unsigned d = 0; d < Opt->NumberOfRvaAndSizes; d++) {
        const PE_DATA_DIRECTORY *Dir = &Opt->DataDirectory[d];
        if (d == 4)   // the certificate table holds a file offset, not an RVA
            continue;
        if (Dir->Size && !RangeOk(Dir->VirtualAddress, Dir->Size, Opt->SizeOfImage))
            return STATUS_INVALID_IMAGE_FORMAT;
    }

    *NtOut = Nt;
    return STATUS_SUCCESS;
}

void MiLayOutImage(const void *File, const PE_NT_HEADERS64 *Nt, uint8_t *Image)
{
    const PE_OPTIONAL_HEADER64 *Opt = &Nt->OptionalHeader;
    memset(Image, 0, ALIGN_UP(Opt->SizeOfImage, PAGE_SIZE));
    memcpy(Image, File, Opt->SizeOfHeaders);

    const PE_SECTION_HEADER *Sec = PeFirstSection((PE_NT_HEADERS64 *)Nt);
    for (unsigned i = 0; i < Nt->FileHeader.NumberOfSections; i++, Sec++) {
        uint64_t VirtualSize = Sec->VirtualSize ? Sec->VirtualSize : Sec->SizeOfRawData;
        uint64_t Raw = Sec->SizeOfRawData < VirtualSize ? Sec->SizeOfRawData : VirtualSize;
        if (Raw && !(Sec->Characteristics & PE_SCN_CNT_UNINITIALIZED_DATA))
            memcpy(Image + Sec->VirtualAddress, (const uint8_t *)File + Sec->PointerToRawData, Raw);
    }
}

static void *Directory(uint8_t *Image, unsigned Index, uint32_t *Size)
{
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);
    if (Index >= Nt->OptionalHeader.NumberOfRvaAndSizes)
        return NULL;
    PE_DATA_DIRECTORY *Dir = &Nt->OptionalHeader.DataDirectory[Index];
    if (!Dir->VirtualAddress || !Dir->Size)
        return NULL;
    *Size = Dir->Size;
    return Image + Dir->VirtualAddress;
}

// True if the image is marked compatible with CET shadow stacks
// (PE_DLLCHAR_EX_CET_COMPAT in its debug directory, set by /CETCOMPAT).
bool MiImageIsCetCompatible(uint8_t *Image, uint64_t SizeOfImage)
{
    uint32_t Size = 0;
    const uint8_t *Dir = Directory(Image, PE_DIR_DEBUG, &Size);
    if (!Dir || (uint64_t)(Dir - Image) > SizeOfImage || Size > SizeOfImage - (uint64_t)(Dir - Image))
        return false;
    for (uint32_t Offset = 0; Offset + PE_DEBUG_DIRECTORY_SIZE <= Size; Offset += PE_DEBUG_DIRECTORY_SIZE) {
        uint32_t Type, DataSize, Rva, Flags;
        memcpy(&Type, Dir + Offset + 12, 4);
        memcpy(&DataSize, Dir + Offset + 16, 4);
        memcpy(&Rva, Dir + Offset + 20, 4);
        if (Type != PE_DEBUG_TYPE_EX_DLLCHARACTERISTICS || DataSize < 4 || !Rva || Rva > SizeOfImage - 4)
            continue;
        memcpy(&Flags, Image + Rva, 4);
        return Flags & PE_DLLCHAR_EX_CET_COMPAT;
    }
    return false;
}

NTSTATUS MiRelocateImage(uint8_t *Image, uint64_t SizeOfImage, uint64_t NewBase)
{
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(Image + ((PE_DOS_HEADER *)Image)->PeHeaderOffset);
    uint64_t Delta = NewBase - Nt->OptionalHeader.ImageBase;
    if (!Delta)
        return STATUS_SUCCESS;

    if (Nt->FileHeader.Characteristics & PE_FILE_RELOCS_STRIPPED)
        return STATUS_CONFLICTING_ADDRESSES;   // cannot move this image

    // No relocation directory without the "stripped" flag: the image holds no
    // absolute address and can be moved as is.
    uint32_t Size = 0;
    uint8_t *Block = Directory(Image, PE_DIR_BASERELOC, &Size);
    if (!Block) {
        Nt->OptionalHeader.ImageBase = NewBase;
        return STATUS_SUCCESS;
    }

    uint8_t *End = Block + Size;
    while (Block + sizeof(PE_BASE_RELOCATION_BLOCK) <= End) {
        PE_BASE_RELOCATION_BLOCK *Header = (PE_BASE_RELOCATION_BLOCK *)Block;
        if (Header->BlockSize < sizeof(*Header) || Header->BlockSize > (uint64_t)(End - Block) ||
            (Header->BlockSize & 1))
            return STATUS_INVALID_IMAGE_FORMAT;
        uint16_t *Entry = (uint16_t *)(Header + 1);
        uint32_t Count = (Header->BlockSize - sizeof(*Header)) / 2;
        for (uint32_t i = 0; i < Count; i++) {
            unsigned Type = Entry[i] >> 12;
            uint64_t Rva = (uint64_t)Header->PageRva + (Entry[i] & 0xFFF);
            if (Type == PE_REL_BASED_ABSOLUTE)
                continue;   // padding
            if (Type != PE_REL_BASED_DIR64 || !RangeOk(Rva, 8, SizeOfImage))
                return STATUS_INVALID_IMAGE_FORMAT;
            uint64_t Value;
            memcpy(&Value, Image + Rva, 8);
            Value += Delta;
            memcpy(Image + Rva, &Value, 8);
        }
        Block += Header->BlockSize;
    }

    Nt->OptionalHeader.ImageBase = NewBase;
    return STATUS_SUCCESS;
}

// Calls Callback for the name of each DLL the image imports.
NTSTATUS MiEnumerateImports(uint8_t *Image, uint64_t SizeOfImage,
                            NTSTATUS (*Callback)(void *Context, const char *DllName), void *Context)
{
    uint32_t Size = 0;
    PE_IMPORT_DESCRIPTOR *Desc = Directory(Image, PE_DIR_IMPORT, &Size);
    if (!Desc)
        return STATUS_SUCCESS;
    for (; (uint8_t *)(Desc + 1) <= Image + SizeOfImage && Desc->Name; Desc++) {
        if (Desc->Name >= SizeOfImage)
            return STATUS_INVALID_IMAGE_FORMAT;
        const char *Name = (const char *)(Image + Desc->Name);
        // The name must end inside the image.
        uint64_t Max = SizeOfImage - Desc->Name;
        uint64_t Len = 0;
        while (Len < Max && Name[Len])
            Len++;
        if (Len == Max || Len == 0)
            return STATUS_INVALID_IMAGE_FORMAT;
        NTSTATUS Status = Callback(Context, Name);
        if (!NT_SUCCESS(Status))
            return Status;
    }
    return STATUS_SUCCESS;
}

// Returns the RVA of an exported function (no forwarders), or 0.
uint32_t MiFindExportRva(uint8_t *Image, uint64_t SizeOfImage, const char *Name)
{
    uint32_t Size = 0;
    PE_EXPORT_DIRECTORY *Exports = Directory(Image, PE_DIR_EXPORT, &Size);
    if (!Exports || !RangeOk(Exports->AddressOfNames, (uint64_t)Exports->NumberOfNames * 4, SizeOfImage) ||
        !RangeOk(Exports->AddressOfNameOrdinals, (uint64_t)Exports->NumberOfNames * 2, SizeOfImage) ||
        !RangeOk(Exports->AddressOfFunctions, (uint64_t)Exports->NumberOfFunctions * 4, SizeOfImage))
        return 0;
    uint32_t *Names = (uint32_t *)(Image + Exports->AddressOfNames);
    uint16_t *Ordinals = (uint16_t *)(Image + Exports->AddressOfNameOrdinals);
    uint32_t *Functions = (uint32_t *)(Image + Exports->AddressOfFunctions);
    size_t Length = strlen(Name);
    for (uint32_t i = 0; i < Exports->NumberOfNames; i++) {
        if (Names[i] >= SizeOfImage || SizeOfImage - Names[i] <= Length)
            continue;
        if (!memcmp(Image + Names[i], Name, Length + 1) && Ordinals[i] < Exports->NumberOfFunctions)
            return Functions[Ordinals[i]];
    }
    return 0;
}

// Page protection for a section, W^X enforced: a section that asks to be both
// writable and executable is mapped writable and not executable.
uint32_t MiSectionProtection(uint32_t Characteristics, const char *ImageName)
{
    bool Write = Characteristics & PE_SCN_MEM_WRITE;
    bool Execute = Characteristics & PE_SCN_MEM_EXECUTE;
    if (Write && Execute) {
        KdPrint("mm: %s: writable and executable section mapped without execute (W^X)\n", ImageName);
        Execute = false;
    }
    if (Execute)
        return PAGE_EXECUTE_READ;
    if (Write)
        return PAGE_READWRITE;
    if (Characteristics & PE_SCN_MEM_READ)
        return PAGE_READONLY;
    return PAGE_NOACCESS;
}

// Applies the base relocations of an image mapped at UserBase in the current
// process (the caller is attached to it and has made the view writable by
// copy). SystemView is a kernel view of the same, unrelocated image: the
// relocation directory is read from there. Every page with a fixup gets a
// private copy in the process.
NTSTATUS MiRelocateImageView(const uint8_t *SystemView, uint64_t SizeOfImage, uint64_t UserBase)
{
    PE_NT_HEADERS64 *Nt = (PE_NT_HEADERS64 *)(SystemView + ((PE_DOS_HEADER *)SystemView)->PeHeaderOffset);
    uint64_t Delta = UserBase - Nt->OptionalHeader.ImageBase;
    if (!Delta)
        return STATUS_SUCCESS;
    if (Nt->FileHeader.Characteristics & PE_FILE_RELOCS_STRIPPED)
        return STATUS_CONFLICTING_ADDRESSES;   // cannot move this image

    uint32_t Size = 0;
    const uint8_t *Block = Directory((uint8_t *)SystemView, PE_DIR_BASERELOC, &Size);
    if (Block) {
        const uint8_t *End = Block + Size;
        while (Block + sizeof(PE_BASE_RELOCATION_BLOCK) <= End) {
            const PE_BASE_RELOCATION_BLOCK *Header = (const PE_BASE_RELOCATION_BLOCK *)Block;
            if (Header->BlockSize < sizeof(*Header) || Header->BlockSize > (uint64_t)(End - Block) ||
                (Header->BlockSize & 1))
                return STATUS_INVALID_IMAGE_FORMAT;
            const uint16_t *Entry = (const uint16_t *)(Header + 1);
            uint32_t Count = (Header->BlockSize - sizeof(*Header)) / 2;
            for (uint32_t i = 0; i < Count; i++) {
                unsigned Type = Entry[i] >> 12;
                uint64_t Rva = (uint64_t)Header->PageRva + (Entry[i] & 0xFFF);
                if (Type == PE_REL_BASED_ABSOLUTE)
                    continue;
                if (Type != PE_REL_BASED_DIR64 || !RangeOk(Rva, 8, SizeOfImage))
                    return STATUS_INVALID_IMAGE_FORMAT;
                uint64_t Value;
                memcpy(&Value, SystemView + Rva, 8);
                Value += Delta;
                NTSTATUS Status = MmCopyToUser((void *)(UserBase + Rva), &Value, 8);
                if (!NT_SUCCESS(Status))
                    return Status;
            }
            Block += Header->BlockSize;
        }
    }

    // The headers tell where the image is.
    uint64_t Offset = (uint64_t)((const uint8_t *)&Nt->OptionalHeader.ImageBase - SystemView);
    return MmCopyToUser((void *)(UserBase + Offset), &UserBase, 8);
}
