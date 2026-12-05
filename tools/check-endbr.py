#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Static check of the CET indirect branch tracking landing pads of the kernel
# and the driver images (ke/amd64/cet.c), on any build machine: no CET
# processor is needed. For each image:
#   - every entry of its control-flow guard function table (the targets of
#     indirect calls) starts with ENDBR64 (F3 0F 1E FA);
#   - kernel: every exported routine in executable code starts with ENDBR64
#     (drivers call them through their import table);
#   - drivers: the entry point starts with ENDBR64, and the kernel's own
#     conservative scan for NOTRACK branches finds nothing (otherwise the
#     kernel would turn IBT off when the driver loads);
#   - with llvm-objdump available: no NOTRACK-prefixed indirect branch in the
#     disassembly (exact check; the compiler emits them for jump tables).
# The IDT stubs and the SYSCALL entry are checked at boot by the kernel
# self-test on every processor, CET or not.
#
#   tools/check-endbr.py --kernel ONOKRNL.EXE [--driver X.SYS ...] [--objdump llvm-objdump-18]

import argparse
import shutil
import struct
import subprocess
import sys

ENDBR64 = b"\xF3\x0F\x1E\xFA"
SCN_MEM_EXECUTE = 0x20000000
GUARD_CF_FUNCTION_TABLE_PRESENT = 0x400


class Image:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        d = self.data
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            raise ValueError(f"{path}: not a PE image")
        nsec, optsize = struct.unpack_from("<H12xH", d, pe + 6)
        opt = pe + 24
        if struct.unpack_from("<H", d, opt)[0] != 0x20B:
            raise ValueError(f"{path}: not PE32+")
        self.entry = struct.unpack_from("<I", d, opt + 16)[0]
        self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
        ndirs = struct.unpack_from("<I", d, opt + 108)[0]
        self.dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(ndirs)]
        self.sections = []
        for i in range(nsec):
            s = opt + optsize + 40 * i
            name = d[s:s + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, s + 8)
            chars = struct.unpack_from("<I", d, s + 36)[0]
            self.sections.append((name, va, vsize or rawsize, rawptr, rawsize, chars))

    def read(self, rva, n):
        for _name, va, vsize, rawptr, rawsize, _c in self.sections:
            if va <= rva < va + vsize:
                off = rva - va
                if off + n > rawsize:
                    return b"\0" * n          # uninitialised data
                return self.data[rawptr + off:rawptr + off + n]
        return None

    def executable(self, rva):
        return any(va <= rva < va + vsize and c & SCN_MEM_EXECUTE
                   for _n, va, vsize, _p, _r, c in self.sections)

    def guard_targets(self):
        if len(self.dirs) <= 10 or not self.dirs[10][0]:
            return None
        cfg = self.read(self.dirs[10][0], 0x94)
        if not cfg or len(cfg) < 0x94:
            return None
        table_va, count = struct.unpack_from("<QQ", cfg, 0x80)
        flags = struct.unpack_from("<I", cfg, 0x90)[0]
        if not flags & GUARD_CF_FUNCTION_TABLE_PRESENT or not table_va:
            return None
        stride = 4 + (flags >> 28)
        table = self.read(table_va - self.image_base, count * stride)
        return [struct.unpack_from("<I", table, i * stride)[0] for i in range(count)]

    def exports(self):
        if not self.dirs or not self.dirs[0][0]:
            return []
        exp = self.read(self.dirs[0][0], 40)
        nfuncs, _nnames, funcs = struct.unpack_from("<III", exp, 20)
        return [struct.unpack_from("<I", self.read(funcs, 4 * nfuncs), 4 * i)[0] for i in range(nfuncs)]

    def notrack_bytes(self):
        # Same scan as KiCetImageHasLandingPads in ke/amd64/cet.c.
        hits = []
        for name, va, vsize, rawptr, rawsize, chars in self.sections:
            if not chars & SCN_MEM_EXECUTE:
                continue
            c = self.data[rawptr:rawptr + min(vsize, rawsize)]
            n = len(c)
            for k in range(n - 2):
                if c[k] != 0x3E:
                    continue
                j = k + 1
                if (c[j] & 0xF0) == 0x40 and j + 2 < n:
                    j += 1
                if c[j] == 0xFF and ((c[j + 1] >> 3) & 7) in (2, 4):
                    hits.append(va + k)
        return hits


def objdump_notrack(objdump, path):
    out = subprocess.run([objdump, "-d", "--no-show-raw-insn", path], check=True,
                         capture_output=True, text=True).stdout
    return [line.strip() for line in out.splitlines() if "notrack" in line]


def check(path, kind, objdump):
    img = Image(path)
    errors = []
    targets = img.guard_targets()
    if targets is None:
        errors.append("no control-flow guard function table")
        targets = []
    bad = [t for t in targets if img.read(t, 4) != ENDBR64]
    if bad:
        errors.append(f"{len(bad)} of {len(targets)} guard targets without ENDBR64: "
                      + ", ".join(hex(t) for t in bad[:8]))
    if kind == "kernel":
        exports = [e for e in img.exports() if img.executable(e)]
        bad = [e for e in exports if img.read(e, 4) != ENDBR64]
        if bad:
            errors.append(f"{len(bad)} exported routines without ENDBR64: " + ", ".join(hex(e) for e in bad[:8]))
        what = f"{len(targets)} guard targets, {len(exports)} exported routines"
    else:
        if img.read(img.entry, 4) != ENDBR64:
            errors.append("entry point without ENDBR64")
        hits = img.notrack_bytes()
        if hits:
            errors.append("the kernel's NOTRACK byte scan matches at " + ", ".join(hex(h) for h in hits[:8])
                          + " (kernel IBT would be turned off for this driver)")
        what = f"{len(targets)} guard targets and the entry point"
    if objdump:
        lines = objdump_notrack(objdump, path)
        if lines:
            errors.append("NOTRACK indirect branches: " + "; ".join(lines[:4]))
    for e in errors:
        print(f"check-endbr: FAIL {path}: {e}", file=sys.stderr)
    if not errors:
        print(f"check-endbr: ok   {path}: {what} start with ENDBR64"
              + (", no NOTRACK branch" if objdump else ""))
    return not errors


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--driver", action="append", default=[])
    ap.add_argument("--objdump", default=None, help="llvm-objdump (default: search PATH)")
    a = ap.parse_args()
    objdump = a.objdump or shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump")
    ok = check(a.kernel, "kernel", objdump)
    for d in a.driver:
        ok = check(d, "driver", objdump) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
