#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Generates lib/crypto/craes_sbox.h: the AES S-box and its inverse as
# straight-line Boolean circuits on bit slices (one 64-bit word per bit), for
# the constant-time software AES in lib/crypto/craes.c.
#
# Method (textbook "composite field" S-box, derived here from first
# principles, no circuit copied from elsewhere):
#   S(x) = Affine(x^-1) in GF(2^8) = GF(2)[x]/(x^8+x^4+x^3+x+1)   (FIPS 197)
# The inversion is done in the isomorphic tower field
#   GF(16) = GF(2)[z]/(z^4+z+1),  GF(256) = GF(16)[Y]/(Y^2+Y+L)
# where  (h*Y + l)^-1 = (h*D^-1)*Y + (h+l)*D^-1,  D = h^2*L + h*l + l^2.
# The basis change (found by search below) and the affine map are folded
# into one 8x8 GF(2) matrix on each side. GF(16) inversion uses its algebraic
# normal form. The script checks the circuit against the S-box computed
# from the definition, for all 256 inputs, before writing anything.
#
#   python3 tools/gen/gen-aes-sbox.py > lib/crypto/craes_sbox.h

import itertools, sys

def aes_mul(a, b):
    r = 0
    for i in range(8):
        if (b >> i) & 1:
            r ^= a << i
    for k in range(15, 7, -1):
        if (r >> k) & 1:
            r ^= 0x11B << (k - 8)
    return r

def aes_inv(a):
    if a == 0:
        return 0
    r = 1
    for _ in range(254):
        r = aes_mul(r, a)
    return r

def bit(v, i): return (v >> i) & 1

def affine(x):
    return sum(((bit(x, i) ^ bit(x, (i + 4) % 8) ^ bit(x, (i + 5) % 8) ^ bit(x, (i + 6) % 8) ^ bit(x, (i + 7) % 8)) << i)
               for i in range(8)) ^ 0x63

SBOX = [affine(aes_inv(x)) for x in range(256)]
INV_SBOX = [0] * 256
for x, y in enumerate(SBOX):
    INV_SBOX[y] = x
assert SBOX[0] == 0x63 and SBOX[1] == 0x7C and SBOX[0x53] == 0xED   # FIPS 197 figure 7

def g16_mul(a, b):
    r = 0
    for i in range(4):
        if (b >> i) & 1:
            r ^= a << i
    for k in range(7, 3, -1):
        if (r >> k) & 1:
            r ^= 0b10011 << (k - 4)
    return r

def tower_mul(a, b, L):
    ah, al, bh, bl = a >> 4, a & 15, b >> 4, b & 15
    hh = g16_mul(ah, bh)
    # (ah Y + al)(bh Y + bl) = hh Y^2 + (ah bl + al bh) Y + al bl, Y^2 = Y + L
    h = hh ^ g16_mul(ah, bl) ^ g16_mul(al, bh)
    l = g16_mul(hh, L) ^ g16_mul(al, bl)
    return (h << 4) | l

def find_tower():
    for L in range(1, 16):
        if any(g16_mul(y, y) ^ y ^ L == 0 for y in range(16)):
            continue            # Y^2 + Y + L must be irreducible over GF(16)
        for beta in range(2, 256):
            p = [1]
            for _ in range(8):
                p.append(tower_mul(p[-1], beta, L))
            # x^8 + x^4 + x^3 + x + 1 evaluated at beta
            if p[8] ^ p[4] ^ p[3] ^ p[1] ^ p[0] == 0:
                return L, p[:8]
    raise SystemExit("no tower representation found")

L, PHI_COLS = find_tower()           # phi(x^i) = beta^i

def apply_cols(cols, v):
    r = 0
    for i in range(8):
        if (v >> i) & 1:
            r ^= cols[i]
    return r

def phi(v): return apply_cols(PHI_COLS, v)
PHI_INV = {phi(v): v for v in range(256)}
assert len(PHI_INV) == 256
for a in range(0, 256, 7):           # phi is a field isomorphism
    for b in range(0, 256, 11):
        assert phi(aes_mul(a, b)) == tower_mul(phi(a), phi(b), L)

def matrix_of(f):                    # rows: output bit i as a mask of input bits
    return [sum(((f(1 << j) >> i) & 1) << j for j in range(8)) for i in range(8)]

aff_lin = lambda v: affine(v) ^ 0x63
inv_aff_lin = lambda v: sum(((bit(v, (i + 2) % 8) ^ bit(v, (i + 5) % 8) ^ bit(v, (i + 7) % 8)) << i) for i in range(8))
assert all(inv_aff_lin(aff_lin(v)) == v for v in range(256))

FWD_IN, FWD_IN_C = matrix_of(phi), 0
FWD_OUT, FWD_OUT_C = matrix_of(lambda v: aff_lin(PHI_INV[v])), 0x63
INV_IN, INV_IN_C = matrix_of(lambda v: phi(inv_aff_lin(v))), phi(0x05)
INV_OUT, INV_OUT_C = matrix_of(lambda v: PHI_INV[v]), 0

# GF(16) inverse as algebraic normal form (z^14; 0 -> 0).
def g16_inv(a):
    r = 1
    for _ in range(14):
        r = g16_mul(r, a)
    return r if a else 0

def anf(f, n):
    """Coefficients of the ANF of each output bit of f: {output bit: set(monomial mask)}."""
    out = {}
    for ob in range(n):
        t = [(f(x) >> ob) & 1 for x in range(1 << n)]
        for i in range(n):           # Moebius transform
            for x in range(1 << n):
                if (x >> i) & 1:
                    t[x] ^= t[x ^ (1 << i)]
        out[ob] = {m for m in range(1 << n) if t[m]}
    return out

class Circuit:
    def __init__(self):
        self.lines, self.n, self.ands, self.xors, self.nots = [], 0, 0, 0, 0
    def tmp(self, expr, kind=None, count=1):
        name = "t%d" % self.n
        self.n += 1
        self.lines.append("    uint64_t %s = %s;" % (name, expr))
        if kind == "and": self.ands += count
        elif kind == "xor": self.xors += count
        elif kind == "not": self.nots += count
        return name
    def xor_list(self, terms):
        terms = list(terms)
        if not terms:
            return "0"
        if len(terms) == 1:
            return terms[0]
        return self.tmp(" ^ ".join(terms), "xor", len(terms) - 1)
    def linear(self, rows, ins, const):
        outs = []
        for i, row in enumerate(rows):
            v = self.xor_list([ins[j] for j in range(8) if (row >> j) & 1])
            if (const >> i) & 1:
                v = self.tmp("~" + v, "not")
            outs.append(v)
        return outs
    def g16_mul(self, a, b):     # a, b: 4 names, polynomial basis z^4 + z + 1
        p = []
        for k in range(7):
            p.append(self.xor_list([self.tmp("%s & %s" % (a[i], b[k - i]), "and")
                                    for i in range(4) if 0 <= k - i < 4]))
        # z^4 = z + 1, z^5 = z^2 + z, z^6 = z^3 + z^2
        r = [[p[0], p[4]], [p[1], p[4], p[5]], [p[2], p[5], p[6]], [p[3], p[6]]]
        return [self.xor_list(t) for t in r]
    def g16_linear(self, f, a):  # any GF(2)-linear map of GF(16)
        rows = [sum(((f(1 << j) >> i) & 1) << j for j in range(4)) for i in range(4)]
        return [self.xor_list([a[j] for j in range(4) if (rows[i] >> j) & 1]) for i in range(4)]
    def g16_inv(self, a):
        forms = anf(g16_inv, 4)
        monos = {}
        def mono(m):
            if m not in monos:
                bits = [a[i] for i in range(4) if (m >> i) & 1]
                if len(bits) == 1:
                    monos[m] = bits[0]
                else:
                    low = m & (m - 1)                  # reuse the monomial without the top... any split
                    top = m ^ low
                    monos[m] = self.tmp("%s & %s" % (mono(low), mono(top)), "and")
            return monos[m]
        outs = []
        for ob in range(4):
            terms = sorted(forms[ob])
            assert 0 not in terms                      # no constant term (0 -> 0)
            outs.append(self.xor_list([mono(m) for m in terms]))
        return outs

def build(inv):
    c = Circuit()
    q = ["q[%d]" % i for i in range(8)]
    rows_in, cin, rows_out, cout = (INV_IN, INV_IN_C, INV_OUT, INV_OUT_C) if inv else (FWD_IN, FWD_IN_C, FWD_OUT, FWD_OUT_C)
    x = c.linear(rows_in, q, cin)
    l, h = x[0:4], x[4:8]
    hl = c.g16_mul(h, l)
    hsl = c.g16_linear(lambda v: g16_mul(g16_mul(v, v), L), h)
    ls = c.g16_linear(lambda v: g16_mul(v, v), l)
    d = [c.xor_list([hl[i], hsl[i], ls[i]]) for i in range(4)]
    di = c.g16_inv(d)
    nh = c.g16_mul(h, di)
    hpl = [c.xor_list([h[i], l[i]]) for i in range(4)]
    nl = c.g16_mul(hpl, di)
    y = c.linear(rows_out, nl + nh, cout)
    for i in range(8):
        c.lines.append("    q[%d] = %s;" % (i, y[i]))
    return c

def simulate(c, v):
    env = {"q[%d]" % i: (v >> i) & 1 for i in range(8)}
    for line in c.lines:
        line = line.strip().rstrip(";")
        if line.startswith("uint64_t "):
            name, expr = line[len("uint64_t "):].split(" = ", 1)
        else:
            name, expr = line.split(" = ", 1)
        e = expr
        if e.startswith("~"):
            val = 1 ^ env[e[1:]]
        elif " & " in e:
            a, b = e.split(" & ")
            val = env[a] & env[b]
        elif " ^ " in e:
            val = 0
            for t in e.split(" ^ "):
                val ^= env[t]
        elif e == "0":
            val = 0
        else:
            val = env[e]
        env[name] = val
    return sum(env["q[%d]" % i] << i for i in range(8))

fwd, inv = build(False), build(True)
for v in range(256):
    assert simulate(fwd, v) == SBOX[v], v
    assert simulate(inv, v) == INV_SBOX[v], v

out = sys.stdout
out.write("""// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
//
// GENERATED by tools/gen/gen-aes-sbox.py: do not edit. AES S-box (FIPS 197
// 5.1.1) and inverse S-box as Boolean circuits on bit slices: q[i] holds bit
// i of up to 64 bytes. Tower field GF((2^4)^2), Y^2 + Y + %d, checked against
// the definition for all 256 inputs by the generator.
//   forward: %d AND, %d XOR, %d NOT
//   inverse: %d AND, %d XOR, %d NOT

#ifndef ONOOS_CRAES_SBOX_H
#define ONOOS_CRAES_SBOX_H

#include <stdint.h>

""" % (L, fwd.ands, fwd.xors, fwd.nots, inv.ands, inv.xors, inv.nots))
for name, c in (("CrAesSboxSliced", fwd), ("CrAesInvSboxSliced", inv)):
    out.write("static inline void %s(uint64_t q[8])\n{\n" % name)
    out.write("\n".join(c.lines))
    out.write("\n}\n\n")
out.write("#endif\n")
