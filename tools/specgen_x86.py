"""Phase 2i: tiny x86-32 assembler for patchspec trampolines, stolen-instruction relocation and capstone round-trip
verification. Static/offline only.

A trampoline is assembled from parts:
  ('raw', bytes, expect)            our own instruction; `expect` = (mnemonic, op_str) capstone must print
  ('copy', insn, disp_delta)        a stolen original instruction (optionally with its memory displacement shifted)
  ('label', name)
  ('jcc'/'jmp', cc, target)         rel32 branch to a label or to an absolute target expression
Fixups (patched by the runtime DLL) are dicts:
  {"at": off, "kind": "abs32"|"rel32", "expr": [[SYMBOL, +1|-1], ...], "addend": int, "div": int}
  field value = (sum(sign*SYMBOL) + addend) / div   (exact division, asserted by the runtime);
  for rel32 the field holds value - (address_of_field + 4).
SYMBOL is e.g. CLIENT_BASE, SERVER_BASE, SIDE_ARENA, CTR_BASE, TRAP, TRAMP:<id>, DLL_HELPER_<name>.
"""
import struct
import capstone
from capstone import x86 as X

REG = {'eax': 0, 'ecx': 1, 'edx': 2, 'ebx': 3, 'esp': 4, 'ebp': 5, 'esi': 6, 'edi': 7}
CC = {'o': 0, 'no': 1, 'b': 2, 'ae': 3, 'e': 4, 'ne': 5, 'be': 6, 'a': 7, 's': 8, 'ns': 9, 'p': 0xa, 'np': 0xb,
      'l': 0xc, 'ge': 0xd, 'le': 0xe, 'g': 0xf}
SHORT_CC = {0x70 + v: k for k, v in CC.items()}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
PREF = 0x10000000          # preferred image base of client.dll and server.dll


def h(v):
    """Immediate as capstone prints it (decimal below 10)."""
    v &= 0xffffffff
    return str(v) if v < 10 else hex(v)


def fx(at, kind, expr, addend=0, div=1):
    return {'at': at, 'kind': kind, 'expr': [list(e) for e in expr], 'addend': addend, 'div': div}


def resolve(expr, addend, div, syms):
    v = addend + sum(s * syms[n] for n, s in expr)
    assert v % div == 0, ('fixup not divisible', expr, addend, div)
    return v // div


# ---------------------------------------------------------------- encoders (our own instructions)
def enc_cmp_imm(r, imm):        # cmp r32, imm32
    return bytes([0x81, 0xf8 + REG[r]]) + struct.pack('<I', imm & 0xffffffff)


def enc_add_imm(r, imm):        # add r32, imm32
    return bytes([0x81, 0xc0 + REG[r]]) + struct.pack('<I', imm & 0xffffffff)


def enc_inc_abs(addr):          # inc dword ptr [addr]
    return b'\xff\x05' + struct.pack('<I', addr & 0xffffffff)


def enc_push(r):
    return bytes([0x50 + REG[r]])


def enc_pop(r):
    return bytes([0x58 + REG[r]])


def enc_mov_load_abs(r, addr):  # mov r32, [addr]
    return bytes([0x8b, 0x05 | (REG[r] << 3)]) + struct.pack('<I', addr & 0xffffffff)


def enc_ret(n=0):
    return b'\xc3' if n == 0 else b'\xc2' + struct.pack('<H', n)


# ---------------------------------------------------------------- stolen-instruction handling
def is_rel_branch(i):
    return any(g == X.X86_GRP_BRANCH_RELATIVE for g in i.groups) or (
        i.mnemonic in ('call', 'jmp') and i.operands and i.operands[0].type == X.X86_OP_IMM)


def rel_target(i):
    return i.operands[0].imm & 0xffffffff


def with_disp(i, delta):
    """Bytes of instruction `i` with its single memory operand's displacement increased by `delta`
    (widened to disp32 when needed). Returns (bytes, offset_of_disp32_field)."""
    b = bytearray(i.bytes)
    mem = [o for o in i.operands if o.type == X.X86_OP_MEM]
    assert len(mem) == 1, ('need exactly one memory operand', i.mnemonic, i.op_str)
    m = mem[0].mem
    new = (m.disp + delta) & 0xffffffff
    if i.disp_size == 4:
        b[i.disp_offset:i.disp_offset + 4] = struct.pack('<I', new)
        return bytes(b), i.disp_offset
    mo = i.modrm_offset
    modrm = b[mo]
    mod = modrm >> 6
    has_sib = (modrm & 7) == 4
    after = mo + 1 + (1 if has_sib else 0)
    if i.disp_size == 1:
        assert mod == 1
        b[mo] = (modrm & 0x3f) | 0x80
        b[after:after + 1] = struct.pack('<I', new)
    else:
        assert i.disp_size == 0 and mod == 0
        if has_sib:
            assert (b[mo + 1] & 7) != 5
        else:
            assert (modrm & 7) != 5
        b[mo] = (modrm & 0x3f) | 0x80
        b[after:after] = struct.pack('<I', new)
    return bytes(b), after


# ---------------------------------------------------------------- assembler
class Asm:
    def __init__(self, module_base_sym):
        self.parts = []
        self.mb = module_base_sym          # 'CLIENT_BASE' / 'SERVER_BASE'

    def raw(self, b, expect, fix=()):
        self.parts.append(('raw', bytes(b), expect, list(fix)))

    def label(self, n):
        self.parts.append(('label', n))

    def jcc(self, cc, target):             # target: label name or ('abs', expr, addend)
        self.parts.append(('jcc', cc, target))

    def jmp(self, target):
        self.parts.append(('jmp', None, target))

    def call(self, target):
        self.parts.append(('call', None, target))

    def copy(self, insn, relocs, disp_delta=None):
        """relocs: set of VAs of relocated dwords (file image). disp_delta: None, int, or
        (expr, addend) for a symbolic displacement shift."""
        self.parts.append(('copy', insn, set(relocs), disp_delta))

    # -- helpers that keep encoder+expectation together
    def cmp_imm(self, r, imm, fix=None):
        self.raw(enc_cmp_imm(r, imm if fix is None else 0), ('cmp', f'{r}, ' + ('SYM' if fix else h(imm))),
                 [fx(2, 'abs32', *fix)] if fix else [])

    def add_imm(self, r, imm, fix=None):
        self.raw(enc_add_imm(r, imm if fix is None else 0), ('add', f'{r}, ' + ('SYM' if fix else h(imm))),
                 [fx(2, 'abs32', *fix)] if fix else [])

    def inc_ctr(self, idx):
        self.raw(enc_inc_abs(0), ('inc', 'dword ptr [SYM]'), [fx(2, 'abs32', [['CTR_BASE', 1]], 4 * idx)])

    def pushfd(self):
        self.raw(b'\x9c', ('pushfd', ''))

    def popfd(self):
        self.raw(b'\x9d', ('popfd', ''))

    def assemble(self):
        """-> (code bytes, fixups, labels{name: off}, notes). Relative branches to absolute targets become rel32 fixups."""
        sizes = []
        for p in self.parts:
            if p[0] == 'raw':
                sizes.append(len(p[1]))
            elif p[0] == 'label':
                sizes.append(0)
            elif p[0] == 'jcc':
                sizes.append(6)
            elif p[0] in ('jmp', 'call'):
                sizes.append(5)
            else:
                sizes.append(len(self._copy_bytes(p)[0]))
        labels, off = {}, 0
        for p, s in zip(self.parts, sizes):
            if p[0] == 'label':
                labels[p[1]] = off
            off += s
        code, fixups = bytearray(), []
        for p in self.parts:
            k = p[0]
            if k == 'raw':
                base = len(code)
                code += p[1]
                for f in p[3]:
                    f = dict(f); f['at'] += base; fixups.append(f)
            elif k == 'label':
                pass
            elif k in ('jcc', 'jmp', 'call'):
                op = bytes([0x0f, 0x80 + CC[p[1]]]) if k == 'jcc' else (b'\xe9' if k == 'jmp' else b'\xe8')
                t = p[2]
                if isinstance(t, str):      # local label
                    rel = labels[t] - (len(code) + len(op) + 4)
                    code += op + struct.pack('<i', rel)
                else:
                    code += op
                    fixups.append(fx(len(code), 'rel32', t[0], t[1]))
                    code += b'\0\0\0\0'
            else:
                b, fxs = self._copy_bytes(p)
                base = len(code)
                code += b
                for f in fxs:
                    f = dict(f); f['at'] += base; fixups.append(f)
        return bytes(code), fixups, labels

    def _copy_bytes(self, p):
        _, i, relocs, dd = p
        return copy_bytes(i, relocs, dd, self.mb)


def copy_bytes(i, relocs, dd, mb):
    """Relocatable copy of a stolen instruction. dd: None | int | (expr, addend) displacement shift."""
    if is_rel_branch(i):
        assert dd is None
        m = i.mnemonic
        t = rel_target(i)
        if m == 'jmp':
            op = bytes([0xe9])
        elif m == 'call':
            op = bytes([0xe8])
        elif m.startswith('j') and m[1:] in CC:
            op = bytes([0x0f, 0x80 + CC[m[1:]]])
        else:
            raise ValueError('unrelocatable branch ' + m)
        return op + b'\0\0\0\0', [fx(len(op), 'rel32', [[mb, 1]], t - PREF)]
    b = bytes(i.bytes)
    fxs = []
    rel_offs = sorted(va - i.address for va in relocs if i.address <= va <= i.address + i.size - 4)
    grow, dend, dva_off = 0, None, None
    if dd is not None:
        b, doff = with_disp(i, 0)
        grow = len(b) - len(i.bytes)
        d0 = [o for o in i.operands if o.type == X.X86_OP_MEM][0].mem.disp & 0xffffffff
        dva_off = i.disp_offset if i.disp_size == 4 else None
        expr, add = ([], dd) if isinstance(dd, int) else dd
        if dva_off is not None and dva_off in rel_offs:       # absolute (relocated) displacement
            expr, add = list(expr) + [[mb, 1]], add + d0 - PREF
        else:
            add = add + (d0 if d0 < 0x80000000 else d0 - 0x100000000)
        fxs.append(fx(doff, 'abs32', expr, add))
        b = b[:doff] + b'\0\0\0\0' + b[doff + 4:]
        dend = i.disp_offset + i.disp_size if i.disp_size else doff - grow
    for k in rel_offs:
        if k == dva_off and dd is not None:
            continue
        val = struct.unpack_from('<I', i.bytes, k)[0]
        kk = k + (grow if dend is not None and k >= dend else 0)
        fxs.append(fx(kk, 'abs32', [[mb, 1]], val - PREF))
        b = b[:kk] + b'\0\0\0\0' + b[kk + 4:]
    return b, fxs


def apply_fixups(code, fixups, at, syms):
    b = bytearray(code)
    for f in fixups:
        v = resolve(f['expr'], f['addend'], f['div'], syms)
        if f['kind'] == 'rel32':
            v -= at + f['at'] + 4
        struct.pack_into('<I', b, f['at'], v & 0xffffffff)
    return bytes(b)


def norm(s):
    return ' '.join(s.split())


def ops_sig(i):
    out = []
    for o in i.operands:
        if o.type == X.X86_OP_REG:
            out.append(('r', i.reg_name(o.reg)))
        elif o.type == X.X86_OP_IMM:
            out.append(('i', o.imm & 0xffffffff, o.size))
        else:
            m = o.mem
            out.append(('m', o.size, i.reg_name(m.segment) if m.segment else None, i.reg_name(m.base) if m.base else None,
                        i.reg_name(m.index) if m.index else None, m.scale, m.disp & 0xffffffff))
    return i.mnemonic, out


def expected_copy(i, relocs, dd, syms, mb):
    """Structured signature the relocated copy must have: original instruction relocated to syms[mb]
    (relocated dwords += delta), branch targets relocated, displacement shifted by dd."""
    delta = syms[mb] - PREF
    raw = bytearray(i.bytes)
    for va in relocs:
        k = va - i.address
        if 0 <= k <= len(raw) - 4:
            struct.pack_into('<I', raw, k, (struct.unpack_from('<I', raw, k)[0] + delta) & 0xffffffff)
    r = list(MD.disasm(bytes(raw), i.address + delta))[0]
    m, ops = ops_sig(r)
    if dd is not None:
        dv = dd if isinstance(dd, int) else resolve(dd[0], dd[1], 1, syms)
        ops = [(o[:6] + ((o[6] + dv) & 0xffffffff,)) if o[0] == 'm' else o for o in ops]
    return m, ops


def verify(asm, code, fixups, labels, at, syms):
    """Round-trip: resolve fixups for trampoline address `at` and symbol values `syms`, disassemble and compare
    part by part (our instructions by text, stolen instructions by structured operands). Returns problems."""
    img = apply_fixups(code, fixups, at, syms)
    out = list(MD.disasm(img, at))
    if sum(i.size for i in out) != len(img):
        return ['disassembly does not cover the trampoline']
    probs, k = [], 0
    for p in asm.parts:
        if p[0] == 'label':
            continue
        if k >= len(out):
            return probs + ['trampoline shorter than its parts']
        i = out[k]; k += 1
        if p[0] == 'raw':
            em, eo = p[2]
            if p[3]:
                f = p[3][0]
                eo = eo.replace('SYM', h(resolve(f['expr'], f['addend'], f['div'], syms)))
            got, exp = (i.mnemonic, norm(i.op_str)), (em, norm(eo))
        elif p[0] in ('jcc', 'jmp', 'call'):
            t = p[2]
            tv = at + labels[t] if isinstance(t, str) else resolve(t[0], t[1], 1, syms)
            got = (i.mnemonic, norm(i.op_str))
            exp = (('j' + p[1]) if p[0] == 'jcc' else p[0], hex(tv & 0xffffffff))
        else:
            got, exp = ops_sig(i), expected_copy(p[1], p[2], p[3], syms, asm.mb)
        if got != exp:
            probs.append(f'part {k}: got {got} expected {exp}')
    return probs
