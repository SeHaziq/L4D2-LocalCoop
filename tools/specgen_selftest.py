"""Phase 2i: self-check of the trampoline assembler (specgen_x86). Offline; no game files needed.
Usage: python specgen_selftest.py   (prints OK or raises AssertionError)"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import specgen_x86 as A


def one(code, at=0x10001000):
    return next(A.MD.disasm(code, at))


def main():
    # displacement shift for disp32 / disp8 / no-disp forms keeps every other operand
    for code, delta in [(bytes.fromhex('80bc18d814000000'), 0x150e),       # cmp byte [eax+ebx+0x14d8], 0
                        (bytes.fromhex('8b4608'), 0x1000),                  # mov eax, [esi+8]
                        (bytes.fromhex('8b06'), 0x20),                      # mov eax, [esi]
                        (bytes.fromhex('c6400c00'), -0x40),                 # mov byte [eax+0xc], 0
                        (bytes.fromhex('f30f1184ce20040000'), 0x10a6cb00)]: # movss [esi+ecx*8+0x420], xmm0
        i = one(code)
        b, _ = A.with_disp(i, delta)
        j = one(b)
        m0, o0 = A.ops_sig(i)
        m1, o1 = A.ops_sig(j)
        assert m0 == m1 and len(o0) == len(o1)
        for x, y in zip(o0, o1):
            if x[0] == 'm':
                assert x[:6] == y[:6] and (x[6] + delta) & 0xffffffff == y[6], (x, y)
            else:
                assert x == y
    # assembler: labels, rel32 to an absolute target, symbolic immediates; verify at two bases
    asm = A.Asm('CLIENT_BASE')
    asm.cmp_imm('eax', 0x1a0)
    asm.jcc('l', 'skip')
    asm.add_imm('eax', 0, fix=([['SIDE_ARENA', 1], ['CLIENT_BASE', -1]], -0x1234))
    asm.inc_ctr(3)
    asm.label('skip')
    asm.copy(one(bytes.fromhex('8d443004'), 0x101ba234), set())         # lea eax, [eax+esi+4]
    asm.copy(one(bytes.fromhex('7510'), 0x101ba21c), set())             # jne rel8 -> jne rel32
    asm.jmp(([['CLIENT_BASE', 1]], 0x1ba239))
    code, fx, labels = asm.assemble()
    for syms in ({'CLIENT_BASE': 0x10000000, 'SIDE_ARENA': 0x21230000, 'CTR_BASE': 0x31110000},
                 {'CLIENT_BASE': 0x5c2a0000, 'SIDE_ARENA': 0x0a470000, 'CTR_BASE': 0x7ffd0000}):
        pr = A.verify(asm, code, fx, labels, 0x40000000, syms)
        assert not pr, pr
    # a relocated absolute operand follows the module base
    i = one(bytes.fromhex('8b0d3c5e7310'), 0x101ba21e)                  # mov ecx, [0x10735e3c]
    b, f = A.copy_bytes(i, {0x101ba220}, None, 'CLIENT_BASE')
    img = A.apply_fixups(b, f, 0x40000000, {'CLIENT_BASE': 0x5c2a0000})
    assert one(img, 0x40000000).operands[1].mem.disp & 0xffffffff == 0x10735e3c - 0x10000000 + 0x5c2a0000
    print('OK')


if __name__ == '__main__':
    main()
