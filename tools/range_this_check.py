"""Phase 2f: a redirect range is unsafe if code uses an address inside it as an object `this` (mov ecx,imm ; call f)
and f reaches this+disp beyond the per-slot element (the object is bigger than the moved block).
Read-only. Usage: python range_this_check.py <client.dll> <patchlist.json>"""
import json, re, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from capstone import x86 as X86
from pe32 import Image, reg32
from relocrefs import RelocIndex


def this_disps(im, f, limit=0x600):
    """Max displacement used off `this` (ecx and registers copied from it) in function f (straight-line approx)."""
    regs = {'ecx'}; mx = -1
    for i in im.dis(f, limit):
        for op in i.operands:
            if op.type == X86.X86_OP_MEM and reg32(i, op.mem.base) in regs and op.mem.index == 0:
                mx = max(mx, op.mem.disp)
        if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == X86.X86_OP_REG:
            d = reg32(i, i.operands[0].reg)
            s = reg32(i, i.operands[1].reg) if i.operands[1].type == X86.X86_OP_REG else None
            if s in regs:
                regs.add(d)
            elif d in regs and d != 'ecx':
                regs.discard(d)
        if i.mnemonic == 'call':
            regs &= {'esi', 'edi', 'ebx'}
        if i.mnemonic in ('ret', 'int3'):
            break
    return mx


def main(dll, pl_path):
    im = Image(dll); rel = RelocIndex(dll)
    pl = json.load(open(pl_path)); bad = []
    for e in pl['entries']:
        if e['kind'] != 'redirect_range':
            continue
        lo, hi = int(e['lo'], 16), int(e['hi'], 16); st = int(e['strides'][0], 16)
        for r in e['ref_sites']:
            s = int(r['site'], 16); t = int(r['target'], 16)
            ins = [i for i in im.dis(s - 1, 12) if i.address == s - 1]
            if not ins or not (ins[0].mnemonic == 'mov' and ins[0].op_str.startswith('ecx, 0x')):
                continue
            nxt = im.dis(ins[0].address + ins[0].size, 0x20)
            call = next((i for i in nxt if i.mnemonic in ('call', 'jmp')), None)
            if not call or not call.op_str.startswith('0x'):
                continue
            f = int(call.op_str, 16); mx = this_disps(im, f)
            elem_off = (t - lo) % st
            if mx >= 0 and elem_off + mx >= st:
                bad.append(dict(range=[e['lo'], e['hi']], stride=hex(st), site=hex(s - 1), this=hex(t), callee=hex(f), max_disp=hex(mx)))
    for b in bad:
        print(b)
    print('unsafe this-uses:', len(bad))
    return bad


if __name__ == '__main__':
    main(*sys.argv[1:3])
