"""Phase 2f: entity factory allocation sizes. Pattern (Source client factories):
   push SIZE ; call 0x10042ac0 (operator new: g_pMemAlloc->Alloc + memset 0) ; ... ; mov dword ptr [reg], VTABLE
or ... call CTOR where CTOR stores the vtable. Maps each RTTI class to (alloc site, size). Read-only.
Usage: python entity_factories.py <client.dll> <out.json>"""
import json, sys, os, collections
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image
from slotscan_extra import callmap

OPNEW = 0x10042ac0


def main(dll, out):
    im = Image(dll); cm = callmap(im)
    vt = {v: c for v, (c, f) in im.vtables().items() if im.u32(im.u32(v - 4) + 4) == 0}
    ctor_vt = {}
    for v in vt:
        for x in im.xrefs(v):
            f = im.func_of(x)
            if f:
                ctor_vt.setdefault(f, v)
    res = collections.defaultdict(list)
    for s in cm.get(OPNEW, []):
        p = [i for i in im.dis(s - 5, 5) if i.address == s - 5]
        if not p or p[0].mnemonic != 'push' or not p[0].op_str.startswith('0x'):
            continue
        size = int(p[0].op_str, 16); cls = None
        for i in im.dis(s + 5, 0x80):
            if i.mnemonic == 'mov' and i.op_str.startswith('dword ptr [') and '], 0x' in i.op_str and '+' not in i.op_str.split(']')[0]:
                v = int(i.op_str.split(', ')[-1], 16)
                if v in vt:
                    cls = vt[v]
            elif i.mnemonic == 'call' and i.op_str.startswith('0x') and cls is None:
                f = int(i.op_str, 16)
                if f in ctor_vt:
                    cls = vt[ctor_vt[f]]      # provisional; a later direct vtable store overrides
            if i.mnemonic in ('ret',):
                break
        if cls:
            res[cls].append([hex(p[0].address), hex(size)])
    json.dump(res, open(out, 'w'), indent=1)
    return res


if __name__ == '__main__':
    r = main(*sys.argv[1:3])
    for c in ('C_BasePlayer', 'C_CSPlayer', 'C_TerrorPlayer', 'C_SurvivorBot', 'C_Tank', 'C_Boomer', 'C_Smoker', 'C_Hunter',
              'C_Charger', 'C_Spitter', 'C_Jockey', 'C_Infected', 'C_Witch'):
        print(c, r.get(c))
