"""Independent check: no P1.1 object-count loop body (or its direct callees, 2 levels) sets the active slot."""
import json, sys, capstone
sys.path.insert(0, 'tools')
from disasm_at import img
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
m = img('client')
GUARD = {0x100a97d0, 0x100a9920}


def body(va, n=0x300):
    out = []
    for i in md.disasm(m[va - 0x10000000: va - 0x10000000 + n], va):
        out.append(i)
        if i.mnemonic in ('ret', 'jns') or (i.mnemonic == 'jmp' and i.op_str.startswith('0x') and int(i.op_str, 16) < va):
            break
    return out


def scan(va, depth, seen, hits, n=0x300):
    if va in seen or not 0x10001000 <= va < 0x10000000 + len(m):
        return
    seen.add(va)
    for i in body(va, n):
        if '0x1fc]' in i.op_str:
            hits.append('%x: %s %s' % (i.address, i.mnemonic, i.op_str))
        if i.mnemonic == 'call' and i.op_str.startswith('0x'):
            t = int(i.op_str, 16)
            if t in GUARD:
                hits.append('%x: guard call %x' % (i.address, t))
            elif depth:
                scan(t, depth - 1, seen, hits, 0x800)


s = json.load(open('research/phase2i/patchspec_p1.json'))
bad = 0
for x in s['merged_v2']:
    if x['kind'] == 'immediate' and x.get('m3_class') == 'object_count':
        hits = []; scan(int(x['va'], 16), 2, set(), hits)
        print(x['va'], 'CLEAN' if not hits else hits[:4]); bad += bool(hits)
print('object_count loops setting the active slot:', bad)
