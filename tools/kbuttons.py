"""Phase 2g S1/S2: build the kbutton_t table (each object = 2 x 0xc per-user {down[2], state}).
Sources: (a) addresses pushed as the kbutton argument to KeyDown 0x10131160 / KeyUp 0x101311f0 / GetPerUser 0x10131130 /
0x10131380, and to input->KeyState (vf +0x28 on the `input` interface 0x106e2f04); (b) absolute slot-indexed accesses
from the scanner whose base lies in the kbutton region, aligned to the object that contains them.
Read-only. Usage: python kbuttons.py <client.dll> <slotscan3.json> <out.json>"""
import json, sys, os, re, collections
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image
from slotscan_extra import callmap

KB_FUNCS = (0x10131160, 0x101311f0, 0x10131130, 0x10131380)


def main(dll, scan, out):
    im = Image(dll); cm = callmap(im)
    kb = collections.defaultdict(set)
    for f in KB_FUNCS:
        for s in cm.get(f, []):
            win = im.dis(s - 0x14, 0x14)
            for i in reversed(win):          # kbutton* is the first stack argument: the last push before the call
                if i.mnemonic == 'push':
                    if re.fullmatch(r'0x1[0-9a-f]{7}', i.op_str):
                        kb[int(i.op_str, 16)].add(f'{f:#x}@{s:#x}')
                    break
    # input->KeyState(&kb): push imm ; call [reg+0x28] after mov ecx,[0x106e2f04]
    t0, tn = im.text
    for f in sorted(im.func_starts()):
        pass
    for s, t in ((x, None) for x in im.xrefs(0x106e2f04)):
        for i in im.dis(s, 0x18):
            if i.mnemonic == 'push' and re.fullmatch(r'0x1075[0-9a-f]{4}', i.op_str):
                nxt = im.dis(i.address + i.size, 4)
                if nxt and nxt[0].mnemonic == 'call' and '0x28]' in nxt[0].op_str or (nxt and nxt[0].op_str.endswith('edx')):
                    kb[int(i.op_str, 16)].add(f'KeyState@{i.address:#x}')
    starts = sorted(kb)
    # absolute slot-indexed accesses in the region
    g = json.load(open(scan))
    absb = sorted({int(a['base'], 16) for a in g['raw'] if a['kind'] == 'G'
                   and 0x10758000 <= int(a['base'], 16) < 0x1075b000})
    assigned, orphans = collections.defaultdict(list), []
    for b in absb:
        k = next((s for s in starts if s <= b < s + 0x18), None)
        (assigned[k].append(hex(b)) if k else orphans.append(hex(b)))
    # spacing check: kbuttons are 0x18 apart unless something else sits between
    gaps = [hex(b - a) for a, b in zip(starts, starts[1:]) if b - a != 0x18]
    res = dict(kbuttons=[dict(addr=hex(k), evidence=sorted(kb[k])[:3], abs_slot_bases=assigned.get(k, [])) for k in starts],
               orphan_abs_bases=orphans, non_0x18_gaps=gaps)
    json.dump(res, open(out, 'w'), indent=1)
    print('kbuttons', len(starts), 'range', hex(starts[0]), hex(starts[-1] + 0x18), 'gaps!=0x18', len(gaps))
    print('abs bases assigned to a kbutton', sum(len(v) for v in assigned.values()), 'orphans', orphans)
    return res


if __name__ == '__main__':
    main(*sys.argv[1:4])
