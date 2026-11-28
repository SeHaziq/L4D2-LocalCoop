"""Triage every 2-iteration loop candidate in client.dll into SPLIT / NOT_SPLIT / UNKNOWN with evidence,
and emit the (proposed, NOT applied) immediate patch for SPLIT loops. Read-only.

Evidence rules (any one => SPLIT):
  guard     : body calls CSetActiveSplitScreenPlayerGuard ctor (0x100a97d0)
  slotarray : scanner recorded a per-slot-array access whose taint origin is this loop
  slotcall  : body calls a known slot-parameter function (GetLocalPlayer 0x100634e0, accessors, scanner param_funcs)
  bitmask   : body tests the valid-slot bitmask 0x107a2184
NOT_SPLIT if the only arrays touched are known false positives (infected wound data) or no evidence and the body
indexes nothing slot-related. Everything else UNKNOWN (needs a human look).
Usage: python triage_loops.py <client.dll> <slotscan.json> <slotscan_extra.json> <out.json>
"""
import json, re, sys, os, collections
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image
from label_arrays import strings_in_func

GUARD = 0x100a97d0          # CSetActiveSplitScreenPlayerGuard(file, line, slot, oldslot)
GUARD_ENT = 0x100a9870      # entity-based guard variant (26 callers); 0x100a9920 is the guard dtor
SLOTFUNCS = {0x100634e0, 0x1026edc0, 0x10228210, 0x101b2c60, 0x101b2ed0} | set(range(0x101b9c00, 0x101b9ce0, 0x20))
BITMASK = 0x107a2184
FALSE_POS_FUNCS = {0x10263520, 0x102635f0, 0x10317360}   # infected wound data (index = wound #, not slot)


def patch_for(im, form, cmpva, head):
    """Return (va, old_hex, new_hex, note) for the bound immediate, or None."""
    ins = im.dis(cmpva, 12)
    if form in ('loop<2', 'top_cmp2_jge'):
        i = ins[0]
        raw = bytes(im.img[i.address - im.base:i.address - im.base + i.size])
        if raw[-1] == 2:
            return (hex(i.address), raw.hex(), (raw[:-1] + b'\x04').hex(), 'cmp r,2 -> cmp r,4')
    if form == 'cmp1_jle':
        i = ins[0]; raw = bytes(im.img[i.address - im.base:i.address - im.base + i.size])
        if raw[-1] == 1:
            return (hex(i.address), raw.hex(), (raw[:-1] + b'\x03').hex(), 'cmp r,1 -> cmp r,3')
    if form == 'dec_jns_from1':
        r = im.dis(cmpva, 3)[0].op_str
        for p in im.dis(max(head - 0x60, im.text[0]), min(0x60, head - im.text[0])):
            if p.mnemonic == 'mov' and p.op_str == f'{r}, 1':
                raw = bytes(im.img[p.address - im.base:p.address - im.base + p.size])
                return (hex(p.address), raw.hex(), raw.replace(b'\x01\x00\x00\x00', b'\x03\x00\x00\x00', 1).hex(), 'counter 1 -> 3 (dec/jns)')
    if form == 'memctr_from2':
        d = im.dis(cmpva, 4)[0].operands[0].mem.disp
        for p in im.dis(max(head - 0x60, im.text[0]), min(0x60, head - im.text[0])):
            if p.mnemonic == 'mov' and p.op_str.endswith(', 2') and f'{d:#x}'.lstrip('-') in p.op_str or (p.mnemonic == 'mov' and p.op_str.endswith(', 2') and 'ebp' in p.op_str):
                raw = bytes(im.img[p.address - im.base:p.address - im.base + p.size])
                return (hex(p.address), raw.hex(), (raw[:-4] + b'\x04\x00\x00\x00').hex() if raw.endswith(b'\x02\x00\x00\x00') else None, 'counter 2 -> 4 (dec/jne)')
    return None


def main(dll, scan, extra, out):
    im = Image(dll); fc = im.fn_class()
    d = json.load(open(scan)); e = json.load(open(extra))
    paramf = {int(k, 16) for k in d['param_funcs']} | SLOTFUNCS
    by_origin = collections.defaultdict(list)
    for a in d['raw']:
        by_origin[a['origin']].append(a)
    loops = [('loop<2', h, c, r) for h, c, r in d['loops']]
    for form, L in e['extra_loops'].items():
        loops += [(form, h, c, r) for h, c, r in L]
    rows = []
    for form, head, cmpva, reg in loops:
        h = int(head, 16); c = int(cmpva, 16)
        lo, hi = (h, c) if h < c else (c, h)
        body = im.dis(lo, max(4, hi - lo))
        ev = []
        if any(i.mnemonic == 'call' and i.op_str in (hex(GUARD), hex(GUARD_ENT)) for i in body):
            ev.append('guard')
        if any(re.search(r'\+ 0x1fc\]$', i.op_str) for i in body):   # inlined engine->SetActiveSplitScreenPlayerSlot
            ev.append('setactive')
        if any(i.mnemonic == 'call' and i.op_str.startswith('0x') and int(i.op_str, 16) in paramf for i in body):
            ev.append('slotcall')
        if any(f'{BITMASK:#x}' in i.op_str for i in body):
            ev.append('bitmask')
        origin_tags = [k for k in by_origin if k.endswith(f'@{cmpva}') or k == f'loop<2 @{cmpva}']
        arr = [a for k in origin_tags for a in by_origin[k]]
        f = im.func_of(lo)
        if arr and f not in FALSE_POS_FUNCS:
            ev.append('slotarray')
        static_init = lo >= 0x104f0000
        if ev:
            cat = 'SPLIT'
        elif f in FALSE_POS_FUNCS:
            cat = 'NOT_SPLIT'
        else:
            cat = 'UNKNOWN'
        p = patch_for(im, form, c, h) if cat == 'SPLIT' else None
        rows.append(dict(form=form, head=head, bound_insn=cmpva, func=hex(f) if f else None, static_init=static_init,
                         category=cat, evidence=ev,
                         arrays=sorted({(x['kind'] + ' ' + str(x['base']), hex(x['stride'])) for x in arr})[:6],
                         classes=sorted({k.split('::vf')[0] for k in fc.get(f, ())})[:3],
                         strings=[s[:40] for s in strings_in_func(im, f)][:3] if f else [],
                         proposed_patch=p))
    json.dump(rows, open(out, 'w'), indent=1)
    cnt = collections.Counter((r['form'], r['category']) for r in rows)
    for k in sorted(cnt):
        print(k, cnt[k])
    print('SPLIT with a generated immediate patch:', sum(1 for r in rows if r['proposed_patch']))


if __name__ == '__main__':
    main(*sys.argv[1:5])


def refine_counter_loops(dll, scan, rows_path):
    """dec/jns and memory-counter loops: SPLIT if the loop's base pointer (set just before the head, or in the
    body) is an address inside a known per-slot global range, or inside g_Input's m_PerUser block."""
    im = Image(dll); d = json.load(open(scan)); rows = json.load(open(rows_path))
    ranges = []
    for a in d['arrays']:
        if a['key'].startswith('G '):
            b = int(a['key'][2:], 16); ranges.append((b, b + 2 * a['stride']))
    ranges += [(0x107b23d0 + 0x34, 0x107b23d0 + 0x1cc)]   # g_Input.m_PerUser
    def inr(v):
        return any(lo <= v < hi for lo, hi in ranges)
    for r in rows:
        if r['form'] not in ('dec_jns_from1', 'memctr_from2') or r['category'] == 'SPLIT':
            continue
        h = int(r['head'], 16); c = int(r['bound_insn'], 16)
        win = im.dis(max(h - 0x60, im.text[0]), min(0x60, h - im.text[0])) + im.dis(h, c - h + 2)
        hits = [m for i in win for m in re.findall(r'0x1[0-9a-f]{7}', i.op_str) if inr(int(m, 16))]
        thisrel = r['func'] == '0x10134a20' or r['func'] == '0x10134970'   # CInput Init_All / Shutdown_All
        if hits or thisrel:
            r['category'] = 'SPLIT'; r['evidence'].append('slotrange:' + (hits[0] if hits else 'g_Input.m_PerUser'))
            r['proposed_patch'] = patch_for(im, r['form'], c, h)
    json.dump(rows, open(rows_path, 'w'), indent=1)
    cnt = collections.Counter((r['form'], r['category']) for r in rows)
    for k in sorted(cnt):
        print(k, cnt[k])
