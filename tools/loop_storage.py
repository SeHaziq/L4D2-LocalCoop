"""Phase 2d: for every loop whose bound we propose to raise 2->4, list what storage the loop body indexes with the
loop counter or with a pointer stepped by a constant each iteration, and classify it:
  GLOBAL_COVERED  global inside a redirect range (safe once the range is redirected)
  GLOBAL_UNCOVERED global outside every redirect range (patch would overrun it)
  STACK            ebp/esp-relative (patch would overrun a 2-entry local array)
  MEMBER           relative to an object/heap pointer (patch overruns unless that object is relocated/resized)
  NONE             no counter-indexed storage in the body (calls only; safe if callees are handled)
Read-only. Usage: python loop_storage.py <client.dll> <loops.json> <ranges.json | patchlist.json> <out.json>"""
import json, re, sys, os, collections
sys.path.insert(0, os.path.dirname(__file__))
from capstone import x86 as X86
from pe32 import Image, reg32


def analyse(im, head, cmpva, counter, ranges):
    lo, hi = min(head, cmpva), max(head, cmpva)
    pre = im.dis(max(lo - 0x40, im.text[0]), lo - max(lo - 0x40, im.text[0]))
    body = im.dis(lo, hi - lo + 1)
    steps = {}                                   # reg or ('ebp',disp) -> step
    for i in body:
        ops = i.operands
        if i.mnemonic in ('add', 'sub') and len(ops) == 2 and ops[1].type == X86.X86_OP_IMM:
            k = reg32(i, ops[0].reg) if ops[0].type == X86.X86_OP_REG else \
                (reg32(i, ops[0].mem.base), ops[0].mem.disp) if ops[0].type == X86.X86_OP_MEM else None
            if k and k not in ('esp',):
                steps[k] = ops[1].imm
    init = {}                                    # stepper -> how it was set before the loop
    for i in pre:
        ops = i.operands
        if i.mnemonic in ('mov', 'lea') and len(ops) == 2 and ops[0].type == X86.X86_OP_REG and reg32(i, ops[0].reg) in steps:
            init[reg32(i, ops[0].reg)] = f'{i.mnemonic} {i.op_str}'
    out = []
    def cls(base, disp):
        if base is None:
            if any(a <= disp < b for a, b in ranges):
                return 'GLOBAL_COVERED'
            return 'GLOBAL_UNCOVERED' if im.in_image(disp) else 'OTHER'
        return 'STACK' if base in ('ebp', 'esp') else 'MEMBER'
    for i in body:
        for op in i.operands:
            if op.type != X86.X86_OP_MEM:
                continue
            b = reg32(i, op.mem.base); x = reg32(i, op.mem.index); d = op.mem.disp & 0xffffffff
            if x == counter:
                out.append((hex(i.address), f'{i.mnemonic} {i.op_str}', cls(b, d)))
            elif b in steps and b not in (counter,) and steps[b] not in (1,) and b != 'ebp':
                src = init.get(b, '')
                m = re.search(r'0x1[0-9a-f]{7}', src)
                if m and 'lea' not in src or (m and re.search(r'\[0x1', src)):
                    c = cls(None, int(m.group(0), 16))
                elif re.search(r'\[(ebp|esp)', src):
                    c = 'STACK'
                else:
                    c = 'MEMBER'
                out.append((hex(i.address), f'{i.mnemonic} {i.op_str} (step {steps[b]:#x}, init: {src or "?"})', c))
    return out


def main(dll, loops_p, ranges_p, out_p):
    im = Image(dll)
    rows = json.load(open(loops_p)); rj = json.load(open(ranges_p))
    if isinstance(rj, dict):   # a patchlist: its redirect ranges + the relocated g_Input per-user block
        ranges = [(int(e['lo'], 16), int(e['hi'], 16)) for e in rj['entries'] if e['kind'] == 'redirect_range']
        ranges += [(int(e['lo'], 16) + 0x34, int(e['lo'], 16) + 0x34 + 2 * 0xcc) for e in rj['entries'] if e['kind'] == 'relocate_object']
    else:
        ranges = [(int(a, 16), int(b, 16)) for a, b in rj]
    res = []
    for r in rows:
        if not r.get('proposed_patch') and r.get('category_v1') != 'SPLIT_SAFE':
            continue
        h = int(r['head'], 16); c = int(r['bound_insn'], 16)
        ctr = None
        ci = im.dis(c, 8)[0]
        if ci.operands and ci.operands[0].type == X86.X86_OP_REG:
            ctr = reg32(ci, ci.operands[0].reg)
        acc = analyse(im, h, c, ctr, ranges)
        kinds = sorted({a[2] for a in acc}) or ['NONE']
        res.append(dict(bound_insn=r['bound_insn'], func=r['func'], category=r['category'], evidence=r['evidence'],
                        storage=kinds, accesses=acc[:8]))
    json.dump(res, open(out_p, 'w'), indent=1)
    print(collections.Counter(','.join(x['storage']) for x in res))


if __name__ == '__main__':
    main(*sys.argv[1:5])
