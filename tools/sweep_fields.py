"""Phase 2f completeness sweep (read-only). For each per-slot storage block that lives inside an object (entity field
ranges, singleton blocks), list EVERY instruction in client.dll .text whose memory operand displacement falls in the
block (base register not esp/ebp), and mark whether the slot scanner already recorded it (tainted, slot-indexed).
Untainted hits are either (1) fixed-index accesses (e.g. element 1 by constant offset), (2) pointer/lea uses, or
(3) unrelated classes that happen to use the same offset. All of them must be classified before a block is moved.
Usage: python sweep_fields.py <client.dll> <slotscan.json> <out.json>"""
import json, sys, os, collections
sys.path.insert(0, os.path.dirname(__file__))
from capstone import x86 as X86
from pe32 import Image, reg32

BLOCKS = {  # name: (lo, hi)   offsets relative to the object
    'E_fade_BaseAnimating': (0x764, 0x78c), 'E_flashlight_BasePlayer': (0x14d8, 0x14da),
    'E_1300_block': (0x1300, 0x1308), 'E_ccc_block': (0xccc, 0xcd4), 'E_1574_CSPlayer': (0x1574, 0x157c),
    'E_1948_CSPlayer': (0x1948, 0x194e), 'E_19dc_CSPlayer': (0x19dc, 0x1a18), 'E_1ba8_TerrorPlayer': (0x1ba8, 0x1bb4),
    'E_2810_TerrorPlayer': (0x2810, 0x2840), 'E_28c8_TerrorPlayer': (0x28c8, 0x2918),
    'S_ViewRender_userview': (0x4, 0x1a4), 'S_ViewRender_41c': (0x41c, 0x42c), 'S_ViewRender_444': (0x444, 0x474),
    'S_Soundscape': (0x30, 0x180), 'S_obj_10730218': (0xc, 0x84), 'S_obj_10730218_2d44': (0x2d44, 0x2d4c),
}


SINGLETON_SCOPE = {'S_ViewRender': ('CTerrorViewRender', 'CCSViewRender', 'CViewRender'), 'S_Soundscape': ('C_SoundscapeSystem',),
                   'S_obj_10730218': ()}
EXTRA_SCOPE = {'S_obj_10730218': {0x10094c80, 0x10094eb0, 0x10094dc0, 0x10095090, 0x10094e20, 0x10095070}}


def scope_funcs(im, fc, classes, extra):
    """class methods + their direct callees (one level) + extra; callees of other classes' methods excluded."""
    base = {f for f, ks in fc.items() if any(k.split('::')[0] in classes for k in ks)} | set(extra)
    out = set(base)
    for f in base:
        for i in im.dis(f, 0x800):
            if i.mnemonic == 'call' and i.op_str.startswith('0x'):
                t = int(i.op_str, 16)
                if t not in fc:
                    out.add(t)
            if i.mnemonic == 'int3':
                break
    return out


def main(dll, scan, out):
    im = Image(dll); fc = im.fn_class()
    tainted = {int(a['va'], 16) for a in json.load(open(scan))['raw']}
    starts = sorted(im.func_starts())
    scopes = {k: (scope_funcs(im, fc, v, EXTRA_SCOPE.get(k, ())) if k.startswith('S_') else None)
              for k, v in SINGLETON_SCOPE.items()}
    res = {k: dict(total=0, tainted=0, disp8=0, funcs=collections.Counter(), untainted_sample=[]) for k in BLOCKS}
    for n, f in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else f + 0x1000
        for i in im.dis(f, min(end - f, 0x4000)):
            for op in i.operands:
                if op.type != X86.X86_OP_MEM or reg32(i, op.mem.base) in ('esp', 'ebp', None):
                    continue
                d = op.mem.disp
                for k, (lo, hi) in BLOCKS.items():
                    if not (lo <= d < hi):
                        continue
                    sk = next((s for s in scopes if k.startswith(s)), None)
                    if sk and f not in scopes[sk]:
                        continue
                    r = res[k]; r['total'] += 1; r['funcs'][hex(f)] += 1
                    if i.address in tainted:
                        r['tainted'] += 1
                    elif len(r['untainted_sample']) < 12:
                        r['untainted_sample'].append(f'{i.address:#x} {i.mnemonic} {i.op_str}')
                    if getattr(i, 'disp_size', 4) == 1:
                        r['disp8'] += 1
    for k, r in res.items():
        r['n_funcs'] = len(r['funcs']); r['funcs'] = r['funcs'].most_common(8)
        print(f"{k:26s} hits {r['total']:5d} tainted {r['tainted']:3d} disp8 {r['disp8']:4d} funcs {r['n_funcs']}")
    print('scope sizes', {k: len(v) for k, v in scopes.items() if v})
    json.dump(res, open(out, 'w'), indent=1)


if __name__ == '__main__':
    main(*sys.argv[1:4])
