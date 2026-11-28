"""Phase 2g S8: CViewRender (g_ViewRender 0x107c64e0) per-slot index-creation sites, function-bounded.
A site is an instruction that scales the active slot for one of the per-slot member blocks:
  imul r, r, 0xd0  (m_UserView[slot], this+0x4, stride 0xd0)
  [r*8 + 0x41c|0x420] (stride 8)   imul/lea for 0x18 (m_FreezeParams, this+0x444)
For each site the generator must prove the scaled register feeds only that block (index-bias branch) or patch
each access. Read-only. Usage: python viewrender_sites.py <client.dll> <out.json>"""
import json, re, sys, os, bisect
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image
from sweep_fields import scope_funcs


def main(dll, out):
    im = Image(dll); fc = im.fn_class()
    starts = sorted(im.func_starts())
    scope = scope_funcs(im, fc, ('CTerrorViewRender', 'CCSViewRender', 'CViewRender'), ())
    res = {}
    for f in sorted(scope):
        k = bisect.bisect_right(starts, f)
        end = starts[k] if k < len(starts) else f + 0x2000
        body = im.dis(f, min(end - f, 0x3000))
        sites = []
        for i in body:
            if i.mnemonic == 'imul' and i.op_str.endswith(('0xd0', '0x18')):
                sites.append((hex(i.address), f'{i.mnemonic} {i.op_str}', 'scale'))
            elif re.search(r'\*8 \+ 0x4(1c|20)\]', i.op_str) or re.search(r'\*8 \+ 0x444\]', i.op_str):
                sites.append((hex(i.address), f'{i.mnemonic} {i.op_str}', 'indexed-access'))
        if sites:
            res[hex(f)] = dict(cls=sorted(fc.get(f, ()))[:1], getactive=sum(1 for i in body if i.op_str.endswith('0x1f8]')), sites=sites)
    json.dump(res, open(out, 'w'), indent=1)
    print('functions', len(res), 'sites', sum(len(v['sites']) for v in res.values()))
    for f, v in res.items():
        print(' ', f, v['cls'], 'GetActive', v['getactive'], 'sites', len(v['sites']))


if __name__ == '__main__':
    main(*sys.argv[1:3])
