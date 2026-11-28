"""Attach evidence to slotscan arrays: RTTI classes and string literals referenced by the accessing functions,
plus who writes/initialises each global array. Usage: python label_arrays.py <dll> <slotscan.json> <out.md>"""
import json, re, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image


def strings_in_func(im, f, maxlen=0x600):
    out = []
    if f is None:
        return out
    for i in im.md.disasm(im.img[f - im.base:f - im.base + maxlen], f):
        if i.mnemonic in ('ret', 'int3'):
            break
        for m in re.finditer(r'0x(1[0-9a-f]{7})', i.op_str):
            v = int(m.group(1), 16)
            if im.in_image(v) and not im.in_text(v):
                s = im.cstr(v, 120)
                if len(s) >= 4 and all(32 <= ord(c) < 127 for c in s):
                    out.append(s)
    return out


def main(dll, js, outmd):
    im = Image(dll); d = json.load(open(js)); fc = im.fn_class()
    lines = ['| # | array | stride | accesses (w) | funcs | e2 | classes | strings near accessors |', '|---|---|---|---|---|---|---|---|']
    for n, r in enumerate(d['arrays'], 1):
        strs = []
        for f in r['funcs'][:6]:
            strs += strings_in_func(im, int(f, 16))
        strs = list(dict.fromkeys(s.replace('|', '/').replace('\n', ' ')[:48] for s in strs))[:4]
        cls = sorted({c.split('::vf')[0] for c in r['classes']})[:3]
        lines.append(f"| {n} | `{r['key']}` | {r['stride']:#x} | {r['n_access']} ({r['n_write']}) | {r['n_funcs']} | "
                     f"{r.get('end_ptr_refs_2', '-')} | {', '.join(cls)} | {'; '.join(strs)} |")
    open(outmd, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main(*sys.argv[1:4])
