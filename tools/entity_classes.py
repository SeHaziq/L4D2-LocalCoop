"""Phase 2f: RTTI class hierarchy + allocation sizes for client entity classes (read-only).
For each RTTI class: base classes (from the ClassHierarchyDescriptor) and the operator-new size used where its
constructor is called (`push SIZE ; call alloc ... call ctor` or alloc + inline vtable store).
Usage: python entity_classes.py <client.dll> <out.json>"""
import json, sys, os, collections
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image, demangle
from slotscan_extra import callmap


def hierarchy(im):
    out = {}
    for vt, (cls, fns) in im.vtables().items():
        col = im.u32(vt - 4)
        if im.u32(col + 4) != 0:          # only the primary vtable (offset 0)
            continue
        chd = im.u32(col + 16); n = im.u32(chd + 8); arr = im.u32(chd + 12)
        bases = []
        for k in range(n):
            bcd = im.u32(arr + 4 * k); td = im.u32(bcd)
            bases.append(demangle(im.cstr(td + 8, 256)))
        out[cls] = dict(vtable=hex(vt), bases=bases[1:])
    return out


def ctor_sizes(im, cm, vt):
    """Allocation sizes seen at call sites of functions that store vtable `vt` (constructors)."""
    sizes = collections.Counter(); ctors = set()
    for x in im.xrefs(vt):
        f = im.func_of(x)
        if f:
            ctors.add(f)
    for f in ctors:
        for c in cm.get(f, [])[:30]:
            win = im.dis(c - 0x40, 0x40)
            pushes = [i for i in win if i.mnemonic == 'push' and i.op_str.startswith('0x')]
            calls = [i for i in win if i.mnemonic == 'call']
            if pushes and calls and pushes[-1].address < calls[-1].address:
                v = int(pushes[-1].op_str, 16)
                if 0x40 <= v <= 0x20000:
                    sizes[v] += 1
    return sorted(sizes.items(), key=lambda kv: -kv[1]), sorted(hex(c) for c in ctors)


def main(dll, out):
    im = Image(dll); cm = callmap(im); h = hierarchy(im)
    res = {}
    for cls, e in h.items():
        if not (cls.startswith('C_') or cls in ('CTerrorViewRender', 'CUserMessages')):
            continue
        sz, ctors = ctor_sizes(im, cm, int(e['vtable'], 16))
        res[cls] = dict(e, alloc_sizes=[[hex(a), n] for a, n in sz[:3]], ctors=ctors[:4])
    json.dump(res, open(out, 'w'), indent=1)
    print(len(res), 'classes')


if __name__ == '__main__':
    main(*sys.argv[1:3])
