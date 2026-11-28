"""Name object fields by offset using metadata compiled into the DLL (read-only):
  - RecvProp tables (networked props): {char* name; int type; int flags; int strbuf; bool inArray; void* extra;
    RecvProp* arrayProp; ArrayLengthRecvProxyFn; RecvVarProxyFn; DataTableRecvVarProxyFn; RecvTable* dt; int offset; ...}
  - datamap typedescription_t (prediction/save fields): {int fieldType; char* fieldName; int fieldOffset; ...}
Heuristic: any dword equal to the offset with a pointer to an identifier-like string at a fixed distance before it.
Usage: python fieldnames.py <dll> <hex offset>...
"""
import re, struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image

IDENT = re.compile(r'^[A-Za-z_][A-Za-z0-9_\.\[\]]{2,60}$')


def names_for(im, off, back=(4, 8, 44)):
    hits = []
    for sec in ('.rdata', '.data'):
        lo, n = im.sections[sec]
        for a in im.find_all(struct.pack('<I', off), lo, lo + n):
            if a % 4:
                continue
            for b in back:
                p = im.u32(a - b)
                if im.in_image(p) and not im.in_text(p):
                    s = im.cstr(p, 64)
                    if IDENT.match(s):
                        kind = {4: 'typedesc?', 8: 'typedesc', 44: 'recvprop'}[b]
                        hits.append((kind, s, hex(a)))
    return hits


if __name__ == '__main__':
    im = Image(sys.argv[1])
    for o in sys.argv[2:]:
        h = names_for(im, int(o, 16))
        print(o, sorted({(k, s) for k, s, _ in h})[:12])
