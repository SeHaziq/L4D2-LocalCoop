"""Tiny read-only disassembler helper: python dis.py <module> <va> [n_bytes]"""
import sys, pefile, capstone
G = r'D:/L4D2-4P-testbed/Left 4 Dead 2/'
P = {'client': 'left4dead2/bin/client.dll', 'server': 'left4dead2/bin/server.dll', 'engine': 'bin/engine.dll'}
_c = {}
def img(m):
    if m not in _c:
        pe = pefile.PE(G + P[m], fast_load=True); _c[m] = pe.get_memory_mapped_image()
    return _c[m]
def dis(m, va, n=0x80, stop_ret=True):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = []
    for i in md.disasm(img(m)[va - 0x10000000: va - 0x10000000 + n], va):
        out.append('%08x  %-8s %s' % (i.address, i.mnemonic, i.op_str))
        if stop_ret and i.mnemonic == 'ret': break
    return out
if __name__ == '__main__':
    print('\n'.join(dis(sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x80)))
