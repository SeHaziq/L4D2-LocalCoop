import sys, pefile, capstone, struct
pe = pefile.PE(sys.argv[1], fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva = text.VirtualAddress; tdata = img[tva:tva + text.Misc_VirtualSize]

def str_va(s):
    i = img.find(s.encode())
    # walk back to string start (in case of prefix chars)
    return base + i if i >= 0 else None

def xrefs(va):
    k = struct.pack('<I', va); out = []; i = tdata.find(k)
    while i >= 0: out.append(base + tva + i); i = tdata.find(k, i + 1)
    return out

def dis(va, n):
    off = va - base
    for ins in md.disasm(img[off:off + n], va):
        print(f'   {ins.address:08x} {ins.mnemonic} {ins.op_str}')

if __name__ == '__main__':
    back = int(sys.argv[2])
    for s in sys.argv[3:]:
        v = str_va(s); print('##', s, hex(v) if v else None)
        if not v: continue
        for x in xrefs(v):
            print(' xref', hex(x)); dis(x - back, back + 32)
