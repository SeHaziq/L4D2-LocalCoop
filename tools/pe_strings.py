import sys, re, struct, os
def pe_info(path):
    d=open(path,'rb').read()
    e=struct.unpack_from('<I',d,0x3c)[0]
    mach,nsec,ts=struct.unpack_from('<HHI',d,e+4)
    return d, {0x14c:'x86',0x8664:'x64'}.get(mach,hex(mach)), ts
def strings(d, n=5):
    for m in re.finditer(rb'[\x20-\x7e]{%d,}'%n, d):
        yield m.start(), m.group().decode('ascii')
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}'%n, d):
        yield m.start(), m.group().decode('utf-16le')
if __name__=='__main__':
    pat=re.compile(sys.argv[1], re.I)
    for p in sys.argv[2:]:
        d,a,ts=pe_info(p)
        print(f'### {os.path.basename(p)} arch={a} ts={ts} size={len(d)}')
        seen=set()
        for off,s in strings(d):
            if pat.search(s) and s not in seen:
                seen.add(s); print(f'  {off:08x} {s[:200]}')
