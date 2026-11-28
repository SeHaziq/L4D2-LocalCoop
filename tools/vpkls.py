import sys, struct, re, os
def entries(dirpath):
    f=open(dirpath,'rb'); sig,ver,tree=struct.unpack('<III',f.read(12))
    if ver==2: f.read(16)
    def cs():
        b=b''
        while (c:=f.read(1))!=b'\0': b+=c
        return b.decode('latin1')
    while (ext:=cs()):
        while (path:=cs()):
            while (name:=cs()):
                crc,pre,arc,off,ln,term=struct.unpack('<IHHIIH',f.read(18))
                pd=f.read(pre)
                yield f'{path}/{name}.{ext}',arc,off,ln,pd
def extract(dirpath,want,out):
    base=dirpath[:-8]
    for p,arc,off,ln,pd in entries(dirpath):
        if p==want:
            d=pd
            if ln:
                fn=dirpath if arc==0x7fff else f'{base}_{arc:03d}.vpk'
                with open(fn,'rb') as g: g.seek(off); d+=g.read(ln)
            open(out,'wb').write(d); return True
if __name__=='__main__':
    if sys.argv[1]=='ls':
        pat=re.compile(sys.argv[2],re.I)
        for d in sys.argv[3:]:
            for p,*_ in entries(d):
                if pat.search(p): print(d.split('/')[-2], p)
    else:
        print(extract(sys.argv[2],sys.argv[3],sys.argv[4]))
