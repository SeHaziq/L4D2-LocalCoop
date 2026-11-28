"""Exhaustive absolute-address references via the PE base-relocation table.

Because the DLLs are /DYNAMICBASE, every absolute pointer embedded in code or data has a HIGHLOW relocation.
So "every instruction/data word that points into [lo, hi)" is exactly the set of relocated dwords whose value
falls in that range. This is the basis for a mechanical array-redirection estimate.
Usage (library): RelocIndex(path).refs(lo, hi) -> [(site_va, target_va, in_code)]
"""
import bisect, struct, sys, os
import pefile
sys.path.insert(0, os.path.dirname(__file__))


class RelocIndex:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
        self.base = base = pe.OPTIONAL_HEADER.ImageBase
        img = pe.get_memory_mapped_image()
        text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
        t0, t1 = base + text.VirtualAddress, base + text.VirtualAddress + text.Misc_VirtualSize
        sites = []
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in blk.entries:
                if e.type == 3:  # HIGHLOW
                    rva = e.rva
                    tgt = struct.unpack_from('<I', img, rva)[0]
                    sites.append((tgt, base + rva, t0 <= base + rva < t1))
        sites.sort()
        self.sites = sites
        self.keys = [s[0] for s in sites]

    def refs(self, lo, hi):
        i = bisect.bisect_left(self.keys, lo); j = bisect.bisect_left(self.keys, hi)
        return [(s, t, c) for t, s, c in self.sites[i:j]]


if __name__ == '__main__':
    r = RelocIndex(sys.argv[1]); lo = int(sys.argv[2], 16); hi = int(sys.argv[3], 16)
    for s, t, c in r.refs(lo, hi):
        print(f'{s:#010x} -> {t:#010x} {"code" if c else "data"}')
