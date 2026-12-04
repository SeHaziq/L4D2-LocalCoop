"""Old-build -> new-build RVA mapping for engine/client/server/matchmaking (read-only; reads DLL files).

Code RVAs are mapped by context: the old bytes around the RVA, with relocated dwords and E8/E9 rel32 operands masked in
both images, must occur exactly once in the new .text. .data compared equal after masking relocations (2026-12-04
update), so .data RVAs map 1:1 (asserted at load). .rdata RVAs are mapped by content (strings/constants) or, for
pointer tables, by mapping each pointer and searching for the mapped table.
Usage as a library: M = Mapper(old_root, new_root); M.code('client.dll', rva) -> new rva or raises Unmapped."""
import os, struct
import pefile

FILES = {'engine.dll': 'bin/engine.dll', 'client.dll': 'left4dead2/bin/client.dll',
         'server.dll': 'left4dead2/bin/server.dll', 'matchmaking.dll': 'left4dead2/bin/matchmaking.dll'}
PREF = 0x10000000


class Unmapped(Exception):
    pass


class Img:
    def __init__(self, path):
        self.pe = pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
        self.raw = bytes(pe.get_memory_mapped_image())
        self.relocs = set(e.rva for b in pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type == 3)
        self.sec = {s.Name.rstrip(b'\0').decode(): (s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize)
                    for s in pe.sections}
        m = bytearray(self.raw)
        for r in self.relocs:
            m[r:r + 4] = b'\xAA' * 4
        lo, hi = self.sec['.text']
        i = lo
        while i < hi - 4:   # symmetric heuristic: same bytes in both images give the same mask
            if m[i] in (0xE8, 0xE9) and m[i + 1] != 0xAA:
                m[i + 1:i + 5] = b'\xBB' * 4
                i += 5
            else:
                i += 1
        self.masked = bytes(m)

    def section_of(self, rva):
        for n, (lo, hi) in self.sec.items():
            if lo <= rva < hi:
                return n
        return None

    def dword(self, rva):
        return struct.unpack_from('<I', self.raw, rva)[0]


class Mapper:
    def __init__(self, old_root, new_root, mods=('engine.dll', 'client.dll', 'server.dll')):
        self.old = {m: Img(os.path.join(old_root, FILES[m])) for m in mods}
        self.new = {m: Img(os.path.join(new_root, FILES[m])) for m in mods}
        self.cache = {}
        for m in mods:
            o, n = self.old[m], self.new[m]
            lo, hi = o.sec['.data']
            assert (lo, hi) == n.sec['.data'], m
            assert o.masked[lo:hi] == n.masked[lo:hi], m + ' .data differs after masking: data RVAs are not 1:1'

    def code(self, mod, rva):
        """New RVA of old code RVA `rva` (any byte inside an instruction)."""
        key = ('c', mod, rva)
        if key in self.cache:
            return self.cache[key]
        o, n = self.old[mod], self.new[mod]
        tlo, thi = o.sec['.text']
        assert tlo <= rva < thi, (mod, hex(rva))
        nlo, nhi = n.sec['.text']
        res = None
        # symmetric windows first, then one-sided ones (a changed neighbour on one side)
        for before, after in ((32, 32), (64, 64), (128, 128), (16, 48), (48, 16), (0, 64), (64, 0), (8, 24), (24, 8),
                              (0, 32), (32, 0), (256, 256), (0, 128), (128, 0)):
            a, b = max(tlo, rva - before), min(thi, rva + after)
            needle = o.masked[a:b]
            if len(needle) < 16 or needle.count(b'\xAA') + needle.count(b'\xBB') > len(needle) // 2:
                continue
            hits = []
            p = n.masked.find(needle, nlo, nhi)
            while p >= 0 and len(hits) < 2:
                hits.append(p)
                p = n.masked.find(needle, p + 1, nhi)
            if len(hits) == 1:
                res = hits[0] + (rva - a)
                break
        if res is None:
            res = self._ordinal(mod, rva)
        self.cache[key] = res
        return res

    def _ordinal(self, mod, rva):
        """Duplicated code (template copies): the k-th copy in the old image is the k-th in the new one, when the copy
        counts are equal and the result agrees with the nearest uniquely mapped neighbour."""
        o, n = self.old[mod], self.new[mod]
        needle = o.masked[rva - 32:rva + 32]
        oh = self._find_all(o.masked, needle, *o.sec['.text'], cap=100000)
        nh = self._find_all(n.masked, needle, *n.sec['.text'], cap=100000)
        if len(oh) != len(nh) or rva - 32 not in oh:
            raise Unmapped('%s code %x (copies old %d new %d)' % (mod, rva, len(oh), len(nh)))
        cand = nh[oh.index(rva - 32)] + 32
        for k in range(1, 256):
            for nb in (rva - 64 * k, rva + 64 * k):
                try:
                    anchor = self.code_unique(mod, nb) - nb
                except Unmapped:
                    continue
                if abs((cand - rva) - anchor) > 0x400:
                    raise Unmapped('%s code %x ordinal delta %x vs neighbour %x' % (mod, rva, cand - rva, anchor))
                return cand
        raise Unmapped('%s code %x: no unique neighbour' % (mod, rva))

    def code_unique(self, mod, rva):
        o, n = self.old[mod], self.new[mod]
        needle = o.masked[rva - 32:rva + 32]
        if needle.count(b'\xAA') + needle.count(b'\xBB') > 32 or len(set(needle)) < 8:
            raise Unmapped('weak')
        h = self._find_all(n.masked, needle, *n.sec['.text'])
        if len(h) != 1:
            raise Unmapped('not unique')
        return h[0] + 32

    def data(self, mod, rva):
        """New RVA of old data RVA (.data: identity; .rdata: by content or by mapped pointer table)."""
        key = ('d', mod, rva)
        if key in self.cache:
            return self.cache[key]
        o, n = self.old[mod], self.new[mod]
        s = o.section_of(rva)
        if s == '.data' or (s is None and rva >= o.sec['.data'][0]):
            res = rva    # bss tail too (.data VirtualSize equal, asserted)
        elif s == '.text':
            res = self.code(mod, rva)
        elif s == '.rdata':
            res = self._rdata(mod, rva)
        else:
            raise Unmapped('%s data %x in %s' % (mod, rva, s))
        self.cache[key] = res
        return res

    def _rdata(self, mod, rva):
        o, n = self.old[mod], self.new[mod]
        lo, hi = n.sec['.rdata']
        # pointer table (vtable): map the dwords from rva on while they are relocated pointers
        if rva in o.relocs:
            words, k = [], 0
            while rva + 4 * k in o.relocs and k < 8:
                v = o.dword(rva + 4 * k) - PREF
                try:
                    words.append(self.any(mod, v))
                except Unmapped:
                    break
                k += 1
            if len(words) >= 2:
                pat = b''.join(struct.pack('<I', PREF + w) for w in words)
                hits = self._find_all(n.raw, pat, lo, hi)
                if len(hits) == 1:
                    return hits[0]
        for before, after in ((0, 32), (16, 32), (32, 32), (0, 64), (64, 64)):
            a = rva - before
            needle = o.masked[a:rva + after]
            if needle.count(b'\xAA') > len(needle) // 2 or len(set(needle)) < 4:
                continue
            hits = self._find_all(n.masked, needle, lo, hi)
            if len(hits) == 1:
                return hits[0] + before
        raise Unmapped('%s rdata %x' % (mod, rva))

    @staticmethod
    def _find_all(hay, needle, lo, hi, cap=2):
        hits, p = [], hay.find(needle, lo, hi)
        while p >= 0 and len(hits) < cap:
            hits.append(p)
            p = hay.find(needle, p + 1, hi)
        return hits

    def any(self, mod, rva):
        s = self.old[mod].section_of(rva)
        return self.code(mod, rva) if s == '.text' else self.data(mod, rva)
