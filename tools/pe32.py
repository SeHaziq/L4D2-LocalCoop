"""Static helpers for 32-bit PE analysis: image mapping, MSVC RTTI class names for vtables/functions,
function-start estimation, xrefs. Read-only. Requires capstone + pefile (tools venv)."""
import bisect, struct
import capstone, pefile
from capstone import x86 as X86


class Image:
    def __init__(self, path):
        self.pe = pe = pefile.PE(path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.img = pe.get_memory_mapped_image()
        self.sections = {s.Name.rstrip(b'\0').decode(): (self.base + s.VirtualAddress, s.Misc_VirtualSize)
                         for s in pe.sections}
        self.text = self.sections['.text']
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.md.detail = True
        self._vt = None
        self._starts = None

    # --- memory -----------------------------------------------------------------
    def in_text(self, va):
        return self.text[0] <= va < self.text[0] + self.text[1]

    def in_image(self, va):
        return self.base <= va < self.base + len(self.img)

    def u32(self, va):
        return struct.unpack_from('<I', self.img, va - self.base)[0]

    def cstr(self, va, n=200):
        o = va - self.base; e = self.img.find(b'\0', o, o + n)
        return self.img[o:e if e >= 0 else o + n].decode('latin1')

    def find_all(self, needle, lo=None, hi=None):
        lo = (lo or self.base) - self.base; hi = (hi or self.base + len(self.img)) - self.base
        out = []; i = self.img.find(needle, lo, hi)
        while i >= 0:
            out.append(self.base + i); i = self.img.find(needle, i + 1, hi)
        return out

    def xrefs(self, va):
        """Code locations containing the 32-bit immediate/displacement `va` (any instruction)."""
        t0, tn = self.text
        return self.find_all(struct.pack('<I', va), t0, t0 + tn)

    def dis(self, va, n):
        o = va - self.base
        return list(self.md.disasm(self.img[o:o + n], va))

    # --- RTTI --------------------------------------------------------------------
    def vtables(self):
        """{vtable_va: (class_name, [fn_va...])} from MSVC x86 RTTI CompleteObjectLocators."""
        if self._vt is not None:
            return self._vt
        vt = {}
        for name, (sva, ssz) in self.sections.items():
            if name not in ('.rdata', '.data'):
                continue
            for a in range(sva, sva + ssz - 8, 4):
                col = self.u32(a)
                if not self.in_image(col) or not self.in_text(self.u32(a + 4)):
                    continue
                try:
                    if self.u32(col) != 0:
                        continue
                    td = self.u32(col + 12)
                    if not self.in_image(td):
                        continue
                    nm = self.cstr(td + 8, 256)
                except struct.error:
                    continue
                if not nm.startswith('.?A'):
                    continue
                fns = []; p = a + 4
                while self.in_text(self.u32(p)):
                    fns.append(self.u32(p)); p += 4
                    if p != a + 4 and p - (a + 4) > 4 * 2000:
                        break
                vt[a + 4] = (demangle(nm), fns)
        self._vt = vt
        return vt

    def fn_class(self):
        """{fn_va: set(class::index)} for functions appearing in RTTI vtables."""
        m = {}
        for v, (cls, fns) in self.vtables().items():
            for i, f in enumerate(fns):
                m.setdefault(f, set()).add(f'{cls}::vf{i}')
        return m

    # --- functions ---------------------------------------------------------------
    def func_starts(self):
        """Sorted function starts: E8 call targets + vtable entries (good lower-bound coverage)."""
        if self._starts is not None:
            return self._starts
        t0, tn = self.text; s = set()
        data = self.img[t0 - self.base:t0 - self.base + tn]
        i = data.find(b'\xe8')
        while i >= 0:
            if i + 5 <= len(data):
                tgt = t0 + i + 5 + struct.unpack_from('<i', data, i + 1)[0]
                if self.in_text(tgt) and tgt > t0:
                    o = tgt - t0
                    if data[o - 1] in (0xcc, 0xc3, 0x90) or data[o:o + 3] == b'\x55\x8b\xec':
                        s.add(tgt)
            i = data.find(b'\xe8', i + 1)
        for v, (_, fns) in self.vtables().items():
            s.update(fns)
        self._starts = sorted(s)
        return self._starts

    def func_of(self, va):
        st = self.func_starts(); i = bisect.bisect_right(st, va) - 1
        return st[i] if i >= 0 else None


def demangle(n):
    # .?AVCInput@@ -> CInput ; .?AVFoo@Bar@@ -> Bar::Foo
    core = n[4:].rstrip('@')
    parts = [p for p in core.split('@') if p]
    return '::'.join(reversed(parts)) if parts else n


def reg32(ins, r):
    """Normalize capstone reg id to 32-bit register name (al/ax->eax)."""
    n = ins.reg_name(r) if r else None
    return {'al': 'eax', 'ax': 'eax', 'cl': 'ecx', 'cx': 'ecx', 'dl': 'edx', 'dx': 'edx', 'bl': 'ebx', 'bx': 'ebx',
            'si': 'esi', 'di': 'edi'}.get(n, n)
