"""Check the P1.1 offline self-test output (selftest.exe <selftest dll> <game> <outdir>). Read-only.

Independently of the C++ runtime it re-derives, from research/phase2i/patchspec_p1.json and the placements in
<outdir>/manifest.txt:
  - every byte of every patched image: diff(dumped image, clean image relocated to the same base) must be exactly the
    declared write windows, each equal to its replacement with fixups resolved here; engine.dll must be unchanged
  - every trampoline's bytes, and that each decodes (capstone) with every branch landing inside itself or its module
  - every site jmp lands on its trampoline / helper
  - every M1/M2 reference == new storage + (target - lo), every end pointer == new storage + new size, every v4 bias
    site == new storage + (v - lo) [+ new size - old size on the end side] (from the JSON)
  - every store == the clean image's [lo, lo+copy) followed by zeros
Usage: python check_p11_selftest.py <patch_spec.txt> <outdir> [--expect-unpatched]"""
import json, os, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
GAME = os.environ.get('L4D2_4P_GAME', r'D:/L4D2-4P-testbed/Left 4 Dead 2')   # another build: L4D2_4P_GAME=<game dir>
FILES = {'engine.dll': 'bin/engine.dll', 'server.dll': 'left4dead2/bin/server.dll', 'client.dll': 'left4dead2/bin/client.dll'}
PREF = 0x10000000
BASESYM = {'CB': 'client.dll', 'SB': 'server.dll', 'EB': 'engine.dll'}


def load_spec(path):
    W, T, S = [], {}, {}
    for line in open(path):
        p = line.split()
        if not p:
            continue
        if p[0] == 'W':
            W.append(dict(mod=p[1], rva=int(p[2], 16), exp=bytes.fromhex(p[3]),
                          relocs=[] if p[4] == '-' else [int(o, 16) for o in p[4].split(',')], rep=bytes.fromhex(p[5]), fix=p[6:]))
        elif p[0] == 'TRAMP':
            T[int(p[1])] = dict(mod=p[2], code=bytes.fromhex(p[3]), fix=p[4:])
        elif p[0] == 'STORE':
            S[int(p[1])] = dict(mod=p[2], lo=int(p[3], 16), copy=int(p[4], 16), size=int(p[5], 16))
    return W, T, S


def load_manifest(path):
    M = dict(base={}, T={}, S={}, sym={})
    for line in open(path):
        p = line.split()
        if p[0] == 'BASE':
            M['base'][p[1]] = int(p[2], 16)
        elif p[0] in ('TRAMP', 'STORE'):
            M[p[0][0]][int(p[1])] = (int(p[2], 16), bytes.fromhex(p[3]) if len(p) > 3 else b'')
        else:
            M['sym'][p[0]] = int(p[1], 16)
    return M


def sym_value(t, M):
    if t in BASESYM:
        return M['base'][BASESYM[t]]
    if t in ('SA', 'CT', 'H_SV', 'H_V345', 'H_SLOT', 'H_M6', 'H_LAYOUT3', 'H_PAD', 'H_HUDCOND'):
        return M['sym'][t]
    if t[0] == 'T':
        return M['T'][int(t[1:])][0]
    if t[0] == 'S':
        return M['S'][int(t[1:])][0]
    raise KeyError(t)


def apply(buf, dst, fixes, M):
    buf = bytearray(buf)
    for f in fixes:
        _, at, kind, div, addend, terms = f.split(':')
        at, div, v = int(at, 16), int(div), int(addend)
        for term in terms.split(','):
            s, sign = term.split('*'); v += int(sign) * sym_value(s, M)
        assert v % div == 0, ('inexact division', f)
        v //= div
        if kind == 'r':
            v -= dst + at + 4
        struct.pack_into('<I', buf, at, v & 0xffffffff)
    return bytes(buf)


class Clean:
    """File image at the preferred base, parsed once and cached. relocated(base) applies the load delta to every
    HIGHLOW relocation slot. loader_rvas = bytes the Windows loader itself writes and the diff ignores:
    the header ImageBase field, the /GS security cookie (randomised), the import address table (filled by the loader
    at a real load; it stays unfilled in a DONT_RESOLVE_DLL_REFERENCES mapping) and a TLS AddressOfIndex slot."""
    _cache = {}

    def __init__(self, name):
        pe = pefile.PE(os.path.join(GAME, FILES[name]))
        oh = pe.OPTIONAL_HEADER
        self.pref, self.size = oh.ImageBase, oh.SizeOfImage
        self.relocs = sorted(e.rva for b in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []) for e in b.entries if e.type == 3)
        self.image = bytes(pe.get_memory_mapped_image())
        loader = set(range(pe.DOS_HEADER.e_lfanew + 0x34, pe.DOS_HEADER.e_lfanew + 0x38))
        lc = getattr(pe, 'DIRECTORY_ENTRY_LOAD_CONFIG', None)
        if lc and lc.struct.SecurityCookie:
            ck = lc.struct.SecurityCookie - self.pref; loader |= set(range(ck, ck + 4))
        iat = oh.DATA_DIRECTORY[12]
        loader |= set(range(iat.VirtualAddress, iat.VirtualAddress + iat.Size))
        tls = getattr(pe, 'DIRECTORY_ENTRY_TLS', None)
        if tls and tls.struct.AddressOfIndex:
            ai = tls.struct.AddressOfIndex - self.pref; loader |= set(range(ai, ai + 4))
        self.loader_rvas = loader
        self._rel = {}

    @classmethod
    def get(cls, name):
        if name not in cls._cache:
            cls._cache[name] = cls(name)
        return cls._cache[name]

    def relocated(self, base):
        if base not in self._rel:
            img = bytearray(self.image); d = (base - self.pref) & 0xffffffff
            if d:
                for r in self.relocs:
                    struct.pack_into('<I', img, r, (struct.unpack_from('<I', img, r)[0] + d) & 0xffffffff)
            self._rel = {base: bytes(img)}
        return self._rel[base]

    def diff(self, base, dump):
        """RVAs where dump differs from the relocated file image (4 KB chunk compare, per byte only inside a mismatch)."""
        img = self.relocated(base); n = min(len(img), len(dump)); out = set()
        for c in range(0, n, 0x1000):
            e = min(c + 0x1000, n)
            if img[c:e] != dump[c:e]:
                out.update(i for i in range(c, e) if img[i] != dump[i])
        return out - self.loader_rvas


def clean_image(name, base):
    return Clean.get(name).relocated(base)


def load_json():
    return json.load(open(os.path.join(ROOT, 'research', 'phase2i', 'patchspec_p1.json')))


class _Same:
    def code(self, m, r): return r
    def any(self, m, r): return r
    def data(self, m, r): return r


def translator():
    """JSON and hard-coded addresses are testbed-build RVAs. With L4D2_4P_PORT_FROM=<testbed game dir> (checking a
    spec ported by tools/port_spec.py) they are translated to the build in GAME with tools/port_map.py."""
    old = os.environ.get('L4D2_4P_PORT_FROM')
    if not old:
        return _Same()
    sys.path.insert(0, os.path.dirname(__file__))
    from port_map import Mapper
    return Mapper(old, GAME)


def check(W, T, S, M, dumps, js, expect_unpatched=False, log=print, stage='P1.1'):
    """dumps: {module: (base, image bytes)} for the modules to check (a subset is fine, e.g. at one entry stop).
    M: placements (manifest.txt, or built from a live process by tools/p11_launcher.py). Returns the problem list."""
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    problems = []
    X = translator()
    BASEMOD = {'CLIENT_BASE': 'client.dll', 'SERVER_BASE': 'server.dll'}
    cva = lambda m, va: X.any(m, int(va, 16) - PREF) + PREF   # JSON VA -> VA in GAME's build
    imgs, ranges = {}, {}
    for name, (base, dump) in dumps.items():
        cl = Clean.get(name); clean = cl.relocated(base)
        imgs[name] = (base, dump)
        ranges[name] = (base, base + cl.size)
        diff = cl.diff(base, dump)
        win = set()
        for w in (x for x in W if x['mod'] == name):
            win.update(range(w['rva'], w['rva'] + len(w['exp'])))
            exp = bytearray(w['exp'])
            for o in w['relocs']:
                struct.pack_into('<I', exp, o, (struct.unpack_from('<I', exp, o)[0] + base - PREF) & 0xffffffff)
            if bytes(clean[w['rva']:w['rva'] + len(exp)]) != bytes(exp):
                problems.append('%s+%x clean bytes != expected' % (name, w['rva']))
            want = bytes(exp) if expect_unpatched else apply(w['rep'], base + w['rva'], w['fix'], M)
            got = dump[w['rva']:w['rva'] + len(exp)]
            if got != want:
                problems.append('%s+%x site bytes %s != %s' % (name, w['rva'], got.hex(), want.hex()))
        if diff - win:
            problems.append('%s: %d changed bytes outside the write windows, first %s' % (name, len(diff - win), [hex(x) for x in sorted(diff - win)[:5]]))
        log('%-10s base %08x changed bytes %d, windows %d bytes' % (name, base, len(diff), len(win)))
    if expect_unpatched:
        assert not M['T'] or all(a == 0 for a, _ in M['T'].values()), 'trampolines placed in an unpatched run'
    else:
        for i, t in T.items():                                       # trampolines
            if t['mod'] not in imgs:
                continue
            addr, got = M['T'][i]
            want = apply(t['code'], addr, t['fix'], M)
            if got != want:
                problems.append('trampoline %d bytes differ' % i)
            lo, hi = ranges[t['mod']]
            for ins in md.disasm(got, addr):
                if (ins.mnemonic.startswith("j") or ins.mnemonic == "call") and ins.op_str.startswith("0x"):
                    tgt = int(ins.op_str, 16)
                    helper = tgt in (M['sym']['H_SV'], M['sym']['H_V345'], M['sym'].get('H_LAYOUT3'), M['sym'].get('H_PAD'), M['sym'].get('H_HUDCOND'))
                    if not (addr <= tgt < addr + len(got) or lo <= tgt < hi or (helper and ins.mnemonic == 'call')):
                        problems.append('trampoline %d: %s %s leaves trampoline and module' % (i, ins.mnemonic, ins.op_str))
            if sum(len(x.bytes) for x in md.disasm(got, addr)) != len(got):
                problems.append('trampoline %d does not decode completely' % i)
        for w in W:                                                  # site jmps
            if w['rep'][0] == 0xe9 and w['fix'] and w['mod'] in imgs:
                base, dump = imgs[w['mod']]
                ins = next(md.disasm(dump[w['rva']:w['rva'] + 5], base + w['rva']))
                tgt = int(ins.op_str, 16)
                if tgt not in {a for a, _ in M['T'].values()} | {M['sym']['H_SV'], M['sym']['H_V345']}:
                    problems.append('site %s+%x jmp to %x (no trampoline)' % (w['mod'], w['rva'], tgt))
        # M1/M2 semantics straight from the JSON (independent of the exporter's encoding)
        base, dump = imgs.get('client.dll', (None, None))
        clean = clean_image('client.dll', base) if base is not None else None
        st = nbias = 0
        rng = [x for x in js['merged_v2'] if x['kind'] == 'redirect_range' and stage in x['stage']]
        obj = [x for x in js['merged_v2'] if x['kind'] == 'relocate_object' and stage in x['stage']]
        for x in (rng + obj if base is not None else []):
            lo = int(x['lo'], 16)
            new = int(x['new_size_bytes'] if 'new_size_bytes' in x else x['new_size'], 16)
            copy = int(x['hi'], 16) - lo if 'hi' in x else int(x['old_size'], 16)
            addr, data = M['S'][st]
            if x.get('align') and addr % x['align']:
                problems.append('store %d misaligned' % st)
            if data != bytes(clean[lo - PREF:lo - PREF + copy]) + b'\0' * (new - copy):
                problems.append('store %d contents' % st)
            for r in x['ref_sites']:
                v = struct.unpack_from('<I', dump, cva('client.dll', r['site']) - PREF)[0]
                if v != addr + int(r['target'], 16) - lo:
                    problems.append('M1/M2 ref %s = %08x' % (r['site'], v))
            for e in x.get('end_ptr_sites', []):
                s0 = cva('client.dll', e['site']) - PREF
                n_ = e.get('elements_by_stage', {}).get(stage)       # phase2l: elements that exist in P1.1
                want_ = addr + (n_ * copy // 2 if n_ is not None else new)
                if n_ is not None and e['addend_by_stage'][stage] != n_ * copy // 2:
                    problems.append('end ptr %s addend != elements*stride' % e['site'])
                if want_ not in [struct.unpack_from('<I', dump, s0 + k)[0] for k in range(8)]:
                    problems.append('end ptr %s' % e['site'])
            for b in x.get('bias_sites', []):     # v4 field-offset bounds: store + (v - lo) [+ growth on the end side]
                v, add = int(b['value'], 16), b.get('addend_by_stage', {}).get(stage, b['addend'])
                grow = new - copy if b['note'].endswith('(new_size - old_size)') else 0
                if 'elements_by_stage' in b:
                    grow = (b['elements_by_stage'][stage] - 2) * copy // 2
                if add != v - lo + grow:
                    problems.append('bias %s addend %d != formula' % (b['site'], add))
                got = struct.unpack_from('<I', dump, cva('client.dll', b['site']) - PREF)[0]
                if got != (addr + v - lo + grow) & 0xffffffff:
                    problems.append('bias %s = %08x' % (b['site'], got))
                nbias += 1
            st += 1
        # Every new entry and M3 immediate straight from the JSON, keyed by entry id (no exporter in the path): the
        # site must equal its own replacement, and an E9 site must reach a trampoline equal to ITS OWN code + fixups.
        jsym = {'CLIENT_BASE': M['base'].get('client.dll'), 'SERVER_BASE': M['base'].get('server.dll'), 'SIDE_ARENA': M['sym']['SA'],
                'CTR_BASE': M['sym']['CT'], 'DLL_HELPER_SvSetupVisExtraSplit': M['sym']['H_SV'],
                'DLL_HELPER_Vf345ExtraSplit': M['sym']['H_V345'], 'DLL_HELPER_M6Alloc': M['sym'].get('H_M6')}
        for k_, x_ in enumerate(rng + obj):                       # STORE:<lo> = that block's store (P1.2 INIT)
            if k_ in M['S']:                                       # live launcher: stores exist once client.dll is placed
                jsym['STORE:' + x_['lo']] = M['S'][k_][0]

        def jres(code, dst, fixups, extra):
            buf = bytearray(code)
            for f in fixups:
                add = f['addend']
                bm = [BASEMOD[sy] for sy, sg in f['expr'] if sy in BASEMOD and sg == 1]
                if bm:
                    add = X.any(bm[0], add)
                v = add + sum(sg * (extra[sy] if sy in extra else jsym[sy]) for sy, sg in f['expr'])
                assert v % f['div'] == 0
                v //= f['div']
                if f['kind'] == 'rel32':
                    v -= dst + f['at'] + 4
                struct.pack_into('<I', buf, f['at'], v & 0xffffffff)
            return bytes(buf)
        nj = nt = 0
        for e in (x for x in js['entries'] if stage in x['stage'] and x['module'] in imgs):
            base, dump = imgs[e['module']]; rva = X.any(e['module'], int(e['rva'], 16))
            extra = {}
            if e.get('trampoline'):
                tgt = (base + rva + 5 + struct.unpack_from('<i', dump, rva + 1)[0]) & 0xffffffff
                extra['TRAMP:' + e['id']] = tgt
                tr_ = e.get('trampoline_by_stage', {}).get(stage, e['trampoline'])
                code = bytes.fromhex(tr_['code'])
                off = next((a - tgt for a, b in M['T'].values() if a == tgt), None)
                got = next((b for a, b in M['T'].values() if a == tgt), None)
                if dump[rva] != 0xe9 or got != jres(code, tgt, tr_['fixups'], extra):
                    problems.append('JSON: %s trampoline at %x is not its own code' % (e['id'], tgt))
                nt += off is not None
            want = jres(bytes.fromhex(e.get('replacement_by_stage', {}).get(stage, e['replacement'])), base + rva,
                        e['replacement_fixups'], extra)
            if dump[rva:rva + len(want)] != want:
                problems.append('JSON: %s site bytes' % e['id'])
            nj += 1
        for x in (x for x in js['merged_v2'] if x.get('m3_class') == 'slot_loop' and x['module'] in imgs):
            base, dump = imgs[x['module']]; rva = X.code(x['module'], int(x['rva'], 16))   # phase2l: slot-loop bound = the stage cap
            want_ = bytes.fromhex(x['expected'] if stage == 'P1.1' else x['new_by_stage'][stage])
            if dump[rva:rva + len(want_)] != want_:
                problems.append('JSON: M3 slot loop %s is not at the %s cap' % (x['va'], stage))
            nj += 1
        for x in (x for x in js['merged_v2'] if x['kind'] == 'immediate' and stage in x['stage'] and x['module'] in imgs):
            base, dump = imgs[x['module']]; rva = X.code(x['module'], int(x['rva'], 16))
            new = bytes.fromhex(x.get('new_by_stage', {}).get(stage, x['new']))
            if dump[rva:rva + len(new)] != new:
                problems.append('JSON: M3 %s' % x['va'])
            nj += 1
        log('JSON-direct: %d entries/immediates, %d own trampolines, %d M1 bias sites' % (nj, nt, nbias))
        # active-slot tripwire (not in the JSON): exactly one engine write, CSplitScreen vtable +0x18 -> helper
        # (+ FINAL only: the CONNECT userinfo mask 0x10192136 0x40200 -> 0x200, export_patch_spec.py; checked here)
        ew = [w for w in W if w['mod'] == 'engine.dll']
        E = lambda r: X.any('engine.dll', r)
        e_conn, e_je, e_mov, e_pad, e_vt = E(0x192136), E(0x18edb6), E(0x18edb8), E(0x1a308a), E(0x3673bc + 0x18)
        cw = [w for w in ew if w['rva'] == e_conn]
        if cw and 'engine.dll' in imgs:
            if imgs['engine.dll'][1][e_conn:e_conn + 4] != bytes.fromhex('00020000'):
                problems.append('connect mask: engine 0x10192136 not 00020000')
            log('connect mask: engine 0x10192136 -> 0x200')
        # FINAL only: ss_map reads sv_rcon_banpenalty's value (engine RVA 0x6734a8) instead of max players
        mw = [w for w in ew if w['rva'] in (e_je, e_mov)]
        if mw and 'engine.dll' in imgs and imgs['engine.dll'][1][e_je:e_je + 2] != b'\x90\x90':
            problems.append('ss_map: engine 0x1018edb6 je not nopped')
        if mw and 'engine.dll' in imgs:
            base, dump = imgs['engine.dll']
            if dump[e_mov:e_mov + 5] != b'\xa1' + struct.pack('<I', (base + 0x6734a8) & 0xffffffff):
                problems.append('ss_map: engine 0x1018edb8 not mov eax,[EB+0x6734a8]')
            log('ss_map: engine 0x1018edb8 -> mov eax,[%08x]' % (base + 0x6734a8))
        ew = [w for w in ew if w not in cw and w not in mw and w['rva'] != e_pad]   # PADJOIN site: trampoline checks above
        if 'engine.dll' in imgs:
            base, dump = imgs['engine.dll']
            got = struct.unpack_from('<I', dump, e_vt)[0]
            if [w['rva'] for w in ew] != [e_vt] or got != M['sym'].get('H_SLOT'):
                problems.append('tripwire: engine writes %s, vtable slot = %08x, H_SLOT = %s' % ([hex(w['rva']) for w in ew], got, M['sym'].get('H_SLOT')))
            log('tripwire: engine vtable 0x103673d4 -> %08x (H_SLOT)' % got)
        log('trampolines %d, stores %d, writes %d checked' % (len(T), st, len(W)))
    return problems


def main(spec, outdir, *flags):
    W, T, S = load_spec(spec)
    M = load_manifest(os.path.join(outdir, 'manifest.txt'))
    dumps = {n: (M['base'][n], open(os.path.join(outdir, n + '.img'), 'rb').read()) for n in FILES}
    stage = next(l.split()[2] for l in open(spec) if l.startswith('SPEC '))
    problems = check(W, T, S, M, dumps, load_json(), '--expect-unpatched' in flags, stage=stage)
    for p in problems[:40]:
        print('PROBLEM', p)
    print('CHECK %s (%d problems)' % ('FAIL' if problems else 'PASS', len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
