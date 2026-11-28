"""Export the P1.1 runtime patch spec (plain text, parsed by src/l4d2_4p/l4d2_4p.cpp). Read-only (reads DLL files).

Input: research/phase2i/patchspec_p1.json (key `merged_v2` holds the v4 M1-M3 set) + research/phase2j/verify_spec_p12.txt
(the verify gate, copied verbatim). Only entries whose stage list contains the requested stage are exported.

Records added after the verify records (hex without 0x, one per line):
  SPEC <sha256 of patchspec_p1.json> <stage>
  STORE <n> <module> <lo_rva> <copy_len> <new_size> <align>      new storage for M1 range / M2 object n:
        copy the module's in-memory bytes [lo, lo+copy_len) (file data + relocations), zero the rest
  TRAMP <n> <module> <code_hex> <fix>*                            trampoline n (placed by the runtime)
  W <module> <rva> <expected_hex> <reloc_offs|-> <repl_hex> <fix>* site write; expected = file bytes at the preferred
        base, the dwords at reloc_offs (comma list) get the load delta added before comparing.
        M1 writes: ref = S<n> + (target - lo); end pointer = S<n> + new_size; v4 field-offset bias site
        = S<n> + addend (signed: v - lo [+ new_size - old_size on the end side]; the same W/F record, no new type)
  CTR <n> <cap2_expected 0|1> <name>                              counter metadata
fix := F:<at>:<a|r>:<div>:<addend>:<term>[,<term>]   term := <sym>*<sign>   (addend is signed decimal)
  value = (sum sign*sym + addend) / div (exact); a = abs32, r = rel32 (value - (field address + 4))
  sym: CB (CLIENT_BASE) SB (SERVER_BASE) SA (SIDE_ARENA) CT (CTR_BASE) T<n> (trampoline n) S<n> (store n)
       H_SV (DLL_HELPER_SvSetupVisExtraSplit) H_V345 (DLL_HELPER_Vf345ExtraSplit) H_HUD (DLL_HELPER_HudSplitConditions)
       H_SLOT (helper_set_active_slot: the active-slot tripwire, not from the JSON, see TRIPWIRE below)
Usage: python export_patch_spec.py <stage P1.1|P1.2> <out.txt>"""
import collections, hashlib, json, os, struct, sys
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SPEC = os.path.join(ROOT, 'research', 'phase2i', 'patchspec_p1.json')
VERIFY = os.path.join(ROOT, 'research', 'phase2j', 'verify_spec_p12.txt')
GAME = r'D:/L4D2-4P-testbed/Left 4 Dead 2'
FILES = {'client.dll': 'left4dead2/bin/client.dll', 'server.dll': 'left4dead2/bin/server.dll', 'engine.dll': 'bin/engine.dll'}
PREF = 0x10000000
SYM = {'CLIENT_BASE': 'CB', 'SERVER_BASE': 'SB', 'SIDE_ARENA': 'SA', 'CTR_BASE': 'CT',
       'DLL_HELPER_SvSetupVisExtraSplit': 'H_SV', 'DLL_HELPER_Vf345ExtraSplit': 'H_V345',
       'DLL_HELPER_HudSplitConditions': 'H_HUD', 'DLL_HELPER_M6Alloc': 'H_M6'}
OWN_BASE = {'client.dll': 'CLIENT_BASE', 'server.dll': 'SERVER_BASE'}
DROPPED_V2 = {0x10759cd0, 0x10759d54, 0x1075afc8, 0x1075b0a0, 0x1075b0c4, 0x1075b0e4}   # SplitScreenConVarRef (B3)


class Img:
    def __init__(self, name):
        self.pe = pefile.PE(os.path.join(GAME, FILES[name]), fast_load=True)
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
        self.mem = self.pe.get_memory_mapped_image()
        self.relocs = sorted(e.rva for b in self.pe.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type == 3)
        self.rset = set(self.relocs)

    def dword(self, rva):
        return struct.unpack_from('<I', self.mem, rva)[0]


STORE_IX = {}   # M1/M2 block lo -> store index n (symbol STORE:<lo> in the JSON = S<n> in the text spec)


def fix_tok(f, tramp_ix, own):
    terms = []
    for sym, sign in f['expr']:
        if sym.startswith('TRAMP:'):
            t = 'T%d' % tramp_ix[sym[6:]]
        elif sym.startswith('STORE:'):
            t = 'S%d' % STORE_IX[int(sym[6:], 16)]
        else:
            assert sym in SYM, sym
            assert sym not in OWN_BASE.values() or sym == OWN_BASE[own], (sym, own)   # only the patched module's base
            t = SYM[sym]
        assert sign in (1, -1)
        terms.append('%s*%d' % (t, sign))
    assert f['kind'] in ('abs32', 'rel32') and f['div'] in (1, 2, 4, 8)
    return 'F:%x:%s:%d:%d:%s' % (f['at'], f['kind'][0], f['div'], f['addend'], ','.join(terms))


def main(stage, out):
    raw = open(SPEC, 'rb').read()
    s = json.loads(raw)
    img = {n: Img(n) for n in FILES}
    for n, p in FILES.items():                                   # the spec was generated for exactly these files
        if n == 'engine.dll':
            continue                                             # engine: checked by the verify gate (MODULE record)
        assert hashlib.sha256(open(os.path.join(GAME, p), 'rb').read()).hexdigest() == s['build'][n[:6] + '_sha256'], n
    m = [x for x in s['merged_v2'] if stage in x['stage']]
    rng = [x for x in m if x['kind'] == 'redirect_range']
    obj = [x for x in m if x['kind'] == 'relocate_object']
    imm = [x for x in m if x['kind'] == 'immediate']
    # v4 identity (docs/phase2i-patchspec.md section 11): v3 82/552/8 + 2/7/74, plus end pointer 0x10230823, 4 bias
    # sites (0x10507b07 = the P1.1 run 1 crash bound) and 3 static dtor counters
    assert (len(rng), sum(len(x['ref_sites']) for x in rng), sum(len(x['end_ptr_sites']) for x in rng)) == (82, 552, 9)
    # phase2l: M3 = 13 object counts (all stages) + 64 slot loops (bound = stage cap: absent in P1.1, 3 in P1.2)
    allimm = [x for x in s['merged_v2'] if x['kind'] == 'immediate' and x['module'] == 'client.dll']
    assert sorted(collections.Counter(x['m3_class'] for x in allimm).items()) == [('object_count', 13), ('slot_loop', 64)]
    assert all(x['m3_class'] == 'object_count' for x in imm) or stage != 'P1.1'
    assert (len(obj), sum(len(x['ref_sites']) for x in obj), len(imm)) == ({'P1.1': 2, 'P1.2': 3}[stage], 7,
                                                                          {'P1.1': 13, 'P1.2': 77}[stage])
    # run 8: P1.2's third object is the zero table LEAF_SPLIT_HI (copy 0, no refs), last so P1.1 indices do not move
    zt = [x for x in obj if x.get('p1_group') == 'M2Z']
    assert len(zt) == {'P1.1': 0, 'P1.2': 1}[stage] and (not zt or (obj[-1] is zt[0] and zt[0]['old_size'] == '0x0'
                                                                    and not zt[0]['ref_sites']))
    bias = {int(b['site'], 16): (b, x) for x in rng for b in x.get('bias_sites', [])}
    assert sorted(bias) == [0x10507b07, 0x1051e38f, 0x10521f9f, 0x105254ff], sorted(map(hex, bias))
    assert not any(x.get('bias_sites') for x in obj)
    assert not DROPPED_V2 & {int(x['lo'], 16) for x in rng}, 'v2 SplitScreenConVarRef range present'
    assert all(x['module'] == 'client.dll' for x in m)
    lines = open(VERIFY).read().rstrip('\n').split('\n')
    lines.append('SPEC %s %s' % (hashlib.sha256(raw).hexdigest(), stage))
    # SIDEPAGE <page> 1: side-arena pages the DLL makes read/write (default no-access). P1.2 (cap 3) opens the
    # slot-2 page of every group; slot-3 pages stay no-access in every stage below FINAL. P1.1 opens none.
    grp = s['layout']['side_arena']['groups']
    s2 = sorted(g['slot2_page'] for g in grp.values()); s3 = {g['slot3_page'] for g in grp.values()}
    assert not set(s2) & s3 and len(set(s2)) == len(s2)
    side = s2 if stage == 'P1.2' else []
    assert not set(side) & s3
    lines += ['SIDEPAGE %x 1' % pg for pg in side]
    windows = []                                                 # (module, rva, len) for the overlap check

    def W(mod, rva, expected, relocoffs, repl, fixes=()):
        assert len(expected) == len(repl)
        im = img[mod]
        assert im.mem[rva:rva + len(expected)] == expected, ('file bytes', mod, hex(rva))
        rs = sorted(o for o in range(-3, len(expected)) if rva + o in im.rset)
        assert all(o >= 0 and o + 4 <= len(expected) for o in rs) and rs == sorted(relocoffs), ('reloc', mod, hex(rva), rs, relocoffs)
        windows.append((mod, rva, len(expected)))
        lines.append('W %s %x %s %s %s%s' % (mod, rva, expected.hex(), ','.join('%x' % o for o in relocoffs) or '-',
                                            repl.hex(), ''.join(' ' + f for f in fixes)))

    # M1 / M2: stores and reference rewrites
    st = 0
    STORE_IX.update({int(x['lo'], 16): k for k, x in enumerate(rng + obj)})
    for x in rng + obj:
        lo = int(x['lo'], 16)
        if x['kind'] == 'redirect_range':
            hi = int(x['hi'], 16); new = int(x['new_size_bytes'], 16); align = 4
            assert new == 2 * (hi - lo)
        else:
            hi = lo + int(x['old_size'], 16); new = int(x['new_size'], 16); align = x.get('align', 4)
        im = img['client.dll']
        for r in im.relocs:                                      # no pointer inside the block into the block itself
            if lo - PREF <= r < hi - PREF:
                assert not lo <= im.dword(r) < hi, ('self pointer', hex(lo), hex(r))
        lines.append('STORE %d client.dll %x %x %x %x' % (st, lo - PREF, hi - lo, new, align))
        for ref in x['ref_sites']:
            site, tgt = int(ref['site'], 16) - PREF, int(ref['target'], 16)
            assert lo <= tgt < hi and im.dword(site) == tgt
            W('client.dll', site, struct.pack('<I', tgt), [0], b'\0' * 4, ['F:0:a:1:%d:S%d*1' % (tgt - lo, st)])
        for e in x.get('end_ptr_sites', []):
            site = int(e['site'], 16) - PREF
            hits = [k for k in range(8) if im.dword(site + k) == hi]
            assert len(hits) == 1 and site + hits[0] in im.rset, ('end ptr', e['site'], hits)
            # phase2l run 6: the end bound covers only the elements that exist at this stage (cap*stride for a
            # range filled per slot; new size for a ctor-built range)
            ea = e['addend_by_stage'][stage]
            assert ea in (new, e['elements_by_stage'][stage] * (hi - lo) // 2) and ea <= new, ('end addend', e['site'])
            W('client.dll', site + hits[0], struct.pack('<I', hi), [0], b'\0' * 4, ['F:0:a:1:%d:S%d*1' % (ea, st)])
        for b in x.get('bias_sites', []):                        # v4 field-offset bounds / biased pointers
            site, v = int(b['site'], 16) - PREF, int(b['value'], 16)
            add = b.get('addend_by_stage', {}).get(stage, b['addend'])
            assert im.dword(site) == v and site in im.rset and not lo <= v < hi, ('bias', b['site'])
            grow = add - (v - lo)
            assert 0 <= grow <= new - (hi - lo) and grow % ((hi - lo) // 2) == 0 and (v >= hi or grow == 0), \
                ('bias addend', b['site'], add)
            W('client.dll', site, struct.pack('<I', v), [0], b'\0' * 4, ['F:0:a:1:%d:S%d*1' % (add, st)])
        st += 1
    for x in imm:                                                # M3 (slot loops: the stage's own bound)
        W(x['module'], int(x['rva'], 16), bytes.fromhex(x['expected']), [],
          bytes.fromhex(x.get('new_by_stage', {}).get(stage, x['new'])))
    # new entries (M3S, M4, M5, M6, M7, M8; M9/HUD by stage)
    ents = [e for e in s['entries'] if stage in e['stage']]
    tramp_ix = {e['id']: i for i, e in enumerate(x for x in ents if x.get('trampoline'))}

    def tramp_of(e):     # P1.2: trampolines trap a slot >= 3 (the cap); P1.1 keeps the run-7 bytes (trap >= 4)
        return e.get('trampoline_by_stage', {}).get(stage, e.get('trampoline'))
    if stage == 'P1.2':
        groups = collections.Counter(e['group'] for e in ents)
        assert (groups['M9'], groups['M10'], groups['M3P'], groups['INIT'], groups['M6P'], groups['M3L'],
                groups['M4P'], groups['M4U'], groups['M3V'], groups['M4L'], groups['M3G']) == (1, 9, 2, 6, 13, 4, 5, 1, 2, 4, 4), groups  # run 9: M3G 4 (CLocatorPanel[slot] bounds)
        # run 8: M3V 2 (ent+0x160 end masks), M4L 4 (leaf-system split draw mask bits 2-3)   # run 6: M3L+2, M4P 3, M4U 1  # M3L 2: CInput Init_All / Shutdown_All (run 3); INIT 5: + TP tail (run 4)  # INIT 4: CViewRender + run 2 (0x10506520, 0x10507a60, 0x101c81a0)
        assert all(e['replacement'] == 'e800000000' and e['replacement_fixups'][0]['expr'] == [['DLL_HELPER_M6Alloc', 1]]
                   and e['expected'][:2] == 'e8' for e in ents if e['group'] == 'M6P')
        assert sum(1 for e in ents if e['id'].startswith('M7.G15.')) == 2
        assert all('trampoline_by_stage' in e for e in ents if e.get('trampoline') and e['group'] in ('M4', 'M7'))
        assert all(x.get('m3_class') != 'slot_loop' or x['new_by_stage']['P1.2'].endswith('03') for x in imm)
        assert all(e['addend_by_stage']['P1.2'] <= int(x['new_size_bytes'], 16) for x in rng
                   for e in x.get('end_ptr_sites', []))
    else:
        assert not any(e['group'] in ('M10', 'M3P', 'INIT', 'M9', 'M6P', 'M3L', 'M4P', 'M4U', 'M3V', 'M4L', 'M3G') or
                       e['id'].startswith('M7.G15.')
                       for e in ents)
    for e in ents:
        if e.get('trampoline'):
            t = tramp_of(e)
            lines.append('TRAMP %d %s %s%s' % (tramp_ix[e['id']], e['module'], t['code'],
                                              ''.join(' ' + fix_tok(f, tramp_ix, e['module']) for f in t['fixups'])))
    for e in ents:
        W(e['module'], int(e['rva'], 16), bytes.fromhex(e['expected']), e['expected_reloc_offsets'],
          bytes.fromhex(e.get('replacement_by_stage', {}).get(stage, e['replacement'])),
          [fix_tok(f, tramp_ix, e['module']) for f in e['replacement_fixups']])
    # TRIPWIRE (runtime-owned, docs/phase2l-p11-hud-regression.md): CSplitScreen vtable 0x103673bc slot +0x18
    # (SetActiveSplitScreenPlayerSlot, 0x10082ff0) -> DLL helper that terminates on slot >= max split players.
    eng = img['engine.dll']; vt_slot = 0x3673bc + 0x18
    assert eng.dword(vt_slot) == 0x10082ff0 and vt_slot in eng.rset
    assert eng.mem.count(struct.pack('<I', 0x10082ff0)) == 1, 'SetActiveSplitScreenPlayerSlot referenced elsewhere'
    W('engine.dll', vt_slot, struct.pack('<I', 0x10082ff0), [0], bytes(4), ['F:0:a:1:0:H_SLOT*1'])
    # LAYOUT (runtime-owned, P1.2+, docs/phase2n-splitscreen-layout.md): the 3-player branch of
    # VGUI_UpdateScreenSpaceBounds 0x101b3450 (0x101b35f6..0x101b366e; native: P1 top centre, P2/P3 bottom) is replaced
    # by a call to the DLL helper H_LAYOUT3(slots[], x, y, w, h), which writes the rect table 0x107a2020 (T or 2x2), then
    # continues at the common exit 0x101b36e4. Registers at 0x101b35f6: esi = slot list, ebx = x, edi = w,
    # [ebp+0x10] = y, [ebp+0x18] = h (from the function head 0x101b3456..0x101b346b).
    if stage != 'P1.1':
        cli = img['client.dll']; site3 = 0x1b35f6
        assert cli.mem[site3:site3 + 5] == bytes.fromhex('8bc7992bc2'), 'layout site bytes'           # mov eax,edi; cdq; sub eax,edx
        assert cli.mem[0x1b36e4:0x1b36e8] == bytes.fromhex('837df400'), 'layout exit'                  # cmp dword ptr [ebp-0xc],0
        t_lay = len(tramp_ix)
        # push [ebp+0x18]; push edi; push [ebp+0x10]; push ebx; push esi; call H_LAYOUT3; add esp,0x14; jmp CB+0x1b36e4
        lines.append('TRAMP %d client.dll ff751857ff75105356e80000000083c414e900000000 F:a:r:1:0:H_LAYOUT3*1 F:12:r:1:%d:CB*1'
                     % (t_lay, 0x1b36e4))
        W('client.dll', site3, bytes.fromhex('8bc7992bc2'), [], bytes.fromhex('e900000000'), ['F:1:r:1:0:T%d*1' % t_lay])
        # CSplitScreenLetterBox::GetSettings 0x101b2d70 knows only the 2-player modes (non-widescreen horizontal,
        # widescreen horizontal, widescreen vertical). With 3 players it returned the 2-player vertical setting and
        # 0x101b2ed0 pillarboxed every 3D view to ~0.889 inside its rect (run 10). `cmp [edi+0x64],1 / je no-letterbox`
        # (0x101b2d80; [edi+0x64] = 0x106deb9c = active split players) becomes `cmp ..,2 / jne`: letterbox only for
        # exactly 2 players, as natively; 1 player unchanged; 3-4 players draw the whole rect.
        assert cli.mem[0x1b2d80:0x1b2d8a] == bytes.fromhex('837f64010f84bf000000'), 'letterbox count check'
        W('client.dll', 0x1b2d83, bytes.fromhex('010f84'), [], bytes.fromhex('020f85'))
    # counters: index = CTR_BASE addend / 4 of the entry's trampoline
    cap2 = {}
    for e in ents:
        for f in (tramp_of(e) or {}).get('fixups', []):
            if any(sy == 'CTR_BASE' for sy, _ in f['expr']):
                assert f['addend'] % 4 == 0
                # P1.1: none may count. P1.2 (cap 3): every counter of a P1.2 trampoline counts slot-2 traffic
                # (M4 split storage, M7 guards = player 3's disabled features); slot 3 traps (ud2) instead.
                cap2[f['addend'] // 4] = bool(e.get('cap2_hits_expected')) if stage == 'P1.1' else True
    for i, name in enumerate(s['counters']):
        lines.append('CTR %x %d %s' % (i, int(cap2.get(i, False)), name.replace(' ', '_')))
    # P1.1: only the three 0x1025dce0 unlink sites (M4.loop 0x1025f671); G5 is gone with the rumble slot loop
    # P1.1: no counter may move (phase2l run 6: the M4.loop unlink follows the cap, so 0x1025dce0 is not reached)
    assert sum(cap2.values()) == 0 and len(cap2) == 84 if stage == 'P1.1' else len(cap2) == len(s['counters'])
    # no two writes overlap
    windows.sort()
    for a, b in zip(windows, windows[1:]):
        assert a[0] != b[0] or a[1] + a[2] <= b[1], ('overlap', a, b)
    open(out, 'w', newline='\n').write('\n'.join(lines) + '\n')
    print(out, 'stores', st, 'tramps', len(tramp_ix), 'writes', len(windows), 'counters', len(s['counters']))


if __name__ == '__main__':
    main(*sys.argv[1:3])
