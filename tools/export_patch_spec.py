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
  sym: CB (CLIENT_BASE) SB (SERVER_BASE) EB (engine.dll load address) SA (SIDE_ARENA) CT (CTR_BASE) T<n> (trampoline n) S<n> (store n)
       H_SV (DLL_HELPER_SvSetupVisExtraSplit) H_V345 (DLL_HELPER_Vf345ExtraSplit) H_HUD (DLL_HELPER_HudSplitConditions)
       H_SLOT (helper_set_active_slot: the active-slot tripwire, not from the JSON, see TRIPWIRE below)
       H_PAD (helper_pad_slot: engine pad event observer, FINAL, see PADJOIN)
       H_HUDCOND (helper_hudcond: per-view HudLayout.res conditions, P1.2+, see HUDCOND)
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
    assert (len(obj), sum(len(x['ref_sites']) for x in obj), len(imm)) == ({'P1.1': 2, 'P1.2': 8, 'FINAL': 8}[stage], {'P1.1': 7, 'P1.2': 60, 'FINAL': 60}[stage],   # P4 run 3: + SOUNDSCAPE_SYSTEM (39 refs)
                                                                          {'P1.1': 13, 'P1.2': 77, 'FINAL': 77}[stage])
    # run 8: P1.2's third object is the zero table LEAF_SPLIT_HI (copy 0, no refs), last so P1.1 indices do not move
    zt = [x for x in obj if x.get('p1_group') == 'M2Z']
    assert len(zt) == {'P1.1': 0, 'P1.2': 1, 'FINAL': 1}[stage] and (not zt or (obj[-6] is zt[0] and zt[0]['old_size'] == '0x0'
                                                                    and not zt[0]['ref_sites']))
    # run 10: P1.2's fourth object (last) is PRED_SHOWERROR_LINE (cl_showerror int[2] -> 4, 2 refs)
    assert stage == 'P1.1' or [(x['p1_group'], x['lo']) for x in obj[-5:]] == [
        ('M2S', '0x10782a38'), ('M2R', '0x10730218'), ('M2R', '0x10732f5c'), ('M2J', '0x10758e80'), ('M2N', '0x10733778')]   # run 17: joystick last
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
    side = s2 if stage == 'P1.2' else (sorted(s2 + list(s3)) if stage == 'FINAL' else [])   # P4: all pages RW
    assert stage == 'FINAL' or not set(side) & s3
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
    if stage in ('P1.2', 'FINAL'):
        groups = collections.Counter(e['group'] for e in ents)
        assert (groups['M9'], groups['M10'], groups['M3P'], groups['INIT'], groups['M6P'], groups['M3L'],
                groups['M4P'], groups['M4U'], groups['M3V'], groups['M4L'], groups['M3G'], groups['M4C'], groups['M6C'],
                groups['M4R'], groups['M4X'], groups['M6X'], groups['M3N']) == (1, 9, 2, 7, 13, 4, 5, 1, 6, 4, 4, 26, 1, 11, 187, 2, 6), groups  # P4 run 3: M3N 6 (soundscape block loops)  # P4 run 2: M3V 6 (+4 m_ShadowBits end masks)  # run 12: M4X 187 / M6X 2 / INIT +1 (CClient_Precipitation per-viewer block)  # run 11: M4R 11 (rumble)  # run 10: M4C 26 / M6C 1 (C_ColorCorrection per-slot block)  # run 9: M3G 4 (CLocatorPanel[slot] bounds)
        # run 8: M3V 2 (ent+0x160 end masks), M4L 4 (leaf-system split draw mask bits 2-3)   # run 6: M3L+2, M4P 3, M4U 1  # M3L 2: CInput Init_All / Shutdown_All (run 3); INIT 5: + TP tail (run 4)  # INIT 4: CViewRender + run 2 (0x10506520, 0x10507a60, 0x101c81a0)
        assert all(e['replacement'] == 'e800000000' and e['replacement_fixups'][0]['expr'] == [['DLL_HELPER_M6Alloc', 1]]
                   and e['expected'][:2] == 'e8' for e in ents if e['group'] == 'M6P')
        assert sum(1 for e in ents if e['id'].startswith('M7.G15.')) == 2
        assert all('trampoline_by_stage' in e for e in ents if e.get('trampoline') and e['group'] in ('M4', 'M7'))
        assert all(x.get('m3_class') != 'slot_loop' or x['new_by_stage'][stage].endswith(
            {'P1.2': '03', 'FINAL': '04'}[stage]) for x in imm)
        assert all(e['addend_by_stage'][stage] <= int(x['new_size_bytes'], 16) for x in rng
                   for e in x.get('end_ptr_sites', []))
    else:
        assert not any(e['group'] in ('M10', 'M3P', 'INIT', 'M9', 'M6P', 'M3L', 'M4P', 'M4U', 'M3V', 'M4L', 'M3G', 'M4C', 'M6C', 'M4R', 'M4X', 'M6X', 'M3N') or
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
    # HUDCOND (P1.2+, docs/phase2i-patchspec.md section 17): the three builders of the HUD .res "conditions"
    # (0x101e1680 scripts/HudLayout.res, 0x102cc8xx, 0x102e1dxx) know only the 2-player shapes: ss_verticalsplit ->
    # vertical + left/right, else horizontal + (slot 0 ? top : bottom). With 3-4 players a quadrant (same aspect as the
    # whole screen) got the wide-strip layout (CHudTeamDisplay ypos c-59 = teammate bars in the middle; slot 0 "top",
    # the others "bottom"). Trampoline at the builder's ss_verticalsplit step: fewer than 3 valid rects (CBitVec
    # 0x107a2184) -> original code. Else, from the rect table 0x107a2020 (x, y, w, h; stride 0x14): another rect with
    # the same y and w = quadrant -> only if_split_screen_active (single-player positions inside the quadrant);
    # otherwise (the wide strip of the 3-player T) -> the horizontal branch. Reads only; eax/ecx/edx are dead there.
    # 2026-12-02 (user report, p4_menu20): the stock horizontal layout itself is the problem. CHudTeamDisplay
    # `if_split_screen_horizontal { ypos c-59 }` puts ONE teammate strip at the centre of the whole screen, across the
    # split line; every view below the top one draws it outside its own rect, clipped (2-player bottom view and the
    # 3-player strip had no teammate panels). Now: 2+ valid rects -> every view gets only if_split_screen_active (the
    # single-player layout inside its own rect, what 4 players already used); 1 view -> original code. The quad test
    # is kept but both of its exits go to the active-only branch.
    if stage != 'P1.1':
        cli = img['client.dll']
        code = bytes.fromhex(
            'a100000000' '83e00f' '8d48ff' '85c8' '9090909090' '744e'         # valid bits: fewer than 2 -> orig
            '8b0d00000000' '8b01' 'ff90f8010000' '83f804' '733b'              # active slot (engine vf 0x1f8)
            '8d0480' '8d048500000000' '53' '8b5004' '8b5808' 'b900000000'     # eax = my rect, edx = y, ebx = w
            '39c1' '740a' '395104' '7505' '395908' '7411'                     # another rect, same y and w -> quad
            '83c114' '81f900000000' '72e7'
            '5b' 'e900000000'                                                 # wide strip: horizontal branch
            '5b' 'e900000000')                                                # quad: conditions = active only
        assert len(code) == 0x62
        for n_h, (site, old, horiz, quad) in enumerate((
                (0x1e1724, '689c7a5810', 0x1e177a, 0x1e17cd),                 # push "ss_verticalsplit"
                (0x2cc8e1, '689c7a5810', 0x2cc943, 0x2cc988),
                (0x2e1da5, 'b990ab7c10', 0x2e1df3, 0x2e1e2a))):               # mov ecx, offset ConVarRef
            old = bytes.fromhex(old)
            assert cli.mem[site:site + 5] == old and site + 1 in cli.rset, ('hudcond site', hex(site))
            hz = horiz + 0x12 if cli.mem[horiz:horiz + 2] == bytes.fromhex('6a2c') else horiz   # inline KeyValues alloc first
            assert cli.mem[hz] == 0x68 and cli.dword(hz + 1) == 0x1058f490, ('hudcond horizontal', hex(horiz))
            assert cli.mem[0x1b2c77:0x1b2c7e] == bytes.fromhex('85148d84217a10'), 'valid bits'
            t_h = len(tramp_ix) + 1 + n_h
            fx = ['F:1:a:1:%d:CB*1' % 0x7a2184, 'F:16:a:1:%d:CB*1' % 0x735e3c, 'F:2d:a:1:%d:CB*1' % 0x7a2020,
                  'F:39:a:1:%d:CB*1' % 0x7a2020, 'F:50:a:1:%d:CB*1' % 0x7a2070, 'F:58:r:1:%d:CB*1' % quad,   # was horiz
                  'F:5e:r:1:%d:CB*1' % quad, 'F:63:a:1:%d:CB*1' % (struct.unpack('<I', old[1:])[0] - PREF),
                  'F:68:r:1:%d:CB*1' % (site + 5)]
            if n_h == 0:   # HudLayout.res builder: per-view top/bottom/left/right conditions from the runtime helper
                # push esi; call H_HUDCOND; add esp,4; test eax,eax; jnz CB+quad (load .res); push "ss_verticalsplit"; jmp site+5
                assert cli.mem[0x1e17c4:0x1e17ca] == bytes.fromhex('56e8c6f6ffff'), 'AddCondition 0x101e0e90 call'
                fx = ['F:2:r:1:0:H_HUDCOND*1', 'F:d:r:1:%d:CB*1' % quad,
                      'F:12:a:1:%d:CB*1' % (struct.unpack('<I', old[1:])[0] - PREF), 'F:17:r:1:%d:CB*1' % (site + 5)]
                lines.append('TRAMP %d client.dll 56e80000000083c40485c00f850000000068' '00000000' 'e900000000 %s' % (t_h, ' '.join(fx)))
            else:
                lines.append('TRAMP %d client.dll %s %s' % (t_h, (code + old[:1] + bytes(4) + b'\xe9' + bytes(4)).hex(), ' '.join(fx)))
            W('client.dll', site, old, [1], bytes.fromhex('e900000000'), ['F:1:r:1:0:T%d*1' % t_h])
        # SHADOWRELIST (P1.2+, section 17; a vanilla fault that 3-4 views make common): CVisibleShadowList::EnumShadow
        # 0x100cc360 lists a shadow once per frame (m_nRenderFrame, ClientShadow_t +0x9c; its only reader). When the
        # first view to list it is one whose slot bit is clear (a player's own shadow in the own view),
        # DrawRenderToTextureShadow 0x100d0b70 returns at 0x100d0bbc without rendering, and no later view lists it
        # again: the other players see a stale texture. Trampoline: on that early return, m_nRenderFrame = -1 (its
        # CreateShadow init value 0x100d4544), so the next view lists it again.
        s_sh = 0xd0bb5
        assert cli.mem[s_sh:s_sh + 13] == bytes.fromhex('85bc96a80000000f848e000000'), 'shadow relist site'
        assert cli.mem[0xcc3e6:0xcc3ec] == bytes.fromhex('8b969c000000') and cli.mem[0xd4544:0xd454e] == bytes.fromhex('c7869c000000ffffffff')
        t_s = len(tramp_ix) + 4
        lines.append('TRAMP %d client.dll 85bc96a80000000f8500000000c7869c000000ffffffffe900000000 F:9:r:1:%d:CB*1 F:18:r:1:%d:CB*1'
                     % (t_s, 0xd0bc2, 0xd0c50))
        W('client.dll', s_sh, bytes.fromhex('85bc96a8000000'), [], bytes.fromhex('e900000000cccc'), ['F:1:r:1:0:T%d*1' % t_s])
    # CONNECT (FINAL only, docs/phase2i-patchspec.md section 16): SendConnectPacket 0x100563a0 serialises each split
    # slot's ConVar list into a 1200-byte bf_write; the Steam cert follows. 0x101920f0 selects slot k>0 ConVars by
    # IsFlagSet(0x40200) (an OR test), so every FCVAR_SS_ADDED clone (~300 bytes per slot) is sent. With 4 users the
    # buffer overflows before the cert length and the server rejects "STEAM certificate length error! 0/2048"
    # (P4 run 1). Mask 0x40200 -> 0x200: slot k>0 sends only USERINFO clones, as slot 0 does (clones keep USERINFO:
    # vstdlib 0x10001f50 flags & ~0x8000 | 0x40000). Disables only: non-USERINFO clones are no longer sent (all 4
    # callers of 0x101920f0: connect 0x1005654f and the userinfo updates 0x10093257, 0x101856b0, 0x101959dd).
    if stage == 'FINAL':
        eng_mask = 0x192130
        assert eng.mem[eng_mask - 0x0a:eng_mask + 10] == bytes.fromhex(
            'c785ecfdffff00800000c785f0fdffff00020400'), 'connect userinfo mask'   # mov [ebp-0x214],0x8000; mov [ebp-0x210],0x40200
        assert eng.mem.count(bytes.fromhex('c785f0fdffff00020400')) == 1
        W('engine.dll', eng_mask + 6, bytes.fromhex('00020400'), [], bytes.fromhex('00020000'))
        # SS_MAP (FINAL only, docs/phase3-local-coop-lobby.md section 9): ss_map 0x10197610 passes the engine max-players
        # global [0x1042ffc0] (1 in this build, so unpatched ss_map always does a plain connect) to
        # `connect_splitscreen localhost:%d %d`. Read sv_rcon_banpenalty's int value instead (ConVar 0x10673478, flags
        # 0x80000 FCVAR_RELEASE so the console/menu can set it, m_nValue 0x106734a8; ss_voice_hearpartner has flags 0 and
        # is hidden from the console in this build, menu test p4_menu1): the menu sets it to 2/3/4;
        # 0/1 falls through to plain connect (the following cmp eax,1 / jle). Absolute engine address: EB + RVA, because
        # W replacement bytes are copied raw (only expected bytes get the load delta).
        s_ssm = 0x18edb8
        assert eng.mem[s_ssm - 6:s_ssm + 10] == bytes.fromhex('807d14007424a1c0ff421083f8017e1a'), 'ss_map max-players read'
        assert eng.mem.count(bytes.fromhex('807d14007424a1c0ff421083f8017e1a')) == 1   # 'a1c0ff4210' alone occurs 7 times
        assert eng.mem[0x33f892 - 40:0x33f892 + 5].endswith(bytes.fromhex('6800000800683c2d35106840ca3710b978346710')) and eng.mem[0x37ca40:0x37ca53] == b'sv_rcon_banpenalty\x00'   # ConVar ctor: name, flags 0x80000
        W('engine.dll', s_ssm, bytes.fromhex('a1c0ff4210'), [1], bytes.fromhex('a100000000'), ['F:1:a:1:%d:EB*1' % 0x6734a8])
        # ...and drop `je` at 0x1018edb6 (cmp byte [ebp+0x14],0): in the PC build its split-screen flag is always 0
        # (helper 0x10195550 clears bits 8|2; host-state +0x329 has no writer), so the patched read was never reached
        # (menu run p4_menu2). Callers of 0x1018ea70: 0x1019eed3, 0x101a030a (local starts only). Carrier 0/1 = plain
        # connect as before. shortcut: the carrier keeps its value, so a later `map` in the same process also joins N.
        W('engine.dll', s_ssm - 2, bytes.fromhex('7424'), [], bytes.fromhex('9090'))
        # PADJOIN (FINAL only, docs/phase3-local-coop-lobby.md section 12, step 1 = observe): engine Key_Event 0x101a3020
        # sends every pad button (XInput 0x72..0x131, Steam Input 0x132..0x2a1) through `push esi(code); call 0x101a2470
        # (code -> slot); add esp,4` at 0x101a308a, then 0x101a2ee0(slot, code, down, ev) dispatches it (menu and game).
        # Trampoline: push ebx(ev); push esi(code); call H_PAD; add esp,8; test eax,eax; jl EB+0x1a30a4 (Key_Event's
        # epilogue pop edi/esi/ebx/ebp; ret: same stack as at 0x1a3093, so the event is dropped); jmp EB+0x1a3093
        # (mov edi,eax). H_PAD returns the stock slot, or -1 for a guest pad's event while the local co-op lobby is up.
        s_pad = 0x1a308a
        assert eng.mem[s_pad:s_pad + 11] == bytes.fromhex('56e8e0f3ffff83c4048bf8') and eng.mem[0x1a3024:0x1a302e] == bytes.fromhex('8b5d08833b01568b7308')
        assert eng.mem[0x1a30a4:0x1a30a9] == bytes.fromhex('5f5e5b5dc3'), 'Key_Event epilogue'
        t_pad = len(tramp_ix) + 5                                                  # after LAYOUT, HUDCOND x3, SHADOWRELIST
        lines.append('TRAMP %d engine.dll 5356e80000000083c40885c00f8c00000000e900000000 F:3:r:1:0:H_PAD*1 F:e:r:1:%d:EB*1 F:13:r:1:%d:EB*1'
                     % (t_pad, 0x1a30a4, 0x1a3093))
        W('engine.dll', s_pad, bytes.fromhex('56e8e0f3ffff83c404'), [], bytes.fromhex('e90000000090909090'), ['F:1:r:1:0:T%d*1' % t_pad])
        # FREEZERESET (FINAL only, run p4_hudrepro1 2026-12-07; user report: players 3-4 green/black after a chapter
        # change): CViewRender::LevelInit 0x101b9e80 (vtable 0x1058ca6c) clears the freeze-frame params {take, until}
        # (+0x41c, stride 8) for slots 0-1 only (unrolled). The VR_41C side copies of slots 2-3 kept the "until" time
        # the end-of-map FreezeFrame set (live read: 172.3 for both, 0 for slots 0-1), so after every level change
        # those views drew the stale freeze-frame texture instead of the world until the new map's clock passed it.
        # Trampoline at the slot-0 byte store (eax = 0 from 0x101ba0a0): also zero the 0x10-byte VR_41C side group.
        s_fr = 0x1ba0ae; g41 = s['layout']['side_arena']['groups']['VR_41C']; off41 = int(g41['side_off'], 16)
        assert g41['size'] == '0x10' and g41['object_range'] == '0x41c-0x42c'
        assert cli.mem[0x1ba0a0:0x1ba0a2] == bytes.fromhex('33c0'), 'freeze reset: eax = 0'
        assert cli.mem[s_fr:s_fr + 14] == bytes.fromhex('88861c040000f30f118620040000'), 'freeze reset site'
        assert cli.dword(0x58ca6c) == PREF + 0x1b9e80, 'CViewRender::LevelInit vtable entry'
        t_fr = t_pad + 1
        # mov [esi+0x41c],al; mov [SA+off..+0xc],eax x4; jmp CB+0x1ba0b4
        lines.append('TRAMP %d client.dll 88861c040000a300000000a300000000a300000000a300000000e900000000 %s F:1b:r:1:%d:CB*1'
                     % (t_fr, ' '.join('F:%x:a:1:%d:SA*1' % (7 + 5 * k, off41 + 4 * k) for k in range(4)), s_fr + 6))
        W('client.dll', s_fr, bytes.fromhex('88861c040000'), [], bytes.fromhex('e900000000cc'), ['F:1:r:1:0:T%d*1' % t_fr])
        # SCINVERT (FINAL only, user report 2026-12-07: "reverse gamepad up-down axis" from the Start menu did nothing).
        # A pad that comes through the Steam Input API is read by 0x101367xx (JoystickCamera action). It applies
        # joy_pitchsensitivity / joy_yawsensitivity per slot ([edi*8 + 0x1075e354 / 0x1075e374]) but never joy_inverty;
        # only the XInput path (0x101305bb) does. Trampoline at the pitch `fchs; fstp [ebp-0x168]` (0x10136a90): negate
        # once more when that slot's joy_inverty (SplitScreenConVarRef 0x10759d30, entry ptr +4, int value +0x30) is set.
        # A ref the XInput path has not initialised yet is null and is skipped.
        s_iv = 0x136a90
        assert cli.mem[s_iv:s_iv + 16] == bytes.fromhex('d9e0d99d98fefffff30f108598feffff'), 'sc invert site'
        assert cli.mem[0x1305ba:0x1305c4] == bytes.fromhex('6858505710b9309d7510') and cli.mem[0x575058:0x575064] == b'joy_inverty\x00'
        assert cli.mem[0x136a78:0x136a7f] == bytes.fromhex('8b14fd54e37510'), 'sc pitch sensitivity ref'
        t_iv = t_fr + 1
        # run p4_pad2: with a Steam Input pad the XInput look code never runs, so its lazy init of the joy_inverty
        # reference (0x101305ac: flag bit 2 at 0x10759d70, then 0x103d4810(ref, "joy_inverty")) never happened and
        # the first version of this trampoline always saw a null entry. The trampoline now does that init itself.
        assert cli.mem[0x1305ac:0x1305b4] == bytes.fromhex('8405709d75107515'), 'joy_inverty init flag test'
        assert cli.mem[0x1305b4:0x1305c9] == bytes.fromhex('0905709d75106858505710b9309d7510e8') + cli.mem[0x1305c5:0x1305c9]
        assert cli.dword(0x1305c5) + 0x1305c9 & 0xffffffff == 0x3d4810, 'SplitScreenConVarRef init'
        assert cli.mem[0x3d40f0:0x3d40fb] == bytes.fromhex('33c0813960898810' '0f95c0'), 'ref valid sentinel'
        # fchs; pushad; test byte [flag],2; jne have; or dword [flag],2; push name; mov ecx,ref; call init;
        # have: cmp dword [ref],sentinel; je done; mov eax,[edi*8+ref+4]; cmp dword [eax+0x30],0; je done; fchs;
        # done: popad; fstp [ebp-0x168]; jmp CB+0x136a98
        lines.append('TRAMP %d client.dll d9e060' 'f6050000000002' '7516' '830d0000000002' '6800000000' 'b900000000' 'e800000000'
                     '813d0000000000000000' '740f' '8b04fd00000000' '83783000' '7402' 'd9e0' '61' 'd99d98feffff' 'e900000000'
                     ' F:5:a:1:%d:CB*1 F:e:a:1:%d:CB*1 F:14:a:1:%d:CB*1 F:19:a:1:%d:CB*1 F:1e:r:1:%d:CB*1 F:24:a:1:%d:CB*1'
                     ' F:28:a:1:%d:CB*1 F:31:a:1:%d:CB*1 F:45:r:1:%d:CB*1'
                     % (t_iv, 0x759d70, 0x759d70, 0x575058, 0x759d30, 0x3d4810, 0x759d30, 0x888960, 0x759d34, s_iv + 8))
        W('client.dll', s_iv, bytes.fromhex('d9e0d99d98feffff'), [], bytes.fromhex('e900000000cccccc'), ['F:1:r:1:0:T%d*1' % t_iv])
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
