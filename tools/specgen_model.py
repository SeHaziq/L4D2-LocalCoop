"""Phase 2i: module model (image, relocations, RTTI this-adjustments, branch targets) and the per-slot storage
groups that Prototype 1 splits, plus the access classifier used by gen_patchspec.py. Static/offline only."""
import bisect, struct
from pe32 import Image
from relocrefs import RelocIndex
import specgen_flow as F

PREF = 0x10000000
T_PLAYER = 0x2950            # player-class tail offset (phase2g S7)
T_WITCH = 0x1310
PLAYER_CLASSES = {'C_BasePlayer', 'C_CSPlayer', 'C_TerrorPlayer', 'C_SurvivorBot', 'C_Tank', 'C_Boomer',
                  'C_Smoker', 'C_Hunter', 'C_Charger', 'C_Spitter', 'C_Jockey'}
WITCH_CLASSES = {'C_Witch'}

# Entity tail groups. A group is a contiguous run of per-slot arrays with one stride; its players-3/4 copy is a
# mirror of the run (so one bias serves every array of the run). lo/hi are entity offsets.
ENTITY_GROUPS = [
    dict(name='TP_LABEL', lo=0x2810, hi=0x2840, S=0x18, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_TerrorPlayer name label 2 x 0x18 (+0x2810 float, +0x2814 flag)'),
    dict(name='CS_NODES', lo=0x19dc, hi=0x1a0c, S=0xc, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_CSPlayer per-viewer list nodes A (0x19dc) / B (0x19f4), 2 x 0xc each'),
    dict(name='TP_NODES', lo=0x28c8, hi=0x28f8, S=0xc, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_TerrorPlayer per-viewer list nodes A (0x28c8) / B (0x28e0), 2 x 0xc each'),
    dict(name='TP_STAMP', lo=0x1bac, hi=0x1bb4, S=4, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_TerrorPlayer draw stamp i[2]'),
    dict(name='BP_FLASH', lo=0x14d8, hi=0x14da, S=1, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_BasePlayer flashlight per viewer b[2]'),
    dict(name='CS_FLAG', lo=0x194c, hi=0x194e, S=1, owners=PLAYER_CLASSES, T=T_PLAYER,
         what='C_CSPlayer per-viewer flag b[2]'),
    dict(name='WITCH_STAMP', lo=0x1304, hi=0x130c, S=4, owners=WITCH_CLASSES, T=T_WITCH,
         what='C_Witch draw stamp i[2]'),
]
# Singleton groups: static objects; players-3/4 copies live in the runtime DLL's side arena.
SINGLETON_GROUPS = [
    dict(name='VR_USERVIEW', va=0x107c64e0, lo=0x4, hi=0x4 + 0x1a0, S=0xd0, what='CViewRender m_UserView[2] (CViewSetup)'),
    dict(name='VR_41C', va=0x107c64e0, lo=0x41c, hi=0x42c, S=0x8, what='CViewRender +0x41c {byte, float}[2]'),
    dict(name='VR_444', va=0x107c64e0, lo=0x444, hi=0x474, S=0x18, what='CViewRender +0x444 [2] x 0x18'),
    # Split_t[2] starts at +0x18: vf15 0x1017a8d0 reads the bool at element offset 0 ([esi+eax*4+0x18], eax=5*slot)
    # and 0x1017bda0 writes the float at element offset 0x10 (lea ecx,[this+ecx*4+0x18]; movss [ecx+0x10]).
    # (phase2g S4 wrote "+0x8, field +0x10"; both reads give the same bytes, the element base is +0x18.)
    dict(name='PRED_SPLIT', va=0x107b2e18, lo=0x18, hi=0x18 + 0x28, S=0x14, what='g_Prediction Split_t[2]'),
    # B5: g_RagdollLRU (CRagdollLRURetirement, static 0x107c5d20): per-viewer {Vector, ...} 0x14 at +0xc8, indexed by
    # First/NextValid loops in 0x10284600 (this via `mov ecx,0x107c5d20`) and 0x10285cd0 (vf0)
    dict(name='RAGDOLL_VIEW', va=0x107c5d20, lo=0xc8, hi=0xc8 + 0x28, S=0x14, what='g_RagdollLRU per-viewer [2] x 0x14'),
]
GUARD_GROUPS = [   # handled by M7 guards, not split (classification + guard-coverage check only)
    dict(name='GUARD_FADE', kind='entity', lo=0x764, hi=0x78c),
    dict(name='GUARD_SOUNDSCAPE', kind='abs', lo=0x10733778 + 0x30, hi=0x10733778 + 0x30 + 0x150),
    # rumble manager 0x10730218: 3 channels x 0x14 per player from +0x0 (0x100948e0 reads float [p], dword
    # [p+8], byte [p+0xd] with p = this + slot*0x3c + k*0x14), scale f[2] at +0x2d44 (0x10732f5c)
    dict(name='GUARD_RUMBLE', kind='abs', lo=0x10730218, hi=0x10730218 + 0x78),
    dict(name='GUARD_RUMBLE', kind='abs', lo=0x10732f5c, hi=0x10732f64),
]
SINGLETON_METHODS = {   # function -> singleton this (checked at run time by a trap in every trampoline that can)
}


class Module:
    def __init__(self, path, name, base_sym):
        self.path, self.name, self.mb = path, name, base_sym
        self.im = Image(path)
        self.rel = RelocIndex(path)
        self.relset = F.RelocSet(self.rel)
        self.starts = self.im.func_starts()
        self.cache = {}
        self._fn = {}
        self._targets = None
        vt = self.im.vtables()
        self.fn_vt = {}
        for v, (nm, fns) in vt.items():
            col = self.im.u32(v - 4)
            off = self.im.u32(col + 4)
            for f in fns:
                self.fn_vt.setdefault(f, set()).add((nm, off))

    def func(self, entry):
        f = self._fn.get(entry)
        if f is None:
            f = self._fn[entry] = F.Func(self.im, entry, self.starts, self.relset, self.cache)
        return f

    def bytes_at(self, va, n):
        o = va - self.im.base
        return bytes(self.im.img[o:o + n])

    def relocs_in(self, va, n):
        return {s for s, _, _ in self.rel.refs(0, 0xffffffff)} if False else \
            {x for x in range(va - 3, va + n) if self.relset.is_reloc(x)}

    def adj(self, f):
        offs = {off for _, off in self.fn_vt.get(f, ())}
        return offs

    def classes(self, f):
        return {nm for nm, _ in self.fn_vt.get(f, ())}

    def branch_targets(self):
        """Conservative set of direct E8/E9/Jcc rel32 and EB/7x rel8 targets in .text (byte scan) + reloc targets."""
        if self._targets is None:
            t0, tn = self.im.text
            img = self.im.img
            o0 = t0 - self.im.base
            s = set()
            data = img[o0:o0 + tn]
            for k in range(len(data) - 5):
                b = data[k]
                if b in (0xe8, 0xe9):
                    s.add(t0 + k + 5 + struct.unpack_from('<i', data, k + 1)[0])
                elif b == 0x0f and 0x80 <= data[k + 1] <= 0x8f:
                    s.add(t0 + k + 6 + struct.unpack_from('<i', data, k + 2)[0])
            for tgt, site, code in self.rel.sites:
                if t0 <= tgt < t0 + tn:
                    s.add(tgt)
            self._targets = s
        return self._targets


def group_by_name(n):
    for g in ENTITY_GROUPS + SINGLETON_GROUPS:
        if g['name'] == n:
            return g
    return None


def _slot0(g, e, lo):
    """e is a slot-0 position of one of the group's arrays (group run starts at lo)?"""
    span = g['hi'] - g['lo']
    return lo <= e < lo + span and ((e - lo) // g['S']) % 2 == 0


def classify(v, fctx, m1_ranges):
    """Classify a slot-derived address value. fctx: dict(adj=int|None, singleton=va|None).
    -> dict(kind, group, consts, coef, note)"""
    if not F.isL(v):
        return dict(kind='NONLINEAR')
    slot, this, opq, bias, const = v[1], v[2], v[3], v[4], v[5]
    if const is None:
        return dict(kind='UNKNOWN_OFFSET')
    note = ''
    if this == 1 and opq == 0 and fctx.get('singleton'):
        absc = {fctx['singleton'] + c for c in const}
        mode = 'this-singleton'
    elif this == 0 and opq == 0:
        absc = {c & 0xffffffff for c in const}
        mode = 'absolute'
    else:
        absc = None
        mode = 'entity' if (this == 1 and opq == 0) else ('opaque' if (this == 0 and opq == 1) else 'mixed')
    if absc is not None:
        for g in SINGLETON_GROUPS:
            if all(_slot0(g, c, g['va'] + g['lo']) for c in absc) and slot == g['S']:
                return dict(kind='SINGLETON', group=g['name'], mode=mode, pos=sorted(c - g['va'] for c in absc))
        for lo, hi, nm in m1_ranges:
            if all(lo <= c < hi for c in absc):
                return dict(kind='M1', group=nm, mode=mode)
        for gs in GUARD_GROUPS:
            if gs['kind'] == 'abs' and all(gs['lo'] <= c < gs['hi'] for c in absc):
                return dict(kind='GUARD', group=gs['name'], mode=mode)
        return dict(kind='UNKNOWN', mode=mode, pos=sorted(hex(c) for c in absc))
    if mode in ('entity', 'opaque'):
        adjs = fctx.get('adj') if mode == 'entity' else {0}
        if not adjs:
            adjs = {0}
        if len(adjs) != 1:
            return dict(kind='UNKNOWN', mode=mode, note='ambiguous this-adjustment %s' % sorted(adjs))
        adj = next(iter(adjs))
        ents = {c + adj for c in const}
        for g in ENTITY_GROUPS:
            if slot == g['S'] and all(_slot0(g, e, g['lo']) for e in ents):
                return dict(kind='ENTITY', group=g['name'], mode=mode, adj=adj, pos=sorted(ents))
        gf = GUARD_GROUPS[0]
        if all(gf['lo'] <= e < gf['hi'] for e in ents):
            return dict(kind='GUARD', group=gf['name'], mode=mode, adj=adj)
        return dict(kind='UNKNOWN', mode=mode, adj=adj, pos=sorted(hex(e) for e in ents))
    return dict(kind='UNKNOWN', mode=mode)
