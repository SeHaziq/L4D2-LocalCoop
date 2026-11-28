"""Phase 2i (P1.2 run 4): constructor initialisation of the M4 entity-tail groups (static, read-only).

P1.2 run 4 crashed in 0x10257ce0: the slot-2 element of TP_LABEL (C_TerrorPlayer +0x2810, 2 x 0x18) lives in the
entity tail (player + T + tail_off), which M6 allocates zeroed. The TerrorPlayer constructor builds elements 0-1 in
a 2-iteration loop (0x1025c554 `mov [ebp-8],1 ... dec; jns`) with two embedded timers each (vtable 0x1059e9e4,
m_timestamp = -1.0f), so the tail element has a NULL vtable and the virtual call at 0x102581a6 faults.

analyse() follows each owning constructor (this = ecx) with specgen_bounds.Taint, recursing into this-calls whose
ecx is `this + o` (base and embedded-object constructors, depth 4), and records every write into the element range
[lo, lo + 2*stride) of a group:
  * fixed: one exact offset on every path (value traced with specgen_init.value_of);
  * walk: a loop-carried pointer (the first-iteration offset is recorded; the element walk is the loop's);
  * unknown offset: a base derived from `this` with an unknown offset (reported, must not land in a group);
  * calls: this-calls / arguments with an exact `this + o` inside a group (embedded objects, memset);
  * untracked: a syntactic sweep over every analysed function and the factories for writes `[r + d]` with d inside
    a group range whose base the dataflow did not tie to `this` (conservative; must be empty or explained).
A group is ZERO when every write into it stores 0 and no call touches it: the zeroed tail element then starts like
element 1. Any other group is NONZERO and needs its tail elements initialised (gen_patchspec copies element 1)."""
from capstone import x86 as X
import specgen_bounds as SB
import specgen_init as SI


def groups_of(layout):
    out = {}
    for name, g in layout['entity_tail']['groups'].items():
        lo, hi = (int(x, 16) for x in g['entity_range'].split('-'))
        assert (hi - lo) % 2 == 0 and int(g['size'], 16) == hi - lo, name
        out[name] = dict(lo=lo, hi=hi, stride=(hi - lo) // 2, tail=int(g['T'], 16) + int(g['tail_off'], 16),
                         owner='witch' if name.startswith('WITCH') else 'player')
    return out


def grp(G, o, size=1):
    return next((k for k, g in G.items() if g['lo'] < o + max(size, 1) and o < g['hi']), None)


def analyse(mod, G, ctors, factories):
    """ctors: {owner: [(va, class name)]}; factories: [va]. -> (per-group report, problems)."""
    SB.Scanner(mod, [])                                      # installs mod.ret_n (Taint needs it)
    recs, seen, problems = [], set(), []
    analysed = set()

    def walk_fn(fva, base, depth, root, owner):
        if (fva, base) in seen or depth > 4:
            return
        seen.add((fva, base))
        analysed.add(fva)
        fn = mod.func(fva)
        t = SB.Taint(mod, fn, lambda v: False, init_ecx=frozenset([('X', 0)]))
        for a in sorted(fn.ins):
            if a not in t.st_in:
                continue
            i, st, first = fn.ins[a], t.st_in[a], t.first.get(a)
            for op in SI.write_ops(i):
                if not op.mem.base:
                    continue
                rn = SB.r32(i, op.mem.base)
                tg = frozenset(x for x in st[0].get(rn, frozenset()) if x[0] == 'X')
                if not tg:
                    continue
                t1 = frozenset(x for x in (first[0].get(rn, frozenset()) if first else ()) if x[0] == 'X')
                v = SI.value_of(mod, fn, i, i.operands[1]) if len(i.operands) == 2 and i.mnemonic.startswith('mov') \
                    else ('var', '%s %s' % (i.mnemonic, i.op_str))
                kind = 'fixed' if tg == t1 and len(tg) == 1 else 'walk'
                offs = [o for _, o in (tg if kind == 'fixed' else t1)]
                if any(o is None for o in offs) or not offs:
                    if not op.mem.index:
                        recs.append(dict(kind='unknown offset', at=a, fn=fva, root=root, owner=owner, txt=i.op_str, off=None,
                                         size=op.size, val=v))
                    continue
                for o in offs:
                    off = base + o + op.mem.disp
                    if op.mem.index:
                        recs.append(dict(kind='indexed', at=a, fn=fva, root=root, owner=owner, txt=i.op_str, off=off,
                                         size=op.size, val=v))
                    else:
                        recs.append(dict(kind=kind, at=a, fn=fva, root=root, owner=owner, txt='%s %s' % (i.mnemonic, i.op_str),
                                         off=off, size=op.size, val=v))
        for a, tg, tags, txt in t.ev['thiscall']:
            xs = [o for s_, o in tags if s_ == 'X']
            if len(xs) == 1 and xs[0] is not None:
                if tg is not None:
                    walk_fn(tg, base + xs[0], depth + 1, root, owner)
                recs.append(dict(kind='this-call', at=a, fn=fva, root=root, owner=owner, txt=txt, off=base + xs[0], size=1,
                                 val=('call', tg)))
        for a, tg, tagged, txt, consts in t.ev['callargs']:
            for k, tags in tagged.items():
                xs = [o for s_, o in tags if s_ == 'X']
                if len(xs) == 1 and xs[0] is not None:
                    recs.append(dict(kind='arg', at=a, fn=fva, root=root, owner=owner, txt='%s arg%d' % (txt, k), off=base + xs[0],
                                     size=1, val=('call', tg, consts)))
    for owner, cs in ctors.items():
        for va, nm in cs:
            walk_fn(va, 0, 0, nm, owner)
    # conservative syntactic sweep: writes with a displacement inside a group range in every analysed function
    # and in the factories (the code that runs between allocation and the first use)
    tracked = {r['at'] for r in recs}
    untracked = []
    for fva in sorted(analysed | set(factories)):
        fn = mod.func(fva)
        for a, i in fn.ins.items():
            for op in SI.write_ops(i):
                if op.mem.base and i.reg_name(op.mem.base) not in ('esp', 'ebp') and \
                        grp(G, op.mem.disp & 0xffffffff, op.size) and a not in tracked:
                    untracked.append(dict(at=hex(a), fn=hex(fva), txt='%s %s' % (i.mnemonic, i.op_str),
                                          group=grp(G, op.mem.disp & 0xffffffff, op.size)))
    rep = {}
    for name, g in G.items():
        hits = [r for r in recs if r['off'] is not None and g['lo'] < r['off'] + max(r['size'], 1)
                and r['off'] < g['hi'] and r['owner'] == g['owner']]
        nonzero = [r for r in hits if r['kind'] in ('this-call', 'arg') or r['val'][:2] != ('imm', 0)]
        rep[name] = dict(g, cls='NONZERO' if nonzero else 'ZERO',
                         writes=[dict(kind=r['kind'], at=hex(r['at']), fn=hex(r['fn']), ctor=r['root'],
                                      off=hex(r['off']), element=(r['off'] - g['lo']) // g['stride'],
                                      field=hex((r['off'] - g['lo']) % g['stride']), txt=r['txt'],
                                      val=[hex(x) if isinstance(x, int) else str(x) for x in r['val']])
                                 for r in hits],
                         nonzero_ctors=sorted({r['root'] for r in nonzero}))
    unk = [r for r in recs if r['kind'] == 'unknown offset']
    return rep, untracked, unk
