"""Phase 2i (P1.2 run 2): initial state of elements 2..cap-1 of every M1 range / M2 object (static, read-only).

P1.2 run 2 crashed in 0x101b2860: the static initializer 0x10506520 is unrolled for 2 elements
(`mov [0x107a1ec0],ecx; mov [+4],eax; mov [+8],ecx; mov [+0xc],eax` with ecx = vtable 0x10586934), so element 2
of the store keeps zero (no vtable) and the widened slot loop 0x101b28e4 calls through it.

The DLL patches each module before its DllMain, so every initializer runs on the store: elements 0-1 start as the
file bytes of [lo,hi) (copied by STORE) and then get whatever init code writes. Elements 2..cap-1 start at zero and
get only what slot-indexed code (loops, per-slot accessors; widened by M3) writes. So element k >= 2 has the start
state of element 1 iff
  (a) element 1 holds no non-zero file data (file_data),
  (b) no code writes element >= 1 at a fixed address (one that does not depend on a slot index) with a non-zero
      value (fixed_writes; also memset with a non-zero fill),
  (c) no code passes a fixed element >= 1 pointer to a callee, and no callee given the array base writes a known
      offset >= stride through it (calls), and no data dword points at element >= 1 (data_refs).
Element 0 alone is the primary slot: a fixed write to element 0 without the same field of element 1 is slot-0
state, which element 1 does not get either.

Writes are found by dataflow (specgen_bounds.Taint over every function that holds a seed of a block):
  * absolute memory destinations `[X]` (no base, no index) with [X, X+size) in a block;
  * destinations `[r + d]` (no index) whose base r carries exactly one (seed, offset) with a known offset on every
    path into the instruction (first-visit state == final state). Every other tainted destination is counted in
    `dropped` by reason: a walk (state differs from the first visit: a loop pointer, its bound is a v4-classified
    compare), an unknown offset (slot / loop index added), or several exact bases (a select between fixed elements:
    listed, must be empty);
  * this-calls / arguments whose value is one exact block address.
analyse() returns (report, problems); gen_patchspec asserts the problems are exactly the ones it fixes."""
from capstone import x86 as X
import specgen_bounds as SB

AC_WRITE = 2
NOFLAGS = ('mov', 'lea', 'movss', 'movsd', 'movd', 'movq', 'movaps', 'movups', 'push', 'pop', 'nop', 'fld', 'fstp')
MEMSET = 0x1047ebb0
G_INPUT_PTR, G_INPUT, CCSINPUT_VT = 0x106e2f04, 0x107b23d0, 0x105a3b74


# M2 objects: per-slot array inside the object (offset, stride); the rest is single (header / tail) state.
#   g_Input: CInput::m_PerUser[2] at +0x34, stride 0xcc (phase2b/2c; new size 0x34 + 4*0xcc + 0xc = 0x370)
#   0x107a5f10: int at +0, CFrustum[2] at +0x10, stride 0x140 (phase2i B6; new size 0x510)
M2_LAYOUT = {0x107b23d0: (0x34, 0xcc, 0x370), 0x107a5f10: (0x10, 0x140, 0x510)}


def blocks_of(merged):
    out = []
    for e in merged:
        if e['kind'] == 'redirect_range':
            lo, hi = int(e['lo'], 16), int(e['hi'], 16)
            st = int(e['strides'][0], 16)
            assert len(e['strides']) == 1 and hi - lo == 2 * st, e['lo']
            out.append(dict(lo=lo, hi=hi, W=st, stride=st, abase=0, kind='M1', e=e))
        elif e['kind'] == 'relocate_object':
            lo, old = int(e['lo'], 16), int(e['old_size'], 16)
            ab, st, new = M2_LAYOUT[lo]
            assert int(e['new_size'], 16) == new and ab + 2 * st <= old and ab + 4 * st <= new, e['lo']
            out.append(dict(lo=lo, hi=lo + old, W=old, stride=st, abase=ab, kind='M2', e=e))
    return out


def rname(i, reg):
    n = SB.r32(i, reg)
    return n if n in SB.R32 else i.reg_name(reg)


CALLEE_SAVED = ('ebx', 'esi', 'edi', 'ebp')


def rdata_const(mod, op):
    """A dword load `[X]` (no base, no index) from .rdata (read-only): its file value."""
    if op.type != X.X86_OP_MEM or op.mem.base or op.mem.index or op.size != 4:
        return None
    a = op.mem.disp & 0xffffffff
    r0, rn = mod.im.sections['.rdata']
    return ('imm', mod.im.u32(a), None) if r0 <= a < r0 + rn else None


def value_of(mod, fn, i, op):
    """Source of a stored value: ('imm', v, reloc_site|None) for an immediate, or for a register that holds the same
    constant on every CFG path into i (set by `mov r, imm` / `xor|xorps|pxor r, r`; a call clobbers it); else
    ('var', text)."""
    if op.type == X.X86_OP_IMM:
        rs = [s for s in range(i.address + 1, i.address + i.size - 3) if mod.relset.is_reloc(s) and
              mod.im.u32(s) == op.imm & 0xffffffff]
        return ('imm', op.imm & 0xffffffff, rs[-1] if rs else None)
    if op.type != X.X86_OP_REG:
        return ('var', i.op_str)
    r = rname(i, op.reg)
    got, seen, work = set(), set(), [i.address]
    while work:
        a = work.pop()
        ps = fn.preds.get(a, [])
        if not ps:
            got.add(('var', 'entry value of ' + r))
        for p in ps:
            if p in seen:
                continue
            seen.add(p)
            j = fn.ins[p]
            ops = j.operands
            if j.mnemonic in ('xor', 'xorps', 'pxor') and len(ops) == 2 and ops[0].type == ops[1].type ==                     X.X86_OP_REG and ops[0].reg == ops[1].reg and rname(j, ops[0].reg) == r:
                got.add(('imm', 0, None))
            elif j.mnemonic == 'mov' and ops[0].type == X.X86_OP_REG and rname(j, ops[0].reg) == r:
                got.add(value_of(mod, fn, j, ops[1]) if ops[1].type == X.X86_OP_IMM else
                        rdata_const(mod, ops[1]) or ('var', j.op_str))
            elif j.mnemonic in ('movss', 'movd') and ops[0].type == X.X86_OP_REG and rname(j, ops[0].reg) == r:
                got.add(rdata_const(mod, ops[1]) or ('var', j.op_str))
            elif (j.mnemonic == 'call' and r not in CALLEE_SAVED) or                     any(rname(j, q) == r for q in j.regs_access()[1]):     # a call keeps ebx/esi/edi/ebp
                got.add(('var', '%s %s' % (j.mnemonic, j.op_str)))
            else:
                work.append(p)
            if len(seen) > 20000:                   # seen bounds the walk by the function size
                return ('var', 'search limit')
    vals = {g[:2] for g in got}
    return next(iter(got)) if len(vals) == 1 and next(iter(vals))[0] == 'imm' else ('var', sorted(map(str, got))[0])


def elements(b, ea, size):
    """(element, first field byte) per element of the per-slot array a write [ea, ea+size) covers. Bytes of an M2
    object outside its array are single state: element None."""
    st, a0, out = b['stride'], b['lo'] + b['abase'], {}
    for x in range(ea, ea + max(size, 1)):
        if a0 <= x < a0 + 2 * st:
            out.setdefault((x - a0) // st, (x - a0) % st)
        elif b['lo'] <= x < b['hi']:
            out.setdefault(None, x - b['lo'])
    return sorted(out.items(), key=lambda kv: (kv[0] is not None, kv[0] or 0))


def write_ops(i):
    return [op for op in i.operands if op.type == X.X86_OP_MEM and op.access & AC_WRITE] \
        if i.mnemonic != 'lea' else []


def covers(i, sites):
    return any(i.address <= y < i.address + i.size for y in sites)


def loop_bound(fn, t, a, bound_sites):
    """Why the loop around `a` is bounded by a redirected bound, or None. Natural loops are approximated by back
    edges p -> h (h <= a <= p). Exit tests = the latch and every jcc in [h, p] that leaves it; a test is accepted
    when its flag setter is a compare holding a bound site (or comparing a value derived from a bound-site seed),
    or a dec/sub/inc/add of a counter whose last write before the loop head holds a bound site (M3 counters)."""
    loops = sorted((p - h, h, p) for p in fn.ins for h in fn.succ.get(p, []) if h in fn.ins and h <= a <= p)
    if not loops:
        return None
    cmps = {x[0]: x for x in t.ev['cmp']}
    for _, h, p in loops:
        prev = {x + fn.ins[x].size: x for x in fn.ins if h <= x <= p}
        tests = [x for x in fn.ins if h <= x <= p and fn.ins[x].mnemonic.startswith('j') and
                 fn.ins[x].mnemonic != 'jmp' and (x == p or any(not h <= y <= p for y in fn.succ.get(x, [])))]
        for x in tests:
            q = prev.get(x)
            while q is not None and fn.ins[q].mnemonic in NOFLAGS:     # the flag setter: skip flag-neutral moves
                q = prev.get(q)
            if q is None:
                continue
            j = fn.ins[q]
            if j.mnemonic in ('cmp', 'test'):
                c = cmps.get(q)
                tags = (c[1][-1] | c[2][-1]) if c else frozenset()
                if covers(j, bound_sites) or any(isinstance(s_, int) and s_ in bound_sites for s_, _ in tags):
                    return 'loop %x-%x: compare %x %s %s' % (h, p, q, j.mnemonic, j.op_str)
            elif j.mnemonic in ('dec', 'inc', 'sub', 'add') and j.operands:
                ctr = j.operands[0]
                key = (ctr.type, ctr.reg if ctr.type == X.X86_OP_REG else (ctr.mem.base, ctr.mem.disp))
                for y in sorted((y for y in fn.ins if y < h), reverse=True):
                    k_ = fn.ins[y]
                    o0 = k_.operands[0] if k_.operands else None
                    if o0 is not None and o0.type == key[0] and (o0.reg if o0.type == X.X86_OP_REG else
                                                                 (o0.mem.base, o0.mem.disp)) == key[1] and \
                            k_.mnemonic in ('mov', 'xor', 'or', 'lea'):
                        if covers(k_, bound_sites):
                            return 'loop %x-%x: counter %s init %x %s %s' % (h, p, j.op_str, y, k_.mnemonic,
                                                                             k_.op_str)
                        break
    return None


def analyse(mod, blocks, bound_sites, sc=None):
    """bound_sites: VAs of every redirected loop bound (M1 end pointers, bias sites, M3 immediates). A walking
    write is accepted when its function compares the walked seed (a compare v4 classified) or holds a bound site."""
    sc = sc or SB.Scanner(mod, blocks)
    im, u = mod.im, mod.im.u32
    bo = lambda v: next((b for b in blocks if b['lo'] <= v < b['hi']), None)
    in_window = lambda v: any(b['lo'] - b['W'] <= v < b['hi'] + b['W'] for b in blocks)
    writes, calls, problems = [], [], []
    dropped = {'walk': 0, 'unknown offset': 0, 'select': [], 'walk call': 0, 'indexed': 0}
    accepted, idx_loops = {}, []

    def indexed(fn, t, i, kind):
        """An indexed / unknown-offset destination inside a loop is a walk by index: it needs the loop's bound
        redirected (or stores 0). Outside every loop it is a slot access (the index is the slot)."""
        v_ = value_of(mod, fn, i, i.operands[1]) if len(i.operands) == 2 and i.mnemonic.startswith('mov') else \
            ('var', '')
        inloop = any(h <= i.address <= p for p in fn.ins for h in fn.succ.get(p, []) if h in fn.ins and h <= p)
        if not inloop or v_[:2] == ('imm', 0):
            return
        why = loop_bound(fn, t, i.address, bound_sites)
        idx_loops.append(dict(at=hex(i.address), fn=hex(fn.entry), kind=kind, txt='%s %s' % (i.mnemonic, i.op_str),
                              bound=why))
    for e, t in sorted(sc.taint.items()):
        fn = t.fn
        for a in sorted(fn.ins):
            if a not in t.st_in:
                continue
            i, st, first = fn.ins[a], t.st_in[a], t.first.get(a)
            sd = t.seeds(i)
            for op in write_ops(i):
                if op.mem.index:
                    base_t = st[0].get(SB.r32(i, op.mem.base), frozenset()) if op.mem.base else frozenset()
                    if 'disp' in sd or any(isinstance(x[0], int) for x in base_t):
                        dropped['indexed'] += 1
                        indexed(fn, t, i, 'indexed')
                    continue
                if not op.mem.base:
                    if 'disp' not in sd:
                        continue
                    ea = op.mem.disp & 0xffffffff
                else:
                    rn = SB.r32(i, op.mem.base)
                    tg = st[0].get(rn, frozenset())
                    tg = frozenset(x for x in tg if isinstance(x[0], int))
                    if not tg:
                        continue
                    t1 = frozenset(x for x in (first[0].get(rn, frozenset()) if first else ()) if isinstance(x[0], int))
                    if tg != t1:                   # differs from the first visit: a loop-carried pointer
                        dropped['walk'] += 1
                        v_ = value_of(mod, fn, i, i.operands[1]) if len(i.operands) == 2 and i.mnemonic.startswith(
                            'mov') else ('var', '')
                        why = 'stores 0' if v_[:2] == ('imm', 0) else loop_bound(fn, t, a, bound_sites)
                        if why is None:
                            problems.append(('walking write without a redirected loop bound', hex(a), i.op_str))
                        else:
                            k_ = why if why == 'stores 0' else why.split(': ')[1].split()[0]
                            accepted[k_] = accepted.get(k_, 0) + 1
                        continue
                    if any(o is None for _, o in tg):
                        dropped['unknown offset'] += 1
                        indexed(fn, t, i, 'unknown offset')
                        continue
                    if len(tg) != 1:
                        dropped['select'].append('%x %s %s' % (a, i.mnemonic, i.op_str))
                        continue
                    (s, o), = tg
                    ea = (u(s) + o + op.mem.disp) & 0xffffffff
                for b in [b for b in blocks if b['lo'] < ea + max(op.size, 1) and ea < b['hi']]:
                    src = i.operands[1] if len(i.operands) == 2 else None     # mov family: destination = operand 0
                    mov = i.mnemonic in ('mov', 'movss', 'movd', 'movq', 'movups', 'movaps') and src is not None
                    val = value_of(mod, fn, i, src) if mov else ('var', '%s %s' % (i.mnemonic, i.op_str))
                    writes.append(dict(block=b['lo'], ea=ea, size=op.size, fn=e, at=a, els=elements(b, ea, op.size),
                                       txt='%s %s' % (i.mnemonic, i.op_str), val=val))
        ints = lambda v: frozenset(x for x in v if isinstance(x[0], int)) if isinstance(v, frozenset) else frozenset()
        hits_block = lambda tags: any(bo(u(s_)) or bo(u(s_) + (o_ or 0)) for s_, o_ in tags)

        def walk_call(a, tags, txt_):
            dropped['walk call'] += 1
            why = loop_bound(fn, t, a, bound_sites)
            if why is None:
                problems.append(('walking pointer passed to a callee without a redirected loop bound', hex(a), txt_))
            else:
                k_ = 'call ' + why.split(': ')[1].split()[0]
                accepted[k_] = accepted.get(k_, 0) + 1
        for a, tg, tags, txt in t.ev['thiscall']:
            first = t.first.get(a)
            tags = ints(tags)
            if not tags or not hits_block(tags):
                continue
            if not first or ints(first[0].get('ecx', frozenset())) != tags:
                walk_call(a, tags, txt)
            elif len(tags) == 1 and next(iter(tags))[1] is not None:
                (s, o), = tags
                if bo(u(s) + o):
                    calls.append(dict(block=bo(u(s) + o)['lo'], ea=u(s) + o, fn=e, at=a, txt=txt, init='ecx', callee=tg))
        for a, tg, tagged, txt, consts in t.ev['callargs']:
            first = t.first.get(a)
            f_args = dict(enumerate(reversed(first[4]))) if first and first[4] else {}
            for k, tags in tagged.items():
                tags = ints(tags)
                if not tags or not hits_block(tags):
                    continue
                if f_args and ints(f_args.get(k, frozenset())) != tags:
                    walk_call(a, tags, '%s arg%d' % (txt, k))
                elif len(tags) == 1 and next(iter(tags))[1] is not None:
                    (s, o), = tags
                    if bo(u(s) + o):
                        calls.append(dict(block=bo(u(s) + o)['lo'], ea=u(s) + o, fn=e, at=a, txt=txt, init=k, callee=tg,
                                          consts=consts))
    # (b) fixed writes: a non-zero value reaching element >= 1 is a problem unless it is a constant written to
    # the same field of element 0 too (then gen_patchspec writes it to elements 2..cap-1: unrolled initializer)
    by_lo = {b['lo']: b for b in blocks}
    unrolled = {}
    for w in writes:
        b = by_lo[w['block']]
        if not any(el is not None and el >= 1 for el, _ in w['els']):
            continue
        v = w['val']
        if v[0] == 'imm' and v[1] == 0:
            continue
        if v[0] != 'imm' or w['size'] != 4 or len(w['els']) != 1 or (w['ea'] - b['lo'] - b['abase']) % 4:
            problems.append(('fixed non-constant write to element >= 1', hex(w['at']), w['txt'], v))
            continue
        el, f = w['els'][0]
        twin = [x for x in writes if x['fn'] == w['fn'] and x['block'] == w['block'] and x['els'] == [(0, f)]
                and x['size'] == 4]
        if el != 1 or len(twin) != 1 or twin[0]['val'][:2] != v[:2]:
            problems.append(('element-1 write without the same constant in element 0', hex(w['at']), w['txt'], v))
            continue
        if in_window(v[1]):
            problems.append(('constant points into a block window (self/index-dependent)', hex(w['at']), hex(v[1])))
            continue
        unrolled.setdefault(w['fn'], []).append(dict(block=b['lo'], field=f, stride=b['stride'], abase=b['abase'], value=v[1],
                                                     reloc=v[2] is not None, at=w['at'], txt=w['txt']))
    if dropped['select']:
        problems.append(('write through a select of fixed elements', dropped['select']))
    # (c) calls with a block pointer
    vt = im.vtables()
    vtab = {v: fns for v, (nm, fns) in vt.items()}
    assert u(G_INPUT_PTR) == G_INPUT and CCSINPUT_VT in vtab      # also pins: the image holds initialised .data
    call_rep, h_calls = [], []
    for c in calls:
        b = by_lo[c['block']]
        el = elements(b, c['ea'], 1)[0][0]
        if b['kind'] == 'M2' and not (c['callee'] == 0x10131e90 and c['init'] == 'ecx' and c['ea'] == G_INPUT):
            problems.append(('call with an M2 pointer other than the g_Input constructor', hex(c['at']), c['txt']))
            continue
        if el is not None and el >= 1:
            problems.append(('fixed element >= 1 pointer passed to a callee', hex(c['at']), c['txt']))
            continue
        tgs, how = [c['callee']], 'direct'
        if c['callee'] == MEMSET:
            fill, n = c['consts'].get(1), c['consts'].get(2)
            off = c['ea'] - b['lo'] - b['abase']
            if fill is None or n is None or (fill and off + n > b['stride']):
                problems.append(('memset over element >= 1 with non-zero / unknown fill', hex(c['at'])))
            call_rep.append(dict(c, how='memset fill %r len %r' % (fill, n)))
            continue
        if c['callee'] is None:
            r = receiver(mod, c)
            if r is None:
                h_calls.append(dict(c, how='(H) indirect call, receiver not resolved'))
                continue
            tgs, how = [r], 'indirect: CCSInput vtable %#x' % CCSINPUT_VT
        for tg in tgs:
            a0 = b['abase']
            bad = callee_writes(mod, sc, tg, c['init'], c['ea'] - b['lo'], a0 + b['stride'], a0 + 2 * b['stride'])
            call_rep.append(dict(c, how=how, resolved=tg, element1_writes=bad))
            if bad:
                problems.append(('callee writes element >= 1 at a known offset', hex(c['at']), hex(tg), bad))
    # (a) file data and (c) data dwords
    fd = file_data(mod, blocks)
    if fd:
        problems.append(('non-zero file data in a block', [hex(x) for x in fd]))
    data = []
    for b in blocks:
        for s, t_, code in mod.rel.refs(b['lo'], b['hi']):
            if not code:
                el = elements(b, t_, 1)[0][0]
                data.append(dict(site=hex(s), target=hex(t_), element=el))
                if el:
                    problems.append(('data dword points at element >= 1', hex(s), hex(t_)))
    rep = dict(fixed_writes=[dict(w, block=hex(w['block']), ea=hex(w['ea']), fn=hex(w['fn']), at=hex(w['at']),
                                  val=[hex(x) if isinstance(x, int) else x for x in w['val']]) for w in writes],
               walk_accepted=accepted, indexed_in_loops=idx_loops,
               dropped=dict(walk=dropped['walk'], walk_call=dropped['walk call'], indexed=dropped['indexed'], unknown_offset=dropped['unknown offset'], select=dropped['select']),
               calls=len(calls), calls_proven=len(call_rep), calls_h=[dict(at=hex(c['at']), fn=hex(c['fn']),
                                                                           block=hex(c['block']), txt=c['txt'])
                                                                      for c in h_calls],
               data_refs=data, file_data=sorted(hex(x) for x in fd))
    return rep, problems, unrolled


def receiver(mod, c):
    """Indirect `call r` whose function pointer comes from `[[O]+D]` with O loaded from [G_INPUT_PTR] (the single
    CInput, vtable CCSINPUT_VT) by straight-line code before the call. -> method address or None."""
    fn = mod.func(c['fn'])
    i = fn.ins[c['at']]
    if i.operands[0].type != X.X86_OP_REG:
        return None
    want = SB.r32(i, i.operands[0].reg)
    chain, D = [want], None
    for x in sorted((x for x in fn.ins if x < c['at']), reverse=True)[:12]:
        j = fn.ins[x]
        if j.mnemonic.startswith('j') or j.mnemonic in ('call', 'ret'):
            break
        ops = j.operands
        if j.mnemonic != 'mov' or ops[0].type != X.X86_OP_REG or SB.r32(j, ops[0].reg) != chain[-1]:
            _, wr = j.regs_access()
            if any(SB.r32(j, q) == chain[-1] for q in wr):
                return None
            continue
        m = ops[1]
        if m.type != X.X86_OP_MEM or m.mem.index:
            return None
        if not m.mem.base:
            if len(chain) == 3 and m.mem.disp & 0xffffffff == G_INPUT_PTR:
                return mod.im.u32(CCSINPUT_VT + D)
            return None
        if len(chain) == 1:
            D = m.mem.disp
        elif m.mem.disp:
            return None
        chain.append(SB.r32(j, m.mem.base))
        if len(chain) > 3:
            return None
    return None


def callee_writes(mod, sc, tg, init, off, el1, el2):
    """Non-zero writes the callee makes at a known offset in [el1, el2) (element 1 of the per-slot array) of the
    block through the argument; reads and unknown offsets are not fixed writes, a write of constant 0 is the start
    state. specgen_bounds.Scanner.reach (depth 2); the value is traced in the callee's own CFG (tg), else unknown."""
    bad = []
    try:
        fn = mod.func(tg)
    except Exception:
        fn = None
    for r in sc.reach(tg, init):
        if not isinstance(r[0], int) or r[2]:          # opaque / object / unknown offset / indexed
            continue
        o = off + r[0] + r[1]
        if not el1 <= o < el2:
            continue
        at = int(r[4].split()[0], 16)
        i = fn.ins[at] if fn is not None and at in fn.ins else mod.im.dis(at, 16)[0]
        if any(op.mem.disp == r[1] for op in write_ops(i)):
            v = value_of(mod, fn, i, i.operands[1]) if fn is not None and at in fn.ins and len(i.operands) == 2 \
                and i.mnemonic.startswith('mov') else ('var', '')
            if v[:2] != ('imm', 0):
                bad.append('%s (offset %#x)' % (r[4], o))
    return bad


def file_data(mod, blocks):
    """Non-zero file bytes per block (initialised .data; bytes past a section's raw data are zero)."""
    im = mod.im
    return {b['lo']: bytes(im.img[b['lo'] - im.base:b['hi'] - im.base]) for b in blocks
            if any(im.img[b['lo'] - im.base:b['hi'] - im.base])}
