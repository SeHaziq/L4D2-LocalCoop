"""Phase 2i: control-flow graph + forward abstract interpretation of split-screen slot values, used by
gen_patchspec.py to (a) find every slot-indexed memory access in a function and (b) prove that an index-bias
branch inserted at one program point only feeds its own per-slot block. Static/offline only.

Abstract values (per register and per tracked stack slot):
  None                     unknown, not slot-derived
  ('L', slot, this, opq, bias, const, org)
                           linear form  slot*S + this*T + opq*O + sum(bias_i*B_i) + c,  c in `const`
                           (frozenset of <= 8 ints, or None = unknown). `this` = the function's this pointer at
                           entry, `opq` = some other (opaque) object pointer, bias = ((site_id, coef), ...) the
                           symbolic constant a bias trampoline adds, org = instructions that defined the register value
  ('T', sites)             slot-derived but not linear (sites = bias ids it carries; non-empty means biased)
  ('SP', frame, off)       stack address (frame 0 = esp at entry, 'A' = re-aligned frame)
  ('ENG',) ('ENGVT',) ('SLOTFN',)   engine interface pointer chain -> GetActive/First/NextValidSplitScreenSlot
"""
import bisect, struct
import capstone
from capstone import x86 as X

R32 = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
PART = {'al': 'eax', 'ah': 'eax', 'ax': 'eax', 'cl': 'ecx', 'ch': 'ecx', 'cx': 'ecx', 'dl': 'edx', 'dh': 'edx',
        'dx': 'edx', 'bl': 'ebx', 'bh': 'ebx', 'bx': 'ebx', 'sp': 'esp', 'bp': 'ebp', 'si': 'esi', 'di': 'edi'}
ENG_PTR = 0x10735e3c                       # client.dll: pointer to the engine client interface
SLOT_VF = {0x1f8: 'GetActiveSplitScreenPlayerSlot', 0x214: 'FirstValidSplitScreenSlot',
           0x218: 'NextValidSplitScreenSlot'}
SLOT_WRAPPERS = {0x101b2ac0: 'FirstValidSplitScreenSlot wrapper (returns 0)',
                 0x101b2bf0: 'NextValidSplitScreenSlot wrapper'}
MAXC = 8
STATUS = (X.X86_EFLAGS_TEST_OF, X.X86_EFLAGS_TEST_SF, X.X86_EFLAGS_TEST_ZF, X.X86_EFLAGS_TEST_AF,
          X.X86_EFLAGS_TEST_CF, X.X86_EFLAGS_TEST_PF)
WRITES = [
    (X.X86_EFLAGS_MODIFY_OF | X.X86_EFLAGS_RESET_OF | X.X86_EFLAGS_SET_OF | X.X86_EFLAGS_UNDEFINED_OF),
    (X.X86_EFLAGS_MODIFY_SF | X.X86_EFLAGS_RESET_SF | X.X86_EFLAGS_SET_SF | X.X86_EFLAGS_UNDEFINED_SF),
    (X.X86_EFLAGS_MODIFY_ZF | X.X86_EFLAGS_RESET_ZF | X.X86_EFLAGS_SET_ZF | X.X86_EFLAGS_UNDEFINED_ZF),
    (X.X86_EFLAGS_MODIFY_AF | X.X86_EFLAGS_RESET_AF | X.X86_EFLAGS_SET_AF | X.X86_EFLAGS_UNDEFINED_AF),
    (X.X86_EFLAGS_MODIFY_CF | X.X86_EFLAGS_RESET_CF | X.X86_EFLAGS_SET_CF | X.X86_EFLAGS_UNDEFINED_CF),
    (X.X86_EFLAGS_MODIFY_PF | X.X86_EFLAGS_RESET_PF | X.X86_EFLAGS_SET_PF | X.X86_EFLAGS_UNDEFINED_PF),
]


def s32(v):
    v &= 0xffffffff
    return v - (1 << 32) if v & 0x80000000 else v


def L(slot=0, this=0, opq=0, bias=(), const=frozenset([0]), org=frozenset()):
    return ('L', slot, this, opq, tuple(sorted(bias)), const, frozenset(org))


def isL(v):
    return isinstance(v, tuple) and v[0] == 'L'


def slotty(v):
    return isinstance(v, tuple) and ((v[0] == 'L' and (v[1] != 0 or v[4])) or v[0] == 'T')


def bias_of(v):
    if not isinstance(v, tuple):
        return frozenset()
    if v[0] == 'L':
        return frozenset(s for s, _ in v[4])
    if v[0] == 'T':
        return v[1]
    return frozenset()


def T(*vals):
    s = frozenset()
    for v in vals:
        s |= bias_of(v)
    return ('T', s)


def cset(a, b, op):
    if a is None or b is None:
        return None
    r = frozenset(s32(op(x, y)) for x in a for y in b)
    return r if len(r) <= MAXC else None


def mbias(a, b, sign=1):
    d = dict(a)
    for k, c in b:
        d[k] = d.get(k, 0) + sign * c
    return tuple(sorted((k, c) for k, c in d.items() if c))


def ladd(a, b, sign=1):
    if isL(a) and isL(b):
        return ('L', a[1] + sign * b[1], a[2] + sign * b[2], a[3] + sign * b[3], mbias(a[4], b[4], sign),
                cset(a[5], b[5], (lambda x, y: x + sign * y)), frozenset())
    if slotty(a) or slotty(b):
        return T(a, b)
    return None


def lscale(a, k):
    if isL(a):
        return ('L', a[1] * k, a[2] * k, a[3] * k, tuple((s, c * k) for s, c in a[4] if c * k),
                cset(a[5], frozenset([k]), lambda x, y: x * y), frozenset())
    return T(a) if slotty(a) else None


def const_of(v):
    if isL(v) and v[1] == v[2] == v[3] == 0 and not v[4] and v[5] is not None and len(v[5]) == 1:
        return next(iter(v[5]))
    return None


def with_org(v, a):
    return v[:6] + (frozenset([a]),) if isL(v) else v


def join(a, b):
    if a == b:
        return a
    if isL(a) and isL(b) and a[1:5] == b[1:5]:
        c = None if a[5] is None or b[5] is None else (a[5] | b[5])
        if c is not None and len(c) > MAXC:
            c = None
        return ('L',) + a[1:5] + (c, a[6] | b[6])
    if slotty(a) or slotty(b):
        return T(a, b)
    return None


class Func:
    """CFG of one function by recursive descent from its entry."""

    def __init__(self, im, entry, starts, relidx, cache):
        self.im, self.entry = im, entry
        self.ins, self.succ = {}, {}
        self.tables = []
        work = [entry]
        t0, tn = im.text
        while work:
            a = work.pop()
            while a not in self.ins:
                i = cache.get(a)
                if i is None:
                    o = a - im.base
                    i = next(im.md.disasm(im.img[o:o + 16], a), None)
                    cache[a] = i
                if i is None:
                    break
                self.ins[a] = i
                m = i.mnemonic
                nxt = a + i.size
                s = []
                if m in ('ret', 'retf', 'int3', 'ud2', 'hlt'):
                    pass
                elif m == 'jmp':
                    op = i.operands[0]
                    if op.type == X.X86_OP_IMM:
                        tg = op.imm & 0xffffffff
                        k = bisect.bisect_left(starts, tg)
                        if not (k < len(starts) and starts[k] == tg and tg != entry):
                            s.append(tg)
                    elif op.type == X.X86_OP_MEM and op.mem.base == 0 and op.mem.index and op.mem.scale == 4:
                        tb = op.mem.disp & 0xffffffff
                        n = 0
                        while relidx.is_reloc(tb + 4 * n) and n < 512:
                            tg = im.u32(tb + 4 * n)
                            if not (t0 <= tg < t0 + tn) or abs(tg - entry) > 0x40000:
                                break
                            s.append(tg); n += 1
                        self.tables.append((a, tb, n))
                elif m.startswith('j') or m.startswith('loop') or m == 'jecxz':
                    s += [i.operands[0].imm & 0xffffffff, nxt]
                else:
                    s.append(nxt)
                self.succ[a] = s
                if len(s) == 1 and s[0] == nxt:
                    a = nxt; continue
                for x in s:
                    if x not in self.ins:
                        work.append(x)
                break
        self.preds = {}
        for a, ss in self.succ.items():
            for x in ss:
                self.preds.setdefault(x, []).append(a)
        # end of the prologue (pushes of saved registers / local space are not call arguments)
        a = entry
        while a in self.ins:
            i = self.ins[a]
            t = f'{i.mnemonic} {i.op_str}'
            if not (i.mnemonic == 'push' and i.operands[0].type == X.X86_OP_REG or
                    t in ('mov ebp, esp', 'mov ebx, esp') or t.startswith(('sub esp,', 'and esp,', 'add esp,')) or
                    (i.mnemonic == 'mov' and t.startswith('mov ebp, dword ptr [ebx + 4]')) or
                    (i.mnemonic == 'mov' and t.startswith('mov dword ptr [esp + 4], ebp'))):
                break
            a += i.size
        self.prologue_end = a

    def flags_live(self, a):
        """True if any status flag value present at entry of instruction `a` may be read before being overwritten."""
        seen = set()
        work = [(a, frozenset(range(6)))]
        while work:
            x, pend = work.pop()
            if (x, pend) in seen:
                continue
            seen.add((x, pend))
            i = self.ins.get(x)
            if i is None:
                return True                       # leaves the function (tail jump target etc.): be conservative
            ef = i.eflags
            if any(ef & STATUS[k] for k in pend):
                return True
            # capstone leaves eflags = 0 for some flag readers (lahf, pushfd, ...): any implicit eflags read
            # without modelled TEST bits counts as reading every pending flag
            if any(i.reg_name(r) in ('eflags', 'flags') for r in i.regs_read) and not any(ef & t for t in STATUS):
                return True
            if i.mnemonic in ('call', 'ret'):
                continue
            pend2 = frozenset(k for k in pend if not (ef & WRITES[k]))
            if not pend2:
                continue
            ss = self.succ.get(x, [])
            if not ss and i.mnemonic == 'jmp':
                continue                          # tail call
            for y in ss:
                work.append((y, pend2))
        return False


class RelocSet:
    def __init__(self, relidx):
        self.s = set(s for _, s, _ in relidx.sites)

    def is_reloc(self, va):
        return va in self.s


def reg_of(i, r):
    n = i.reg_name(r)
    return PART.get(n, n)


class Analysis:
    """One forward pass over a Func with a given set of bias points.
    ctx: dict(slot_params=set(argidx), this_adj=int|None, clamps={(addr, reg): frozenset}, sites=[site dicts])
    site dict: {id, mode: 'entry'|'after', at: insn address, reg}"""

    def __init__(self, fn, ctx):
        self.fn, self.ctx = fn, ctx
        self.acc, self.fail, self.esc, self.pcalls, self.notes, self.thisargs, self.uesc = [], [], [], [], [], [], []
        self.spush = []          # (push site) of a plain slot value: record only (run 10 vcall/argument sweep)
        self.sregs = []          # (call site, direct target, reg) of a plain slot value in a register (run 17)
        self.app = {}            # site id -> value seen at the bias point
        self.run()

    # --- state helpers
    def init_state(self):
        r = {k: None for k in R32}
        r['ecx'] = L(this=1, org=['entry'])
        r['esp'] = ('SP', 0, 0)
        s = {}
        for k in self.ctx.get('slot_params', ()):
            s[(0, 4 + 4 * k)] = L(slot=1, org=['param%d' % k])
        return (r, s, ())

    def run(self):
        fn = self.fn
        st_in = {fn.entry: self.init_state()}
        work = [fn.entry]
        visits = {}
        self.out = {}
        while work:
            a = work.pop()
            if a not in fn.ins:
                continue
            visits[a] = visits.get(a, 0) + 1
            st = self.loop_slot(a, self.clamp(a, st_in[a]))
            st = self.bias_at(a, 'entry', st)
            if a == fn.prologue_end:
                st = st[:2] + ((),)
            new = self.step(fn.ins[a], st)
            new = self.bias_at(a, 'after', new)
            self.out[a] = new
            for b in fn.succ.get(a, []):
                if b not in fn.ins:
                    continue
                old = st_in.get(b)
                nb = new if old is None else self.join_st(old, new, visits.get(b, 0) > 6)
                if nb != old:
                    st_in[b] = nb
                    work.append(b)
        self.st_in = st_in
        # analysis results are collected only in a final, stable pass
        self.acc, self.fail, self.esc, self.pcalls, self.notes, self.thisargs, self.uesc = [], [], [], [], [], [], []
        self.spush = []          # (push site) of a plain slot value: record only (run 10 vcall/argument sweep)
        self.sregs = []          # (call site, direct target, reg) of a plain slot value in a register (run 17)
        self.final = True
        for a in sorted(fn.ins):
            if a in st_in:
                st = self.bias_at(a, 'entry', self.loop_slot(a, self.clamp(a, st_in[a])), record=True)
                if a == fn.prologue_end:
                    st = st[:2] + ((),)
                st2 = self.step(fn.ins[a], st, record=True)
                self.bias_at(a, 'after', st2, record=True)

    def loop_slot(self, a, st):
        """ctx['loopslot'] = (header, reg): the loop index of a loop whose bound M3 raises to 4 is a slot."""
        ls = self.ctx.get('loopslot')
        if ls and ls[0] == a:
            r = dict(st[0]); r[ls[1]] = L(slot=1, org=['m3loop'])
            st = (r,) + st[1:]
        return st

    def clamp(self, a, st):
        """Manual loop-bound annotations: ctx['clamps'][(addr, reg)] = frozenset of constants (each justified in
        gen_patchspec.CLAMPS)."""
        for (ca, reg), cs in self.ctx.get('clamps', {}).items():
            if ca == a and isL(st[0][reg]):
                r = dict(st[0]); r[reg] = st[0][reg][:5] + (frozenset(cs),) + st[0][reg][6:]
                st = (r,) + st[1:]
        return st

    def join_st(self, a, b, widen):
        r = {k: join(a[0][k], b[0][k]) for k in R32}
        if widen:
            r = {k: (('L',) + v[1:5] + (None, v[6]) if isL(v) and v != a[0][k] else v) for k, v in r.items()}
        keys = set(a[1]) | set(b[1])
        s = {}
        for k in keys:
            v = join(a[1].get(k), b[1].get(k))
            if v is not None:
                s[k] = v
        pend = a[2] if a[2] == b[2] else ()
        return (r, s, pend)

    def bias_at(self, a, mode, st, record=False):
        for site in self.ctx.get('sites', ()):
            if site['at'] == a and site['mode'] == mode:
                r, s, p = st
                v = r[site['reg']]
                if record:
                    self.app[site['key']] = v
                if not (isL(v) and v[1] != 0 and v[2] == 0 and v[3] == 0 and not v[4] and v[5] is not None
                        and len(v[5]) == 1):
                    if record:
                        self.fail.append(dict(at=a, sites={site['id']},
                                              reason=f"bias point: {site['reg']} is not an unbiased slot index ({fmt(v)})"))
                    continue
                r = dict(r)
                r[site['reg']] = ('L',) + v[1:4] + (mbias(v[4], ((site['id'], 1),)),) + v[5:]
                st = (r, s, p)
        return st

    # --- evaluation
    def rd(self, i, st, r):
        n = reg_of(i, r)
        v = st[0].get(n)
        if n not in ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'):
            return None
        if i.reg_name(r) != n:            # partial register read
            return T(v) if slotty(v) else None
        return v

    def addr(self, i, st, m):
        """-> ('STK', key) | ('ABS', value) | ('LIN', value) | None"""
        if m.segment:
            return None
        base = self.rd(i, st, m.base) if m.base else L()
        idx = self.rd(i, st, m.index) if m.index else L()
        if m.base and reg_of(i, m.base) == 'esp' and base is None:
            return None
        disp = L(const=frozenset([s32(m.disp)]))
        sc = m.scale
        if isinstance(base, tuple) and base[0] == 'SP' and (not m.index):
            if base[2] is None:
                return None
            return ('STK', (base[1], base[2] + s32(m.disp)))
        if base is None and slotty(idx):
            base = L(opq=1)
        if idx is None and slotty(base):
            return ('LIN', T(base))
        v = ladd(ladd(base, lscale(idx, sc)), disp) if (base is not None and idx is not None) else None
        if v is None:
            return None
        return ('LIN', v)

    def load(self, i, st, op):
        if op.type == X.X86_OP_REG:
            return self.rd(i, st, op.reg)
        if op.type == X.X86_OP_IMM:
            return L(const=frozenset([s32(op.imm)]))
        m = op.mem
        if m.base and not m.index and op.size == 4:
            b = self.rd(i, st, m.base)
            if b == ('ENG',) and m.disp == 0:
                return ('ENGVT',)
            if b == ('ENGVT',):
                return ('SLOTFN',) if m.disp in SLOT_VF else None
        ad = self.addr(i, st, op.mem)
        if ad is None:
            return None
        if ad[0] == 'STK':
            return st[1].get(ad[1]) if op.size == 4 else None
        c = const_of(ad[1])
        if c is not None and (c & 0xffffffff) == ENG_PTR and op.size == 4:
            return ('ENG',)
        return None

    def store_stack(self, st, key, val, size):
        r, s, p = st
        s = dict(s)
        for k in list(s):
            if k[0] == key[0] and k != key and abs(k[1] - key[1]) < 4:
                del s[k]
        if size == 4 and val is not None:
            s[key] = val
        else:
            s.pop(key, None)
        return (r, s, p)

    def setr(self, st, n, v, a):
        r = dict(st[0])
        r[n] = with_org(v, a)
        return (r,) + st[1:]

    # --- the transfer function, with checks when record=True
    def step(self, i, st, record=False):
        m = i.mnemonic
        ops = i.operands
        a = i.address
        # memory-operand accesses
        for k, op in enumerate(ops):
            if op.type == X.X86_OP_MEM and m not in ('lea', 'nop'):
                ad = self.addr(i, st, op.mem)
                if ad and ad[0] != 'STK' and record:
                    v = ad[1]
                    if slotty(v):
                        self.record_access(i, k, v, st)
        # register operands read in a value (non-address) role
        val_reads = []
        for op in ops:
            if op.type == X.X86_OP_REG and (op.access & capstone.CS_AC_READ):
                val_reads.append(reg_of(i, op.reg))
        for r in i.regs_read:
            n = reg_of(i, r)
            if n in R32 and n != 'esp':
                val_reads.append(n)

        def biased_vals(names):
            return [n for n in names if bias_of(st[0].get(n))]

        def fail(reason, names):
            if record:
                ss = frozenset()
                for n in names:
                    ss |= bias_of(st[0].get(n))
                self.fail.append(dict(at=a, sites=set(ss), reason=f'{m} {i.op_str}: {reason}'))

        d0 = ops[0] if ops else None
        dreg = reg_of(i, d0.reg) if d0 is not None and d0.type == X.X86_OP_REG else None
        full = dreg is not None and i.reg_name(d0.reg) == dreg

        if m == 'and' and dreg == 'esp':          # re-aligned frame
            r = dict(st[0]); r['esp'] = ('SP', 'A', 0)
            return (r, st[1], ())
        if m == 'mov' and (dreg is None or dreg in R32):
            src = self.load(i, st, ops[1])
            if d0.type == X.X86_OP_REG:
                if not full:
                    return self.setr(st, dreg, None, a)
                if ops[1].type == X.X86_OP_MEM and isL(src) and (src[2] or src[3]):
                    sad = self.addr(i, st, ops[1].mem)
                    if sad and sad[0] == 'STK':      # reloaded spilled pointer keeps the origin that formed it
                        r = dict(st[0]); r[dreg] = src
                        return (r,) + st[1:]
                return self.setr(st, dreg, src, a)
            ad = self.addr(i, st, d0.mem)
            if ad and ad[0] == 'STK':
                return self.store_stack(st, ad[1], src, d0.size)
            if record and slotty(src):
                self.escape(i, src, 'stored to memory', ops[1])
            return st
        if m == 'lea':
            ad = self.addr(i, st, ops[1].mem)
            if ad is None:
                return self.setr(st, dreg, None, a)
            if ad[0] == 'STK':
                return self.setr(st, dreg, ('SP',) + ad[1], a)
            return self.setr(st, dreg, ad[1], a)
        if m == 'push':
            v = self.load(i, st, d0)
            if record and isL(v) and v[1] == 1 and v[2] == 0 and v[3] == 0 and not v[4]:
                self.spush.append(a)
            sp = st[0]['esp']
            if not (isinstance(sp, tuple) and sp[0] == 'SP' and sp[2] is not None):
                if record and slotty(v):        # cannot follow the stack slot: treat as an argument escape
                    self.escape(i, v, 'pushed with untracked esp', d0)
                return st
            key = (sp[1], sp[2] - 4)
            st = self.store_stack(st, key, v, 4)
            r = dict(st[0]); r['esp'] = ('SP', sp[1], sp[2] - 4)
            return (r, st[1], st[2] + (key,))
        if m == 'pop':
            sp = st[0]['esp']
            if isinstance(sp, tuple) and sp[0] == 'SP' and sp[2] is not None:
                v = st[1].get((sp[1], sp[2]))
                r = dict(st[0]); r['esp'] = ('SP', sp[1], sp[2] + 4)
                st = (r, st[1], st[2])
            else:
                v = None
            if d0.type == X.X86_OP_REG and full:
                return self.setr(st, dreg, v, a)
            return st
        if m == 'call':
            return self.do_call(i, st, record)
        if m.startswith('rep ') and m.endswith(('movsd', 'movsb', 'movsw', 'stosd', 'stosb', 'stosw')):
            # block copy/fill over [esi]/[edi] for ecx elements: biased pointers are checked as element spans
            n = const_of(st[0]['ecx'])
            unit = {'d': 4, 'w': 2, 'b': 1}[m[-1]]
            if record:
                for rr in (('esi', 'edi') if 'movs' in m else ('edi',)):
                    v = st[0][rr]
                    if bias_of(v):
                        if n is None:
                            fail('block operation with unknown count on a biased pointer', [rr])
                        else:
                            self.esc.append(dict(at=a, val=v, what=f'block {m} of {n * unit} bytes via {rr}',
                                                 text=f'{m} {i.op_str}', span=n * unit))
                    elif slotty(v) and isL(v):
                        self.acc.append(dict(at=a, op=None, val=v, carriers=[rr], carrier_vals={rr: v}, org=v[6],
                                             size=(n or 0) * unit, text=f'{m} {i.op_str}'))
            r = dict(st[0]); r['esi'] = r['edi'] = r['ecx'] = None
            return (r,) + st[1:]
        if m == 'ret':
            void = self.ctx.get('void') and self.ctx['void'](self.fn.entry)
            if record and slotty(st[0]['eax']) and not void:
                self.escape(i, st[0]['eax'], 'returned in eax')
            return st
        if m in ('jmp',) or m.startswith('j'):
            return st
        if m in ('add', 'sub') and dreg:
            src = self.load(i, st, ops[1])
            dv = st[0][dreg]
            if dreg == 'esp':
                c = const_of(src)
                sp = dv
                if isinstance(sp, tuple) and sp[0] == 'SP' and sp[2] is not None and c is not None:
                    nsp = ('SP', sp[1], sp[2] + (c if m == 'add' else -c))
                    r = dict(st[0]); r['esp'] = nsp
                    return (r, st[1], () if m == 'sub' else st[2])
                r = dict(st[0]); r['esp'] = None
                return (r, st[1], ())
            if isinstance(dv, tuple) and dv[0] == 'SP':
                c = const_of(src)
                return self.setr(st, dreg, ('SP', dv[1], None if c is None or dv[2] is None else dv[2] + (c if m == 'add' else -c)), a)
            return self.setr(st, dreg, ladd(dv, src, 1 if m == 'add' else -1), a)
        if m in ('add', 'sub', 'or', 'and', 'xor', 'adc', 'sbb') and d0.type == X.X86_OP_MEM:
            if biased_vals(val_reads):
                fail('biased value combined into memory', val_reads)
            ad = self.addr(i, st, d0.mem)
            if ad and ad[0] == 'STK':
                return self.store_stack(st, ad[1], None, d0.size)
            return st
        if m in ('inc', 'dec') and dreg and full:
            return self.setr(st, dreg, ladd(st[0][dreg], L(const=frozenset([1])), 1 if m == 'inc' else -1), a)
        if m == 'neg' and dreg and full:
            return self.setr(st, dreg, lscale(st[0][dreg], -1), a)
        if m == 'imul' and len(ops) == 3 and full:
            return self.setr(st, dreg, lscale(self.load(i, st, ops[1]), s32(ops[2].imm)), a)
        if m in ('shl', 'sal') and dreg and full and ops[1].type == X.X86_OP_IMM:
            return self.setr(st, dreg, lscale(st[0][dreg], 1 << (ops[1].imm & 31)), a)
        if m == 'xor' and dreg and len(ops) == 2 and ops[1].type == X.X86_OP_REG and reg_of(i, ops[1].reg) == dreg:
            if full:
                return self.setr(st, dreg, L(), a)
            return self.setr(st, dreg, None, a)
        if m == 'xchg' and all(o.type == X.X86_OP_REG for o in ops):
            x, y = reg_of(i, ops[0].reg), reg_of(i, ops[1].reg)
            r = dict(st[0]); r[x], r[y] = r[y], r[x]
            return (r,) + st[1:]
        if m.startswith('cmov') and dreg and full:
            return self.setr(st, dreg, join(st[0][dreg], self.load(i, st, ops[1])), a)
        if m in ('or', 'and') and dreg and full and ops[1].type == X.X86_OP_IMM and \
                (s32(ops[1].imm) == (-1 if m == 'or' else 0)):
            return self.setr(st, dreg, L(const=frozenset([-1 if m == 'or' else 0])), a)
        if m in ('cmp', 'test', 'bt'):
            bv = biased_vals(val_reads)
            if bv:
                fail('biased value compared', bv)
            return st
        # stores of non-GPR values (FPU/SSE/byte stores) to the stack overwrite tracked slots
        for op in ops:
            if op.type == X.X86_OP_MEM and (op.access & capstone.CS_AC_WRITE):
                ad = self.addr(i, st, op.mem)
                if ad and ad[0] == 'STK':
                    st = self.store_stack(st, ad[1], None, 0)
        # generic: written GPRs become unknown/tainted
        bv = biased_vals(val_reads)
        if bv:
            fail('biased value used by a non-linear instruction', bv)
        wr = set()
        for op in ops:
            if op.type == X.X86_OP_REG and (op.access & capstone.CS_AC_WRITE):
                wr.add(reg_of(i, op.reg))
        for r in i.regs_write:
            n = reg_of(i, r)
            if n in R32:
                wr.add(n)
        if wr:
            tainted = any(slotty(st[0].get(n)) for n in val_reads)
            r = dict(st[0])
            for n in wr:
                if n == 'esp':
                    r[n] = None
                else:
                    r[n] = T(*[st[0].get(x) for x in val_reads]) if tainted else None
            st = (r,) + st[1:]
        return st

    def do_call(self, i, st, record):
        op = i.operands[0]
        a = i.address
        tgt = None
        if op.type == X.X86_OP_IMM:
            tgt = op.imm & 0xffffffff
            fnv = None
        else:
            fnv = self.load(i, st, op)
        r = st[0]
        args = []
        for k in reversed(st[2]):
            args.append(st[1].get(k))
        info = self.ctx['callee'](tgt) if (tgt and self.ctx.get('callee')) else None
        if record:
            for k, v in enumerate(args):
                if isL(v) and v[1] == 1 and v[2] == v[3] == 0 and not v[4] and v[5] == frozenset([0]) and tgt:
                    self.pcalls.append((tgt, k, a))
                elif slotty(v):
                    self.escape(i, v, f'passed as stack argument {k}')
            for n in ('ecx', 'edx'):
                if not slotty(r[n]):
                    continue
                if info is not None:
                    used = info['reads_' + n]
                else:
                    used = (n == 'ecx')          # indirect call: thiscall (ecx = this); MSVC passes nothing in edx
                if used:
                    self.escape(i, r[n], f'passed in {n}')
            if tgt:
                self.thisargs.append((tgt, r['ecx']))
            if tgt:
                for n in ('eax', 'ecx', 'edx', 'ebx', 'esi', 'edi'):
                    v = r.get(n)
                    if isL(v) and v[1] == 1 and v[2] == 0 and v[3] == 0 and not v[4]:
                        self.sregs.append((a, tgt, n))
        ret = None
        if tgt in self.ctx.get('const_ret', {}):
            ret = L(const=frozenset([self.ctx['const_ret'][tgt]]), org=[a])
        elif fnv == ('SLOTFN',) or (tgt in SLOT_WRAPPERS):
            ret = L(slot=1, org=[a])
        nr = dict(r)
        nr['eax'] = ret
        nr['ecx'] = None
        nr['edx'] = None
        # stack: cdecl if the caller cleans up next, else assume the callee popped the pushed arguments
        nxt = self.fn.ins.get(a + i.size)
        sp = r['esp']
        if isinstance(sp, tuple) and sp[0] == 'SP' and sp[2] is not None:
            if info is not None and info.get('ret_n') is not None:
                nr['esp'] = ('SP', sp[1], sp[2] + info['ret_n'])
            elif not (nxt is not None and nxt.mnemonic == 'add' and nxt.op_str.startswith('esp,')):
                nr['esp'] = ('SP', sp[1], sp[2] + 4 * len(st[2]))
        return (nr, st[1], ())

    # --- checks
    def record_access(self, i, k, v, st):
        m = i.operands[k].mem
        car = []
        for rr in (m.base, m.index):
            if rr:
                n = reg_of(i, rr)
                if slotty(st[0].get(n)):
                    car.append(n)
        orgs = frozenset()
        for n in car:
            vv = st[0].get(n)
            if isL(vv):
                orgs |= vv[6]
        self.acc.append(dict(at=i.address, op=k, val=v, carriers=car,
                             carrier_vals={n: st[0].get(n) for n in car}, org=orgs, size=i.operands[k].size,
                             text=f'{i.mnemonic} {i.op_str}'))

    def escape(self, i, v, what, op=None):
        """Biased values -> esc (checked by the bias proof). Unbiased slot-derived POINTERS -> uesc: the receiver
        would access the original 2-slot storage, so they must be covered by a bias site. Plain slot indices
        passed on are not escapes of storage."""
        rec = dict(at=i.address, val=v, what=what, text=f'{i.mnemonic} {i.op_str}')
        if bias_of(v):
            self.esc.append(rec)
        elif isL(v) and (v[2] or v[3] or (v[5] is not None and any((c & 0xffffffff) >= 0x10000000 for c in v[5]))):
            self.uesc.append(rec)


def fmt(v):
    if v is None:
        return 'unknown'
    if isL(v):
        parts = []
        for nm, c in (('slot', v[1]), ('this', v[2]), ('opq', v[3])):
            if c:
                parts.append(f'{hex(c)}*{nm}')
        for s, c in v[4]:
            parts.append(f'{c}*B[{s}]')
        if v[5] is None:
            parts.append('?')
        else:
            cs = sorted(v[5])
            if cs != [0] or not parts:
                parts.append('{' + ','.join(hex(x) for x in cs) + '}')
        return ' + '.join(parts)
    return str(v)
