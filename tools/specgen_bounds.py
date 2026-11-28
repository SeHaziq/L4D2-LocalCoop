"""Phase 2i v4: field-offset bounds of the M1/M2 blocks (static, read-only).

P1.1 run 1 crashed in the static initializer 0x10507a60: `mov eax,0x107a3d70` (lo+8, redirected as an M1 ref) walks
`[eax-8..eax+4]` with `add eax,0x10; cmp eax,0x107a3d90; jl` and the bound 0x107a3d90 = hi+8 was not redirected (it is
outside [lo,hi) and != hi). A pointer to field k of a block gives an end bound hi+k (and a backward walk a start/bound
lo-k), so the v3 rules (ref = target in [lo,hi), end pointer = exactly hi) are incomplete.

This module finds every such dword by dataflow, not by a linear scan:
  * Taint: a forward pass over the function CFG (specgen_flow.Func) tracking, per register and per esp/ebp-relative
    stack slot, the set of (seed, offset) the value derives from. A seed is a relocated dword in an instruction whose
    value lies in some block's window [lo - W, hi + W] (W = largest stride for an M1 range, old size for an M2
    object). mov/lea/add/sub/inc/dec/push/pop/xchg propagate; any other write kills. Offsets widen to None.
  * Events (final pass): cmp (both sides' seeds), dereferences through a tainted base (effective address when the
    offset is known), absolute memory operands at a seed, this-calls with a tainted ecx, tainted pointer differences.
  * Function coverage: entries = E8 call targets + vtable entries + every relocated pointer into .text, code or data (this
    adds the CRT initializer table __xc_a..__xc_z, where the crashing loop lives). Every code seed must sit inside the
    CFG of an analysed function, otherwise it is reported as NOFUNC (an unknown).
Classification and the asserts are in build_patchlist.py (--v4)."""
import bisect
from capstone import x86 as X
import specgen_flow as F

MAXO = 6
MEMFN = {0x1047ebb0: (0, 2, 'memset')}   # client.dll CRT memset(dst, c, n): (dst arg, size arg); push n/0/dst at 0x103605d7
R32 = F.R32


def r32(i, r):
    return F.reg_of(i, r)


def shift(tags, d):
    return frozenset((s, None if o is None or d is None else o + d) for s, o in tags)


def unknown_off(tags):
    return frozenset((s, None) for s, _ in tags)


def widen(tags):
    by = {}
    for s, o in tags:
        by.setdefault(s, set()).add(o)
    out = set()
    for s, os_ in by.items():
        if None in os_ or len(os_) > MAXO:
            out.add((s, None))
        else:
            out |= {(s, o) for o in os_}
    return frozenset(out)


class Taint:
    """One function. seed_of(insn) -> {'imm': site, 'disp': site} for relocated operand dwords that are seeds."""

    def __init__(self, mod, fn, is_seed, init_ecx=frozenset(), init_stack=None, ret_tags=None):
        self.mod, self.fn, self.is_seed = mod, fn, is_seed
        self.init_ecx, self.init_stack, self.ret_tags = init_ecx, init_stack or {}, ret_tags or {}
        self.ev = dict(cmp=[], deref=[], absmem=[], thiscall=[], diff=[], push=[], store=[], callargs=[], ret=[], other=[])
        self.run()

    # relocated dword sites inside an instruction, matched to its operands
    def seeds(self, i):
        out = {}
        for s in range(i.address, i.address + i.size - 3):
            if not self.mod.relset.is_reloc(s):
                continue
            v = self.mod.im.u32(s)
            if not self.is_seed(v):
                continue
            for op in i.operands:
                if op.type == X.X86_OP_IMM and op.imm & 0xffffffff == v:
                    out['imm'] = s
                elif op.type == X.X86_OP_MEM and op.mem.disp & 0xffffffff == v:
                    out['disp'] = s
        return out

    def slot(self, st, m):
        if m.index:
            return None
        b = self.cur.reg_name(m.base) if m.base else None
        if b == 'esp' and st[1] is not None:
            return st[1] + m.disp
        if b == 'ebp' and st[2] is not None:
            return st[2] + m.disp
        return None

    def opval(self, i, st, op, sd):
        """Tags of an operand's value (register / immediate / stack slot)."""
        if op.type == X.X86_OP_REG:
            n = r32(i, op.reg)
            return st[0].get(n, frozenset()) if n in R32 else frozenset()
        if op.type == X.X86_OP_IMM:
            return frozenset([(sd['imm'], 0)]) if 'imm' in sd else frozenset()
        if op.type == X.X86_OP_MEM:
            k = self.slot(st, op.mem)
            return st[3].get(k, frozenset()) if k is not None else frozenset()
        return frozenset()

    def init(self):
        r = {k: frozenset() for k in R32}
        r['ecx'] = self.init_ecx
        return (r, 0, None, dict(self.init_stack), ())

    def join(self, a, b):
        r = {k: widen(a[0][k] | b[0][k]) for k in R32}
        sp = a[1] if a[1] == b[1] else None
        bp = a[2] if a[2] == b[2] else None
        s = {}
        for k in set(a[3]) | set(b[3]):
            v = widen(a[3].get(k, frozenset()) | b[3].get(k, frozenset()))
            if v:
                s[k] = v
        return (r, sp, bp, s, a[4] if a[4] == b[4] else ())

    def run(self):
        fn = self.fn
        st_in = {fn.entry: self.init()}
        self.first = dict(st_in)                 # state on the first visit = first loop iteration (exact offsets)
        work = [fn.entry]
        visits = {}
        while work:
            a = work.pop()
            if a not in fn.ins:
                continue
            visits[a] = visits.get(a, 0) + 1
            if visits[a] > 60:
                continue
            st = st_in[a] if a != fn.prologue_end else st_in[a][:4] + ((),)
            new = self.step(fn.ins[a], st, False)
            for b in fn.succ.get(a, []):
                if b not in fn.ins:
                    continue
                old = st_in.get(b)
                nb = new if old is None else self.join(old, new)
                if nb != old:
                    st_in[b] = nb
                    self.first.setdefault(b, nb)
                    work.append(b)
        self.st_in = st_in
        for a in sorted(fn.ins):
            if a in st_in:
                st = st_in[a] if a != fn.prologue_end else st_in[a][:4] + ((),)
                self.step(fn.ins[a], st, True, self.first.get(a))

    def step(self, i, st, rec, first=None):
        self.cur = i
        regs, sp, bp, stk, pend = dict(st[0]), st[1], st[2], dict(st[3]), st[4]
        m, ops = i.mnemonic, i.operands
        sd = self.seeds(i)
        txt = f'{m} {i.op_str}'
        # ---- events
        if rec:
            for op in ops:
                if op.type == X.X86_OP_MEM and m != 'lea':
                    if op.mem.base:
                        bt = regs.get(r32(i, op.mem.base), frozenset())
                        if bt:
                            b1 = first[0].get(r32(i, op.mem.base), frozenset()) if first else frozenset()
                            self.ev['deref'].append((i.address, bt, op.mem.disp, bool(op.mem.index), op.size, txt, b1))
                    if 'disp' in sd:
                        self.ev['absmem'].append((i.address, sd['disp'], bool(op.mem.index) or bool(op.mem.base),
                                                  op.size, txt))
            if m == 'cmp' and len(ops) == 2:
                d = []
                for op in ops:
                    t = self.opval(i, st, op, sd)
                    if op.type == X.X86_OP_IMM:
                        d.append(('imm', op.imm & 0xffffffff, 'imm' in sd))
                    elif op.type == X.X86_OP_REG:
                        d.append(('reg', r32(i, op.reg)))
                    else:
                        k = self.slot(st, op.mem)
                        d.append(('stack', k) if k is not None else ('mem', 'disp' in sd))
                    d[-1] = d[-1] + (t,)
                self.ev['cmp'].append((i.address, d[0], d[1], txt))
            if m == 'sub' and len(ops) == 2 and ops[0].type == X.X86_OP_REG:
                a_, b_ = self.opval(i, st, ops[0], sd), self.opval(i, st, ops[1], sd)
                if a_ and b_ and ops[1].type != X.X86_OP_IMM:
                    self.ev['diff'].append((i.address, a_, b_, txt))
            tail = (m == 'jmp' and ops[0].type == X.X86_OP_IMM and not self.fn.succ.get(i.address))
            if m == 'call' or tail:
                tg = ops[0].imm & 0xffffffff if ops[0].type == X.X86_OP_IMM else None
                if regs['ecx']:
                    self.ev['thiscall'].append((i.address, tg, regs['ecx'], txt))
                # arguments: the pushes pending since the last call (last push = argument 0), else esp slots
                if pend and m == 'call':
                    args = {k: v for k, v in enumerate(reversed(pend))}
                else:
                    args = {k: stk[sp + 4 * k + (4 if tail else 0)] for k in range(8)
                            if sp is not None and stk.get(sp + 4 * k + (4 if tail else 0))}
                tagged = {k: v for k, v in args.items() if isinstance(v, frozenset) and v}
                if tagged:
                    self.ev['callargs'].append((i.address, tg, tagged, txt,
                                                {k: v[1] for k, v in args.items() if isinstance(v, tuple)}))
            if m == 'ret' and regs['eax']:
                self.ev['ret'].append((i.address, regs['eax'], txt))
            if m == 'push':
                t = self.opval(i, st, ops[0], sd)
                if t:
                    self.ev['push'].append((i.address, t, txt))
            if m == 'mov' and ops[0].type == X.X86_OP_MEM and self.slot(st, ops[0].mem) is None:
                t = self.opval(i, st, ops[1], sd)
                if t:
                    self.ev['store'].append((i.address, t, txt))
        # ---- transfer
        def setr(op, v):
            n = r32(i, op.reg)
            if n in R32 and n not in ('esp',):
                regs[n] = v if op.size == 4 else frozenset()

        if m == 'mov' and len(ops) == 2:
            if ops[0].type == X.X86_OP_REG:
                n = r32(i, ops[0].reg)
                if n == 'ebp' and ops[1].type == X.X86_OP_REG and r32(i, ops[1].reg) == 'esp':
                    bp = sp
                elif n == 'esp' and ops[1].type == X.X86_OP_REG and r32(i, ops[1].reg) == 'ebp':
                    sp = bp
                elif n == 'esp':
                    sp = None
                else:
                    if n == 'ebp':
                        bp = None
                    setr(ops[0], self.opval(i, st, ops[1], sd))
            else:
                k = self.slot(st, ops[0].mem)
                if k is not None:
                    v = self.opval(i, st, ops[1], sd)
                    if v and ops[0].size == 4:
                        stk[k] = v
                    else:
                        stk.pop(k, None)
        elif m == 'lea' and ops[0].type == X.X86_OP_REG:
            mm = ops[1].mem
            v = frozenset()
            if mm.base:
                b = r32(i, mm.base)
                if b == 'esp' or b == 'ebp':
                    v = frozenset()
                else:
                    v = shift(regs.get(b, frozenset()), None if mm.index else mm.disp)
            if mm.index:
                v = v | unknown_off(regs.get(r32(i, mm.index), frozenset()))
            if 'disp' in sd:
                v = v | frozenset([(sd['disp'], None if (mm.index or mm.base) else 0)])
            n = r32(i, ops[0].reg)
            if n == 'esp':
                sp = (sp + mm.disp) if (sp is not None and mm.base and r32(i, mm.base) == 'esp' and not mm.index) else None
            elif n == 'ebp':
                bp = None
            else:
                setr(ops[0], v)
        elif m in ('add', 'sub') and ops[0].type == X.X86_OP_REG:
            n = r32(i, ops[0].reg)
            if n == 'esp':
                sp = (sp + (ops[1].imm if m == 'add' else -ops[1].imm)) if (sp is not None and ops[1].type == X.X86_OP_IMM) else None
            elif n in R32:
                a_ = regs.get(n, frozenset())
                if ops[1].type == X.X86_OP_IMM and 'imm' not in sd:
                    regs[n] = shift(a_, ops[1].imm if m == 'add' else -ops[1].imm)
                else:
                    b_ = self.opval(i, st, ops[1], sd)
                    regs[n] = unknown_off(a_ | b_) if m == 'add' else unknown_off(a_)
                    if m == 'sub' and a_ and b_:
                        regs[n] = frozenset()        # pointer difference: a count, not a pointer
        elif m in ('inc', 'dec') and ops[0].type == X.X86_OP_REG:
            n = r32(i, ops[0].reg)
            if n in R32 and n != 'esp':
                regs[n] = shift(regs[n], 1 if m == 'inc' else -1)
        elif m == 'xchg' and all(o.type == X.X86_OP_REG for o in ops):
            a_, b_ = r32(i, ops[0].reg), r32(i, ops[1].reg)
            regs[a_], regs[b_] = regs.get(b_, frozenset()), regs.get(a_, frozenset())
        elif m == 'push':
            v = self.opval(i, st, ops[0], sd)
            pend = pend + ((('c', ops[0].imm & 0xffffffff) if ops[0].type == X.X86_OP_IMM and not v else v),)
            if sp is not None:
                sp -= 4
                if v:
                    stk[sp] = v
                else:
                    stk.pop(sp, None)
        elif m == 'pop':
            pend = pend[:-1]
            v = stk.get(sp, frozenset()) if sp is not None else frozenset()
            if sp is not None:
                sp += 4
            if ops[0].type == X.X86_OP_REG:
                n = r32(i, ops[0].reg)
                if n == 'ebp':
                    bp = None
                elif n in R32:
                    regs[n] = v
        elif m == 'leave':
            sp = None if bp is None else bp + 4
            bp = None
        elif m == 'call':
            pend = ()
            for k in ('eax', 'ecx', 'edx'):
                regs[k] = frozenset()
            if ops and ops[0].type == X.X86_OP_IMM and (ops[0].imm & 0xffffffff) in self.ret_tags:
                regs['eax'] = self.ret_tags[ops[0].imm & 0xffffffff]
            n = self.mod.ret_n(ops[0].imm & 0xffffffff) if ops and ops[0].type == X.X86_OP_IMM else None
            sp = sp + n if (sp is not None and n is not None) else None   # indirect / unknown callee: lose esp
        elif m.startswith('cmov') and ops[0].type == X.X86_OP_REG:
            n = r32(i, ops[0].reg)
            if n in R32:
                regs[n] = widen(regs[n] | self.opval(i, st, ops[1], sd))
        elif m in ('cmp', 'test') or m.startswith('j'):
            pass
        else:
            if rec:                                # a read this model does not follow: the value is lost
                rd = [r32(i, o.reg) for o in ops if o.type == X.X86_OP_REG and o.access & 1]   # CS_AC_READ
                if m.startswith(('rep', 'stos', 'movs', 'scas', 'cmps', 'lods')):
                    rd += [F.PART.get(i.reg_name(r), i.reg_name(r)) for r in i.regs_read]
                if m in ('xor', 'sub', 'sbb') and len(ops) == 2 and ops[1].type == X.X86_OP_REG and \
                        ops[0].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
                    rd = []
                for n in rd:
                    if n in R32 and regs.get(n) and m not in ('ret', 'leave'):
                        self.ev['other'].append((i.address, regs[n], txt))
            for r in i.regs_access()[1]:
                n = F.PART.get(i.reg_name(r), i.reg_name(r))
                if n == 'esp':
                    if m not in ('ret',):
                        sp = None
                elif n == 'ebp':
                    bp = None
                    regs[n] = frozenset()
                elif n in R32:
                    regs[n] = frozenset()
            if ops and ops[0].type == X.X86_OP_MEM:
                k = self.slot(st, ops[0].mem)
                if k is not None:
                    stk.pop(k, None)
        return (regs, sp, bp, stk, pend)


class Scanner:
    """Runs Taint over every function that holds a seed. blocks: list of dict(id, lo, hi, W)."""

    def __init__(self, mod, blocks):
        self.mod, self.blocks = mod, blocks
        im = mod.im
        t0, tn = im.text
        self.entries = sorted(set(mod.starts) | {t for t, s, c in mod.rel.sites if t0 <= t < t0 + tn})
        los = sorted((b['lo'] - b['W'], b['hi'] + b['W'] + 1) for b in blocks)
        self.win = los
        self._ret, self._reach, self._calls = {}, {}, None
        r0, rn = im.sections['.rdata']
        self.rdata = (r0, r0 + rn)
        self.scalar = self.scalar_values()
        mod.ret_n = self.ret_n
        self.taint, self.site_fn, self.nofunc = {}, {}, []
        for b in blocks:
            for s, t, c in mod.rel.refs(b['lo'] - b['W'], b['hi'] + b['W'] + 1):
                if c and s not in self.site_fn:
                    self.place(s)

    def scalar_values(self):
        """Values X that some instruction anywhere in .text accesses as a plain absolute scalar `[X]` (no base, no
        index). Such an X is the start address of a variable of its own."""
        im, out = self.mod.im, set()
        for a, b in self.win:
            for s, v, c in self.mod.rel.refs(a, b):
                if not c:
                    continue
                for k in range(1, 8):
                    ins = im.dis(s - k, 16)
                    if not ins:
                        continue
                    i = ins[0]
                    if i.address + i.size >= s + 4 and i.address < s and any(
                            o.type == X.X86_OP_MEM and o.mem.disp & 0xffffffff == v and not o.mem.base and
                            not o.mem.index for o in i.operands):
                        out.add(v)
                        break
        return out

    def is_seed(self, v):
        return any(a <= v < b for a, b in self.win)

    def ret_n(self, tg):
        """Bytes a direct callee pops (`ret n`), from its CFG; None if it has none or several."""
        if tg not in self._ret:
            try:
                fn = self.mod.func(tg)
                rs = {(i.operands[0].imm if i.operands else 0) for i in fn.ins.values() if i.mnemonic == 'ret'}
                self._ret[tg] = next(iter(rs)) if len(rs) == 1 else None
            except Exception:
                self._ret[tg] = None
        return self._ret[tg]

    def place(self, s):
        k = bisect.bisect_right(self.entries, s)
        for e in reversed(self.entries[max(0, k - 12):k]):
            if s - e > 0x20000:
                break
            try:
                fn = self.mod.func(e)
            except Exception:
                continue
            hit = [a for a in fn.ins if a <= s < a + fn.ins[a].size]
            if hit and fn.ins[hit[0]].address + fn.ins[hit[0]].size >= s + 4:
                if e not in self.taint:
                    self.taint[e] = Taint(self.mod, fn, self.is_seed)
                self.site_fn[s] = (e, hit[0])
                return
        self.nofunc.append(s)

    def reach(self, tg, init, depth=0, seen=None):
        """Analyse callee tg with one input tagged ('X', 0): init = 'ecx' or the cdecl/stdcall argument index k.
        Returns [(off|None, disp, indexed, size, txt)] for every dereference of an X-derived pointer, following X
        into further direct this-calls / arguments (depth 2). off None = unknown offset. ('opaque', why) entries
        mean the value escapes where this analysis cannot follow (indirect call, non-stack store, return)."""
        seen = seen if seen is not None else set()
        if tg is None:
            return [('opaque', 'indirect call')]
        if (tg, init) in seen or depth > 2:
            return []
        seen.add((tg, init))
        key = (tg, init)
        if key in self._reach and depth == 0:
            return self._reach[key]
        try:
            fn = self.mod.func(tg)
        except Exception:
            return [('opaque', 'callee %x not decodable' % tg)]
        x = frozenset([('X', 0)])
        t = Taint(self.mod, fn, lambda v: False, init_ecx=x if init == 'ecx' else frozenset(),
                  init_stack={} if init == 'ecx' else {4 + 4 * init: x})
        out = []
        for a, tags, disp, idx, size, txt, b1 in t.ev['deref']:
            exact = {o for s, o in b1 if s == 'X'}
            if any(s == 'X' for s, o in tags):
                o1 = next(iter(exact)) if len(exact) == 1 else None
                out.append((o1 if not idx else None, disp, idx, size, '%x %s' % (a, txt)))

        def shift_r(o, rs):
            return [r if r[0] == 'opaque' or (r[0] == 'obj' and o == 0) else
                    ((None if o is None or r[0] is None else o + r[0]),) + r[1:] for r in rs if r[0] != 'obj' or o == 0]
        for a, tg2, tags, txt in t.ev['thiscall']:
            for s, o in tags:
                if s == 'X':
                    out += shift_r(o, self.reach(tg2, 'ecx', depth + 1, seen))
        for a, tg2, args, txt, consts in t.ev['callargs']:
            for k, tags in args.items():
                for s, o in tags:
                    if s == 'X':
                        if tg2 in MEMFN and MEMFN[tg2][0] == k:
                            n = consts.get(MEMFN[tg2][1])
                            out.append(('opaque', '%x memory function with non-constant size' % a) if n is None
                                       else ((o, 0, False, n, '%x %s size %#x' % (a, MEMFN[tg2][2], n))))
                        else:
                            out += shift_r(o, self.reach(tg2, k, depth + 1, seen))
        for a, tags, txt in t.ev['other']:
            if any(s == 'X' for s, _ in tags):
                out.append(('opaque', '%x %s (untracked use)' % (a, txt)))
        for a, tags, txt in t.ev['store']:
            if any(s == 'X' for s, _ in tags):
                out.append(('opaque', '%x %s (stored)' % (a, txt)))
        for a, i in fn.ins.items():                # `mov dword ptr [X], <relocated .rdata pointer>`: vtable at X+0
            if i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_MEM and \
                    i.operands[0].mem.disp == 0 and not i.operands[0].mem.index and i.operands[0].mem.base and \
                    i.operands[1].type == X.X86_OP_IMM and a in t.st_in:
                b = t.st_in[a][0].get(r32(i, i.operands[0].mem.base), frozenset())
                vt = i.operands[1].imm & 0xffffffff
                if ('X', 0) in b and len(b) == 1 and any(self.mod.relset.is_reloc(k) for k in range(a, a + i.size)) \
                        and self.rdata[0] <= vt < self.rdata[1]:
                    out.append(('obj', '%x %s' % (a, '%s %s' % (i.mnemonic, i.op_str))))
        for a, tags, txt in t.ev['ret']:
            if any(s == 'X' for s, _ in tags):
                out.append(('opaque', '%x returned' % a))
        if depth == 0:
            self._reach[key] = out
        return out

    def callers(self, fn):
        if self._calls is None:
            import struct
            im = self.mod.im
            t0, tn = im.text
            data = im.img[t0 - im.base:t0 - im.base + tn]
            self._calls = {}
            k = data.find(b'\xe8')
            while k >= 0:
                if k + 5 <= len(data):
                    tgt = (t0 + k + 5 + struct.unpack_from('<i', data, k + 1)[0]) & 0xffffffff
                    self._calls.setdefault(tgt, []).append(t0 + k)
                k = data.find(b'\xe8', k + 1)
        return self._calls.get(fn, [])

    def ret_users(self):
        """Accessors that return a seed (`mov eax, X; ret`): re-analyse every caller with eax = the seed after the
        call, so the caller's uses count as uses of the seed. Returns {seed site: [Taint | ('nocaller', site)]}."""
        out = {}
        for e, t in list(self.taint.items()):
            tags = frozenset()
            for _, tg, _ in t.ev['ret']:
                tags |= tg
            tags = frozenset(x for x in tags if isinstance(x[0], int))
            if not tags:
                continue
            for c in self.callers(e):
                k = bisect.bisect_right(self.entries, c)
                tt = None
                for f0 in reversed(self.entries[max(0, k - 12):k]):
                    try:
                        fn = self.mod.func(f0)
                    except Exception:
                        continue
                    if c in fn.ins:
                        tt = Taint(self.mod, fn, self.is_seed, ret_tags={e: tags})
                        break
                for s, _ in tags:
                    out.setdefault(s, []).append(tt if tt is not None else ('nocaller', c))
        return out


def block_of(blocks, v):
    return next((b for b in blocks if b['lo'] <= v < b['hi']), None)


def classify(sc, sscvr=()):
    """Per code seed: class + evidence. Classes:
      REF            value inside block B, every use stays in B
      BIAS           value outside every block; the uses that touch a block all touch exactly one block A
                     (compared with a pointer derived from an in-range ref of A, dereferenced into A with the exact
                     first-iteration offset or weakly at seed + disp, or reaching A through a callee)
      OTHER          value outside every block, every use followed and none touches a block (use kinds listed)
      CROSS/CONFLICT value inside B but touching A != B, or touching two blocks
      UNUSED         loaded into a register and never read again (e.g. `mov ecx, X; jmp <ret>` empty dtor)
      UNKNOWN        some use this analysis cannot follow (listed; build_patchlist resolves each one by hand)
      NOFUNC         the seed is not inside any analysed CFG
    Returns (seeds {site: dict}, compares [dict])."""
    mod, blocks = sc.mod, sc.blocks
    u = mod.im.u32
    bo = lambda v: block_of(blocks, v)

    def hit(lo, hi):
        return [b for b in blocks if b['lo'] < hi and lo < b['hi']]
    E = {}

    def X(s):
        return E.setdefault(s, dict(hits={}, weak={}, unk=[], uses=set(), cmp_at=[]))

    def add_hit(s, b, why):
        X(s)['hits'].setdefault(b['lo'], []).append(why)

    def weak(s, b, why):                   # unknown offset / indexed: may reach b; never a proof either way
        X(s)['weak'].setdefault(b['lo'], []).append(why)

    def callee(s, o, a, what, rs):
        for r in rs:
            if r[0] == 'opaque':
                X(s)['unk'].append('%s %x -> %s' % (what, a, r[1]))
            elif r[0] == 'obj':
                X(s)['uses'].add('object')
            elif r[0] is None:
                ea = u(s) + o + r[1]
                for b in (hit(ea - 0x400, ea + 0x400) if r[2] else hit(ea, ea + max(r[3], 1))):
                    weak(s, b, '%s(weak) %x -> %s ~%x' % (what, a, r[4], ea))
            else:
                ea = u(s) + o + r[0] + r[1]
                for b in hit(ea, ea + max(r[3], 1)):
                    add_hit(s, b, '%s %x -> %s ea %x' % (what, a, r[4], ea))
    taints = list(sc.taint.items())
    for s, ts in sc.ret_users().items():
        X(s)['uses'].add('ret')
        for t in ts:
            if isinstance(t, tuple):
                X(s)['unk'].append('returned to caller %x outside any CFG' % t[1])
            else:
                taints.append((t.fn.entry, t))
    cmps, memregions = [], []
    for e, t in taints:
        for a, d1, d2, txt in t.ev['cmp']:
            cmps.append(dict(fn=e, at=a, txt=txt, sides=(d1, d2)))
            for me, other in ((d1, d2), (d2, d1)):
                for s, o in me[-1]:
                    x = X(s); x['uses'].add('cmp'); x['cmp_at'].append(a)
                    for p, _ in other[-1]:
                        pb = bo(u(p))
                        if pb:
                            add_hit(s, pb, 'cmp %x %s' % (a, txt))
                    if not other[-1] and other[0] != 'imm':
                        x['unk'].append('cmp %x %s: other side not tracked' % (a, txt))
        for a, tags, disp, idx, size, txt, b1 in t.ev['deref']:
            exact = {}
            for s, o in b1:
                exact.setdefault(s, set()).add(o)
            for s, o in tags:
                if not isinstance(s, int):
                    continue
                X(s)['uses'].add('deref')
                os_ = exact.get(s, set())
                if len(os_) == 1 and None not in os_ and not idx:
                    ea = u(s) + next(iter(os_)) + disp
                    for b in hit(ea, ea + max(size, 1)):
                        add_hit(s, b, 'deref %x %s ea %x' % (a, txt, ea))
                else:
                    ea = u(s) + disp
                    for b in hit(ea - (0x400 if idx else 0), ea + max(size, 1) + (0x400 if idx else 0)):
                        weak(s, b, 'deref(weak) %x %s ea~%x' % (a, txt, ea))
        for a, s, idx, size, txt in t.ev['absmem']:
            x = X(s); v = u(s)
            if idx:
                x['uses'].add('abs_indexed')
                ss = [o for o in sscvr if o <= v < o + 0x20]
                if not ss:
                    x['unk'].append('indexed absolute %x %s' % (a, txt))
                else:
                    for b in hit(ss[0], ss[0] + 0x20):
                        add_hit(s, b, 'SplitScreenConVarRef %x overlaps block' % ss[0])
            else:
                x['uses'].add('abs')
                for b in hit(v, v + max(size, 1)):
                    add_hit(s, b, 'abs %x %s' % (a, txt))
        for a, tg, tags, txt in t.ev['thiscall']:
            for s, o in tags:
                if not isinstance(s, int):
                    continue
                X(s)['uses'].add('this')
                if o is None:
                    X(s)['unk'].append('this-call %x with unknown offset' % a)
                else:
                    callee(s, o, a, 'this-call', sc.reach(tg, 'ecx'))
        for a, tg, args, txt, consts in t.ev['callargs']:
            for k, tags in args.items():
                for s, o in tags:
                    if not isinstance(s, int):
                        continue
                    X(s)['uses'].add('arg')
                    if tg in MEMFN and MEMFN[tg][0] == k:
                        n = consts.get(MEMFN[tg][1])
                        if n is None or o is None:
                            X(s)['unk'].append('%s %x with unknown size/offset' % (MEMFN[tg][2], a))
                        else:
                            for b in hit(u(s) + o, u(s) + o + n):
                                add_hit(s, b, '%s %x [%x,+%#x)' % (MEMFN[tg][2], a, u(s) + o, n))
                            memregions.append((s, a, MEMFN[tg][2], u(s) + o, n))
                    elif o is None:
                        X(s)['unk'].append('argument %d of call %x with unknown offset' % (k, a))
                    else:
                        callee(s, o, a, 'arg%d' % k, sc.reach(tg, k))
        for a, tags, txt in t.ev['other']:
            for s, o in tags:
                if isinstance(s, int):
                    X(s)['uses'].add('other'); X(s)['unk'].append('untracked use %x %s' % (a, txt))
        for a, tags, txt in t.ev['store']:
            for s, o in tags:
                if isinstance(s, int):
                    X(s)['uses'].add('store'); X(s)['unk'].append('stored to memory %x %s' % (a, txt))
    seeds = {}
    for s in sorted(sc.site_fn):
        v = u(s); B = bo(v); x = E.get(s, dict(hits={}, weak={}, unk=[], uses=set(), cmp_at=[]))
        H = set(x['hits'])
        why = []
        # hard unknowns: a lost compare partner, an untracked use, or a spill to a stack slot whose esp offset was
        # lost (the value may come back as a loop bound); only escapes may be cleared by the facts below
        hard = [w for w in x['unk'] if w.startswith(('cmp ', 'untracked use')) or '(untracked use)' in w or
                (w.startswith('stored to memory') and ('[esp' in w or '[ebp' in w))]
        if B:
            cls = 'REF' if H <= {B['lo']} else 'CROSS'
        elif len(H) > 1:
            cls = 'CONFLICT'
        elif H:
            cls = 'BIAS'
        elif any(o <= v < o + 0x20 for o in sscvr) and not hard:
            cls = 'OTHER'; why.append('inside a SplitScreenConVarRef static (already 4 wide, B3)')
        elif x['unk'] or x['weak']:
            cls = 'UNKNOWN'
            # the start-of-variable / start-of-object facts only clear escapes (argument, this-call, store, return,
            # indirect call): a value can start the next variable AND be a block's end bound (0x10724b84, 0x107b46a8)
            if hard:
                pass
            elif v in sc.scalar and not x['weak']:
                cls = 'OTHER'; why.append('the start of a variable: accessed as an absolute scalar [X] elsewhere')
            elif 'object' in x['uses'] and not x['weak']:
                cls = 'OTHER'; why.append('the start of an object: its constructor stores a vtable at [X]')
        elif not x['uses']:
            cls = 'UNUSED'
        else:
            cls = 'OTHER'
        A = next(iter(H)) if len(H) == 1 else (B['lo'] if B else None)
        seeds[s] = dict(site=s, value=v, cls=cls, block=A, fn=sc.site_fn[s][0], insn=sc.site_fn[s][1],
                        uses=sorted(x['uses']), hits={hex(k): w[:4] for k, w in x['hits'].items()},
                        weak={hex(k): w[:3] for k, w in x['weak'].items()}, why=why,
                        unknown=x['unk'][:6], cmp_at=sorted(set(x['cmp_at'])))
    for s in sc.nofunc:
        seeds[s] = dict(site=s, value=u(s), cls='NOFUNC', block=None, fn=None, insn=None, uses=[], hits={},
                        weak={}, why=[], unknown=['not inside any analysed CFG'], cmp_at=[])
    return seeds, cmps, memregions
