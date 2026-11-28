"""Phase 2i (P1.2 run 3): trip counts of every natural loop in a module, any counter shape (static, read-only).

P1.2 run 3 crashed in CInput 0x101341f0: m_PerUser[2].m_pCommands is NULL because CInput::Init_All 0x10134a20
allocates per user with a memory countdown (`mov dword ptr [ebp-8],2 ... dec dword ptr [ebp-8]; jne`), a shape
the M3 scanner (`cmp r,2`, `mov r,1 / dec / jns`) does not match.

trips(fn, h, p) derives the iteration count of the loop closed by the back edge p -> h from its exit test:
  * countdown: flag setter `dec X` / `sub X,1` / `add X,-1` (X a register or a stack/memory operand; a `test X,X`
    after the decrement counts too); X's last write before the head is `mov X, imm n` (or `xor X,X`):
    jne/jnz/jg -> n, jns/jge -> n + 1;
  * count-up / pointer-end: flag setter `cmp X, imm m` (or `cmp X, R` with R a register set to an immediate before
    the loop and not written in it); X starts at `mov X, imm a` / `xor X,X` before the head and steps by
    `inc X` / `add X, k` once in the loop: jl/jb/jne -> (m - a) / k, jle/jbe -> that + 1. A relocated m and a
    (pointer-end loops: end = base + 2*stride) are handled by the same rule.
Natural loops are approximated by back edges in address order (h <= p); for a top-tested loop (back edge `jmp`)
the exit test is the first jcc in [h, p] that leaves the range. Every other shape gives None (unknown)."""
from capstone import x86 as X
import specgen_flow as F

NOFLAGS = ('mov', 'lea', 'movss', 'movsd', 'movd', 'movq', 'movaps', 'movups', 'push', 'pop', 'nop', 'fld', 'fstp',
           'movzx', 'movsx')


def okey(i, op):
    if op.type == X.X86_OP_REG:
        n = F.reg_of(i, op.reg)
        return ('r', n if n in F.R32 else i.reg_name(op.reg))
    if op.type == X.X86_OP_MEM:
        return ('m', op.mem.base and i.reg_name(op.mem.base), op.mem.index and i.reg_name(op.mem.index),
                op.mem.scale, op.mem.disp, op.size)
    return None


def writes_key(i, key):
    ops = i.operands
    if ops and okey(i, ops[0]) == key and i.mnemonic not in ('cmp', 'test', 'push'):
        return True
    if key[0] == 'r':
        _, wr = i.regs_access()
        return any((F.reg_of(i, q) if F.reg_of(i, q) in F.R32 else i.reg_name(q)) == key[1] for q in wr)
    return False


def last_write_before(fn, h, lo, hi, key):
    """Last instruction writing key on the straight address-order path before the loop head (outside [lo, hi])."""
    for y in sorted((y for y in fn.ins if y < h), reverse=True):
        if lo <= y <= hi:
            continue
        j = fn.ins[y]
        if writes_key(j, key):
            return j
        if j.mnemonic in ('call', 'ret') and key[0] == 'r' and key[1] in ('eax', 'ecx', 'edx'):
            return None
    return None


def imm_of(j, key, fn=None, mod=None):
    ops = j.operands
    if j.mnemonic == 'mov' and len(ops) == 2 and ops[1].type == X.X86_OP_IMM:
        return ops[1].imm & 0xffffffff
    if j.mnemonic == 'mov' and len(ops) == 2 and ops[1].type == X.X86_OP_REG and fn is not None:
        import specgen_init as SI                       # a register holding one constant on every path
        v = SI.value_of(mod, fn, j, ops[1])
        return v[1] if v[0] == 'imm' else None
    if j.mnemonic == 'xor' and len(ops) == 2 and okey(j, ops[0]) == okey(j, ops[1]) == key:
        return 0
    return None


def sgn(v):
    return v - (1 << 32) if v & 0x80000000 else v


def exit_test(fn, h, p):
    j = fn.ins[p]
    if j.mnemonic.startswith('j') and j.mnemonic != 'jmp':
        return p, True                       # latch test: branch taken = stay in the loop
    for x in sorted(x for x in fn.ins if h <= x <= p):
        k = fn.ins[x]
        if k.mnemonic.startswith('j') and k.mnemonic != 'jmp' and any(not h <= y <= p for y in fn.succ.get(x, [])):
            return x, any(h <= y <= p and y != x + k.size for y in fn.succ.get(x, []))
    return None, None


STAY = {'jne': 'ne', 'jnz': 'ne', 'jg': 'gt', 'jns': 'ge0', 'jge': 'ge0', 'jl': 'lt', 'jb': 'lt', 'jle': 'le',
        'jbe': 'le', 'ja': 'gt', 'je': 'eq', 'js': 'lt0'}
EXIT_TO_STAY = {'je': 'ne', 'jz': 'ne', 'jge': 'lt', 'jae': 'lt', 'jg': 'le', 'ja': 'le', 'jle': 'gt', 'jbe': 'gt',
                'jl': 'ge', 'jb': 'ge', 'js': 'ge0', 'jns': 'lt0'}


def trips(fn, h, p, mod=None):
    """-> dict(n, shape, counter, init_at, test_at) or dict(n=None, why)."""
    tx, stay_taken = exit_test(fn, h, p)
    if tx is None:
        return dict(n=None, why='no exit test')
    jm = fn.ins[tx].mnemonic
    cond = STAY.get(jm) if stay_taken else EXIT_TO_STAY.get(jm)
    if cond is None:
        return dict(n=None, why='condition ' + jm)
    prev = {x + fn.ins[x].size: x for x in fn.ins}
    q = prev.get(tx)
    while q is not None and fn.ins[q].mnemonic in NOFLAGS:
        q = prev.get(q)
    if q is None:
        return dict(n=None, why='no flag setter')
    s_ = fn.ins[q]
    m, ops = s_.mnemonic, s_.operands
    if m == 'test' and len(ops) == 2 and okey(s_, ops[0]) == okey(s_, ops[1]):
        key = okey(s_, ops[0])
        r = q
        while r is not None and h <= r <= p and not writes_key(fn.ins[r], key):
            r = prev.get(r)
        if r is None or not h <= r <= p:
            return dict(n=None, why='test without a decrement')
        q, s_ = r, fn.ins[r]
        m, ops = s_.mnemonic, s_.operands
    body = [fn.ins[x] for x in fn.ins if h <= x <= p]
    if m in ('dec', 'sub', 'add') and ops and (m == 'dec' or (len(ops) == 2 and ops[1].type == X.X86_OP_IMM and
                                                              sgn(ops[1].imm & 0xffffffff) == (1 if m == 'sub' else -1))):
        key = okey(s_, ops[0])
        if sum(1 for j in body if writes_key(j, key)) != 1:
            return dict(n=None, why='counter written twice in the loop')
        ini = last_write_before(fn, h, h, p, key)
        n0 = imm_of(ini, key, fn, mod) if ini is not None else None
        if n0 is None:
            return dict(n=None, why='countdown init not an immediate', test_at=s_.address)
        n0 = sgn(n0)
        n = {'ne': n0, 'gt': n0, 'ge0': n0 + 1}.get(cond)
        if n is None:
            return dict(n=None, why='countdown condition ' + cond)
        return dict(n=n, shape='countdown', counter=s_.op_str, init_at=ini.address, test_at=s_.address,
                    init=ini, test=s_)
    if m == 'cmp' and len(ops) == 2:
        key = okey(s_, ops[0])
        lim = None
        if ops[1].type == X.X86_OP_IMM:
            lim, lim_i = ops[1].imm & 0xffffffff, s_
        elif ops[1].type == X.X86_OP_REG:
            rk = okey(s_, ops[1])
            if any(writes_key(j, rk) for j in body):
                return dict(n=None, why='compare against a register written in the loop')
            lim_i = last_write_before(fn, h, h, p, rk)
            lim = imm_of(lim_i, rk, fn, mod) if lim_i is not None else None
        if lim is None or key is None:
            return dict(n=None, why='compare limit unknown')
        steps = [j for j in body if writes_key(j, key)]
        if len(steps) != 1:
            return dict(n=None, why='counter stepped %d times' % len(steps))
        st = steps[0]
        if st.mnemonic == 'inc':
            k = 1
        elif st.mnemonic in ('add', 'sub') and len(st.operands) == 2 and st.operands[1].type == X.X86_OP_IMM:
            k = sgn(st.operands[1].imm & 0xffffffff) * (1 if st.mnemonic == 'add' else -1)
        elif st.mnemonic == 'add' and len(st.operands) == 2 and st.operands[1].type == X.X86_OP_REG and mod:
            import specgen_init as SI                   # `add X, R` with R one constant on every path (0x100aa541)
            v = SI.value_of(mod, fn, st, st.operands[1])
            if v[0] != 'imm':
                return dict(n=None, why='counter step add (register not constant)')
            k = sgn(v[1])
        else:
            return dict(n=None, why='counter step ' + st.mnemonic)
        ini = last_write_before(fn, h, h, p, key)
        a0 = imm_of(ini, key, fn, mod) if ini is not None else None
        if a0 is None or k <= 0:
            return dict(n=None, why='count-up init unknown')
        d = (lim - a0) & 0xffffffff
        if cond in ('lt', 'ne'):
            n = -(-d // k)
        elif cond == 'le':
            n = d // k + 1
        else:
            return dict(n=None, why='count-up condition ' + cond)
        return dict(n=n, shape='count-up' if lim < 0x10000000 else 'pointer-end', counter=s_.op_str,
                    init_at=ini.address, test_at=s_.address, limit_at=lim_i.address, step=k, init=ini, test=s_,
                    limit=lim_i)
    return dict(n=None, why='flag setter ' + m)


def exit_setters(fn, h, p):
    """Flag setters of every exit test of the loop [h, p] (the latch and each jcc leaving the range)."""
    prev = {x + fn.ins[x].size: x for x in fn.ins}
    out = []
    for x in sorted(x for x in fn.ins if h <= x <= p):
        k = fn.ins[x]
        if k.mnemonic.startswith('j') and k.mnemonic != 'jmp' and (x == p or any(not h <= y <= p for y in
                                                                                fn.succ.get(x, []))):
            q = prev.get(x)
            while q is not None and fn.ins[q].mnemonic in NOFLAGS:
                q = prev.get(q)
            if q is not None:
                out.append(fn.ins[q])
    return out


def loops(fn):
    out = {}
    for p in fn.ins:
        for h in fn.succ.get(p, []):
            if h in fn.ins and h <= p:
                out.setdefault(h, []).append(p)
    return sorted((h, max(ps)) for h, ps in out.items())


def scan(mod, entries):
    res = []
    for e in entries:
        try:
            fn = mod.func(e)
        except Exception:
            continue
        for h, p in loops(fn):
            t = trips(fn, h, p, mod)
            res.append(dict(fn=e, head=h, latch=p, **t))
    return res
