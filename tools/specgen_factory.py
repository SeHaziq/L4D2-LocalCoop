"""Phase 2i (P1.2): every object that owns an M4 entity tail is allocated only at the 13 M6 sites (static, read-only).

A class "owns" a tail when its RTTI base list contains a tail owner of an M4 entity group (C_BasePlayer for the
player groups, C_Witch for the Witch group): every method of such a base can run on it. For each owning class:
  * installers = every code site that stores one of its vtables (complete-object and secondary). Objects of the
    class come into being only through code that installs its vtables; placement new, array new, copies and
    inlined constructors all do so. Data references to the vtables (other than the RTTI locator) are not allowed.
  * an installer function is ALLOWED when
      - it contains one of the 13 M6 allocation sites of the right size (factory, constructor inlined), or
      - it is a vtable entry (a virtual / deleting destructor: it runs on an object that already exists), or
      - every direct caller (call/jmp rel32) is ALLOWED and it has no data reference (fixpoint).
    The proof fails if any installer function of an owning class is not ALLOWED.
Returns a report; gen_patchspec asserts it."""
import struct
from capstone import x86 as X


def rtti_bases(im, vt_va):
    """Class names in the RTTI hierarchy of the vtable at vt_va (complete object first)."""
    col = im.u32(vt_va - 4)
    chd = im.u32(col + 16)
    n, bca = im.u32(chd + 8), im.u32(chd + 12)
    out = []
    for k in range(n):
        bcd = im.u32(bca + 4 * k)
        out.append(im.cstr(im.u32(bcd) + 8, 256))
    return out


def prove(mod, m6_sites, owners):
    """m6_sites: {push site va: new size}; owners: {mangled RTTI name of a tail owner base: tail size}."""
    im = mod.im
    t0, tn = im.text
    data = im.img[t0 - im.base:t0 - im.base + tn]
    callers = {}
    for k in range(len(data) - 5):
        if data[k] in (0xe8, 0xe9):
            tgt = (t0 + k + 5 + struct.unpack_from('<i', data, k + 1)[0]) & 0xffffffff
            callers.setdefault(tgt, []).append(t0 + k)
    starts = sorted(set(mod.starts) | {t for t, s, c in mod.rel.sites if t0 <= t < t0 + tn})
    vt = im.vtables()
    vt_fns = {f for _, fns in vt.values() for f in fns}
    import bisect

    def func_of(a):
        k = bisect.bisect_right(starts, a)
        for e in reversed(starts[max(0, k - 16):k]):
            try:
                fn = mod.func(e)
            except Exception:
                continue
            if any(x <= a < x + fn.ins[x].size for x in fn.ins if x <= a < x + 16):
                return e, fn
        return None, None
    owning = {}
    for v, (nm, fns) in vt.items():
        bases = rtti_bases(im, v)
        hit = [b for b in bases if b in owners]
        if hit:
            owning.setdefault(nm, dict(vtables=[], owner=hit[0], size=owners[hit[0]]))['vtables'].append(v)
    rep, bad = {}, []
    prove.func_of = func_of
    allowed, memo = {}, {}
    m6_fn = {}
    for site, size in m6_sites.items():
        e, fn = func_of(site)
        assert e is not None, hex(site)
        m6_fn[e] = m6_fn.get(e, set()) | {size}

    def ok(f, need, depth=0, stack=()):
        if (f, need) in memo:
            return memo[(f, need)]
        if f in stack or depth > 8:
            return None                     # recursion: decided by the outer call
        if need in m6_fn.get(f, set()):
            r = 'factory'
        elif f in vt_fns:
            r = 'vtable entry (destructor)'
        elif mod.rel.refs(f, f + 1):
            r = False
        else:
            cs = callers.get(f, [])
            if not cs:
                r = False
            else:
                subs = []
                for c in cs:
                    e, _ = func_of(c)
                    s_ = ok(e, need, depth + 1, stack + (f,)) if e is not None else False
                    subs.append(s_)
                r = 'callers ' + ','.join(sorted({hex(func_of(c)[0] or 0) for c in cs})) \
                    if all(s_ or s_ is None for s_ in subs) and any(subs) else False
        memo[(f, need)] = r
        return r
    for nm, info in sorted(owning.items()):
        sites = []
        for v in info['vtables']:
            for s, t, c in mod.rel.refs(v, v + 1):
                if not c:
                    bad.append((nm, 'data reference to vtable %#x at %#x' % (v, s)))
                    continue
                e, fn = func_of(s)
                if e is None:
                    bad.append((nm, 'vtable %#x stored at %#x outside any CFG' % (v, s)))
                    continue
                i = next(i for x, i in fn.ins.items() if x <= s < x + i.size)
                if not (i.mnemonic == 'mov' and i.operands[0].type == X.X86_OP_MEM):
                    bad.append((nm, 'vtable %#x used as %s %s at %#x' % (v, i.mnemonic, i.op_str, s)))
                    continue
                r = ok(e, info['size'])
                sites.append(dict(at=hex(i.address), fn=hex(e), how=r or 'NOT ALLOWED'))
                if not r:
                    bad.append((nm, 'installer %#x (vtable %#x at %#x) is not a factory / dtor / chain' % (e, v, s)))
        rep[nm] = dict(owner=info['owner'], size=hex(info['size']), vtables=[hex(v) for v in info['vtables']],
                       installers=sites)
    return rep, bad
