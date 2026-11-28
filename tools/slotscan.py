"""Static inventory of split-screen-slot-indexed data in a Source (L4D2-branch) game DLL.

Idea: the active split-screen slot comes from a few known sources (engine->GetActiveSplitScreenPlayerSlot(),
First/NextValidSplitScreenSlot(), wrapper functions that return it, and function parameters that callers
fill with a slot). From each source we follow the value forward through registers and stack spills
(straight-line, approximate) and record every memory access whose address is computed from it:

    [slot*stride + G]          -> global per-slot array at G
    [obj + slot*stride + off]  -> per-slot array embedded in an object (member array)

Loops `for (i = 0; i < 2; ++i)` that index memory are recorded too. Output is JSON + a text report.
This is a heuristic: it finds a lower bound, can misattribute, and every finding has a code address so it can
be checked by hand. Read-only: never touches the game process or files.

Usage: python slotscan.py <client.dll> <engine_iface_global_hex> <out_prefix>
"""
import collections, json, re, sys
from capstone import x86 as X86
sys.path.insert(0, __import__('os').path.dirname(__file__))
from pe32 import Image, reg32

SLOT_GET_OFFS = {0x1f8: 'GetActiveSplitScreenPlayerSlot', 0x214: 'FirstValidSplitScreenSlot',
                 0x218: 'NextValidSplitScreenSlot'}
WINDOW = 160          # instructions followed after a source
CLOBBER = {'eax', 'ecx', 'edx'}
MOVS = {'mov', 'movss', 'movsd', 'movd', 'movq', 'movups', 'movaps', 'movdqu', 'movdqa', 'movzx', 'movsx',
        'fld', 'fild', 'fst', 'fstp', 'fistp', 'lea', 'cmp', 'test', 'add', 'sub', 'and', 'or', 'xor', 'inc',
        'dec', 'push', 'call', 'jmp', 'fadd', 'fmul', 'fsub', 'fsubr', 'fdiv', 'fcomp', 'fcom'}


class Scanner:
    def __init__(self, path, eng):
        self.im = Image(path)
        self.eng = eng
        self.access = []                 # dicts
        self.param_funcs = collections.defaultdict(set)   # callee -> {arg index}
        self.getters = set()             # functions that return the active slot
        self.fc = self.im.fn_class()

    # ---------------------------------------------------------------------- sources
    def engine_slot_sites(self):
        """[(va_after_call, kind)] for calls through engine vtable slot getters."""
        out = []
        for x in self.im.xrefs(self.eng):
            ins = self.im.dis(x - 2, 64)[:8]
            seen_off = None
            for i in ins:
                m = re.search(r'\+ (0x[0-9a-f]+)\]$', i.op_str)
                if seen_off is None and m and int(m.group(1), 16) in SLOT_GET_OFFS and i.mnemonic in ('mov', 'call', 'jmp'):
                    seen_off = int(m.group(1), 16)
                    if i.mnemonic == 'call':
                        out.append((i.address + i.size, SLOT_GET_OFFS[seen_off])); break
                    if i.mnemonic == 'jmp':
                        self.getters.add(self.im.func_of(i.address)); break
                    continue
                if seen_off is not None and i.mnemonic in ('call', 'jmp') and i.operands and i.operands[0].type == X86.X86_OP_REG:
                    if i.mnemonic == 'call':
                        out.append((i.address + i.size, SLOT_GET_OFFS[seen_off]))
                    else:  # tail call: enclosing function returns the slot
                        self.getters.add(self.im.func_of(i.address))
                    break
        return out

    def find_getter_wrappers(self, sites):
        """Small functions that call the engine getter and return eax unchanged."""
        for va, _ in sites:
            nxt = self.im.dis(va, 8)
            if nxt and nxt[0].mnemonic == 'ret':
                f = self.im.func_of(va)
                if f and va - f < 24:
                    self.getters.add(f)
        self.getters.discard(None)

    def getter_call_sites(self):
        out = []
        for g in self.getters:
            t0, tn = self.im.text
            data = self.im.img[t0 - self.im.base:t0 - self.im.base + tn]
            i = data.find(b'\xe8')
            # direct E8 calls to g
            for x in self._calls_to(g):
                out.append((x + 5, f'getter {g:#x}'))
        return out

    def _calls_to(self, tgt):
        if not hasattr(self, '_callmap'):
            import struct
            cm = collections.defaultdict(list)
            t0, tn = self.im.text; b = self.im.base
            data = self.im.img[t0 - b:t0 - b + tn]
            i = data.find(b'\xe8')
            while i >= 0:
                if i + 5 <= len(data):
                    cm[t0 + i + 5 + struct.unpack_from('<i', data, i + 1)[0]].append(t0 + i)
                i = data.find(b'\xe8', i + 1)
            self._callmap = cm
        return self._callmap.get(tgt, [])

    # ---------------------------------------------------------------------- taint
    def follow(self, start, seed, origin, limit=WINDOW, stack_seed=None):
        """seed: {reg: kind}; kind = ('S', k) slot*k, ('P', basekey, k) base+slot*k."""
        im = self.im
        regs = dict(seed); stack = dict(stack_seed or {}); pushes = []
        func = im.func_of(start)
        n = 0
        for i in im.md.disasm(im.img[start - im.base:start - im.base + limit * 8], start):
            n += 1
            if n > limit or not regs and not stack:
                break
            mn = i.mnemonic; ops = i.operands
            # record memory accesses that use a tainted register
            for oi, op in enumerate(ops):
                if op.type != X86.X86_OP_MEM:
                    continue
                b = reg32(i, op.mem.base); x = reg32(i, op.mem.index); d = op.mem.disp & 0xffffffff
                write = oi == 0 and mn not in ('cmp', 'test', 'push', 'call', 'jmp', 'fld', 'fild', 'fcomp', 'fcom',
                                               'fadd', 'fmul', 'fsub', 'fsubr', 'fdiv') and len(ops) > 1 or mn in ('fstp', 'fst', 'fistp')
                rec = None
                if x in regs and regs[x][0] == 'S':
                    stride = regs[x][1] * op.mem.scale
                    if b is None:
                        rec = ('G', d, stride, 0)
                    elif b in regs and regs[b][0] == 'P':
                        rec = (regs[b][1][0], regs[b][1][1], regs[b][2], d)  # unusual
                    else:
                        rec = ('M', f'{b}+{d:#x}', stride, 0)
                elif b in regs:
                    k = regs[b]
                    if k[0] == 'S' and x is not None and x not in regs:
                        rec = ('M', f'{x}+{d:#x}', k[1], 0)        # [slot*k + obj + d]
                    elif k[0] == 'S' and im.in_image(d):
                        rec = ('G', d, k[1], 0)
                    elif k[0] == 'P':
                        rec = (k[1][0], k[1][1], k[2], d)
                if rec:  # lea included: `lea eax,[slot*k + G]; ret` is how accessors like MainViewOrigin(nSlot) hand out &G[slot]
                    self.access.append(dict(kind=rec[0], base=rec[1], stride=rec[2], field=rec[3], va=i.address,
                                            func=func, write=bool(write), origin=origin, ins=f'{mn} {i.op_str}'))
            # propagate
            dst = reg32(i, ops[0].reg) if ops and ops[0].type == X86.X86_OP_REG else None
            src = ops[1] if len(ops) > 1 else None
            new = None; handled = False
            if mn == 'mov' and dst and src is not None:
                handled = True
                if src.type == X86.X86_OP_REG and reg32(i, src.reg) in regs:
                    new = regs[reg32(i, src.reg)]
                elif src.type == X86.X86_OP_MEM and reg32(i, src.mem.base) in ('ebp', 'esp') and src.mem.index == 0:
                    new = stack.get((reg32(i, src.mem.base), src.mem.disp))
            elif mn == 'mov' and ops and ops[0].type == X86.X86_OP_MEM and src is not None and src.type == X86.X86_OP_REG:
                mb = reg32(i, ops[0].mem.base)
                if mb in ('ebp', 'esp') and ops[0].mem.index == 0:
                    key = (mb, ops[0].mem.disp)
                    if reg32(i, src.reg) in regs:
                        stack[key] = regs[reg32(i, src.reg)]
                    else:
                        stack.pop(key, None)
            elif mn == 'imul' and dst:
                handled = True
                if len(ops) == 3 and reg32(i, ops[1].reg) in regs and regs[reg32(i, ops[1].reg)][0] == 'S':
                    new = ('S', regs[reg32(i, ops[1].reg)][1] * (ops[2].imm & 0xffffffff))
                elif len(ops) == 2 and dst in regs and src.type == X86.X86_OP_IMM:
                    new = ('S', regs[dst][1] * src.imm)
            elif mn == 'sub' and dst in regs and src is not None and src.type == X86.X86_OP_REG and regs[dst][0] == 'S'                     and regs.get(reg32(i, src.reg), ('x',))[0] == 'S':   # shl eax,4 ; sub eax,esi  -> slot*15
                handled = True; new = ('S', regs[dst][1] - regs[reg32(i, src.reg)][1])
            elif mn == 'shl' and dst in regs and src is not None and src.type == X86.X86_OP_IMM and regs[dst][0] == 'S':
                handled = True; new = ('S', regs[dst][1] << src.imm)
            elif mn == 'lea' and dst:
                handled = True
                m = src.mem; b = reg32(i, m.base); x = reg32(i, m.index); d = m.disp & 0xffffffff
                if x in regs and regs[x][0] == 'S':
                    k = regs[x][1] * m.scale
                    if b is None:
                        new = ('P', ('G', d), k) if im.in_image(d) else ('S', k) if d == 0 else ('P', ('O', d), k)
                    elif b == x:
                        new = ('S', regs[x][1] * (m.scale + 1)) if d == 0 else None
                    elif b in regs:
                        new = None
                    else:
                        new = ('P', ('M', f'{b}+{d:#x}'), k)
                elif b in regs and regs[b][0] == 'S' and x is not None and m.scale == 1:
                    new = ('P', ('M', f'{x}+{d:#x}'), regs[b][1])   # lea r,[slot*k + obj + d]
                elif b in regs and x is None:
                    k = regs[b]
                    if k[0] == 'S':
                        new = ('P', ('G', d), k[1]) if im.in_image(d) else ('P', ('O', d), k[1])
                    else:
                        new = ('P', (k[1][0], k[1][1] if d == 0 else f'{k[1][1]}'), k[2]) if d == 0 else k
            elif mn == 'add' and dst and src is not None:
                handled = True
                if dst in regs and regs[dst][0] == 'S':
                    if src.type == X86.X86_OP_IMM:
                        d = src.imm & 0xffffffff
                        new = ('P', ('G', d), regs[dst][1]) if im.in_image(d) else regs[dst]
                    elif src.type == X86.X86_OP_REG and reg32(i, src.reg) not in regs:
                        new = ('P', ('M', f'{reg32(i, src.reg)}+0x0'), regs[dst][1])
                    elif src.type == X86.X86_OP_REG and regs[reg32(i, src.reg)][0] == 'S':   # add eax,eax / add eax,esi
                        new = ('S', regs[dst][1] + regs[reg32(i, src.reg)][1])
                    else:
                        new = None
                elif src.type == X86.X86_OP_REG and reg32(i, src.reg) in regs and regs[reg32(i, src.reg)][0] == 'S':
                    new = ('P', ('M', f'{dst}+0x0'), regs[reg32(i, src.reg)][1])
                elif dst in regs:
                    new = regs[dst] if src.type == X86.X86_OP_IMM else None
            elif mn == 'push' and ops:
                op = ops[0]
                pushes.append(regs.get(reg32(i, op.reg)) if op.type == X86.X86_OP_REG else
                              stack.get((reg32(i, op.mem.base), op.mem.disp)) if op.type == X86.X86_OP_MEM and reg32(i, op.mem.base) in ('ebp', 'esp') else None)
            elif mn == 'call':
                if ops and ops[0].type == X86.X86_OP_IMM:
                    tgt = ops[0].imm & 0xffffffff
                    for ai, k in enumerate(reversed(pushes)):
                        if k and k[0] == 'S' and k[1] == 1:
                            self.param_funcs[tgt].add(ai)
                    if tgt in self.getters:
                        for r in CLOBBER:
                            regs.pop(r, None)
                        regs['eax'] = ('S', 1); pushes = []; continue
                pushes = []
                for r in CLOBBER:
                    regs.pop(r, None)
                continue
            elif mn in ('ret', 'jmp') and not (mn == 'jmp' and ops and ops[0].type == X86.X86_OP_IMM):
                break
            if dst and (handled or (ops and ops[0].type == X86.X86_OP_REG and mn not in ('cmp', 'test', 'push'))):
                if new is None:
                    regs.pop(dst, None)
                else:
                    regs[dst] = new
                # writes to esp/ebp frames are not tracked; xchg etc. are rare
        return

    def param_sources(self, rounds=3):
        done = set()
        for _ in range(rounds):
            todo = [(f, a) for f, args in list(self.param_funcs.items()) for a in args if (f, a) not in done]
            if not todo:
                break
            for f, a in todo:
                done.add((f, a))
                first = self.im.dis(f, 6)
                if len(first) >= 2 and first[0].mnemonic == 'push' and first[0].op_str == 'ebp' and first[1].op_str == 'ebp, esp':
                    self.follow(f, {}, f'param{a} of {f:#x}', stack_seed={('ebp', 8 + 4 * a): ('S', 1)})
                else:  # frameless: args at [esp+4+4a] at entry
                    self.follow(f, {}, f'param{a} of {f:#x}', stack_seed={('esp', 4 + 4 * a): ('S', 1)}, limit=40)

    def loops_bounded_by(self, n=2):
        """Loops `cmp r, n ; jl/jb back` -> seed r as slot at loop head. Returns [(head, cmp_va, reg)]."""
        im = self.im; found = []
        t0, tn = im.text
        pat = re.compile(rb'\x83[\xf8-\xff]' + bytes([n]) + rb'[\x7c\x72\x0f]')
        for m in pat.finditer(im.img, t0 - im.base, t0 - im.base + tn):
            va = im.base + m.start()
            ins = im.dis(va, 12)
            if len(ins) < 2 or ins[0].mnemonic != 'cmp' or ins[1].mnemonic not in ('jl', 'jb'):
                continue
            tgt = ins[1].operands[0].imm
            if not (va - 0x400 < tgt < va):
                continue
            r = reg32(ins[0], ins[0].operands[0].reg)
            found.append((tgt, va, r))
        return found

    def run(self):
        sites = self.engine_slot_sites()
        self.find_getter_wrappers(sites)
        allsrc = sites + self.getter_call_sites()
        for va, why in allsrc:
            self.follow(va, {'eax': ('S', 1)}, why)
        self.loops = self.loops_bounded_by(2)
        for head, cmpva, r in self.loops:
            self.follow(head, {r: ('S', 1)}, f'loop<2 @{cmpva:#x}', limit=max(8, (cmpva - head) // 2 + 4))
        self.param_sources()
        return allsrc


def summarize(sc, out):
    im = sc.im
    arrays = collections.defaultdict(lambda: dict(accesses=[], strides=collections.Counter(), fields=set(), funcs=set(), writes=0))
    for a in sc.access:
        if a['kind'] == 'G':
            key = f"G {a['base']:#010x}"
        elif a['kind'] == 'M':
            key = f"M {a['base']} @{a['func']:#x}" if a['func'] else f"M {a['base']}"
        else:
            key = f"{a['kind']} {a['base']}"
        e = arrays[key]
        e['accesses'].append(a['va']); e['strides'][a['stride']] += 1; e['fields'].add(a['field'])
        e['funcs'].add(a['func']); e['writes'] += a['write']
    rows = []
    for key, e in arrays.items():
        stride = e['strides'].most_common(1)[0][0]
        cls = sorted({c for f in e['funcs'] if f for c in sc.fc.get(f, ())})
        row = dict(key=key, stride=stride, n_access=len(e['accesses']), n_write=e['writes'], n_funcs=len(e['funcs']),
                   fields=sorted(e['fields'])[:12], classes=cls[:8], sample=[hex(v) for v in sorted(e['accesses'])[:6]],
                   funcs=[hex(f) for f in sorted(x for x in e['funcs'] if x)][:12])
        if key.startswith('G '):
            base = int(key[2:], 16)
            if stride and stride < 0x100000:
                end2 = base + 2 * stride
                row['end_ptr_refs_2'] = len(im.xrefs(end2))
                row['elem1_refs'] = len(im.xrefs(base + stride))
        rows.append(row)
    rows.sort(key=lambda r: (-r['n_funcs'], -r['n_access']))
    json.dump(dict(getters=[hex(g) for g in sc.getters], loops=[(hex(a), hex(b), r) for a, b, r in sc.loops],
                   param_funcs={hex(k): sorted(v) for k, v in sc.param_funcs.items()}, arrays=rows,
                   raw=[{**a, 'va': hex(a['va']), 'func': hex(a['func']) if a['func'] else None,
                         'base': hex(a['base']) if isinstance(a['base'], int) else a['base']} for a in sc.access]),
              open(out + '.json', 'w'), indent=1)
    return rows


if __name__ == '__main__':
    sc = Scanner(sys.argv[1], int(sys.argv[2], 16))
    src = sc.run()
    rows = summarize(sc, sys.argv[3])
    g = [r for r in rows if r['key'].startswith('G ')]
    m = [r for r in rows if not r['key'].startswith('G ')]
    print(f'sources={len(src)} getters={len(sc.getters)} loops<2={len(sc.loops)} slot-param funcs={len(sc.param_funcs)}')
    print(f'accesses={len(sc.access)} global arrays={len(g)} member/other arrays={len(m)}')
