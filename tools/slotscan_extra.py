"""Phase-2b extensions to slotscan.py (read-only static analysis):

1. Extra taint seeds: slot arguments the engine passes into client interfaces (IInput vf5..vf8 = Write/Encode/Decode
   UserCmd + GetUserCmd, verified by content), so the network user-command path is covered.
2. Extra 2-iteration loop forms: `cmp r,1; jle back`, top-tested `cmp r,2; jge exit`, `dec r; jns back` with r=1,
   `mov [ebp-x],2 ... dec [ebp-x]; jne back`.
3. Static object arrays of exactly 2 built by the CRT `eh vector constructor iterator`
   (push dtor/ctor; push 2; push size; push addr; call).
4. Size bound for each global per-slot range: distance to the next relocation-referenced address (upper bound),
   reported as max element count = gap // stride.
5. Recall probe: tiny "accessor" functions `return &G[arg]` / `return G[arg]` and whether the scan already had G.

Usage: python slotscan_extra.py <client.dll> <engine_iface_hex> <out_prefix>
"""
import bisect, collections, json, re, struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from capstone import x86 as X86
from slotscan import Scanner, summarize
from relocrefs import RelocIndex
from pe32 import reg32


def callmap(im):
    cm = collections.defaultdict(list)
    t0, tn = im.text; data = im.img[t0 - im.base:t0 - im.base + tn]
    i = data.find(b'\xe8')
    while i >= 0:
        if i + 5 <= len(data):
            cm[t0 + i + 5 + struct.unpack_from('<i', data, i + 1)[0]].append(t0 + i)
        i = data.find(b'\xe8', i + 1)
    return cm


def extra_loops(sc):
    im = sc.im; t0, tn = im.text; lo, hi = t0 - im.base, t0 - im.base + tn
    found = collections.defaultdict(list)
    # cmp r,1 ; jle back
    for m in re.finditer(rb'\x83[\xf8-\xff]\x01[\x7e\x76]', im.img[lo:hi]):
        va = t0 + m.start(); ins = im.dis(va, 8)
        if len(ins) >= 2 and ins[0].mnemonic == 'cmp' and ins[1].mnemonic in ('jle', 'jbe'):
            tgt = ins[1].operands[0].imm
            if va - 0x400 < tgt < va:
                found['cmp1_jle'].append((tgt, va, reg32(ins[0], ins[0].operands[0].reg)))
    # top-tested: cmp r,2 ; jge/jae fwd ; with a later backward jmp to <= cmp
    for m in re.finditer(rb'\x83[\xf8-\xff]\x02[\x7d\x73\x0f]', im.img[lo:hi]):
        va = t0 + m.start(); ins = im.dis(va, 10)
        if len(ins) >= 2 and ins[0].mnemonic == 'cmp' and ins[1].mnemonic in ('jge', 'jae'):
            exit_ = ins[1].operands[0].imm
            if va < exit_ < va + 0x400:
                body = im.dis(ins[1].address + ins[1].size, exit_ - ins[1].address - ins[1].size)
                if any(b.mnemonic == 'jmp' and b.operands and b.operands[0].type == X86.X86_OP_IMM and
                       va - 0x20 <= b.operands[0].imm <= va for b in body):
                    found['top_cmp2_jge'].append((ins[1].address + ins[1].size, va, reg32(ins[0], ins[0].operands[0].reg)))
    # dec r ; jns back, with mov r,1 shortly before the loop head
    for m in re.finditer(rb'[\x48-\x4f]\x79', im.img[lo:hi]):
        va = t0 + m.start(); ins = im.dis(va, 3)
        if len(ins) >= 2 and ins[0].mnemonic == 'dec' and ins[1].mnemonic == 'jns':
            tgt = ins[1].operands[0].imm; r = reg32(ins[0], ins[0].operands[0].reg)
            if va - 0x400 < tgt < va:
                pre = im.dis(max(tgt - 0x60, t0), min(0x60, tgt - t0))
                if any(p.mnemonic == 'mov' and p.op_str == f'{r}, 1' for p in pre):
                    found['dec_jns_from1'].append((tgt, va, r))
    # mov [ebp-x], 2 ... dec [ebp-x] ; jne back
    for m in re.finditer(rb'\xff\x4d([\x80-\xff])[\x75\x0f]', im.img[lo:hi]):
        va = t0 + m.start(); ins = im.dis(va, 9)
        if len(ins) >= 2 and ins[0].mnemonic == 'dec' and ins[1].mnemonic == 'jne':
            tgt = ins[1].operands[0].imm; disp = ins[0].operands[0].mem.disp
            if va - 0x600 < tgt < va:
                pre = im.dis(max(tgt - 0x60, t0), min(0x60, tgt - t0))
                if any(p.mnemonic == 'mov' and p.operands and p.operands[0].type == X86.X86_OP_MEM and
                       p.operands[0].mem.disp == disp and p.op_str.endswith(', 2') for p in pre):
                    found['memctr_from2'].append((tgt, va, None))
    return found


def eh_vector_arrays(sc, cm):
    """push <dtor|ctor>; push 2; push size; push addr; call X  (X is called with count 2 somewhere)."""
    im = sc.im; out = []
    t0, tn = im.text
    for m in re.finditer(rb'\x6a\x02\x68(....)\x68(....)\xe8', im.img[t0 - im.base:t0 - im.base + tn], re.S):
        size = struct.unpack('<I', m.group(1))[0]; addr = struct.unpack('<I', m.group(2))[0]
        va = t0 + m.start()
        if im.in_image(addr) and not im.in_text(addr) and 4 <= size < 0x100000:
            call = va + 12
            tgt = call + 5 + struct.unpack_from('<i', im.img, call - im.base + 1)[0]
            out.append(dict(site=hex(va), array=hex(addr), elem_size=hex(size), count=2, iterator=hex(tgt),
                            func=hex(im.func_of(va) or 0)))
    # also order: push addr; push size; push 2 isn't used by MSVC x86 thiscall-less iterator (stdcall: ptr,size,count,fn)
    for m in re.finditer(rb'\x68(....)\x6a\x02\x68(....)\x68(....)\xe8', im.img[t0 - im.base:t0 - im.base + tn], re.S):
        pass
    return out


def size_bounds(sc, reloc, ranges):
    keys = sorted(set(reloc.keys))
    res = []
    for lo, stride in ranges:
        j = bisect.bisect_right(keys, lo + stride * 2 - 1)   # next referenced address at/after end of 2 elements
        nxt = keys[j] if j < len(keys) else None
        # also first referenced address strictly after lo+stride (to see if anything sits inside elem 1)
        gap = (nxt - lo) if nxt else None
        res.append(dict(base=hex(lo), stride=hex(stride), next_ref=hex(nxt) if nxt else None,
                        max_elems=(gap // stride if gap and stride else None)))
    return res


def accessor_recall(sc, known_bases):
    """Tiny functions: mov eax,[esp+4] (or ebp+8) ... [eax*s + G] ... ret, <= 8 instrs."""
    im = sc.im; hits = []
    for f in im.func_starts():
        ins = im.dis(f, 40)[:9]
        if not ins or not any(i.mnemonic == 'ret' for i in ins):
            continue
        body = ins[:[k for k, i in enumerate(ins) if i.mnemonic == 'ret'][0] + 1]
        if not any(re.search(r'\[(esp \+ 4|ebp \+ 8)\]', i.op_str) for i in body):
            continue
        for i in body:
            for op in i.operands:
                if op.type == X86.X86_OP_MEM and op.mem.index and op.mem.base == 0:
                    g = op.mem.disp & 0xffffffff
                    if im.in_image(g) and not im.in_text(g):
                        stride = op.mem.scale
                        lea3 = any(x.mnemonic == 'lea' and re.search(r'\[e\w\w \+ e\w\w\*([248])\]', x.op_str) for x in body)
                        hits.append(dict(func=hex(f), G=hex(g), scale=stride, compound_index=lea3,
                                         in_scan=any(b <= g < b + 0x40 for b in known_bases)))
    return hits


def main(path, eng, out):
    sc = Scanner(path, eng)
    vt = sc.im.vtables()
    cin = [f for v, (c, f) in vt.items() if c == 'CCSInput']
    if cin:
        for idx in (5, 6, 7, 8):          # Write/Encode/DecodeUserCmd, GetUserCmd: arg0 = nSlot
            sc.param_funcs[cin[0][idx]].add(0)
    src = sc.run()
    cm = callmap(sc.im)
    loops = extra_loops(sc)
    for form, L in loops.items():
        for head, va, r in L:
            if r:
                sc.follow(head, {r: ('S', 1)}, f'{form}@{va:#x}', limit=max(8, (va - head) // 2 + 4))
    sc.param_sources()
    rows = summarize(sc, out)
    reloc = RelocIndex(path)
    G = sorted({(int(r['key'][2:], 16), r['stride']) for r in rows if r['key'].startswith('G ')})
    sizes = size_bounds(sc, reloc, G)
    eh = eh_vector_arrays(sc, cm)
    rec = accessor_recall(sc, [g for g, _ in G])
    json.dump(dict(extra_loops={k: [(hex(a), hex(b), r) for a, b, r in v] for k, v in loops.items()},
                   eh_vector_count2=eh, size_bounds=sizes, accessor_recall=rec), open(out + '_extra.json', 'w'), indent=1)
    print(f'accesses={len(sc.access)} arrays={len(rows)} global={len(G)}')
    print('extra loop forms:', {k: len(v) for k, v in loops.items()})
    print('eh-vector static arrays with count 2:', len(eh))
    print('size bounds: max_elems histogram', collections.Counter(s['max_elems'] if s['max_elems'] is None or s['max_elems'] < 8 else '8+' for s in sizes))
    rr = [h for h in rec]
    print(f'accessor functions indexing a global by argument: {len(rr)}, already in scan: {sum(h["in_scan"] for h in rr)}')


if __name__ == '__main__':
    main(sys.argv[1], int(sys.argv[2], 16), sys.argv[3])
