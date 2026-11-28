"""Build the PROPOSED (never applied by this script) 4-slot patch list for client.dll / server.dll build 10097,
from the Phase 2b/2c analysis outputs, and statically verify every 'expected' byte string against the DLL files
on disk (read-only). Output: research/phase2d/patchlist_v1.json (v0 in phase2c is kept for history) + a summary.

Entry kinds:
  redirect_range : type (a). All relocated references into [lo, hi) are to be rewritten to new 4-entry storage
                   (new_lo + (target - lo)); end-pointer refs listed separately get new_lo + 4*stride.
  immediate      : type (b). Replace bytes at rva (expected -> new).
  code_site      : type (c). Needs a trampoline / side table; listed with its instruction for design work.
"""
import hashlib, json, os, sys, collections
sys.path.insert(0, os.path.dirname(__file__))
from pe32 import Image
from relocrefs import RelocIndex
from triage_loops import patch_for

GAME = r'D:/SteamLibrary/steamapps/common/Left 4 Dead 2'
CLIENT = GAME + '/left4dead2/bin/client.dll'
SERVER = GAME + '/left4dead2/bin/server.dll'
R2B = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2b')
R2C = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2c')
R2D = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2d')

# Ranges confirmed/probable per-slot (C/P). Excludes: g_ScreenSpaceBounds (already 4), wound data (false positive),
# H-only static pairs (0x107a5f20, 0x10724b84, 0x10781520-38) until verified.
EXCLUDE = [(0x107a2020, 0x107a2070), (0x106d7fe8, 0x106d7ff8), (0x107337a8, 0x107338f8)]  # + 2d: soundscape block is also this-relative (gated object)   # g_ScreenSpaceBounds (already 4); 2d: 0x1015db30 name table, not per-slot
EXTRA_RANGES = [  # (lo, stride, name, conf) known objects not (fully) in the scanner's G list
    (0x107c3240, 0x148, 'TerrorClientMode objects[2]', 'C'),
    (0x107b1b8c, 0x4, 'g_pClientMode[2]', 'C'),
    (0x10757740, 0xa8, 'HUD-like static objects[2]', 'P'),
    (0x107a2cec, 0x50, 'CViewEffects objects[2]', 'P'),
    (0x10724b4c, 0x1c, 'prediction per-slot pair (accessor 0x100418a0)', 'C'),   # v0 had base 0x10724b54 (wrong)
    (0x10754720, 0x38, 'shadow mgr function-static per-slot (accessor 0x100ee520)', 'C'),   # Phase 2d
    (0x10730218, 0x3c, 'CHLClient per-slot block (0x10094dc0 / 0x10094c80)', 'C'),        # Phase 2d
    (0x107a4690, 0x598, 'function-static per-slot (accessor 0x101c5c70)', 'C'),             # Phase 2d
]
# Phase 2d: ambiguous end-address loads resolved by reading each site
END_OVERRIDE = {
    # `mov ecx,X ; jmp/call ctor|dtor` = this-pointer of the NEXT object -> no change
    '0x1051e2f1': 'NEXT_VAR', '0x104ffbb7': 'NEXT_VAR', '0x1051f811': 'NEXT_VAR', '0x10520091': 'NEXT_VAR',
    '0x10521f71': 'NEXT_VAR', '0x10509365': 'NEXT_VAR', '0x10522c51': 'NEXT_VAR', '0x10522d61': 'NEXT_VAR',
    '0x10526151': 'NEXT_VAR', '0x105263c1': 'NEXT_VAR',
    '0x101b9f76': 'NEXT_VAR',      # pushed as an argument, ebx then steps by 0x40 over a different block
    # end pointers of backwards dtor loops (`mov r,END ; sub r,stride`)
    '0x1051f843': 'END_PTR', '0x10520631': 'END_PTR',
}
EXTRA_END = {0x10724b84: ['0x1051dd04', '0x1004b9d7', '0x1004c197']}   # dtor loop + two `cmp esi,END; jl` walks


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def sscvr_objects(im):
    """Static SplitScreenConVarRef objects: `mov ecx, imm` right before a call to a SplitScreenConVarRef ctor."""
    import struct
    t0, tn = im.text
    data = im.img[t0 - im.base:t0 - im.base + tn]
    out = set()
    for k in range(len(data) - 5):
        if data[k] == 0xe8 and (t0 + k + 5 + struct.unpack_from('<i', data, k + 1)[0]) & 0xffffffff in SSCVR_CTORS:
            for p in im.dis(t0 + k - 12, 12):
                if p.address + p.size == t0 + k and p.mnemonic == 'mov' and p.op_str.startswith('ecx, 0x'):
                    out.add(int(p.op_str.split(',')[1], 16))
    return sorted(out)


def this_reach_check(rel, ranges, client=None):
    """For every `mov ecx, X` (X within 0x400 below a range, or inside it) followed by a direct call: does the callee
    (or a callee it passes this on to, depth 2) access [this + d] with X + d inside the range? Such an access would
    keep using the old storage after the move. Returns the offending (range, site, X, callee, accesses)."""
    import specgen_model as SM, specgen_flow as SF
    from capstone import x86 as CX
    mod = SM.Module(client or CLIENT, 'client.dll', 'CLIENT_BASE')
    im = mod.im

    def insn_at(s):
        f = im.func_of(s)
        try:
            fn = mod.func(f)
            for k in range(1, 8):
                if s - k in fn.ins and fn.ins[s - k].size >= k + 4:
                    return fn.ins[s - k]
        except Exception:
            pass
        return None

    def hits(f, x, lo, hi, depth, seen):
        if (f, x) in seen or depth > 2:
            return []
        seen.add((f, x))
        try:
            fn = mod.func(f)
            an = SF.Analysis(fn, dict(sites=[]))
        except Exception:
            return []
        out = []
        for a, i in fn.ins.items():
            st = an.st_in.get(a)
            if st is None or i.mnemonic == 'lea':
                continue
            for op in i.operands:
                if op.type == CX.X86_OP_MEM and op.mem.base:
                    v = st[0].get(SF.reg_of(i, op.mem.base))
                    if SF.isL(v) and v[2] == 1 and v[1] == 0 and v[3] == 0:
                        cs = v[5] if v[5] is not None else frozenset([0])
                        if any(lo <= x + c + op.mem.disp < hi for c in cs) or (v[5] is None and op.mem.index):
                            out.append(f'{a:#x} {i.mnemonic} {i.op_str}')
        for tgt, ev in an.thisargs:
            if SF.isL(ev) and ev[2] == 1 and ev[1] == 0 and ev[5] and len(ev[5]) == 1:
                out += hits(tgt, x + next(iter(ev[5])), lo, hi, depth + 1, seen)
        return out

    bad = []
    for lo, hi in ranges:
        for s, t, c in rel.refs(lo - 0x400, hi):
            if not c:
                continue
            i = insn_at(s)
            if not (i and i.mnemonic == 'mov' and i.op_str.startswith('ecx, 0x')):
                continue
            for n in im.dis(i.address + i.size, 40)[:4]:
                if n.mnemonic in ('call', 'jmp') and n.operands[0].type == CX.X86_OP_IMM:
                    h_ = hits(n.operands[0].imm & 0xffffffff, t, lo, hi, 0, set())
                    if h_:
                        bad.append((hex(lo), hex(s), hex(t), hex(n.operands[0].imm & 0xffffffff), h_[:3]))
                    break
    return bad


V4 = '--v4' in sys.argv   # Phase 2i v4: v3 + field-offset bounds (P1.1 run 1 crash at client+0x507afe); v3 stays frozen
V3 = '--v3' in sys.argv or V4   # Phase 2i: v2 + P1.2 blocker fixes (B1/B2/B3/B6); v2 file stays frozen (P1.0 verified it)
V2 = '--v2' in sys.argv or V3   # Phase 2g: corrected global set for Prototype 1 (M1/M2/M3 only)

# Phase 2i (v3) additions. Each range = [lo, lo + 2*stride); evidence in docs/phase2i-patchspec.md section 9.1.
V3_RANGES = [
    (0x107a2608, 0xc, 'Vector[2] between v2 ranges 0x107a25f0 and 0x107a2638 (accessor 0x101b9ca0, CViewRender init '
                      '0x101b9e80, 0x101ba840) - B1'),
    (0x107a2620, 0xc, 'Vector[2] (accessor 0x101b9cc0, init 0x101b9e80, 0x101ba840) - B1'),
    (0x107a2680, 0x40, 'matrix3x4-ish [2] x 0x40 (init 0x101b9e80 `mov ebx,0x107a2680` +0x40 per slot, 0x101ba840 '
                       '`shl esi,6; add esi,0x107a2680`); next variable 0x107a2700 (static ctor this) - B1'),
    (0x107a5290, 0x4, 'float[2] (0x101ce850 reads [idx*4], CViewRender vf6 0x101d7103 writes [slot*4]); 0x107a5298 and '
                      '0x107a5299 are separate bool globals (only absolute byte accesses) - B2'),
]
# B6: per-slot frustum set {int @+0, CFrustum[2] @+0x10 (0x140 each, SSE)}: accessor 0x101c9a20 returns the base and
# callers add 0x10 + slot*0x140, so the object is moved whole (like g_Input). 16-byte aligned new storage.
V3_OBJECTS = [
    dict(name='per-slot view frustums (accessor 0x101c9a20)', lo=0x107a5f10, old_size=0x290, new_size=0x10 + 4 * 0x140,
         align=16, counter=(0x10508967, 'bf01000000', 'bf03000000',
                            'static ctor 0x10508960: CFrustum ctor 0x10363bf0 for esi=0x107a5f20 step 0x140, '
                            'mov edi,1 / dec edi / jns -> 4 elements'), next_var=0x107a61a0),
]
SSCVR_CTORS = (0x103d4810, 0x103d4660)   # SplitScreenConVarRef ctor (thunk) / Init: fills m_Info[4] (cmp esi,4)

# ---------------------------------------------------------------------------------------------------- v4 tables
# Static destructors (atexit) of blocks whose constructor builds 4 elements (its counter is an M3 immediate) but whose
# own counter v3 left at 1 (dec/jns = 2 iterations): with the redirected end pointer they would destroy elements 3,2
# and never 1,0. Raised 1 -> 3. (counter va, expected, new, block lo, dtor pointer seed site, ctor counter va in M3)
V4_DTOR_COUNTERS = [
    (0x10520635, 'b901000000', 'b903000000', 0x1075afe8, 0x10520631, 0x10133f90),
    (0x10521f97, 'c745fc01000000', 'c745fc03000000', 0x107a2ce0, 0x10521f9f, 0x10506f30),
    (0x105254f7, 'c745fc01000000', 'c745fc03000000', 0x107c3240, 0x105254ff, 0x10512d27),
]
# Counter-driven destructor loops that start from a pointer at or past the block end: dtor seed site ->
# (counter va, block lo). The walk is checked element by element below.
V4_DTOR_LOOPS = {0x1051dd04: (0x1051dd08, 0x10724b4c), 0x1051f843: (0x1051f847, 0x10757740),
                 0x10520631: (0x10520635, 0x1075afe8), 0x10521f9f: (0x10521f97, 0x107a2ce0),
                 0x105254ff: (0x105254f7, 0x107c3240), 0x1051e38f: (0x1051e387, 0x1072cec0)}
# How many elements the static constructor builds: M3 counter va (4 elements) or None + the unpatched counter (2)
V4_CTOR = {0x10724b4c: 0x104fa050, 0x10757740: 0x104ffb77, 0x1075afe8: 0x10133f90, 0x107a2ce0: 0x10506f30,
           0x107c3240: 0x10512d27, 0x1072cec0: (0x104fb8f9, 'c745fc01000000')}
PROF = 'profiler zone handle: `push X; push <line>; push <file string>` into an indirect call (one 4-byte static per call site)'
OBJ = 'start of a separate static object'
# Seeds the dataflow could not follow to the end (escapes into indirect calls, registration lists, returns), each
# read by hand. site -> (instruction text, class, confidence, reason). Confidence C = read from the code, H = hypothesis.
V4_MANUAL = {
    0x1004b1a1: ('push 0x10724b84', 'OTHER', 'C', OBJ + ' right after [0x10724b4c,0x10724b84): ctor 0x100e9570 '
                 '(this-call 0x104fa0c1), empty dtor 0x1051dbb0; here argument 4 of the registration 0x100e9400'),
    0x104fa0c1: ('mov ecx, 0x10724b84', 'OTHER', 'C', OBJ + ' 0x10724b84: `mov ecx,X; call 0x100e9570` static ctor'),
    0x104fa0f1: ('mov ecx, 0x10724b9c', 'OTHER', 'C', OBJ + ' 0x10724b9c: static ctor 0x100e9570'),
    0x1007d37b: ('push 0x1072cdbc', 'OTHER', 'C', OBJ + ' 0x1072cdbc (below 0x1072cec0): init 0x100e9400 writes only '
                 '[X+0..+0x34]'),
    0x104fb851: ('mov ecx, 0x1072cdfc', 'OTHER', 'C', OBJ + ' 0x1072cdfc: static ctor 0x100e9570'),
    0x1007ec9e: ('push 0x1072ce18', 'OTHER', 'C', OBJ + ' 0x1072ce18: init 0x100e95c0 writes [X+0..+0x34]'),
    0x1007ecbc: ('push 0x1072ce54', 'OTHER', 'C', OBJ + ' 0x1072ce54: init 0x100e9400'),
    0x1007ecd0: ('push 0x1072ce54', 'OTHER', 'C', OBJ + ' 0x1072ce54: argument of 0x100e9290 (this 0x1072ce94)'),
    0x104fb8a1: ('mov ecx, 0x1072ce94', 'OTHER', 'C', OBJ + ' 0x1072ce94: static ctor 0x100e9570'),
    0x1007f2a2: ('push 0x1072ceac', 'OTHER', 'C', PROF), 0x1007f58b: ('push 0x1072ceb0', 'OTHER', 'C', PROF),
    0x1007fd53: ('push 0x1072ceb0', 'OTHER', 'C', PROF), 0x10081978: ('push 0x1072ceb4', 'OTHER', 'C', PROF),
    0x10081ceb: ('push 0x1072ceb8', 'OTHER', 'C', PROF), 0x100ececb: ('push 0x10754718', 'OTHER', 'C', PROF),
    0x100ee623: ('push 0x10754794', 'OTHER', 'C', PROF), 0x100ee8cd: ('push 0x10754798', 'OTHER', 'C', PROF),
    0x100eebcc: ('push 0x1075479c', 'OTHER', 'C', PROF), 0x101c5f2a: ('push 0x107a51c4', 'OTHER', 'C', PROF),
    0x101c756c: ('push 0x107a51c8', 'OTHER', 'C', PROF), 0x101c7650: ('push 0x107a51cc', 'OTHER', 'C', PROF),
    0x101c7937: ('push 0x107a51d0', 'OTHER', 'C', PROF), 0x101c7bfa: ('push 0x107a51d4', 'OTHER', 'C', PROF),
    0x101c7d89: ('push 0x107a51d8', 'OTHER', 'C', PROF), 0x101c9856: ('push 0x107a527c', 'OTHER', 'C', PROF),
    0x101c9360: ('push 0x107a5280', 'OTHER', 'C', PROF),
    **{s: ('mov ecx, 0x107576c8', 'OTHER', 'H', OBJ + ' 0x107576c8 (0x78 below 0x10757740): container methods '
           '0x103dca10/0x103dca90/0x103dc870/0x103dc890 access [X+0..] and link nodes; no access reaches the block')
       for s in (0x10111af3, 0x10111b95, 0x104ffb21, 0x1051f821, 0x1011129d)},
    **{s: ('mov ecx, %#x' % v, 'OTHER', 'C', OBJ + ' %#x: registration node, 0x101214a0 writes [X+0..+0xc] and links X '
           'into the list at 0x10757f88' % v)
       for s, v in ((0x104ffbea, 0x107578ec), (0x1050d4da, 0x107b2360), (0x1050d51a, 0x107b23c0),
                    (0x1051581a, 0x107c9780))},
    0x101bc54d: ('push 0x107a2c9c', 'OTHER', 'C', 'function-static 0x30-byte object 0x107a2c9c (guard 0x107a2ccc, memset '
                 '0x30 in 0x103605d0); ends 0x14 below 0x107a2ce0'),
    0x101c9d51: ('mov eax, 0x107a52d0', 'OTHER', 'H', 'static Vector 0x107a52d0, 5th of 0x107a52a0+0xc*k (accessors '
                 '0x101c9d10..0x101c9d50 return each; the others are accessed as scalars); 0x110 above 0x107a51c0'),
    **{s: ('push 0x107a52d0', 'OTHER', 'H', 'static Vector 0x107a52d0 passed with 0x107a52a0/b8/c4 to a virtual call')
       for s in (0x101ccf7a, 0x101d2d40, 0x101d31a1, 0x101d31fd, 0x101d330b, 0x101d3340, 0x101d34dd)},
    0x101c9d61: ('mov eax, 0x107a5e88', 'OTHER', 'H', 'static object 0x107a5e88 returned by accessor 0x101c9d60, '
                 'passed by value-pointer with the 0x107a52xx Vectors; 0x88 below the frustum set 0x107a5f10'),
    0x101ccf68: ('push 0x107a5e88', 'OTHER', 'H', 'static object 0x107a5e88 (see 0x101c9d61)'),
    0x10508b17: ('mov ecx, 0x107a62c8', 'OTHER', 'C', OBJ + ' 0x107a62c8: static ctor 0x103e0fd0 (after 0x107a61a0)'),
    0x101e0eec: ('mov dword ptr [0x107a6b68], ecx', 'OTHER', 'C', 'absolute scalar store (function 0x101e0ee0)'),
    0x101e0ef3: ('mov dword ptr [0x107a6b68], 0', 'OTHER', 'C', 'absolute scalar store (function 0x101e0ee0)'),
    0x1022c169: ('push 0x107b2260', 'OTHER', 'H', 'pointer 0x107b2260 (0x170 below g_Input) passed to 0x101136c0, '
                 'which forwards it to a virtual call; no access of it reaches a block'),
    0x10230952: ('push 0x107b46a8', 'OTHER', 'C', OBJ + ' 0x107b46a8 right after [0x107b46a0,0x107b46a8): init '
                 '0x100e95c0 writes [X+0..+0x34] (the same value is the block end bound at 0x10230821/0x102308f7)'),
    0x10106356: ('mov ecx, dword ptr [0x107c31e4]', 'OTHER', 'C', 'absolute scalar load'),
    0x1004dbe1: ('cmp edi, 0x10724b38', 'OTHER', 'C', 'end bound of a SEPARATE 4-element array [0x10724ac8,0x10724b38) '
                 '(stride 0x1c, already 4 wide): `mov edi,0x10724ac8` (0x1004db8e) ... `add edi,0x1c; cmp edi,X; jl` '
                 'in 0x1004db30; its atexit dtor 0x1051dc60 walks the same 4 (`mov ebx,3`/jns). 0x14 below 0x10724b4c'),
}
V4_MANUAL_BYTES = {0x1004db8e: 'bfc84a7210', 0x1004dbdc: '83c71c', 0x1051dc62: 'be384b7210bb03000000'}   # asserted
# .data/.rdata dwords in a window (code seeds are handled by the dataflow)
V4_DATA = {0x106bf874: (0x10724b9c, OBJ + ' 0x10724b9c (static ctor 0x104fa0f1) referenced from a data table'),
           0x106bf8cc: (0x10724b9c, OBJ + ' 0x10724b9c, data table'),
           0x106c2b58: (0x1072cdfc, OBJ + ' 0x1072cdfc (static ctor 0x104fb851), data table'),
           0x106c2bb4: (0x1072cdfc, OBJ + ' 0x1072cdfc, data table'),
           0x106c2c04: (0x1072ce94, OBJ + ' 0x1072ce94 (static ctor 0x104fb8a1), data table'),
           0x106c2c14: (0x1072ce94, OBJ + ' 0x1072ce94, data table')}
# compares of a block-derived pointer whose other side the dataflow does not track
V4_MANUAL_CMP = {0x100825e4: ('cmp eax, edi', 'identity test `je` of &block[slot] (0x1072cec0 + slot*0x114) against a '
                              'pointer argument, not a loop bound')}


def v4_bounds(im, rel, entries, sscvr):
    """Phase 2i v4: find, classify and redirect every field-offset bound of the M1/M2 blocks (tools/specgen_bounds.py).
    Adds bias_sites (and missed end pointers) to the entries, returns (new immediates, report)."""
    import specgen_model as SM, specgen_bounds as SB
    from capstone import x86 as CX
    mod = SM.Module(CLIENT, 'client.dll', 'CLIENT_BASE')
    blocks = []
    for e in entries:
        if e['kind'] == 'redirect_range':
            lo, hi = int(e['lo'], 16), int(e['hi'], 16)
            blocks.append(dict(lo=lo, hi=hi, W=max(int(s, 16) for s in e['strides']), e=e, grow=hi - lo,
                               stride=int(e['strides'][0], 16) if len(e['strides']) == 1 else None))
        elif e['kind'] == 'relocate_object':
            lo = int(e['lo'], 16); old = int(e['old_size'], 16)
            blocks.append(dict(lo=lo, hi=lo + old, W=old, e=e, grow=int(e['new_size'], 16) - old, stride=None))
    sc = SB.Scanner(mod, blocks)
    seeds, cmps, memregions = SB.classify(sc, sscvr)
    by_lo = {b['lo']: b for b in blocks}
    imm = {int(e['va'], 16): e for e in entries if e['kind'] == 'immediate'}
    new_imm = []
    for va, old, new, lo, dsite, cva in V4_DTOR_COUNTERS:
        assert bytes(im.img[va - im.base:va - im.base + len(old) // 2]) == bytes.fromhex(old), hex(va)
        assert cva in imm and lo in by_lo and V4_DTOR_LOOPS[dsite] == (va, lo), (hex(va), hex(cva))
        new_imm.append(dict(kind='immediate', module='client.dll', rva=hex(va - 0x10000000), va=hex(va), expected=old,
                            new=new, note='counter 1 -> 3 (dec/jns) static dtor of block %#x: its ctor counter %#x '
                            'is raised by M3, so destroy 4 elements too' % (lo, cva),
                            loop=hex(va), func=hex(im.func_of(va) or va), evidence=['phase2i v4'],
                            review='destroy the 4 elements the static ctor built'))
    raised = {int(e['va'], 16): e['new'] for e in entries + new_imm if e['kind'] == 'immediate'}

    def iterations(cva):
        """dec/jns loop count from its counter init (`mov r32, imm32` or `mov dword ptr [ebp-4], imm32`), after M3."""
        b_ = bytes.fromhex(raised[cva]) if cva in raised else bytes(im.img[cva - im.base:cva - im.base + 7])
        if 0xb8 <= b_[0] <= 0xbf:
            return int.from_bytes(b_[1:5], 'little') + 1
        assert b_[:3] == b'\xc7\x45\xfc', (hex(cva), b_.hex())
        return int.from_bytes(b_[3:7], 'little') + 1
    rep = dict(classes={}, bias_sites=[], end_added=[], manual=[], loops=[], memregions=[], compares={})

    for va, want in V4_MANUAL_BYTES.items():
        assert bytes(im.img[va - im.base:va - im.base + len(want) // 2]).hex() == want, hex(va)

    def ctor_count(lo):
        """Elements the static constructor of block lo builds, from its own loop: counter init -> dec -> jns back,
        a ref of this block loaded into the walking pointer near the counter, and that pointer stepped by the stride."""
        c = V4_CTOR[lo]
        va = c[0] if isinstance(c, tuple) else c
        if isinstance(c, tuple):
            assert bytes(im.img[va - im.base:va - im.base + len(c[1]) // 2]).hex() == c[1] and va not in raised
        else:
            assert va in raised, hex(va)
        b = by_lo[lo]
        body = im.dis(va, 0xd0)
        dec = next(k for k in body if k.mnemonic == 'dec')
        jns = next(k for k in body if k.address > dec.address and k.mnemonic.startswith('j'))
        cnt_op = im.dis(va, 8)[0].op_str.split(',')[0]
        assert jns.mnemonic == 'jns' and va < jns.operands[0].imm <= dec.address and dec.op_str == cnt_op, hex(va)
        ptr = [k for k in im.dis(va - 0x10, 0x30) if k.mnemonic == 'mov' and len(k.operands) == 2 and
               k.operands[1].type == CX.X86_OP_IMM and lo <= k.operands[1].imm < b['hi']]
        assert len(ptr) == 1, (hex(va), ptr)
        preg = ptr[0].op_str.split(',')[0]
        assert any(k.mnemonic == 'add' and k.op_str == '%s, %#x' % (preg, b['stride'])
                   for k in body if k.address < jns.address), (hex(va), preg)
        assert im.func_of(va) == im.func_of(ptr[0].address) or abs(ptr[0].address - va) < 0x10
        n = iterations(va)
        assert n == (2 if isinstance(c, tuple) else 4), (hex(va), n)
        return n

    def insn(s):
        x = seeds[s]
        if x['fn']:
            i = mod.func(x['fn']).ins[x['insn']]
        else:
            i = next(i for k in range(1, 8) for i in im.dis(s - k, 16)[:1] if i.address + i.size >= s + 4)
        return i, f'{i.mnemonic} {i.op_str}'
    # ---- classify every seed
    import collections
    rep['classes'] = dict(collections.Counter(x['cls'] for x in seeds.values()))
    ends = {}
    for b in blocks:
        for x in b['e'].get('end_ptr_sites', []):
            ends[int(x['site'], 16)] = b['lo']
    for s, x in sorted(seeds.items()):
        v = x['value']
        assert x['cls'] not in ('CROSS', 'CONFLICT'), (hex(s), x)
        b = by_lo.get(x['block']) if x['block'] is not None else None
        if x['cls'] in ('UNKNOWN', 'NOFUNC') and not (s in ends or s in V4_DTOR_LOOPS):
            assert s in V4_MANUAL, ('v4: unclassified seed', hex(s), hex(v), x['unknown'][:2])
            want, cls, conf, why = V4_MANUAL[s]
            if x['fn']:
                got = insn(s)[1]
            else:   # not in a CFG: the listed text must be one of the decodes that cover the dword
                cand = [f'{i.mnemonic} {i.op_str}' for k in range(1, 8) for i in im.dis(s - k, 16)[:1]
                        if i.address + i.size >= s + 4]
                got = want if want in cand else cand
            assert got == want, (hex(s), got, want)
            if why == PROF:   # push X; push <line>; push <file string>
                n = im.dis(s - 1, 16)
                assert n[1].mnemonic == 'push' and n[1].operands[0].imm < 0x10000 and n[2].mnemonic == 'push' and \
                    sc.rdata[0] <= n[2].operands[0].imm < sc.rdata[1], hex(s)
            rep['manual'].append(dict(site=hex(s), value=hex(v), insn=got, cls=cls, conf=conf, why=why))
            continue
        if x['cls'] == 'BIAS' or s in V4_DTOR_LOOPS or s in ends:
            if b is None:
                b = by_lo[ends.get(s) or V4_DTOR_LOOPS[s][1]]
            lo, hi = b['lo'], b['hi']
            assert not lo <= v < hi
            i, txt = insn(s)
            if s in V4_DTOR_LOOPS:
                # counter loop from a pointer >= hi: `mov r, X ... sub r, stride ... dec counter; jns`
                cva, _ = V4_DTOR_LOOPS[s]
                n = iterations(cva)
                tail = [k for k in im.dis(cva, 0x100) if k.mnemonic == 'jns']
                dec = [k for k in im.dis(cva, 0x100) if k.mnemonic == 'dec']
                assert tail and dec and dec[0].address < tail[0].address, hex(s)   # dec counter; jns head
                reg = i.op_str.split(',')[0]
                f = mod.func(seeds[s]['fn'])
                step = next(k.operands[1].imm for a, k in sorted(f.ins.items()) if a > i.address and
                            k.mnemonic == 'sub' and k.op_str.startswith(reg + ','))
                assert step == b['stride'], (hex(s), step)
                fo = (v - lo) % step
                want = ctor_count(lo)
                grow = b['grow'] if want == 4 else 0
                walk = [((v - lo + grow) - k * step - fo) / step for k in range(1, n + 1)]
                assert sorted(walk) == list(range(n)) and n == want, (hex(s), walk, n, want)
                kind = 'dtor'
            else:
                # pointer-bound loop: `mov r, P (in block) ... add r, step ... cmp r, X; jl`
                assert i.mnemonic == 'cmp', (hex(s), txt)
                reg = i.op_str.split(',')[0]
                f = mod.func(seeds[s]['fn'])
                step = next(k.operands[1].imm for a, k in f.ins.items() if k.mnemonic == 'add' and
                            k.op_str.startswith(reg + ', ') and k.operands[1].type == CX.X86_OP_IMM)
                starts = [k for a, k in f.ins.items() if k.mnemonic == 'mov' and k.op_str.startswith(reg + ', 0x')
                          and lo <= k.operands[1].imm < hi]
                assert len(starts) == 1, (hex(s), starts)
                p0 = starts[0].operands[1].imm
                old_n, new_n = (v - p0) / step, (v - p0 + b['grow']) / step
                assert old_n == 2 and new_n == 4, (hex(s), old_n, new_n)
                grow, fo, walk, n, kind = b['grow'], (p0 - lo) % step, list(range(4)), 4, 'bound'
            add = (v - lo) + grow if v >= hi else v - lo
            rec = dict(site=hex(s), value=hex(v), insn=txt, block=hex(lo), side='end' if v >= hi else 'start',
                       field=hex(fo), addend=add, kind=kind, iterations=n, elements=sorted(int(w) for w in walk),
                       formula=('new + (v - lo) + (new_size - old_size)' if grow else 'new + (v - lo)') if v >= hi
                       else 'new + (v - lo)')
            rep['loops'].append(rec)
            if v == hi:
                assert grow == b['grow']                         # == the end-pointer rule new + new_size
                if s not in ends:
                    b['e']['end_ptr_sites'].append(dict(site=hex(s), insn=txt, cls='END_PTR', note='phase2i v4'))
                    rep['end_added'].append(rec)
            else:
                b['e'].setdefault('bias_sites', []).append(dict(site=hex(s), value=hex(v), addend=add,
                                                                side=rec['side'], insn=txt, note=rec['formula']))
                rep['bias_sites'].append(rec)
    # every code ref site of every block was placed in a CFG and classified REF (a ref the dataflow did not see
    # would be a silent hole); every data dword in a window is listed
    for b in blocks:
        for r in b['e']['ref_sites']:
            if r['code']:
                x = seeds.get(int(r['site'], 16))
                assert x and x['cls'] == 'REF', ('v4: block ref not analysed', r['site'], x and x['cls'])
        for s, t, c in rel.refs(b['lo'] - b['W'], b['hi'] + b['W'] + 1):
            if not c and not b['lo'] <= t < b['hi']:
                assert s in V4_DATA and V4_DATA[s][0] == t, ('v4: data dword in window', hex(s), hex(t))
    # every compare of a block-derived pointer: the other side is a constant, a ref of the same block, its end
    # pointer or a redirected bias site; anything else must be in V4_MANUAL_CMP
    u = im.u32
    bo = lambda v: next((b for b in blocks if b['lo'] <= v < b['hi']), None)
    redirected = {int(x['site'], 16) for b in blocks for x in b['e'].get('bias_sites', []) + b['e'].get('end_ptr_sites', [])}
    comp = collections.Counter()
    for c in {c['at']: c for c in cmps}.values():
        for me, other in (c['sides'], c['sides'][::-1]):
            A = {bo(u(s))['lo'] for s, o in me[-1] if isinstance(s, int) and bo(u(s))}
            for a in A:
                if other[0] == 'imm' and not other[2]:
                    comp['constant'] += 1
                elif other[-1] and all(isinstance(s, int) and (bo(u(s)) and bo(u(s))['lo'] == a or s in redirected)
                                       for s, _ in other[-1]):
                    comp['interior' if all(bo(u(s)) for s, _ in other[-1]) else 'end/bias (redirected)'] += 1
                else:
                    assert c['at'] in V4_MANUAL_CMP and V4_MANUAL_CMP[c['at']][0] == c['txt'], \
                        ('v4: unclassified compare', hex(c['at']), c['txt'])
                    comp['manual'] += 1
    rep['compares'] = dict(comp)
    rep['memregions'] = [dict(seed=hex(s), at=hex(a), fn=f, lo=hex(lo_), size=hex(n)) for s, a, f, lo_, n in memregions]
    rep['nofunc'] = [hex(s) for s in sc.nofunc]
    rep['functions'] = len(sc.taint)
    rep['seeds'] = len(seeds)
    assert any(r['site'] == '0x10507b07' and r['addend'] == 0x107a3d90 - 0x107a3d68 + 0x20 for r in rep['bias_sites'])
    return new_imm, rep


def main():
    im = Image(CLIENT); rel = RelocIndex(CLIENT)
    s2 = json.load(open(os.path.join(R2D, 'client_slotscan3.json')))   # Phase 2d rescan (shl/sub/add index math)
    loops = json.load(open(os.path.join(R2D, 'loop_triage_v1.json')))
    ends = json.load(open(os.path.join(R2C, 'range_end_refs.json')))
    ent = json.load(open(os.path.join(R2B, 'entity_perslot_sites.json')))
    G = {}
    for a in s2['arrays']:
        if a['key'].startswith('G '):
            lo = int(a['key'][2:], 16); G.setdefault(lo, a['stride'])
    for lo, st, _, _ in EXTRA_RANGES:
        G[lo] = st
    excl = list(EXCLUDE)
    if V2:
        excl += [(0x10730218, 0x10730290), (0x10732f5c, 0x10732f64)]   # rumble object: split storage (M4), not moved
        for k in json.load(open(os.path.join(R2D, '..', 'phase2g', 'kbuttons.json')))['kbuttons']:
            G[int(k['addr'], 16)] = 0xc                                  # whole kbutton_t objects (S1)
    sscvr = []
    if V3:
        for lo, st, _ in V3_RANGES:
            G[lo] = st
        G.pop(0, None)                                                   # v2 artefact range 0x0-0x10
        for ob in V3_OBJECTS:
            excl.append((ob['lo'], ob['lo'] + ob['old_size']))
        # B3: SplitScreenConVarRef statics are already 4 wide: m_Info[4] x 8 at this+0, filled this-relative by
        # 0x103d4660 (loop `cmp esi,4` at 0x103d4710). A v2 range inside one would redirect the absolute readers to
        # never-initialised storage, so such ranges are dropped.
        assert bytes(im.img[0x103d4710 - im.base:0x103d4713 - im.base]) == bytes.fromhex('83fe04')
        sscvr = sscvr_objects(im)
        excl += [(x, x + 0x20) for x in sscvr]
    spans = sorted((lo, lo + 2 * st, st) for lo, st in G.items()
                   if not any(a <= lo < b for a, b in excl))
    # 2d: a scanner entry whose base lies inside element 0 of an earlier array with the same stride is a FIELD of that
    # array (e.g. 0x107a25dc = 0x107a25d8 + 4), not a new array. v0 merged such spans and so joined neighbouring arrays
    # into one linear range, which maps A[2] onto B[0]. Fold fields; flag any real overlap of different arrays.
    merged = []
    for lo, hi, st in spans:
        if merged and any(s == st and m0 < lo < m0 + st for m0, s in merged[-1]['arrays']):
            continue
        if merged and lo < merged[-1]['hi']:
            m = merged[-1]; m['hi'] = max(m['hi'], hi); m['strides'].add(st); m['arrays'].append((lo, st)); m['conflict'] = True
        else:
            merged.append(dict(lo=lo, hi=hi, strides={st}, arrays=[(lo, st)], conflict=False))
    entries = []
    for m in merged:
        refs = rel.refs(m['lo'], m['hi'])
        endp = [e for e in ends if int(e['range'][1], 16) == m['hi']
                and END_OVERRIDE.get(e['site'], e['cls']) == 'END_PTR']
        endp += [dict(site=s, insn=None, cls='END_PTR') for s in EXTRA_END.get(m['hi'], [])]
        entries.append(dict(kind='redirect_range', module='client.dll', lo=hex(m['lo']), hi=hex(m['hi']),
                            strides=[hex(s) for s in sorted(m['strides'])],
                            new_size_bytes=hex(2 * (m['hi'] - m['lo'])),
                            conflict=m['conflict'], arrays=[[hex(a), hex(s)] for a, s in m['arrays']],
                            ref_sites=[dict(site=hex(s), target=hex(t), code=c) for s, t, c in refs],
                            end_ptr_sites=[dict(site=e['site'], insn=e.get('insn'), cls=e['cls']) for e in endp],
                            note=next((n for lo, st, n, cf in EXTRA_RANGES if lo == m['lo']), '')))
    # g_Input relocation: whole object -> 0x34 + 4*0xcc + 0xc bytes; tail unused (Phase 2c)
    gi = rel.refs(0x107b23d0, 0x107b23d0 + 0x1d8)
    entries.append(dict(kind='relocate_object', module='client.dll', name='g_Input (CCSInput)', lo='0x107b23d0', old_size='0x1d8',
                        new_size=hex(0x34 + 4 * 0xcc + 0xc), ref_sites=[dict(site=hex(s), target=hex(t), code=c) for s, t, c in gi],
                        also='per-user ctor/dtor counts and Init_All/Shutdown_All counters are immediates below'))
    if V3:
        for ob in V3_OBJECTS:
            lo, hi = ob['lo'], ob['lo'] + ob['old_size']
            refs = rel.refs(lo, hi)
            nv = rel.refs(hi, hi + 1)
            entries.append(dict(kind='relocate_object', module='client.dll', name=ob['name'], lo=hex(lo),
                                old_size=hex(ob['old_size']), new_size=hex(ob['new_size']), align=ob['align'],
                                ref_sites=[dict(site=hex(s), target=hex(t), code=c) for s, t, c in refs],
                                next_var_refs=[hex(s) for s, _, _ in nv], note='phase2i B6'))
            va, old, new, note = ob['counter']
            assert bytes(im.img[va - im.base:va - im.base + 5]) == bytes.fromhex(old), hex(va)
            body = im.dis(va + 5, 0x20)
            txt = [f'{i.mnemonic} {i.op_str}' for i in body[:6]]
            assert 'add esi, 0x140' in txt and 'dec edi' in txt and any(t.startswith('jns') for t in txt), txt
            entries.append(dict(kind='immediate', module='client.dll', rva=hex(va - 0x10000000), va=hex(va),
                                expected=old, new=new, note='counter 1 -> 3 (dec/jns) ' + note,
                                loop=hex(va), func=hex(im.func_of(va) or va), evidence=['phase2i B6'],
                                review='construct 4 frustums in the moved object'))
        # v3 ranges/objects: the first address past each one is a different variable, never an end pointer:
        # either the start of another M1 range, or only absolute accesses without an index / `mov ecx, imm` (this)
        his = [lo + 2 * st for lo, st, _ in V3_RANGES] + [o['lo'] + o['old_size'] for o in V3_OBJECTS]
        los = {int(e['lo'], 16) for e in entries if e['kind'] == 'redirect_range'}
        for hi in his:
            if hi in los:
                continue
            for s, t, c in rel.refs(hi, hi + 1):
                ins = [i for i in im.dis(s - 3, 12) if i.address <= s < i.address + i.size]
                ins = ins[0] if ins and ins[0].address + ins[0].size >= s + 4 else im.dis(s - 1, 8)[0]
                assert '*' not in ins.op_str and not ins.mnemonic.startswith('cmp'), (hex(hi), hex(s), ins.op_str)
        for e in entries:
            if e['kind'] == 'relocate_object' and e.get('note') == 'phase2i B6':
                assert {r['target'] for r in e['ref_sites']} == {'0x107a5f10', '0x107a5f20'}, e['ref_sites']
        # every range: no object that CONTAINS it is used as `this` by code that reaches the range this-relatively
        bad = this_reach_check(rel, [(int(e['lo'], 16), int(e['hi'], 16)) for e in entries
                                     if e['kind'] == 'redirect_range'])
        assert not bad, ('this-relative accesses into M1 ranges', bad[:5])
    # immediates from loop triage (strong SPLIT only)
    for r in loops:
        if r['category_v1'] != 'SPLIT_SAFE':
            continue
        p = r.get('proposed_patch') or patch_for(im, r['form'], int(r['bound_insn'], 16), int(r['head'], 16))
        if p and p[2]:
            entries.append(dict(kind='immediate', module='client.dll', rva=hex(int(p[0], 16) - 0x10000000), va=p[0],
                                expected=p[1], new=p[2], note=p[3], loop=r['bound_insn'], func=r['func'], evidence=r['evidence'], review=r['review_v1']))
    # server cap (Phase 2) as immediate
    entries.append(dict(kind='immediate', module='server.dll', rva='0xeec40', va='0x100eec40', expected='b802000000c3',
                        new='b804000000c3', note='IServerGameClients::GetMaxSplitscreenPlayers 2 -> 4'))
    # type (c) work items
    for off, e in ent.items():
        for site, insn in e['sites']:
            entries.append(dict(kind='code_site', module='client.dll', va=site, insn=insn, item=f'entity per-viewer field {off} {e["name"]}'))
    for va in ('0x100f264b', '0x1016b3e3'):
        entries.append(dict(kind='code_site', module='server.dll', va=va, insn='push 1 (slot) -> GetSplitScreenPlayerForEdict',
                            item='server split-user visibility/transmit for slots 1..3 (unrolled loop)'))
    entries.append(dict(kind='code_site', module='client.dll', va='0x101e1680', insn='HUD if_split_screen_* conditions (slot==0 test)',
                        item='quadrant HUD conditions'))
    # Phase 2d: per-slot loops whose bound may only be raised together with a storage change
    for r in loops:
        if r['category_v1'].startswith('SPLIT_GATED'):
            entries.append(dict(kind='code_site', module='client.dll', va=r['bound_insn'], insn='loop bound (2)',
                                item=f"{r['category_v1']}: {r['review_v1']}"))
    v4_rep = None
    if V4:
        v4_imm, v4_rep = v4_bounds(im, rel, entries, sscvr)
        entries += v4_imm
    # static verification of expected bytes
    ims = {'client.dll': im, 'server.dll': Image(SERVER)}
    bad = 0
    heads = {r['bound_insn']: r['head'] for r in loops}
    if V3:
        heads.update({hex(ob['counter'][0]): hex(ob['counter'][0] + 9) for ob in V3_OBJECTS})   # 0x10508970
    if V4:   # loop head = target of the dtor's closing `jns`
        for va, *_ in V4_DTOR_COUNTERS:
            j = next(k for k in im.dis(va, 0x100) if k.mnemonic == 'jns')
            heads[hex(va)] = hex(j.operands[0].imm)
    for e in entries:
        if e['kind'] == 'immediate':
            mi = ims[e['module']]; va = int(e['va'], 16); exp = bytes.fromhex(e['expected'])
            got = bytes(mi.img[va - mi.base:va - mi.base + len(exp)])
            e['verified_on_disk'] = got == exp
            if 'loop' in e:   # 2d: v0 had a counter patch (0x1030bbde) that landed in the previous function
                assert mi.func_of(va) == mi.func_of(int(e['loop'], 16)), (e['va'], e['loop'])
            if 'counter' in e['note']:   # 2d: the patched `mov r,1/2` must be the LAST write to r before the loop head
                ins = mi.dis(va, 8)[0]; r = ins.op_str.split(',')[0]
                head = int(heads[e['loop']], 16)
                later = [i for i in mi.dis(va + ins.size, max(0, head - va - ins.size))
                         if i.mnemonic in ('mov', 'xor', 'lea', 'pop', 'or', 'and') and i.op_str.split(',')[0] == r]
                assert head > va and not later, (e['va'], e['loop'], [f'{i.address:#x} {i.mnemonic} {i.op_str}' for i in later])
            bad += got != exp
    vas = [e['va'] for e in entries if e['kind'] == 'immediate']
    assert len(vas) == len(set(vas)), 'two immediates patch the same address'
    out = dict(status='DO NOT APPLY - superseded by Phase 2f plan (object split at 0x10730218/0x10732f5c, misaligned kbutton ranges, open conflict)', build=dict(patch='2.2.4.3', exe_build=10097,
               client_sha256=sha(CLIENT), server_sha256=sha(SERVER)), entries=entries)
    if V4:
        out['status'] = ('P1 COMPONENT v4 (M1 global moves, M2 whole-object moves, M3 loop bounds) - NOT APPLIED; '
                         'v3 + field-offset bounds (bias_sites), missed end pointers and static dtor counters')
        out['v3_changes'] = dict(added_ranges=[hex(lo) for lo, _, _ in V3_RANGES],
                                 added_objects=[hex(o['lo']) for o in V3_OBJECTS],
                                 sscvr_objects=[hex(x) for x in sscvr], dropped_artefact='0x0-0x10')
        out['v4_changes'] = dict(bias_sites=v4_rep['bias_sites'], end_added=v4_rep['end_added'],
                                 dtor_counters=[hex(x[0]) for x in V4_DTOR_COUNTERS])
        out['v4_report'] = v4_rep
        json.dump(out, open(os.path.join(R2D, '..', 'phase2g', 'patchlist_v4_globals.json'), 'w'), indent=1)
        print('v4: seeds', v4_rep['seeds'], v4_rep['classes'], 'functions', v4_rep['functions'])
        print('v4: bias sites', [(r['site'], r['value'], r['addend']) for r in v4_rep['bias_sites']])
        print('v4: end pointers added', [r['site'] for r in v4_rep['end_added']], 'compares', v4_rep['compares'],
              'manual', len(v4_rep['manual']))
    elif V3:
        out['status'] = ('P1 COMPONENT v3 (M1 global moves, M2 whole-object moves, M3 loop bounds) - NOT APPLIED; '
                         'v2 + phase2i B1/B2/B6 additions, minus SplitScreenConVarRef ranges (B3)')
        out['v3_changes'] = dict(added_ranges=[hex(lo) for lo, _, _ in V3_RANGES],
                                 added_objects=[hex(o['lo']) for o in V3_OBJECTS],
                                 sscvr_objects=[hex(x) for x in sscvr], dropped_artefact='0x0-0x10')
        json.dump(out, open(os.path.join(R2D, '..', 'phase2g', 'patchlist_v3_globals.json'), 'w'), indent=1)
    elif V2:
        out['status'] = 'P1 COMPONENT (M1 global moves, M2 g_Input, M3 loop bounds) - NOT APPLIED; M4-M8 are specified in docs/phase2g'
        json.dump(out, open(os.path.join(R2D, '..', 'phase2g', 'patchlist_v2_globals.json'), 'w'), indent=1)
    else:
        json.dump(out, open(os.path.join(R2D, 'patchlist_v1.json'), 'w'), indent=1)
    c = collections.Counter(e['kind'] for e in entries)
    print(dict(c))
    rr = [e for e in entries if e['kind'] == 'redirect_range']
    print('redirect ranges', len(rr), 'ref sites', sum(len(e['ref_sites']) for e in rr), 'end-ptr sites', sum(len(e['end_ptr_sites']) for e in rr))
    print('immediates verified on disk:', sum(1 for e in entries if e.get('verified_on_disk')), 'mismatches:', bad)


if __name__ == '__main__':
    main()
