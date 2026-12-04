"""Phase 2i: Prototype 1 patch-spec generator (client.dll / server.dll, L4D2 2.2.4.3 / exe 10097).

STATIC AND READ-ONLY. Nothing is applied, no process is started, no game file is written. Produces
  research/phase2i/patchspec_p1.json   every P1 patch: module, RVA, expected bytes (file image, preferred base),
                                       replacement / trampoline machine code, symbolic fixups, dependencies,
                                       stage, validation probe, proof record
  research/phase2i/specgen_report.json analysis record: every slot-derived access found, its classification,
                                       bias-site proofs, fallbacks, failures, blockers

Groups: M1/M2/M3 merged from research/phase2g/patchlist_v4_globals.json (build_patchlist.py --v4: v3 + field-offset
bounds `bias_sites`, a missed end pointer and static dtor counters, after P1.1 run 1; v2 and v3 stay frozen);
M3S supplementary loop bounds; M4 split-storage index-bias and per-access trampolines; M5 CUserMessages
immediates; M6 factory sizes; M7 guards; M8 server visibility hooks; M9 server cap (P1.2); HUD hook point.

Usage: python gen_patchspec.py [--game <L4D2 install or testbed root>]
"""
import bisect, collections, re, hashlib, itertools, json, math, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from capstone import x86 as X
import specgen_flow as F
import specgen_x86 as A
import specgen_model as M

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
GAME = r'D:/SteamLibrary/steamapps/common/Left 4 Dead 2'
if '--game' in sys.argv:
    GAME = sys.argv[sys.argv.index('--game') + 1]
CLIENT = GAME + '/left4dead2/bin/client.dll'
SERVER = GAME + '/left4dead2/bin/server.dll'
V2 = os.path.join(ROOT, 'research', 'phase2g', 'patchlist_v4_globals.json')
OUTDIR = os.path.join(ROOT, 'research', 'phase2i')
PREF = 0x10000000

# ------------------------------------------------------------------------------------------------ inputs
# Slot parameters (stack argument index) that are not discovered by call-site propagation (evidence: phase2g).
REG_SEED_SNAPSHOT = (371, 'bbce1122bb1bfdf9')   # run 17: (count, sha256[:16]) of the base-level register slot seeds (see build)
SLOT_PARAMS = {
    0x10094dc0: {0}, 0x10094e20: {0}, 0x10094a70: {0}, 0x10094c80: {0}, 0x10094eb0: {0},   # rumble (S3)
    0x1025dce0: {0},                                                                       # TP nodes (S7)
    0x1017bda0: {0},                                                                       # CPrediction (S4)
    0x101ba210: {0},                                                                       # CViewRender vf12 (-1 = active)
}
# Manual loop-bound annotations (the abstract interpreter does not relate a down-counter to a pointer).
CLAMPS = {
    (0x10094cb0, 'esi'): (frozenset([0, 0x14, 0x28]),
                          '0x10094c80: edi=3 (0x10094cab), dec edi / jne 0x10094cb0; esi += 0x14 per pass: 3 channels'),
}
SINGLETON_CLASSES = {'CViewRender': 0x107c64e0, 'CCSViewRender': 0x107c64e0, 'CTerrorViewRender': 0x107c64e0,
                     'CPrediction': 0x107b2e18, 'CCSPrediction': 0x107b2e18,
                     'CInput': 0x107b23d0, 'CCSInput': 0x107b23d0,               # g_Input, moved whole by M2
                     'C_SoundscapeSystem': 0x10733778,                         # guarded by M7
                     'CRagdollLRURetirement': 0x107c5d20}                      # B5: g_RagdollLRU, split (M4)
CONST_RETURN = {0x101c9a20: 0x107a5f10}   # `mov eax, 0x107a5f10; ret`: per-slot frustum set (B6, moved whole by M2)
FIRSTVALID_ONLY = {   # slot index is FirstValidSplitScreenSlot() = 0x101b2ac0 `xor eax,eax; ret` (constant 0), no loop
    0x10106230: 'B8: `lea edx,[edi+edi*2+0xa11]` with edi = 0x101b2ac0() = 0 (0x10106348); no NextValid / GetActive '
                'in the function, so only element 0 of +0x2844 (stride 0xc) is ever touched',
}
SINGLETON_FUNCS = {   # non-virtual methods called with a singleton this (runtime-checked by a trap)
    0x101ba840: 0x107c64e0, 0x101bb230: 0x107c64e0,                 # CViewRender helpers (phase2g S8)
    0x10094c80: 0x10730218, 0x10094eb0: 0x10730218,                 # rumble manager (this-relative, S3)
    0x10284600: 0x107c5d20,          # B5: only caller 0x1003aab0 does `mov ecx, 0x107c5d20; call` (0x1003aacc)
}
M3S = [   # (entry compare, function, v2 M3 loop compare, what)
    (0x101b2bf7, 0x101b2bf0, '0x101b2c1b', 'NextValid wrapper 0x101b2bf0 (all First/NextValid loops, e.g. '
                                          'CViewRender vf4 view loop 0x101baff0)'),
    (0x101b3382, 0x101b3300, '0x101b33ab', 'inlined NextValid in 0x101b3300'),
    (0x101b34f7, 0x101b3450, '0x101b351b', 'inlined NextValid in VGUI_UpdateScreenSpaceBounds 0x101b3450'),
    (0x101b39d0, 0x101b3710, '0x101b37cd', 'inlined NextValid in 0x101b3710'),
]
REVIEW_ABS = {
    0x106e6f4c: 'data table {"cmd2 ","cmd3 ","cmd4 ",NULL} read at 0x102602dc: slots 0..2 read a string, slot 3 '
                'reads NULL (fine at cap 3; review before 4 players)',
}
REVIEW_FUNCS = {
    0x10131470: 'stride 0xcc this-relative = CInput per-user block (g_Input is moved whole by M2); the this pointer '
                'of this non-virtual helper is not proven to be g_Input',
    0x10133a00: 'same as 0x10131470 (CInput per-user block, this not proven)',
}
TRAP_N = 4   # trampolines trap a slot >= TRAP_N; main() builds the spec with 4 (P1.1/FINAL) and 3 (P1.2)
FINAL_BUILD = False   # P4: third build (TRAP_N 4) whose cap_run guards run slots < 4 -> trampoline_by_stage['FINAL']

# P1.2 (cap 3): slot-2 accesses read by hand. at -> (instruction text, confidence, reason). Each is asserted against
# the instruction at `at`; any slot-derived access that is neither auto-proven nor listed is a generator problem.
_CMDTAB = ('data table 0x106e6f4c {"","cmd2 ","cmd3 ","cmd4 ",NULL}: every slot 0..3 reads a string (corrects '
           'section 9.2, which read the table one entry late)')
_RING = 'CUserCmd ring: index = (n mod 0x96)*0x58 into the per-user command buffer; the slot does not bound it'
_CINPUT = ('CInput per-user block, this = g_Input: the only CInput object is g_Input 0x107b23d0 (CCSInput ctor 0x10131e90 '
           'has one caller, `mov ecx,0x107b23d0` at 0x1050d530; no other code stores a CInput/CCSInput vtable), moved whole by M2 '
           'with 4 per-user blocks (asserted in main)')
_STACK_M10 = 'stack array of 0x101540f0 (float[2] -0x170, int[2] -0x168, VMatrix[2] -0x84) re-laid out by M10 for P1.2'
P12_REVIEWED = {
    0x1001ec4c: ('ebp + esi*8 - 0x84', 'C', 'stack buffer filled by the vf call at 0x1001ec46; read only when '
                 'index < the count it returned (`cmp esi,eax; jge` at 0x1001ec48)'),
    0x1001ec53: ('ebp + esi*8 - 0x80', 'C', 'as 0x1001ec4c'),
    0x100687d7: ('ebx*4 + 0x10726bd8', 'C', 'disp 0x10726bd8 is a relocated M1 ref (asserted): 4-slot store'),
    0x1013149a: ('ret', 'C', _CINPUT), 0x10133a39: ('ecx + 0xbc', 'C', _CINPUT), 0x10133a6d: ('eax + edi + 0xf0', 'C', _CINPUT),
    0x10131559: ('esi + 0xb8', 'C', _RING), 0x10134833: ('esi + 0xb8', 'C', _RING),
    0x102602dc: ('ecx*4 + 0x106e6f4c', 'C', _CMDTAB),
    **{a: ('ebp + esi*4 - 0x1', 'C', _STACK_M10) for a in (0x10154133, 0x10154399, 0x101543df, 0x10154450, 0x10154457)},
}
# engine-pointer xrefs that the CFG pass could not place (recall_missed_sources): read by hand, text asserted
P12_SOURCES = {
    0x10121518: ('mov ecx, dword ptr [0x10735e3c]', 'C', 'GetActive result only tested `test eax,eax; jne` (0x10121526)'),
    0x101ac0a3: ('mov ecx, dword ptr [0x10735e3c]', 'C', 'CUserMessages handler m_Handlers[slot] (0x14 each at +8): M5 '
                 'enlarged the object to [4] (alloc 0x58)'),
    0x101e9528: ('mov ecx, dword ptr [0x10735e3c]', 'C', 'engine vf 0x13c (bool), not a slot source'),
    0x101e9543: ('mov ecx, dword ptr [0x10735e3c]', 'C', 'engine vf 0x18 (command), not a slot source'),
    0x101e9591: ('mov ecx, dword ptr [0x10735e3c]', 'C', 'engine vf 0x18 (command), not a slot source'),
}
KNOWN_OK_ACCESS = {   # single accesses proven safe for slots 0..3 (used by the cap-2 loop review)
    0x101b37aa: 'local vector filled by 0x10230890 from the root-panel array 0x107b46a0, which M1 moves to 4 entries '
                '(phase2g S6), so element i < 4 exists',
}
KNOWN_OK_ABS = [   # slot-indexed globals that are already 4 entries long
    (0x107a2020, 0x107a2070, 'g_ScreenSpaceBounds[4]: already 4 entries (build_patchlist EXCLUDE, phase2f 1.1)'),
]
DERIVED_SINGLETON = {}   # filled by Solver.this_propagation(): callee -> this VA proven at every analysed call site
# Functions whose slot-indexed this-relative accesses are covered by another mechanism (classification only).
COVERED_FUNCS = {
    0x10131160: 'kbutton_t KeyDown (this = kbutton object; M1 moves each kbutton whole to 4 x 0xc)',
    0x101311f0: 'kbutton_t KeyUp (this = kbutton object; M1)',
    0x10131130: 'kbutton_t GetPerUser (M1)', 0x10131380: 'kbutton_t GetPerUser (M1)',
    0x101ac240: 'CUserMessages::HookMessage m_Handlers[slot] (heap object enlarged by M5)',
}
# M7 guards: entry guards return early when the active slot >= 2 (S13); G2 iterates First/NextValid, so it is a
# per-iteration skip instead (an active-slot test would not stop its loop from reaching slot 2).
GUARDS = [
    dict(id='G1', fn=0x1009e2d0, kind='entry', ret=0, cap_run=True, what='soundscape per-player update (cdecl void)'),
    dict(id='G2', fn=0x1009c6f0, kind='loop', cap_run=True, at=0x1009c749, skip_to=0x1009caa8, slot_reg='esi',
         what='C_SoundscapeSystem::vf14 per-slot loop body (First/NextValid loop, ACTIVE_SPLITSCREEN_PLAYER_GUARD '
              'constructed at 0x1009c744 and destroyed at 0x1009caa8)'),
    dict(id='G3', fn=0x1006dbc0, kind='entry', ret=8, cap_run=True,
         what='C_ColorCorrection per-slot fade set 0x1006dbc0 (ret 8, result unused)'),
    dict(id='G4', fn=0x1006dd20, kind='entry', ret=0, cap_run=True,
         what='C_ColorCorrection per-slot weight update of every CC entity 0x1006dd20 (cdecl, aligned frame)'),
    # rumble manager (0x10730218): the M4 proof fails - 0x100948e0/0x100948a0 return slot-derived channel pointers
    # to 0x10094eb0 (a returned pointer cannot be redirected by a per-access patch). P1 disables rumble for
    # players 3-4 at every slot-parameter entry point (callers: 0x100b15c5 loop, 0x100c4205, 0x101c0e5e,
    # 0x10095088 <- 0x10095070 public wrapper; internals 0x100948a0/0x100948e0/0x10094ac0/0x10094b30/0x10094c80
    # are only called from these).
    dict(id='G5', fn=0x10094dc0, kind='param', arg=0, ret=0, cap_run=True, what='rumble stop(slot) (cdecl)'),
    dict(id='G6', fn=0x10094e20, kind='param', arg=0, ret=0, cap_run=True, what='rumble stop/fade(slot) (cdecl, calls 0x10094c80)'),
    dict(id='G7', fn=0x10094a70, kind='param', arg=0, ret=0, cap_run=True, what='rumble set scale(slot, f) (cdecl)'),
    dict(id='G8', fn=0x10094eb0, kind='param', arg=0, ret=0x10, cap_run=True,
         what='rumble start(slot, ...) (thiscall, ret 0x10)'),
    # loop caps (B4, B7): after every `call 0x101b2bf0` (NextValidSplitScreenSlot) in the function, a result >= 2 is
    # replaced by -1, the loop's end value. FirstValid (0x101b2ac0) is constant 0. Slots are visited in ascending
    # order, so this skips exactly the iterations for slots >= 2; the ACTIVE_SPLITSCREEN_PLAYER_GUARD inside each
    # loop is constructed/destroyed per iteration, so ending early keeps it balanced.
    # run 12: G9/G10 run slot < cap in P1.2 (per-viewer block M4X/M6X/INIT, docs 14.12) and trap slot >= cap
    dict(id='G9', fn=0x101ed780, kind='cap', cap_run=True, what='CClient_Precipitation 0x101ed780 per-viewer loop: no precipitation '
         'simulation for players 3-4 (B4)'),
    dict(id='G10', fn=0x101f2430, kind='cap', cap_run=True, what='CClient_Precipitation 0x101f2430 per-viewer loops (2): no '
         'precipitation particles for players 3-4 (B4)'),
    dict(id='G11', fn=0x1009b5b0, kind='cap', cap_run=True, what='soundscape 0x1009b5b0 per-slot loop: players 3-4 skipped (B7)'),
    dict(id='G12', fn=0x1009dfa0, kind='cap', cap_run=True, what='soundscape 0x1009dfa0 per-slot loop: players 3-4 skipped (B7)'),
    dict(id='G13', fn=0x1009e2f0, kind='cap', cap_run=True, what='soundscape 0x1009e2f0 per-slot loop: players 3-4 skipped (B7)'),
    dict(id='G14', fn=0x1009e3f0, kind='cap', cap_run=True, what='soundscape 0x1009e3f0 per-slot loop: players 3-4 skipped (B7)'),
    # P1.2: CFPSPanel::Paint 0x101b0e40 (cl_showfps / cl_showpos / prof csv) keeps Vector[2] stack arrays at
    # [ebp+slot*0xc-0x1b8] and [ebp+slot*0xc-0x50]; slot 2 would overwrite other locals. Disables: the
    # per-player position/angle lines of this debug overlay for players 3-4.
    dict(id='G15', fn=0x101b0e40, kind='cap', stage=('P1.2', 'FINAL'),
         what='CFPSPanel 0x101b0e40 per-slot debug lines (cl_showpos/showfps): players 3-4 skipped'),
]
M5 = [   # CUserMessages handler sets (S5)
    (0x101ac534, '6a30', '6a58', 'Register: push 0x30 -> 0x58 (allocation size, m_Handlers[2] -> [4] at +8)'),
    (0x101ac545, 'ba01000000', 'ba03000000', 'Register ctor loop: mov edx,1 -> 3 (last index)'),
    (0x101ac003, '8d7130', '8d7158', 'dtor: lea esi,[ecx+0x30] -> [ecx+0x58] (end of the vector array)'),
    (0x101ac006, 'bb01000000', 'bb03000000', 'dtor loop: mov ebx,1 -> 3'),
]
M6 = [   # player-class / Witch allocations: (push imm32 site, class, old size)
    (0x1025f584, 'C_TerrorPlayer', 0x2940), (0x102d5884, 'C_SurvivorBot', 0x2948),
    (0x103189d4, 'special infected #1', 0x2940), (0x10318a74, 'special infected #2', 0x2940),
    (0x10318b14, 'special infected #3', 0x2940), (0x10318bb4, 'special infected #4', 0x2940),
    (0x10318c54, 'special infected #5', 0x2940), (0x10318cf4, 'special infected #6', 0x2940),
    (0x10318d94, 'special infected #7', 0x2940), (0x102262b4, 'C_CSPlayer', 0x1a80),
    (0x1006a254, 'C_BasePlayer (networked factory)', 0x1850), (0x1006a2a0, 'C_BasePlayer (second factory)', 0x1850),
    (0x10317c04, 'C_Witch', 0x1310),
]
ALLOC = 0x10042ac0
PLAYER_CTORS = {0x1025be90: 'C_TerrorPlayer', 0x10224ed0: 'C_CSPlayer', 0x10069eb0: 'C_BasePlayer',
                0x10317a10: 'C_Witch'}


def h(v):
    return hex(v & 0xffffffff)


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


# ------------------------------------------------------------------------------------------------ discovery
def call_index(mod):
    """target -> [call/jmp rel32 sites] over .text (byte scan, decoded instructions only)."""
    im = mod.im
    t0, tn = im.text
    data = im.img[t0 - im.base:t0 - im.base + tn]
    idx = collections.defaultdict(list)
    for k in range(len(data) - 5):
        if data[k] in (0xe8, 0xe9):
            idx[(t0 + k + 5 + struct.unpack_from('<i', data, k + 1)[0]) & 0xffffffff].append(t0 + k)
    return idx


def fctx_of(mod, f):
    sing = SINGLETON_FUNCS.get(f) or DERIVED_SINGLETON.get(f)
    for c in mod.classes(f):
        if c in SINGLETON_CLASSES:
            sing = SINGLETON_CLASSES[c]
    return dict(adj=mod.adj(f), singleton=sing, covered=COVERED_FUNCS.get(f))


def classify(v, fctx, m1):
    if fctx.get('covered'):
        return dict(kind='COVERED', why=fctx['covered'])
    return M.classify(v, fctx, m1)


class Solver:
    def __init__(self, mod, m1_ranges, calls):
        self.mod, self.m1, self.calls = mod, m1_ranges, calls
        self.params = {f: set(v) for f, v in SLOT_PARAMS.items()}
        self.clamps = {k: v[0] for k, v in CLAMPS.items()}
        self.results = {}
        self.cinfo = {}
        self.vcache = {}

    def ctx(self, f, sites):
        return dict(slot_params=self.params.get(f, ()), clamps=self.clamps, sites=sites, callee=self.callee,
                    const_ret=CONST_RETURN,
                    void=self.is_void)

    def is_void(self, f):
        """Function result unused: >= 1 direct call site, no vtable/data reference, and eax dead after every
        call site. (Used only to ignore a slot-derived value left in eax at ret.)"""
        c = self.vcache.get(f)
        if c is not None:
            return c
        res = False
        sites = self.calls.get(f, [])
        if sites and not self.mod.classes(f) and not self.mod.rel.refs(f, f + 1):
            res = True
            for site in sites:
                cf = self.mod.im.func_of(site)
                try:
                    fn = self.mod.func(cf)
                except Exception:
                    res = False; break
                i = fn.ins.get(site)
                if i is None or i.mnemonic == 'jmp':          # tail call: result returned onwards
                    res = False; break
                if not regs_dead(fn, site + i.size, {'eax'}):
                    res = False; break
        self.vcache[f] = res
        return res

    def callee(self, tgt):
        """ret n and register-argument use of a direct call target (None if it cannot be analysed)."""
        c = self.cinfo.get(tgt, 0)
        if c != 0:
            return c
        info = None
        try:
            fn = self.mod.func(tgt)
            rets = {(i.operands[0].imm if i.operands else 0) for i in fn.ins.values() if i.mnemonic == 'ret'}
            info = dict(ret_n=next(iter(rets)) if len(rets) == 1 else None,
                        reads_ecx=not regs_dead(fn, tgt, {'ecx'}), reads_edx=not regs_dead(fn, tgt, {'edx'}))
        except Exception:
            info = None
        self.cinfo[tgt] = info
        return info

    def this_propagation(self):
        """A callee whose ecx is the same singleton address at every analysed call site is a singleton method."""
        for _ in range(8):
            ident = collections.defaultdict(set)
            for f, an in self.base.items():
                if isinstance(an, tuple):
                    continue
                fs = fctx_of(self.mod, f)['singleton']
                for tgt, v in an.thisargs:
                    if F.isL(v) and v[1] == 0 and v[3] == 0 and not v[4] and v[5] is not None and len(v[5]) == 1:
                        c = next(iter(v[5]))
                        if v[2] == 0:
                            ident[tgt].add(c & 0xffffffff)
                        elif v[2] == 1 and fs:
                            ident[tgt].add(fs + c)
                        else:
                            ident[tgt].add(None)
                    else:
                        ident[tgt].add(None)
            new = {t: next(iter(s)) for t, s in ident.items() if len(s) == 1 and None not in s
                   and not self.mod.classes(t) and t not in SINGLETON_FUNCS}
            if new == DERIVED_SINGLETON:
                break
            DERIVED_SINGLETON.clear(); DERIVED_SINGLETON.update(new)

    def universe(self):
        """Functions holding a slot source. A source whose func_of() CFG does not contain it gets its start from
        the int3 padding before it (functions reached only through data pointers are not in func_starts)."""
        im = self.mod.im
        fs = set()
        srcs = [(x, 'eng') for x in im.xrefs(F.ENG_PTR)]
        srcs += [(c, 'call') for w in F.SLOT_WRAPPERS for c in self.calls.get(w, [])]
        self.extra_starts = []
        for x, kind in srcs:
            cands = [im.func_of(x)] + self.pad_starts(x)
            for f in cands:
                if not f:
                    continue
                try:
                    fn = self.mod.func(f)
                except Exception:
                    continue
                if any(x - k in fn.ins for k in range(0, 8)):
                    fs.add(f)
                    if f != cands[0]:
                        self.extra_starts.append((f, x))
                    break
        fs |= set(self.params)
        return fs

    def pad_starts(self, x, n=4):
        """Up to n candidate function starts before x: the byte after each int3 (CC) padding run."""
        im = self.mod.im
        out, a = [], x
        t0 = im.text[0]
        while len(out) < n and a > t0 + 1:
            a -= 1
            if im.img[a - im.base] == 0xcc and im.img[a + 1 - im.base] != 0xcc and (a + 1) % 16 == 0:
                out.append(a + 1)          # MSVC pads with int3 to a 16-byte function boundary
        return out

    def scan(self):
        """Pass 1: analyse every function holding a slot source; propagate slot parameters to callees."""
        todo = sorted(self.universe())
        seen = set()
        self.base = {}
        while todo:
            f = todo.pop()
            key = (f, tuple(sorted(self.params.get(f, ()))))
            if key in seen:
                continue
            seen.add(key)
            try:
                fn = self.mod.func(f)
                an = F.Analysis(fn, self.ctx(f, []))
            except Exception as e:      # pragma: no cover - recorded, never silently dropped
                self.base[f] = ('error', repr(e))
                continue
            self.base[f] = an
            for callee, k, site in an.pcalls:
                if k not in self.params.get(callee, set()):
                    self.params.setdefault(callee, set()).add(k)
                    todo.append(callee)
        self.this_propagation()
        return self.base


# ------------------------------------------------------------------------------------------------ windows
class Windows:
    def __init__(self, mod, reserved):
        self.mod = mod
        self.reserved = reserved            # list of (lo, hi, owner)
        self.targets = mod.branch_targets()

    def collides(self, lo, hi):
        for a, b, o in self.reserved:
            if a < hi and lo < b:
                return o
        return None

    def take(self, fn, start, need=5, allow_first_copy=True):
        """Whole instructions from `start` (fallthrough order) covering >= need bytes. -> (insns, reason)"""
        out, a = [], start
        while sum(i.size for i in out) < need:
            i = fn.ins.get(a)
            if i is None:
                return None, f'{h(a)} not in the function CFG'
            if out and (a in self.targets or any(p != out[-1].address for p in fn.preds.get(a, []))):
                return None, f'branch target inside window at {h(a)}'
            m = i.mnemonic
            if m == 'call':
                return None, f'window would steal a call at {h(a)}'
            if m.startswith('loop') or m == 'jecxz':
                return None, f'unrelocatable {m} at {h(a)}'
            out.append(i)
            if m in ('ret', 'jmp') and sum(x.size for x in out) < need:
                return None, f'window ends at {m} {h(a)} before 5 bytes'
            a += i.size
        lo, hi = start, start + sum(i.size for i in out)
        # relocation entries pointing into the window body (jump tables etc.)
        for x in range(lo + 1, hi):
            if x in self.targets:
                return None, f'reloc/branch target {h(x)} inside window'
        o = self.collides(lo, hi)
        if o:
            return None, f'overlaps {o}'
        return out, None

    def reserve(self, lo, hi, owner):
        self.reserved.append((lo, hi, owner))


def regs_dead(fn, at, regs):
    """True if none of `regs` is read before being written on any path from `at` (calls count as writes of
    eax/ecx/edx and reads of nothing we track; ret reads eax)."""
    seen = set()
    work = [(at, frozenset(regs))]
    while work:
        a, pend = work.pop()
        if (a, pend) in seen:
            continue
        seen.add((a, pend))
        i = fn.ins.get(a)
        if i is None:
            return False
        rd, wr = i.regs_access()
        rd = {F.PART.get(i.reg_name(r), i.reg_name(r)) for r in rd}
        wr = {F.PART.get(i.reg_name(r), i.reg_name(r)) for r in wr}
        if i.mnemonic == 'ret':
            if 'eax' in pend:
                return False
            continue
        if pend & rd:
            return False
        if i.mnemonic == 'call':
            wr |= {'eax', 'ecx', 'edx'}
        pend2 = pend - wr
        if not pend2:
            continue
        for b in fn.succ.get(a, []):
            work.append((b, pend2))
    return True


# ------------------------------------------------------------------------------------------------ M4 solving
def m4_group(c):
    return c.get('kind') in ('ENTITY', 'SINGLETON')


def biased(v):
    return bool(F.bias_of(v))


def site_problems(mod, f, an, fctx, m1):
    """Per bias site: requirements (group, coef) collected from every biased access/escape, and failures."""
    req = collections.defaultdict(set)
    prob = collections.defaultdict(list)
    for e in an.fail:
        for s in e['sites']:
            prob[s].append(f"{h(e['at'])}: {e['reason']}")
    for a in an.acc:
        v = a['val']
        if not biased(v):
            continue
        if not F.isL(v):
            for s in F.bias_of(v):
                prob[s].append(f"{h(a['at'])}: biased value reaches a non-linear access {a['text']}")
            continue
        c = classify(v, fctx, m1)
        for s, coef in v[4]:
            if m4_group(c):
                req[s].add((c['group'], coef))
            else:
                prob[s].append(f"{h(a['at'])}: biased value reaches {c.get('kind')} access {a['text']}")
    for e in an.esc:
        v = e['val']
        if not F.isL(v):
            for s in F.bias_of(v):
                prob[s].append(f"{h(e['at'])}: non-linear biased value escapes ({e['what']})")
            continue
        c = classify(v, fctx, m1)
        ptr = (v[2] == 1 or v[3] == 1 or c.get('mode') == 'absolute')
        span_ok = True
        if ptr and m4_group(c) and 'span' in e:
            g = M.group_by_name(c['group'])
            lo = g['lo'] if 'va' not in g else g['lo']
            span_ok = all((p - lo) % g['S'] + e['span'] <= g['S'] for p in c['pos'])
        for s, coef in v[4]:
            if ptr and m4_group(c) and span_ok:
                req[s].add((c['group'], coef))
            elif not span_ok:
                prob[s].append(f"{h(e['at'])}: block operation leaves the element ({e['what']})")
            else:
                prob[s].append(f"{h(e['at'])}: biased index escapes ({e['what']}: {e['text']})")
    for s, r in req.items():
        if len(r) != 1:
            prob[s].append(f'biased value feeds several blocks/scales: {sorted(r)}')
    return req, prob


def pure_index(w):
    return F.isL(w) and w[1] != 0 and w[2] == 0 and w[3] == 0 and not w[4] and w[5] is not None and len(w[5]) == 1


def index_options(fn, an, c, r):
    """Bias options for register r whose value was defined by instruction c."""
    i = fn.ins[c]
    opts = []
    if not (i.mnemonic in ('ret', 'jmp', 'call') or i.mnemonic.startswith('j')):
        opts.append(('entry', c + i.size, r))
        opts.append(('after', c, r))
    elif i.mnemonic == 'call':
        opts.append(('entry', c + i.size, r))
    return opts


def candidates(fn, an, acc):
    """Bias-point options for an uncovered access: one ordered option list per origin of the slot register."""
    if len(acc['carriers']) != 1:
        return []
    r = acc['carriers'][0]
    v = acc['carrier_vals'][r]
    if not F.isL(v) or v[4]:
        return []
    orgs = [o for o in v[6] if isinstance(o, int)]
    if len(orgs) != len(v[6]) or not orgs:
        return []
    per = []
    for c in sorted(orgs):
        if v[2] == 0 and v[3] == 0:
            opts = index_options(fn, an, c, r)
        else:                                      # pointer register: bias the index that formed it
            i = fn.ins[c]
            st = an.st_in.get(c)
            opts = []
            if st is not None:
                for op in i.operands:
                    regs = [op.mem.base, op.mem.index] if op.type == X.X86_OP_MEM else (
                        [op.reg] if op.type == X.X86_OP_REG and (op.access & capstone.CS_AC_READ) else [])
                    for rr in regs:
                        if not rr:
                            continue
                        n = F.reg_of(i, rr)
                        w = st[0].get(n)
                        if pure_index(w):
                            opts.append(('entry', c, n))
                            for d in sorted(o for o in w[6] if isinstance(o, int)):
                                if len(w[6]) == 1:
                                    opts += index_options(fn, an, d, n)
        if not opts:
            return []
        per.append(opts)
    return per


def solve_function(mod, f, solver, win, fctx, m1, log):
    fn = mod.func(f)
    sites, tried, per_access, rejected = [], set(), set(), []
    sid = 0
    for _ in range(200):
        an = F.Analysis(fn, solver.ctx(f, sites))
        req, prob = site_problems(mod, f, an, fctx, m1)
        if prob:
            last = max((s for s in sites if s['id'] in prob), key=lambda s: s['order'], default=None)
            if last is None:
                raise RuntimeError(f'{h(f)}: failures without a site {dict(prob)}')
            group_ids = {s['id'] for s in sites if s['cand'] == last['cand']}
            rejected.append(dict(cand=[(m, h(a), r) for m, a, r in last['cand']],
                                 reasons=sorted({x for s in group_ids for x in prob.get(s, [])})[:12]))
            sites = [s for s in sites if s['cand'] != last['cand']]
            continue
        unc = []
        for a in an.acc:
            c = classify(a['val'], fctx, m1)
            if m4_group(c) and not biased(a['val']) and a['at'] not in per_access:
                unc.append(a)
        for e in an.uesc:
            c = classify(e['val'], fctx, m1)
            if m4_group(c) and ('esc', e['at']) not in per_access:
                unc.append(dict(e, carriers=['?'], carrier_vals={'?': e['val']}, op=None, esc=True))
        if not unc:
            return dict(fn=fn, an=an, sites=sites, req=req, per_access=per_access, rejected=rejected)
        a = unc[0]
        placed = False
        per = candidates(fn, an, a)
        feas = []
        for opts in per:
            ok = []
            for o in opts:
                w, why = win.take(fn, o[1])
                if w is None:
                    rejected.append(dict(cand=[(o[0], h(o[1]), o[2])], reasons=['window: ' + why]))
                else:
                    ok.append((o, w))
            feas.append(ok)
        if per and all(feas):
            for combo in itertools.islice(itertools.product(*feas), 12):
                cand = tuple(o for o, _ in combo)
                if cand in tried:
                    continue
                tried.add(cand)
                order = len(sites)
                sid += 1
                for n_, ((mode, at, reg), w) in enumerate(combo):
                    sites.append(dict(id=f'{h(f)}#{sid}', key=f'{h(f)}#{sid}.{n_}', mode=mode, at=at, reg=reg,
                                      order=order, cand=cand, win=w))
                placed = True
                break
        if not placed:
            per_access.add(('esc', a['at']) if a.get('esc') else a['at'])
    raise RuntimeError(f'{h(f)}: site search did not converge')


# ------------------------------------------------------------------------------------------------ layout
def lcm(*xs):
    r = 1
    for x in xs:
        r = r * x // math.gcd(r, x)
    return r


def tail_layout(ks):
    """Entity tails: choose each group's tail offset so that every bias unit B/k is an integer and alignment of
    multi-byte fields is kept (B % 4 == 0 when the stride is a multiple of 4)."""
    lay, cursor = {}, {M.T_PLAYER: 0, M.T_WITCH: 0}
    for g in M.ENTITY_GROUPS:
        k = lcm(*(ks.get(g['name'], {1}) | {4 if g['S'] % 4 == 0 else 1}))
        T = g['T']
        off = cursor[T]
        while (T + off - g['lo'] - 2 * g['S']) % k:
            off += 1
        lay[g['name']] = dict(T=T, toff=off, size=g['hi'] - g['lo'], k=k, B=T + off - g['lo'] - 2 * g['S'])
        cursor[T] = off + (g['hi'] - g['lo'])
    sizes = {T: (c + 7) // 8 * 8 for T, c in cursor.items()}
    return lay, sizes


def arena_layout(ks):
    lay = {}
    for n, g in enumerate(M.SINGLETON_GROUPS):
        k = lcm(*(ks.get(g['name'], {1})))
        page_end = (2 * n + 1) * 0x1000
        r = (page_end - g['S'] - (g['va'] - PREF) - g['lo'] - 2 * g['S']) % k
        off = page_end - g['S'] - r
        lay[g['name']] = dict(side_off=off, k=k, residual=r, slot2_page=2 * n, slot3_page=2 * n + 1,
                              size=2 * g['S'])
    return lay, 2 * len(M.SINGLETON_GROUPS) * 0x1000


def residual_why(gname, a):
    """Why slot-3 bytes may sit on the slot-2 page (P1.2: slot-2 pages RW). The bias is added to an index register
    that the instruction scales by k, so side_off - (object + lo + 2S) must be a multiple of k; the page boundary
    (a multiple of 0x1000, itself a multiple of k) cannot then fall on the slot-3 start unless that residue is 0.
    The residual bytes are the first bytes of element 3, reachable only with slot 3: every P1.2 trampoline traps a
    slot >= 3 (trampoline_by_stage) before it biases, so no code path forms such an address."""
    g = M.group_by_name(gname)
    assert a['residual'] < a['k'] and a['residual'] < g['S'], gname
    assert (a['side_off'] - (g['va'] - PREF) - g['lo'] - 2 * g['S']) % a['k'] == 0
    return ('none' if not a['residual'] else
            f"{a['residual']} bytes: structural (scale {a['k']}); element 3 only, slot 3 traps in every P1.2 trampoline")


def bias_value(gname, k, mb, tl, al):
    """Bias in register units for group gname at scale k: int, or (expr, addend, div) for singletons."""
    g = M.group_by_name(gname)
    if gname in tl:
        B = tl[gname]['B']
        assert B % k == 0, (gname, B, k)
        return B // k
    a = al[gname]
    addend = a['side_off'] - (g['va'] - PREF) - g['lo'] - 2 * g['S']
    assert addend % k == 0
    return ([['SIDE_ARENA', 1], [mb, -1]], addend, k)


def disp_delta(gname, mb, tl, al):
    g = M.group_by_name(gname)
    if gname in tl:
        return tl[gname]['B']
    a = al[gname]
    return ([['SIDE_ARENA', 1], [mb, -1]], a['side_off'] - (g['va'] - PREF) - g['lo'] - 2 * g['S'])


# ------------------------------------------------------------------------------------------------ emission
SYMS = [
    dict(CLIENT_BASE=0x10000000, SERVER_BASE=0x10000000, SIDE_ARENA=0x21230000, CTR_BASE=0x31110000),
    dict(CLIENT_BASE=0x5c2a0000, SERVER_BASE=0x6e140000, SIDE_ARENA=0x0a470000, CTR_BASE=0x7ffd0000),
]


def sample_syms(n, tramp_ids, helpers):
    s = dict(SYMS[n])
    for k, t in enumerate(sorted(tramp_ids)):
        s['TRAMP:' + t] = (0x40000000 if n == 0 else 0x01230000) + 0x100 * k
    for k, hlp in enumerate(sorted(helpers)):
        s[hlp] = (0x50000000 if n == 0 else 0x02340000) + 0x40 * k
    s['STORE:0x107a2680'] = 0x60000000 if n == 0 else 0x03450000   # M1 store of a range (exporter: S<n>)
    for k, lo in enumerate(sorted(STORE_SAMPLE)):
        s['STORE:' + h(lo)] = (0x61000000 if n == 0 else 0x03460000) + 0x1000 * k
    return s


STORE_SAMPLE = set()   # further M1 stores named by P1.2 trampolines (STORE:<lo>)
_SI_MEMO = {}          # specgen_init.analyse result (main() builds twice)


class Emitter:
    def __init__(self, mods):
        self.mods = mods
        self.entries = []
        self.ctrs = []
        self.helpers = set()

    def ctr(self, what):
        self.ctrs.append(what)
        return len(self.ctrs) - 1

    def site_bytes(self, mod, va, n, tramp_id=None, raw=None):
        exp = mod.bytes_at(va, n)
        rel = sorted(x - va for x in mod.relocs_in(va, n))
        if raw is not None:
            return exp, rel, raw, []
        rep = b'\xe9\0\0\0\0' + b'\xcc' * (n - 5)
        return exp, rel, rep, [A.fx(1, 'rel32', [['TRAMP:' + tramp_id, 1]], 0)]

    def add(self, group, mod, va, n, tramp=None, raw=None, depends=(), stage=('P1.1', 'P1.2'), probe='',
            proof=None, note='', tid=None, rep_fix=None):
        exp, rel, rep, rfix = self.site_bytes(mod, va, n, tid, raw)
        if rep_fix is not None:
            rfix = rep_fix
        e = dict(id=tid or f'{group}.{h(va)}', group=group, module=mod.name, rva=h(va - PREF), va=h(va),
                 len=n, expected=exp.hex(), expected_reloc_offsets=rel, replacement=rep.hex(),
                 replacement_fixups=rfix, depends=list(depends), stage=list(stage), probe=probe, note=note)
        if tramp is not None:
            asm, code, fixups, labels = tramp
            e['trampoline'] = dict(code=code.hex(), fixups=fixups, labels=labels)
            e['_asm'] = asm
            for f in fixups:
                for s, _ in f['expr']:
                    if s.startswith('DLL_HELPER_'):
                        self.helpers.add(s)
        for f in rfix:
            for s, _ in f['expr']:
                if s.startswith('DLL_HELPER_'):
                    self.helpers.add(s)
        if proof is not None:
            e['proof'] = proof
        self.entries.append(e)
        return e


def asm_copy_rest(asm, mod, insns, back_va):
    for i in insns:
        asm.copy(i, mod.relocs_in(i.address, i.size))
    last = insns[-1]
    if not (last.mnemonic in ('ret', 'jmp')):
        asm.jmp(([[mod.mb, 1]], back_va - PREF))


def this_reg(st):
    for r in ('esi', 'edi', 'ebx', 'ebp', 'ecx', 'eax', 'edx'):
        v = st[0].get(r)
        if F.isL(v) and v[1] == 0 and v[2] == 1 and v[3] == 0 and not v[4] and v[5] == frozenset([0]):
            return r
    return None


def emit_bias_site(em, mod, res, site, unit, gname, fctx, ctr):
    fn, an = res['fn'], res['an']
    w = site['win']
    v = an.app[site['key']]
    a_, c_ = v[1], next(iter(v[5]))
    thr, trap = 2 * a_ + c_, TRAP_N * a_ + c_
    mb = mod.mb
    asm = A.Asm(mb)
    rest = list(w)
    if site['mode'] == 'after':
        asm.copy(rest[0], mod.relocs_in(rest[0].address, rest[0].size))
        point = rest[0].address + rest[0].size
        rest = rest[1:]
        st = an.out[w[0].address]
    else:
        point = site['at']
        st = an.st_in[site['at']]
    live = fn.flags_live(point)
    if live:
        asm.pushfd()
    asm.cmp_imm(site['reg'], thr)
    asm.jcc('l', 'skip')
    asm.cmp_imm(site['reg'], trap)
    asm.jcc('ge', 'trap')
    g = M.group_by_name(gname)
    tr = None
    if 'va' in g and fctx.get('singleton') == g['va']:
        tr = this_reg(st)
        if tr:
            asm.cmp_imm(tr, 0, fix=([[mb, 1]], g['va'] - PREF))
            asm.jcc('ne', 'trap')
    if isinstance(unit, int):
        asm.add_imm(site['reg'], unit)
    else:
        asm.add_imm(site['reg'], 0, fix=unit)
    asm.inc_ctr(ctr)
    asm.label('skip')
    if live:
        asm.popfd()
    back = w[-1].address + w[-1].size
    if rest:
        asm_copy_rest(asm, mod, rest, back)
    else:
        asm.jmp(([[mb, 1]], back - PREF))
    asm.label('trap')
    asm.raw(b'\x0f\x0b', ('ud2', ''))
    code, fixups, labels = asm.assemble()
    return (asm, code, fixups, labels), dict(flags_saved=live, threshold=h(thr), trap_at=h(trap), this_check=tr,
                                            slot_form=F.fmt(v))


def selector(an, acc):
    """A register holding a pure slot index (a*slot + c) at entry of the access: the carrier if it is one,
    else any other register (callee-saved first). None if there is none."""
    st = an.st_in.get(acc['at'])
    if st is None or acc.get('op') is None:
        return None
    order = acc['carriers'] + ['esi', 'edi', 'ebx', 'eax', 'ecx', 'edx', 'ebp']
    for r in order:
        if pure_index(st[0].get(r)):
            return r
    return None


def pa_window(fn, win, split, members):
    """Per-access window around the access at `split`: optional prefix instructions (fallthrough predecessors,
    copied before the selector) + the access + following instructions until >= 5 bytes. Following instructions that
    are other per-access members get their displacement shifted too. -> (prefix, body, reason)"""
    tried = []
    prefix = []
    for _ in range(4):
        start = prefix[0].address if prefix else split
        w, why = win.take(fn, start)
        if w is not None:
            k = len(prefix)
            if all(x.address == y.address for x, y in zip(w[:k], prefix)) and w[k].address == split:
                return w[:k], w[k:], None
        tried.append(why)
        # extend backwards: unique fallthrough predecessor; the split point must not be a branch target
        first = prefix[0].address if prefix else split
        preds = fn.preds.get(first, [])
        if len(preds) != 1 or first in win.targets:
            break
        q = fn.ins[preds[0]]
        if q.address + q.size != first or q.mnemonic in ('call', 'ret') or q.mnemonic.startswith('j') or \
                q.mnemonic.startswith('loop'):
            break
        prefix.insert(0, q)
    return None, None, '; '.join(x for x in tried if x)


def emit_per_access(em, mod, res, acc, prefix, body, members, fctx, ctr):
    """members: {insn address: (acc, group)} for the accesses inside `body` that get a shifted displacement."""
    fn, an = res['fn'], res['an']
    i0 = body[0]
    r = selector(an, acc)
    v = an.st_in[acc['at']][0][r]
    a_, c_ = v[1], next(iter(v[5]))
    thr, trap = 2 * a_ + c_, TRAP_N * a_ + c_
    mb = mod.mb
    asm = A.Asm(mb)
    for q in prefix:
        asm.copy(q, mod.relocs_in(q.address, q.size))
    live = fn.flags_live(i0.address)
    if live:
        asm.pushfd()
    asm.cmp_imm(r, thr)
    asm.jcc('l', 'orig')
    asm.cmp_imm(r, trap)
    asm.jcc('ge', 'trap')
    checks = []
    for at, (ac, gname) in sorted(members.items()):
        g = M.group_by_name(gname)
        if 'va' in g and fctx.get('singleton') == g['va']:
            ins = fn.ins[at]
            mem = ins.operands[ac['op']].mem
            for rr in (mem.base, mem.index):
                if rr:
                    n = F.reg_of(ins, rr)
                    vv = an.st_in[i0.address][0].get(n)
                    if F.isL(vv) and vv[2] == 1 and vv[1] == 0 and not vv[4] and (n, g['va']) not in checks:
                        checks.append((n, g['va']))
    for n, va in checks:
        asm.cmp_imm(n, 0, fix=([[mb, 1]], va - PREF))
        asm.jcc('ne', 'trap')
    asm.inc_ctr(ctr)
    if live:
        asm.popfd()
    back = body[-1].address + body[-1].size
    deltas = {}
    for ins in body:
        if ins.address in members:
            dd = disp_delta(members[ins.address][1], mb, *em.layouts)
            deltas[h(ins.address)] = dd if isinstance(dd, int) else dict(expr=dd[0], addend=dd[1])
            asm.copy(ins, mod.relocs_in(ins.address, ins.size), dd)
        else:
            asm.copy(ins, mod.relocs_in(ins.address, ins.size))
    if body[-1].mnemonic not in ('ret', 'jmp'):
        asm.jmp(([[mb, 1]], back - PREF))
    asm.label('orig')
    if live:
        asm.popfd()
    asm_copy_rest(asm, mod, body, back)
    asm.label('trap')
    asm.raw(bytes([0x0f, 0x0b]), ('ud2', ''))
    code, fixups, labels = asm.assemble()
    return (asm, code, fixups, labels), dict(flags_saved=live, threshold=h(thr), trap_at=h(trap), selector=r,
                                            this_checks=[n for n, _ in checks], index_form=F.fmt(v),
                                            side_disp_delta=deltas, prefix=[h(q.address) for q in prefix])


def guard_entry(mod, fn, g, ctr, win):
    w, why = win.take(fn, g['fn'])
    if w is None:
        raise RuntimeError(f"guard {g['id']}: {why}")
    mb = mod.mb
    asm = A.Asm(mb)
    asm.raw(A.enc_push('ecx'), ('push', 'ecx'))
    asm.raw(A.enc_push('edx'), ('push', 'edx'))
    asm.raw(b'\x8b\x0d\0\0\0\0', ('mov', 'ecx, dword ptr [SYM]'), [A.fx(2, 'abs32', [[mb, 1]], F.ENG_PTR - PREF)])
    asm.raw(b'\x8b\x01', ('mov', 'eax, dword ptr [ecx]'))
    asm.raw(b'\xff\x90\xf8\x01\x00\x00', ('call', 'dword ptr [eax + 0x1f8]'))
    asm.raw(A.enc_pop('edx'), ('pop', 'edx'))
    asm.raw(A.enc_pop('ecx'), ('pop', 'ecx'))
    # run 10: a cap_run guard (G3/G4, C_ColorCorrection with per-slot storage M4C) runs every slot < cap in the
    # P1.2 build and only traps slot >= cap; P1.1 keeps the skip of slots >= 2 (its bytes unchanged).
    asm.cmp_imm('eax', TRAP_N if (g.get('cap_run') and (TRAP_N == 3 or FINAL_BUILD)) else 2)
    asm.jcc('l', 'cont')
    asm.cmp_imm('eax', TRAP_N)
    asm.jcc('ge', 'trap')
    asm.inc_ctr(ctr)
    asm.raw(A.enc_ret(g['ret']), ('ret', '' if g['ret'] == 0 else A.h(g['ret'])))
    asm.label('cont')
    asm_copy_rest(asm, mod, w, w[-1].address + w[-1].size)
    asm.label('trap')
    asm.raw(b'\x0f\x0b', ('ud2', ''))
    return w, asm


def guard_param(mod, fn, g, ctr, win):
    """Entry guard on a stack slot parameter: return when arg >= 2 (flags and scratch registers are dead at a
    function entry by the calling convention)."""
    w, why = win.take(fn, g['fn'])
    if w is None:
        raise RuntimeError(f"guard {g['id']}: {why}")
    asm = A.Asm(mod.mb)
    d = 4 + 4 * g['arg']
    run_ = TRAP_N if (g.get('cap_run') and (TRAP_N == 3 or FINAL_BUILD)) else 2     # run 11: rumble (M4R stores) runs slot < cap
    asm.raw(bytes([0x83, 0x7c, 0x24, d, run_]), ('cmp', f'dword ptr [esp + {A.h(d)}], {run_}'))
    asm.jcc('l', 'cont')
    asm.raw(bytes([0x83, 0x7c, 0x24, d, TRAP_N]), ('cmp', f'dword ptr [esp + {A.h(d)}], {TRAP_N}'))
    asm.jcc('ge', 'trap')
    asm.inc_ctr(ctr)
    asm.raw(A.enc_ret(g['ret']), ('ret', '' if g['ret'] == 0 else A.h(g['ret'])))
    asm.label('cont')
    asm_copy_rest(asm, mod, w, w[-1].address + w[-1].size)
    asm.label('trap')
    asm.raw(bytes([0x0f, 0x0b]), ('ud2', ''))
    return w, asm


def guard_cap(mod, fn, site, ctr, win, g=None):
    """After `call NextValid` at `site`: if eax >= 2 then eax = -1 (end of the slot loop). A cap_run guard (run 12,
    G9/G10) in the P1.2 build ends the loop only at slot >= cap, where it traps (signed: -1 still continues)."""
    at = site + fn.ins[site].size
    w, why = win.take(fn, at)
    if w is None:
        raise RuntimeError(f'cap {h(site)}: {why}')
    assert not fn.flags_live(at), f'cap {h(site)}: flags live after the call'
    asm = A.Asm(mod.mb)
    asm.cmp_imm('eax', TRAP_N if (g and g.get('cap_run') and (TRAP_N == 3 or FINAL_BUILD)) else 2)
    asm.jcc('l', 'cont')
    asm.cmp_imm('eax', TRAP_N)
    asm.jcc('ge', 'trap')
    asm.inc_ctr(ctr)
    asm.raw(bytes([0x83, 0xc8, 0xff]), ('or', 'eax, 0xffffffff'))
    asm.label('cont')
    asm_copy_rest(asm, mod, w, w[-1].address + w[-1].size)
    asm.label('trap')
    asm.raw(bytes([0x0f, 0x0b]), ('ud2', ''))
    return w, asm


def guard_loop(mod, fn, g, ctr, win):
    w, why = win.take(fn, g['at'])
    if w is None:
        raise RuntimeError(f"guard {g['id']}: {why}")
    mb = mod.mb
    asm = A.Asm(mb)
    live = fn.flags_live(g['at'])
    assert not live, 'G2: flags live at the loop-skip point'
    r = g['slot_reg']
    asm.cmp_imm(r, TRAP_N if (g.get('cap_run') and (TRAP_N == 3 or FINAL_BUILD)) else 2)   # P4 run 3: soundscape store
    asm.jcc('l', 'cont')
    asm.cmp_imm(r, TRAP_N)
    asm.jcc('ge', 'trap')
    asm.inc_ctr(ctr)
    asm.jmp(([[mb, 1]], g['skip_to'] - PREF))
    asm.label('cont')
    asm_copy_rest(asm, mod, w, w[-1].address + w[-1].size)
    asm.label('trap')
    asm.raw(b'\x0f\x0b', ('ud2', ''))
    return w, asm


def hook_call(mod, fn, at, pre, helper, argc, win, dead=('eax', 'ecx', 'edx')):
    """At `at`: run `pre` (list of (bytes, expect)) argument pushes, call helper (cdecl), pop args, then the stolen
    instructions. Requires eax/ecx/edx dead at `at` and flags dead."""
    w, why = win.take(fn, at)
    if w is None:
        raise RuntimeError(f'hook {h(at)}: {why}')
    assert regs_dead(fn, at, dead), f'hook {h(at)}: scratch registers live'
    assert not fn.flags_live(at), f'hook {h(at)}: flags live'
    asm = A.Asm(mod.mb)
    for b, e in pre:
        asm.raw(b, e)
    asm.call(([[helper, 1]], 0))
    asm.raw(b'\x83\xc4' + bytes([4 * argc]), ('add', f'esp, {4 * argc}'))
    asm_copy_rest(asm, mod, w, w[-1].address + w[-1].size)
    return w, asm


# ------------------------------------------------------------------------------------------------ main
def build():
    t_start = time.time()
    os.makedirs(OUTDIR, exist_ok=True)
    v2 = json.load(open(V2))
    assert v2['build']['client_sha256'] == sha(CLIENT), 'client.dll is not the analysed build'
    assert v2['build']['server_sha256'] == sha(SERVER), 'server.dll is not the analysed build'
    cl = M.Module(CLIENT, 'client.dll', 'CLIENT_BASE')
    sv = M.Module(SERVER, 'server.dll', 'SERVER_BASE')
    mods = {'client.dll': cl, 'server.dll': sv}

    # ---- merged v2 entries and the reserved byte ranges they touch
    m1_ranges, reserved = [], {'client.dll': [], 'server.dll': []}
    for x in v2.get('v3_changes', {}).get('sscvr_objects', []):
        KNOWN_OK_ABS.append((int(x, 16), int(x, 16) + 0x20, 'SplitScreenConVarRef m_Info[4] (ctor 0x103d4660 fills 4, '
                                                             '`cmp esi,4` at 0x103d4710): already 4 entries (B3)'))
    # phase2l run 6: an M1 end pointer / end-side bias site may only iterate elements that exist at the stage.
    # A range whose 4 elements are built by an M3 object_count ctor/init loop (its walking pointer is loaded with an
    # in-range ref right next to the counter), or by the iterating loop itself (SELF_INIT), has 4 at every stage.
    # Every other range is filled per slot (slot loops / per-slot init), so it has `cap` elements: its end bound is
    # store + cap*stride (P1.1 = the old hi offset, P1.2 = 3*stride, final = 4*stride).
    SELF_INIT = {0x10507b07: 'static initializer 0x10507a60 writes every element ([eax-8..eax+4] = xmm0)'}
    ranges_ = [(int(e['lo'], 16), int(e['hi'], 16)) for e in v2['entries'] if e['kind'] == 'redirect_range']
    built4 = {}
    for e in v2['entries']:
        if e['kind'] == 'immediate' and e['module'] == 'client.dll' and \
                (0xb8 <= int(e['expected'][:2], 16) <= 0xbf or e['expected'].startswith('c745fc')):
            va = int(e['va'], 16)
            for i_ in cl.im.dis(va - 0x10, 0x30):
                if i_.mnemonic == 'mov' and len(i_.operands) == 2 and i_.operands[1].type == X.X86_OP_IMM:
                    r_ = next((r for r in ranges_ if r[0] <= (i_.operands[1].imm & 0xffffffff) < r[1]), None)
                    if r_ and cl.relset.is_reloc(i_.address + i_.size - 4):
                        built4[r_[0]] = f'object_count loop {e["va"]} (pointer {h(i_.address)})'
    STAGE_CAP = {'P1.1': 2, 'P1.2': 3, 'FINAL': 4}
    elem_report = []
    merged = []
    for e in v2['entries']:
        k, mod = e['kind'], e['module']
        if k == 'code_site':
            continue
        e = dict(e)
        if k == 'redirect_range':
            lo, hi = int(e['lo'], 16), int(e['hi'], 16)
            if lo:
                m1_ranges.append((lo, hi, 'M1 ' + e['lo']))
            for r in e['ref_sites']:
                reserved[mod].append((int(r['site'], 16), int(r['site'], 16) + 4, 'M1 ref ' + r['site']))
            for r in e['end_ptr_sites']:
                reserved[mod].append((int(r['site'], 16), int(r['site'], 16) + 4, 'M1 end ' + r['site']))
            for r in e.get('bias_sites', []):    # v4 field-offset bounds: dword = new + addend
                reserved[mod].append((int(r['site'], 16), int(r['site'], 16) + 4, 'M1 bias ' + r['site']))
            iters = e['end_ptr_sites'] + [b for b in e.get('bias_sites', []) if b['side'] == 'end']
            if iters and lo:
                e['end_ptr_sites'] = [dict(r) for r in e['end_ptr_sites']]
                e['bias_sites'] = [dict(r) for r in e.get('bias_sites', [])]
                st_ = {int(s_, 16) for s_ in e['strides']}
                assert len(st_) == 1, e['lo']
                stride = st_.pop()
                assert hi - lo == 2 * stride
                own = lo in built4 or any(int(r['site'], 16) in SELF_INIT for r in iters)
                why_ = built4.get(lo) or next((SELF_INIT[int(r['site'], 16)] for r in iters
                                               if int(r['site'], 16) in SELF_INIT), 'filled per slot (no ctor)')
                if not own and iters and all(b['side'] == 'end' and b['addend'] == int(b['value'], 16) - lo
                                             for b in iters if b in e.get('bias_sites', [])) and not e['end_ptr_sites']:
                    why_ = 'ctor builds 2 elements (its counter is not in M3; phase2i section 11)'
                for r in e['end_ptr_sites']:
                    r['elements_by_stage'] = {sg: (4 if own else c) for sg, c in STAGE_CAP.items()}
                    r['addend_by_stage'] = {sg: n * stride for sg, n in r['elements_by_stage'].items()}
                for r in e['bias_sites']:
                    v_ = int(r['value'], 16)
                    if r['side'] != 'end':
                        continue
                    grow = r['addend'] - (v_ - lo)          # 0 (ctor builds 2) or 2*stride (builds 4)
                    n0 = 2 + grow // stride
                    assert grow in (0, 2 * stride)
                    # a range built by its ctor keeps its count; a per-slot range follows the cap
                    staged = lo == 0x1072cec0      # ctor/dtor counters staged by M3P (cap elements)
                    r['elements_by_stage'] = {sg: (c if staged else (n0 if own or grow == 0 else c))
                                              for sg, c in STAGE_CAP.items()}
                    r['addend_by_stage'] = {sg: v_ - lo + (n - 2) * stride for sg, n in r['elements_by_stage'].items()}
                dtor_sites = {l_['site'] for l_ in v2.get('v4_report', {}).get('loops', []) if l_['kind'] == 'dtor'}
                iters = e['end_ptr_sites'] + [b for b in e['bias_sites'] if b['side'] == 'end']
                for r in iters:
                    # a counter-driven destructor walk has a fixed count: it must equal the elements its ctor built
                    # (0x1072cec0: its dtor counter is staged with the walk by M3P, so both follow the cap)
                    assert r['site'] not in dtor_sites or len(set(r['elements_by_stage'].values())) == 1 or                         lo == 0x1072cec0, r['site']
                    elem_report.append(dict(range=e['lo'], site=r['site'], insn=r.get('insn'), initialiser=why_,
                                            elements=r['elements_by_stage']))
            e['p1_group'], e['stage'] = 'M1', ['P1.1', 'P1.2']
            if not lo:
                e['stage'] = ['NONE']
                e['p1_note'] = 'v2 artefact: range 0x0-0x10 with no references (nothing to apply)'
        elif k == 'relocate_object':
            lo = int(e['lo'], 16)
            m1_ranges.append((lo, lo + int(e['old_size'], 16), 'M2 ' + e['name']))
            for r in e['ref_sites']:
                reserved[mod].append((int(r['site'], 16), int(r['site'], 16) + 4, 'M2 ref ' + r['site']))
            e['p1_group'], e['stage'] = 'M2', ['P1.1', 'P1.2']
        elif k == 'immediate':
            va = int(e['va'], 16)
            if mod != 'server.dll':
                reserved[mod].append((va, va + len(e['expected']) // 2, 'M3 ' + e['va']))
            if mod == 'server.dll':
                e['p1_group'], e['stage'] = 'M9', ['NONE']
                e['p1_note'] = 'v2 server cap 2->4 is NOT used in P1; see M9.cap3 (P1.2 only, 2->3)'
            else:
                # phase2l: the engine clamps SetActiveSplitScreenPlayerSlot to cap-1, so a slot loop widened past the
                # cap runs its extra iterations as the last valid player (aliasing). Slot loops (`cmp r,2` bounds)
                # follow the stage cap: none in P1.1, 3 in P1.2, 4 final. Object counts (`mov r,1` dec/jns
                # counters that build/destroy the 4 storage elements) stay 4 from P1.1.
                b0 = bytes.fromhex(e['expected'])
                if 0xb8 <= b0[0] <= 0xbf or b0[:3] == b'\xc7\x45\xfc':
                    e['p1_group'], e['stage'], e['m3_class'] = 'M3', ['P1.1', 'P1.2'], 'object_count'
                else:
                    n0 = bytes.fromhex(e['new'])
                    assert b0[0] == 0x83 and len(b0) == 3 and b0[:2] == n0[:2] and (b0[2], n0[2]) == (2, 4), e['va']
                    e['p1_group'], e['stage'], e['m3_class'] = 'M3', ['P1.2', 'FINAL'], 'slot_loop'
                    e['new_by_stage'] = {'P1.2': (b0[:2] + b'\x03').hex(), 'FINAL': e['new']}
        merged.append(e)
    for mod, rs in reserved.items():
        for lo, hi, o in rs:
            pass

    win_c = Windows(cl, list(reserved['client.dll']))
    win_s = Windows(sv, list(reserved['server.dll']))
    em = Emitter(mods)
    report = dict(functions={}, blockers=[], open=[], notes=[])

    # ---- M4 analysis
    calls = call_index(cl)
    solver = Solver(cl, m1_ranges, calls)
    t0 = time.time()
    base = solver.scan()
    # ---- run 10: slot values passed as call arguments the solver does not follow: indirect (virtual / interface)
    # calls, and direct calls whose stack argument it lost (untracked esp). Every such (caller, call site, argument)
    # must be in SLOT_CALLS with a disposition (docs 14.9: resolved receivers, callees re-analysed with the slot
    # parameter, engine / external interfaces).
    SLOT_CALLS = {   # (caller, call site, argument): disposition (run 10 sweep, docs 14.9)
        (0x10022880, 0x10022a4c, 0): 'C_BaseViewModel vf 0x380 0x10023350: no slot-indexed access',
        (0x100640a0, 0x1006412d, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x10068750, 0x1006878f, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x1006ade0, 0x1006ae6a, 0): 'C_BaseViewModel vf 0x380 0x10023350: no slot-indexed access',
        (0x10094ac0, 0x10094ae0, 1): 'tier0 Msg/Warning import: format argument',
        (0x10094c80, 0x10094daf, 0): 'inputsystem (external, MAX_JOYSTICKS 4); rumble functions are M7-guarded',
        (0x10094dc0, 0x10094dd8, 1): 'tier0 Msg/Warning import: format argument',
        (0x10094dc0, 0x10094e19, 0): 'inputsystem (external, MAX_JOYSTICKS 4); rumble functions are M7-guarded',
        (0x10094e20, 0x10094e69, 1): 'tier0 Msg/Warning import: format argument',
        (0x10094e20, 0x10094eaa, 0): 'inputsystem (external, MAX_JOYSTICKS 4); rumble functions are M7-guarded',
        (0x10094eb0, 0x10094ed2, 1): 'tier0 Msg/Warning import: format argument',
        (0x10094eb0, 0x10094fed, 1): 'tier0 Msg/Warning import: format argument',
        (0x1009b4b0, 0x1009b4f5, 1): 'tier0 Msg/Warning import: format argument',
        (0x1009e3f0, 0x1009e4c4, 1): 'tier0 Msg/Warning import: format argument',
        (0x100aa9e0, 0x100aaa41, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x100b0950, 0x100b0a38, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x100b2d30, 0x100b2d78, 0): 'message dispatcher 0x10736268 listeners vf0 (0x102cbf40/0x102e5ec0/0x102e6030): no slot-indexed access',
        (0x100b2d30, 0x100b2e36, 0): 'message dispatcher 0x10736268 listeners vf0 (0x102cbf40/0x102e5ec0/0x102e6030): no slot-indexed access',
        (0x100b4810, 0x100b4a60, 1): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x100d0e90, 0x100d110a, 0): 'bit test CBitVec (slot >> 5)',
        (0x100d0e90, 0x100d1122, 0): 'bit test CBitVec (slot >> 5)',
        (0x100d3d70, 0x100d3dee, 0): 'ShouldDrawForSplitScreenUser vf 0xa4: bit test / owner compare',
        (0x101300d0, 0x10130347, 0): 'COVERED (CInput per-user block)',
        (0x101300d0, 0x10130393, 0): 'COVERED (CInput per-user block)',
        (0x101300d0, 0x101303bb, 0): 'COVERED (CInput per-user block)',
        (0x10131570, 0x10131ca5, 0): 'M1 0x10757740 (CHud[4])',
        (0x10131570, 0x10131cbc, 0): 'M1 0x10757740 (CHud[4])',
        (0x10133720, 0x10133775, 0): 'SplitScreenConVarRef m_Info[4] (B3)',
        (0x10133720, 0x1013379c, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x10133f60, 0x101341da, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x101341f0, 0x1013466b, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x10151180, 0x101511e7, 0): 'ShouldDrawForSplitScreenUser vf 0xa4: bit test / owner compare',
        (0x101540f0, 0x1015412d, 0): 'CViewRender vf12 0x101ba210 (SLOT_PARAMS)',
        (0x1017adf0, 0x1017ae62, 1): 'tier0 Msg/Warning import: format argument',
        (0x1017b780, 0x1017b8dd, 0): 'CPrediction vf23 0x1017c800: M4P.0x1017c4a3 / M4P.0x1017c6a4 (run 7)',
        (0x1017bb40, 0x1017bcad, 0): 'CPrediction vf22 0x1017cac0: cl_showerror int[2] 0x10782a38 -> P1.2 store of 4 (run 10)',
        (0x101b3710, 0x101b378f, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x101baff0, 0x101bb1e3, 1): 'CONST_RETURN M2 frustum set',
        (0x101bb820, 0x101bbc8c, 0): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x101ded00, 0x101ded72, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x101e0ad0, 0x101e0b08, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x101e1680, 0x101e16ab, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x101e4680, 0x101e46b4, 0): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x101ed780, 0x101ed8f7, 0): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x101f2430, 0x101f2cf9, 0): 'CClient_Precipitation 0x101f0670: per-viewer block M4X (run 12; G9/G10 cap-trap)',
        (0x101f2430, 0x101f2d4f, 0): 'CClient_Precipitation 0x101f0840: per-viewer block M4X (run 12; G9/G10 cap-trap)',
        (0x10252df0, 0x10252ef6, 0): 'vgui (external)',
        (0x10259790, 0x10259a98, 0): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x10259790, 0x10259b4b, 0): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x1025dd80, 0x1025e0fe, 0): 'not a slot index here (draw-mask builder arg)',
        (0x1025dd80, 0x1025ec4a, 0): 'not a slot index here (draw-mask builder arg)',
        (0x1025ed60, 0x1025f0ff, 0): 'not a slot index here (draw-mask builder arg)',
        (0x1025ed60, 0x1025f2b8, 0): 'not a slot index here (draw-mask builder arg)',
        (0x1027c1a0, 0x1027c2b7, 3): 'snprintf argument',
        (0x10285cd0, 0x10285cfc, 0): 'CViewRender vf12 0x101ba210 (SLOT_PARAMS)',
        (0x10288f40, 0x10288ff8, 0): 'C_BaseViewModel vf 0x380 0x10023350: no slot-indexed access',
        (0x102893c0, 0x10289431, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x10290390, 0x102903f3, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x10290390, 0x1029044b, 2): 'renderable vf 0x84 0x10022d30 (attachment by name): no slot-indexed access',
        (0x10290390, 0x10290465, 2): 'renderable vf 0x84 0x10022d30 (attachment by name): no slot-indexed access',
        (0x10290640, 0x102906a0, 0): 'g_Input (M2, 4 users) vf 0x50/0x78/0xc4/0xd4: per-user block + SplitScreenConVarRef m_Info[4]',
        (0x102b1600, 0x102b1b71, 1): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x102b1600, 0x102b1bae, 1): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x102b1600, 0x102b1bf0, 1): 'engine API: engine is 4-slot native (CSplitScreen bounds vs 0x1042ffc0; vf 0x18 = TRIPWIRE)',
        (0x102d9350, 0x102d943a, 0): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x102e6040, 0x102e618c, 0): 'CTakeoverBar listener vf0: no slot-indexed access',
        (0x102f8f40, 0x102f907e, 5): 'no slot-indexed access (run-10 solver pass with this parameter)',
        (0x102f8f40, 0x102f90a7, 1): 'weapon vf 0x62c 0x102f8ec0: no slot-indexed access',
        (0x1030bec0, 0x1030bf7b, 1): 'IGameEvent SetInt("context", slot): readers 0x10299dd0 / 0x102ce410 only compare it with their own slot',
    }
    slot_calls = {}
    for f_, an_ in base.items():
        if isinstance(an_, tuple):
            continue
        A_ = sorted(an_.fn.ins)
        for ps_ in an_.spush:
            later_ = 0
            for a_ in A_[A_.index(ps_) + 1:A_.index(ps_) + 40]:
                j_ = an_.fn.ins[a_]
                if j_.mnemonic == 'call':
                    t_ = j_.operands[0].imm & 0xffffffff if j_.operands[0].type == X.X86_OP_IMM else None
                    if t_ is None or later_ not in solver.params.get(t_, set()):
                        slot_calls[(f_, a_, later_)] = t_
                    break
                if j_.mnemonic == 'push':
                    later_ += 1
                if j_.mnemonic in ('ret', 'jmp'):
                    break
    assert set(slot_calls) == set(SLOT_CALLS), sorted((h(a_), h(b_), c_) for a_, b_, c_ in set(slot_calls) ^ set(SLOT_CALLS))
    report['p12_slot_call_sweep'] = {'%s/%s/arg%d' % (h(a_), h(b_), c_): v_ for (a_, b_, c_), v_ in SLOT_CALLS.items()}
    # ---- run 17: slot values passed to direct callees in REGISTERS (the solver seeds only stack parameters). The
    # sweep (docs 14.13: these seeds + the run-10 virtual / untracked-push parameters, re-solved to a fixpoint)
    # found one defect, 0x1012f900 / 0x1012fb10 `lea r,[max(edi,0)*12 + 0x10758e80]` (fixed below). This snapshot
    # of the base-level (callee, register) seeds must not change without a new sweep.
    reg_seeds = sorted({(t_, n_) for an_ in base.values() if not isinstance(an_, tuple) for _, t_, n_ in an_.sregs})
    reg_hash = hashlib.sha256(repr(reg_seeds).encode()).hexdigest()[:16]
    assert (len(reg_seeds), reg_hash) == REG_SEED_SNAPSHOT, (len(reg_seeds), reg_hash)
    report['p12_register_slot_seeds'] = ['%s:%s' % (h(t_), n_) for t_, n_ in reg_seeds]
    print(f'scan: {len(base)} functions analysed in {time.time() - t0:.1f}s')
    classified = collections.Counter()
    m4_funcs, guard_funcs, unknown = [], collections.defaultdict(list), []
    for f, an in sorted(base.items()):
        if isinstance(an, tuple):
            report['blockers'].append(dict(fn=h(f), what='analysis error', detail=an[1]))
            continue
        fctx = fctx_of(cl, f)
        has = False
        for a in an.acc:
            c = classify(a['val'], fctx, m1_ranges)
            classified[c['kind']] += 1
            if m4_group(c):
                has = True
            elif c['kind'] == 'GUARD':
                guard_funcs[c['group']].append((h(f), h(a['at']), a['text']))
            elif c['kind'] not in ('M1', 'COVERED'):
                unknown.append(dict(fn=h(f), at=h(a['at']), insn=a['text'], val=F.fmt(a['val']), cls=c))
        for e in an.uesc:
            c = classify(e['val'], fctx, m1_ranges)
            if m4_group(c):
                has = True
            elif c['kind'] == 'GUARD':
                guard_funcs[c['group']].append((h(f), h(e['at']), e['text'] + ' [pointer escape]'))
            elif c['kind'] not in ('M1', 'COVERED'):
                unknown.append(dict(fn=h(f), at=h(e['at']), insn=e['text'] + ' [pointer escape: ' + e['what'] + ']',
                                    val=F.fmt(e['val']), cls=c))
        if has:
            m4_funcs.append(f)
    print('accesses by class:', dict(classified))
    print('functions with M4-group accesses:', len(m4_funcs))

    results = {}
    for f in m4_funcs:
        fctx = fctx_of(cl, f)
        res = solve_function(cl, f, solver, win_c, fctx, m1_ranges, None)
        results[f] = res
        for s in res['sites']:
            w = s['win']
            win_c.reserve(w[0].address, w[-1].address + w[-1].size, 'M4 bias ' + s['id'])

    # ---- layout from the bias scales actually used
    ks = collections.defaultdict(set)
    for f, res in results.items():
        for s in res['sites']:
            (gname, coef), = res['req'][s['id']]
            ks[gname].add(abs(coef))
    tl, tsizes = tail_layout(ks)
    al, arena_size = arena_layout(ks)
    em.layouts = (tl, al)

    # ---- emit M4
    m4_records = []
    for f, res in sorted(results.items()):
        fctx = fctx_of(cl, f)
        fn, an = res['fn'], res['an']
        rec = dict(fn=h(f), classes=sorted(cl.classes(f)), this_adj=sorted(fctx['adj']),
                   singleton=h(fctx['singleton']) if fctx['singleton'] else None, sites=[], per_access=[],
                   rejected=res['rejected'], unresolved=[])
        egroups = {g for s in res['sites'] for g, _ in res['req'][s['id']] if g in tl}
        egroups |= {classify(a['val'], fctx, m1_ranges).get('group') for a in an.acc
                    if a['at'] in res['per_access']} & set(tl)
        if egroups:
            owners = set().union(*(M.group_by_name(g)['owners'] for g in egroups))
            cls_ = cl.classes(f)
            if not cls_:
                rec['owner_check'] = 'non-virtual: owner class not proven by RTTI (relies on the M6 runtime block-size check)'
            elif cls_ <= owners:
                rec['owner_check'] = f'RTTI: all {len(cls_)} vtables containing it belong to enlarged classes'
            else:
                rec['owner_check'] = 'FAIL: vtable classes outside the enlarged set: ' + ', '.join(sorted(cls_ - owners))
                report['blockers'].append(dict(fn=h(f), what='entity tail owner check failed',
                                               detail=rec['owner_check']))
        for s in res['sites']:
            (gname, coef), = res['req'][s['id']]
            unit = bias_value(gname, coef, cl.mb, tl, al)
            ctr = em.ctr(f"M4 bias {s['id']} {gname}")
            tid = f"M4.bias.{h(s['win'][0].address)}"
            tramp, info = emit_bias_site(em, cl, res, s, unit, gname, fctx, ctr)
            uses = [dict(at=h(a['at']), insn=a['text']) for a in an.acc if s['id'] in F.bias_of(a['val'])]
            escs = [dict(at=h(e['at']), what=e['what'], insn=e['text']) for e in an.esc if s['id'] in F.bias_of(e['val'])]
            proof = dict(fn=h(f), bias_point=dict(mode=s['mode'], at=h(s['at']), reg=s['reg']), group=gname,
                         scale=coef, unit=unit if isinstance(unit, int) else dict(expr=unit[0], addend=unit[1], div=unit[2]),
                         derived_accesses=uses, element_pointer_escapes=escs, **info)
            w = s['win']
            em.add('M4', cl, w[0].address, sum(i.size for i in w), tramp=tramp, tid=tid,
                   depends=['M6'] if gname in tl else [], proof=proof, probe=(
                       f'counter CTR[{ctr}] = slot>=2 hits; P1.1 expects 0; P1.2 hits only with active slot 2. '
                       f'ud2 in the trampoline = slot outside 0..3' + (' or this != singleton' if info['this_check'] else '')))
            rec['sites'].append(dict(id=tid, mode=s['mode'], at=h(s['at']), reg=s['reg'], group=gname,
                                     uses=len(uses), escapes=len(escs)))
        pa = {}
        for at in sorted(x for x in res['per_access'] if isinstance(x, int)):
            acc = next(a for a in an.acc if a['at'] == at)
            pa[at] = (acc, classify(acc['val'], fctx, m1_ranges).get('group'))
        for x in sorted(x for x in res['per_access'] if not isinstance(x, int)):
            e = next(e for e in an.uesc if e['at'] == x[1])
            rec['unresolved'].append(dict(at=h(x[1]), insn=e['text'], why='unbiased slot-derived element pointer '
                                          'escapes (' + e['what'] + ') and no bias site could be proven'))
            report['blockers'].append(dict(fn=h(f), at=h(x[1]), insn=e['text'], what='M4 escaping pointer',
                                           detail=e['what']))
        done = set()
        for at in sorted(pa):
            if at in done:
                continue
            acc, gname = pa[at]
            sel = selector(an, acc)
            if acc.get('op') is None:
                prefix, body, why = None, None, 'block operation (rep movs/stos): no per-access form'
            elif not sel:
                prefix, body, why = None, None, 'no register holds a pure slot index at the access'
            else:
                prefix, body, why = pa_window(fn, win_c, at, pa)
            if body is None:
                rec['unresolved'].append(dict(at=h(at), insn=acc['text'], why=why, group=gname))
                report['blockers'].append(dict(fn=h(f), at=h(at), insn=acc['text'], what='M4 access not patchable',
                                               detail=why))
                continue
            members = {}
            for ins in body:
                if ins.address in pa and ins.address not in done:
                    members[ins.address] = pa[ins.address]
            # the selector must hold the same slot through the window
            wr = set()
            for ins in body[:-1]:
                wr |= {F.PART.get(ins.reg_name(rr), ins.reg_name(rr)) for rr in ins.regs_access()[1]}
            if sel in wr:
                members = {at: pa[at]}
            done |= set(members)
            lo = (prefix[0] if prefix else body[0]).address
            hi = body[-1].address + body[-1].size
            win_c.reserve(lo, hi, 'M4 access ' + h(at))
            ctr = em.ctr(f'M4 per-access {h(at)} {gname}')
            tid = f'M4.acc.{h(at)}'
            tramp, info = emit_per_access(em, cl, res, acc, prefix, body, members, fctx, ctr)
            em.add('M4', cl, lo, hi - lo, tramp=tramp, tid=tid,
                   depends=['M6'] if any(g in tl for _, g in members.values()) else [], probe=(
                       f'counter CTR[{ctr}] = slot>=2 hits (expect 0 in P1.1). ud2 = slot outside 0..3'),
                   proof=dict(fn=h(f), kind='per-access', accesses=[dict(at=h(k), insn=v[0]['text'], group=v[1])
                                                                     for k, v in sorted(members.items())], **info))
            rec['per_access'].append(dict(id=tid, at=h(at), accesses=[h(k) for k in sorted(members)],
                                          groups=sorted({v[1] for v in members.values()})))
        m4_records.append(rec)

    # ---- M4-dependent loop bound: C_TerrorPlayer destructor cleans per-viewer nodes of every slot
    va = 0x1025f671
    assert cl.bytes_at(va, 3) == bytes.fromhex('83fe02')
    win_c.reserve(va, va + 3, 'M4 loop')
    # phase2l run 6: the nodes are linked by the First/NextValid loop 0x1025dd80 (valid slots only), so the unlink
    # loop iterates exactly the linked nodes when its bound is the stage cap: none in P1.1, 3 in P1.2, 4 final
    em.add('M4', cl, va, 3, raw=bytes.fromhex('83fe04'), tid='M4.loop.0x1025f671', depends=['M4', 'M6'],
           stage=('P1.2', 'FINAL'),
           note='C_TerrorPlayer dtor 0x1025f5d0: for (i=0;i<2;++i) 0x1025dce0(i) -> i<cap, so the list nodes of the '
                'slots that exist are unlinked before the object is freed (0x1025dce0 is M4-biased)',
           probe='none (immediate); covered by the 0x1025dce0 counters')
    em.entries[-1]['replacement_by_stage'] = {'P1.2': '83fe03', 'FINAL': '83fe04'}

    # ---- M3 supplement: NextValidSplitScreenSlot entry compares (v2 patched only the loop compares)
    for va, fnva, loop, note in M3S:
        assert cl.bytes_at(va, 3) == bytes.fromhex('83f802'), h(va)
        win_c.reserve(va, va + 3, 'M3S')
        em.add('M3S', cl, va, 3, raw=bytes.fromhex('83f804'), tid=f'M3S.{h(va)}', depends=['M1', 'M3', 'M4', 'M7'],
               note=f'{note}: `inc/lea eax,[slot+1]; cmp eax,2; jge` is the entry check of an (inlined) '
                    f'NextValidSplitScreenSlot whose loop compare {loop} is in v2 M3 but this one is not, so the '
                    'next valid slot after slot 1 is never returned', probe='none (immediate)')

    # ---- M5
    for va, old, new, note in M5:
        assert cl.bytes_at(va, len(old) // 2) == bytes.fromhex(old), (h(va), cl.bytes_at(va, 4).hex())
        win_c.reserve(va, va + len(old) // 2, 'M5')
        em.add('M5', cl, va, len(old) // 2, raw=bytes.fromhex(new), note=note,
               probe='first HookMessage per message: heap block size (g_pMemAlloc GetSize) >= 0x58')

    # ---- M6
    alloc_sites = []
    for va, cls, old in M6:
        b = cl.bytes_at(va, 10)
        assert b[0] == 0x68 and struct.unpack_from('<I', b, 1)[0] == old, (h(va), b.hex())
        assert b[5] == 0xe8 and (va + 10 + struct.unpack_from('<i', b, 6)[0]) & 0xffffffff == ALLOC, h(va)
        new = M.T_PLAYER + tsizes[M.T_PLAYER] if cls != 'C_Witch' else M.T_WITCH + tsizes[M.T_WITCH]
        win_c.reserve(va, va + 5, 'M6')
        em.add('M6', cl, va, 5, raw=b'\x68' + struct.pack('<I', new), note=f'{cls}: push {h(old)} -> {h(new)}',
               probe=f'on entity creation: heap block size >= {h(new)}')
        alloc_sites.append(dict(site=h(va), cls=cls, old=h(old), new=h(new)))
    # M6P (P1.2/FINAL): the allocation call right after each M6 push goes to the runtime probe
    # helper_m6_alloc(size) (cdecl, same contract as 0x10042ac0: returns the zeroed block). The call window
    # [va+5, va+10) is adjacent to the M6 push window [va, va+5): asserted not to overlap anything.
    for x in alloc_sites:
        va = int(x['site'], 16) + 5
        o_ = win_c.collides(va, va + 5)
        assert o_ is None, (h(va), o_)
        win_c.reserve(va, va + 5, 'M6P')
        em.add('M6P', cl, va, 5, raw=bytes.fromhex('e800000000'), tid=f'M6P.{h(va)}', stage=('P1.2', 'FINAL'),
               rep_fix=[A.fx(1, 'rel32', [['DLL_HELPER_M6Alloc', 1]], 0)],
               note=f"{x['cls']}: call 0x10042ac0({x['new']}) -> helper_m6_alloc (checks the size, counts, records)",
               probe=f"helper_m6_alloc counts size {x['new']}")
    em.helpers.add('DLL_HELPER_M6Alloc')
    # every object that owns an M4 entity tail is created only at these sites (specgen_factory)
    import specgen_factory as SFAC
    fac_rep, fac_bad = SFAC.prove(cl, {int(x['site'], 16): int(x['new'], 16) for x in alloc_sites},
                                  {'.?AVC_BasePlayer@@': M.T_PLAYER + tsizes[M.T_PLAYER],
                                   '.?AVC_Witch@@': M.T_WITCH + tsizes[M.T_WITCH]})
    assert not fac_bad, fac_bad
    assert len(fac_rep) == 12, sorted(fac_rep)   # 12 owning classes, 13 factories (C_BasePlayer has two)
    assert (PLAYER_CLASSES_ALL := set(M.PLAYER_CLASSES) | set(M.WITCH_CLASSES)) <= set(fac_rep),         sorted(PLAYER_CLASSES_ALL - set(fac_rep))
    for x in alloc_sites:     # each factory makes one allocation (the M6 one) before constructing
        f_, fn_ = SFAC.prove.func_of(int(x['site'], 16))
        n_ = sum(1 for i_ in fn_.ins.values() if i_.mnemonic == 'call' and i_.op_str == h(ALLOC))
        assert n_ == 1, (x['site'], n_)
    report['factory_proof'] = fac_rep
    # factory completeness: every call/jmp to a player/Witch ctor preceded (within 0x30 bytes) by an allocation
    # call must be one of the M6 sites; other references are constructor chaining (derived ctors)
    ctor_refs = {}
    m6_push = {va for va, _, _ in M6}
    alloc_calls = set(calls.get(ALLOC, []))
    for ct, nm in PLAYER_CTORS.items():
        refs = []
        for site in calls.get(ct, []):
            f = cl.im.func_of(site)
            ac = [c for c in alloc_calls if site - 0x30 <= c < site]
            listed = bool(ac) and all((c - 5) in m6_push for c in ac)
            refs.append(dict(site=h(site), fn=h(f or 0), allocation_site=h(ac[0] - 5) if ac else None,
                             listed_in_M6=listed))
            if ac and not listed:
                report['blockers'].append(dict(what='player/Witch allocation not in M6', site=h(site), ctor=nm))
        ctor_refs[nm] = refs
    report['ctor_refs'] = ctor_refs

    # ---- M7 guards
    guard_recs = []
    for g in GUARDS:
        fn = cl.func(g['fn'])
        if g['kind'] == 'cap':
            sites = sorted(a for a, i in fn.ins.items() if i.mnemonic == 'call' and i.op_str == '0x101b2bf0')
            assert sites, g['id']
            others = [h(a) for a, i in fn.ins.items() if i.mnemonic == 'mov' and i.op_str.endswith(('+ 0x214]', '+ 0x218]'))]
            assert not others, (g['id'], 'engine First/NextValid used directly', others)
            for k, site in enumerate(sites):
                ctr = em.ctr(f"M7 loop cap {g['id']} {h(site)}")
                w, asm = guard_cap(cl, fn, site, ctr, win_c, g)
                code, fixups, labels = asm.assemble()
                va = w[0].address
                n = sum(i.size for i in w)
                win_c.reserve(va, va + n, 'M7 ' + g['id'])
                em.add('M7', cl, va, n, tramp=(asm, code, fixups, labels), tid=f"M7.{g['id']}.{h(va)}",
                       stage=g.get('stage', ('P1.1', 'P1.2')), note=g['what'] + f' (NextValid call {h(site)})',
                       probe=f"counter CTR[{ctr}]: P1.1 0 (slots 2-3 are not valid at cap 2); P1.2 one hit per loop "
                             f"pass with player 3 present; ud2 = slot outside 0..3")
                guard_recs.append(dict(id=g['id'], fn=h(g['fn']), patch_at=h(va), len=n, kind='cap',
                                       after_call=h(site), stolen=[f'{i.mnemonic} {i.op_str}' for i in w]))
            continue
        ctr = em.ctr(f"M7 guard {g['id']}")
        if g['kind'] == 'entry':
            w, asm = guard_entry(cl, fn, g, ctr, win_c)
        elif g['kind'] == 'param':
            w, asm = guard_param(cl, fn, g, ctr, win_c)
        else:
            w, asm = guard_loop(cl, fn, g, ctr, win_c)
        code, fixups, labels = asm.assemble()
        va = w[0].address
        n = sum(i.size for i in w)
        win_c.reserve(va, va + n, 'M7 ' + g['id'])
        tid = f"M7.{g['id']}.{h(va)}"
        em.add('M7', cl, va, n, tramp=(asm, code, fixups, labels), tid=tid, note=g['what'],
               probe=f"counter CTR[{ctr}]: hits only with slot 2 in P1.2 (0 in P1.1); ud2 = slot outside 0..3")
        guard_recs.append(dict(id=g['id'], fn=h(g['fn']), patch_at=h(va), len=n, kind=g['kind'],
                               stolen=[f'{i.mnemonic} {i.op_str}' for i in w]))
    # guard coverage: a function is "under a guard" when it is a guard, or it is not address-taken (no reloc /
    # vtable reference) and every direct caller is under a guard (call-graph dominance, fixpoint). For a guard of
    # kind 'loop' only the function itself counts (its loop body is guarded, not its callees' other callers).
    def guard_reach(gset):
        reach, work = set(), list(gset)
        while work:                               # all direct-call descendants of the guards
            f = work.pop()
            if f in reach:
                continue
            reach.add(f)
            try:
                fn = cl.func(f)
            except Exception:
                continue
            for a_, i in fn.ins.items():
                if i.mnemonic == 'call' and i.operands[0].type == X.X86_OP_IMM:
                    work.append(i.operands[0].imm & 0xffffffff)
        changed = True
        while changed:                            # greatest fixpoint: drop anything with an unguarded way in
            changed = False
            for t in sorted(reach - gset):
                callers = {cl.im.func_of(c) for c in calls.get(t, [])}
                if cl.rel.refs(t, t + 1) or cl.classes(t) or not callers or not callers <= reach:
                    reach.discard(t)
                    changed = True
        return reach
    gset = {g['fn'] for g in GUARDS}
    reach = guard_reach(gset)
    # run 12: functions reached only through cap_run guards (G3-G10) run slot 2 in P1.2: they are not "disabled"
    reach_skip = guard_reach({g['fn'] for g in GUARDS if not g.get('cap_run')})
    report['guarded_functions'] = sorted(h(x) for x in reach)
    gcov = {}
    for gname, lst in guard_funcs.items():
        gcov[gname] = [dict(fn=f, at=a, insn=t, under_guard=int(f, 16) in reach) for f, a, t in lst]
        for x in gcov[gname]:
            if not x['under_guard']:
                report['open'].append(dict(what='guard-group access outside the direct-call tree of the guards', **x))
    # run 10: the C_ColorCorrection per-slot block (M4C) is rewritten only in 0x1006dbc0 / 0x1006dd20 (+ ctor):
    # no other function may index the GUARD_FADE members by slot
    assert {x['fn'] for x in gcov.get('GUARD_FADE', [])} == {'0x1006dbc0', '0x1006dd20'}, gcov.get('GUARD_FADE')

    # ---- coverage review of slot-derived accesses that are neither M1/M2, M4, M5-covered nor guarded
    review = collections.OrderedDict()
    for x in unknown:
        xc, fva = x['cls'], int(x['fn'], 16)
        stride = x['val'].split(' + ')[0]
        if xc.get('kind') == 'NONLINEAR':
            key = ('REVIEW', 'non-linear slot-derived address (bit-array word index slot>>5, stack array or '
                             'loop-carried pointer)', x['fn'])
        elif fva in reach:
            key = ('OK', 'under an M7 guard (direct-call tree)', x['fn'])
        elif fva in FIRSTVALID_ONLY:
            fn_ = cl.func(fva)
            assert not any(i.op_str == '0x101b2bf0' or i.op_str.endswith(('+ 0x1f8]', '+ 0x214]', '+ 0x218]'))
                           for i in fn_.ins.values()), hex(fva)
            assert cl.bytes_at(0x101b2ac0, 3) == bytes.fromhex('33c0c3')
            key = ('OK', FIRSTVALID_ONLY[fva], x['fn'])
        elif fva in REVIEW_FUNCS:
            key = ('REVIEW', REVIEW_FUNCS[fva], x['fn'])
        elif xc.get('mode') in ('absolute', 'this-singleton'):
            p = [int(v, 16) for v in xc.get('pos', [])]
            ok = [r for r in KNOWN_OK_ABS if p and all(r[0] <= v < r[1] for v in p)]
            rv = [REVIEW_ABS[v] for v in p if v in REVIEW_ABS]
            if ok:
                key = ('OK', ok[0][2], x['fn'])
            elif rv:
                key = ('REVIEW', rv[0], x['fn'])
            else:
                key = ('BLOCKER', 'slot-indexed GLOBAL not in the M1 set (overflows for slot >= 2)',
                       f"{x['fn']} {stride}")
        else:
            key = ('BLOCKER', 'slot-indexed MEMBER array of an object without split storage', f"{x['fn']} {stride}")
        review.setdefault(key, []).append(dict(at=x['at'], insn=x['insn'], val=x['val'],
                                               pos=xc.get('pos', [])[:1]))
    report['coverage_review'] = [dict(verdict=k[0], what=k[1], where=k[2], count=len(v), samples=v[:6])
                                 for k, v in review.items()]
    for r_ in report['coverage_review']:
        if r_['verdict'] == 'BLOCKER':
            report['blockers'].append(dict(what='coverage: ' + r_['what'], where=r_['where'], count=r_['count'],
                                           samples=r_['samples'][:3]))
    # second loop-bound compares in M3 functions (the 0x101b2bf7 kind of gap)
    m3_imm = {int(e['va'], 16) for e in merged if e['kind'] == 'immediate'}
    second = []
    for e in merged:
        if e['kind'] != 'immediate' or e['module'] != 'client.dll' or 'func' not in e:
            continue
        try:
            fn = cl.func(int(e['func'], 16))
        except Exception:
            continue
        for a, i in fn.ins.items():
            if i.mnemonic == 'cmp' and len(i.operands) == 2 and i.operands[1].type == X.X86_OP_IMM and \
                    i.operands[1].imm == 2 and a not in m3_imm and a not in {x[0] for x in M3S}:
                second.append(dict(func=e['func'], at=h(a), insn=f'{i.mnemonic} {i.op_str}', m3_loop=e['va']))
    seen_ = set()
    report['m3_other_cmp2'] = [x for x in second if not (x['at'] in seen_ or seen_.add(x['at']))]

    # ---- M8 server hooks
    # the `push 1` before `call 0x100253a0` is the second argument of engine vf117 only if 0x100253a0 takes no
    # stack argument: assert every ret is plain and it never reads [esp+4]/[ebp+8]
    fe = sv.func(0x100253a0)
    assert all(i.mnemonic != 'ret' or not i.operands for i in fe.ins.values()), 'entindex has ret n'
    assert not any('esp + 4]' in i.op_str or 'ebp + 8]' in i.op_str for i in fe.ins.values()), 'entindex reads args'
    report['m8_callee_check'] = '0x100253a0 (CBaseEntity::entindex: (edict - base) >> 4): plain ret, no stack args'
    fn = sv.func(0x100f24a0)
    hlp = 'DLL_HELPER_SvSetupVisExtraSplit'
    w, asm = hook_call(sv, fn, 0x100f2643, [
        (A.enc_push('esi'), ('push', 'esi')),
        (b'\x8d\x85\xbc\xef\xff\xff', ('lea', 'eax, [ebp - 0x1044]')),
        (A.enc_push('eax'), ('push', 'eax'))], hlp, 2, win_s)
    code, fixups, labels = asm.assemble()
    n = sum(i.size for i in w)
    win_s.reserve(0x100f2643, 0x100f2643 + n, 'M8a')
    em.add('M8', sv, 0x100f2643, n, tramp=(asm, code, fixups, labels), tid='M8.ClientSetupVisibility',
           stage=['P1.1', 'P1.2'], note='CServerGameClients::ClientSetupVisibility 0x100f24a0: before the original '
           'slot-1 block, call the helper for split slots 2..3 (the original slot-1 code still runs)',
           probe='P1.2: player 3 sees entities near player 3 when far from players 1/2')
    fn = sv.func(0x1016b380)
    hlp2 = 'DLL_HELPER_Vf345ExtraSplit'
    w, asm = hook_call(sv, fn, 0x1016b3d9, [(A.enc_push('esi'), ('push', 'esi'))], hlp2, 1, win_s)
    code, fixups, labels = asm.assemble()
    n = sum(i.size for i in w)
    win_s.reserve(0x1016b3d9, 0x1016b3d9 + n, 'M8b')
    em.add('M8', sv, 0x1016b3d9, n, tramp=(asm, code, fixups, labels), tid='M8.Vf345',
           note='CBasePlayer vf345 0x1016b380: before the original slot-1 block (0x1016b3d9..0x1016b462), call the '
           'helper for split slots 2..3', probe='as M8.ClientSetupVisibility')

    # ---- M9 server cap for P1.2
    va = 0x100eec40
    assert sv.bytes_at(va, 6) == bytes.fromhex('b802000000c3')
    em.add('M9', sv, va, 6, raw=bytes.fromhex('b803000000c3'), tid='M9.cap3', stage=['P1.2', 'FINAL'],
           depends=['M1', 'M2', 'M3', 'M3S', 'M4', 'M5', 'M6', 'M7', 'M8'],
           note='GetMaxSplitscreenPlayers 2 -> 3 (P1.2), 4 (FINAL). v2 entry 2->4 is not used.',
           probe='engine reports 3 (P1.2) / 4 (FINAL) split users')
    em.entries[-1]['replacement_by_stage'] = {'P1.2': 'b803000000c3', 'FINAL': 'b804000000c3'}

    # ---- P1.2 prerequisites (stage P1.2/FINAL only; P1.1 bytes are unchanged)
    def p12_raw(group, va_, old, new, tid, note, by_stage=None):
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        assert cl.bytes_at(va_, len(old)) == old and len(old) == len(new), (tid, cl.bytes_at(va_, len(old)).hex())
        o_ = win_c.collides(va_, va_ + len(old))
        assert o_ is None, (tid, o_)
        win_c.reserve(va_, va_ + len(old), tid)
        em.add(group, cl, va_, len(old), raw=new, tid=tid, stage=('P1.2', 'FINAL'), note=note, probe='none (immediate)')
        if by_stage:
            em.entries[-1]['replacement_by_stage'] = by_stage

    # M10: 0x101540f0 keeps float[2] at [ebp-0x170], int[2] at [ebp-0x168] and VMatrix[2] at [ebp-0x84], indexed by
    # the First/NextValid slot (no other references to those bytes; asserted). Slot 2 would overwrite -0x168, -0x160
    # and the cookie/return address. Grow the frame by 0x120 and move the three arrays to 4-element space below it.
    f10 = cl.func(0x101540f0)
    refs10 = sorted(a for a, i in f10.ins.items() if any(t in i.op_str for t in (
        '- 0x170]', '- 0x16c]', '- 0x168]', '- 0x164]', '- 0x84]', '- 0x17c]')) or
        i.op_str == 'esp, 0x170')
    m10 = {0x101540f3: ('81ec70010000', '81ec90020000', 'sub esp,0x170 -> 0x290'),
           0x10154133: ('8984b598feffff', '8984b580feffff', 'int[slot] -0x168 -> -0x180'),
           0x10154399: ('8b9cb598feffff', '8b9cb580feffff', 'int[slot] -0x168 -> -0x180'),
           0x10154457: ('8b84b598feffff', '8b84b580feffff', 'int[slot] -0x168 -> -0x180'),
           0x101543df: ('d99cb590feffff', 'd99cb570feffff', 'float[slot] -0x170 -> -0x190'),
           0x10154450: ('d984b590feffff', 'd984b570feffff', 'float[slot] -0x170 -> -0x190'),
           0x101543ab: ('8d84057cffffff', '8d840570fdffff', 'VMatrix[slot] -0x84 -> -0x290'),
           0x10154467: ('8d940d7cffffff', '8d940d70fdffff', 'VMatrix[slot] -0x84 -> -0x290'),
           0x10154517: ('8da584feffff', '8da564fdffff', 'epilogue lea esp,[ebp-0x17c] -> [ebp-0x29c]')}
    assert refs10 == sorted(m10), ([h(x) for x in refs10], 'M10: other references to the moved frame bytes')
    assert sum(1 for i in f10.ins.values() if i.mnemonic == 'ret') == 1
    for va_, (old, new, why_) in sorted(m10.items()):
        p12_raw('M10', va_, old, new, f'M10.{h(va_)}', '0x101540f0 frame re-layout: ' + why_)

    # M3P: the static ctor of 0x1072cec0 (0x104fb8f0) and its atexit dtor (0x1051e380) build/destroy 2 objects with
    # vtables (zero is not a valid object). Stage their [ebp-4] counters with the cap: 2 / 3 / 4 elements.
    for va_ in (0x104fb8f9, 0x1051e387):
        p12_raw('M3P', va_, 'c745fc01000000', 'c745fc02000000', f'M3P.{h(va_)}',
                ('ctor' if va_ < 0x10510000 else 'dtor') + ' counter of 0x1072cec0[]: 1 -> cap-1 (dec/jns)',
                by_stage={'P1.2': 'c745fc02000000', 'FINAL': 'c745fc03000000'})

    # INIT: CViewRender init 0x101b9e80 loops 2 slots (`cmp esi,0x18`). Its body writes, per element, 7 Vector M1
    # arrays with 0.0 (= the zeroed M1 store, nothing to do), the M1 matrix array 0x107a2680[i] via 0x10366060 and
    # VR_444 [this+0x444+i*0x18] = {-1,-1,0,0.0,0.0,0} with the raw loop index (widening it would write this+0x474).
    # At loop exit copy element 1 to element 2: matrix store +0x40 -> +0x80, VR_444 element 1 -> its slot-2 side copy.
    fi = cl.func(0x101b9e80)
    assert cl.bytes_at(0x101ba05f, 9).hex() == '83fe180f8c18ffffff' and fi.ins[0x101ba068].mnemonic == 'pop'
    w, why = win_c.take(fi, 0x101ba05f)
    assert w is not None, why
    asm = A.Asm(cl.mb)
    asm.copy(w[0], cl.relocs_in(w[0].address, w[0].size))         # cmp esi, 0x18
    asm.copy(w[1], cl.relocs_in(w[1].address, w[1].size))         # jl loop (widened, back into the function)
    g444 = M.group_by_name('VR_444')
    for k_ in range(2, TRAP_N):                                   # P4: every element 2..cap-1 (FINAL: 2 and 3)
        asm.raw(b'\xbe\0\0\0\0', ('mov', 'esi, SYM'), [A.fx(1, 'abs32', [['STORE:0x107a2680', 1]], 0x40)])
        asm.raw(b'\xbf\0\0\0\0', ('mov', 'edi, SYM'), [A.fx(1, 'abs32', [['STORE:0x107a2680', 1]], 0x40 * k_)])
        asm.raw(b'\xb9\x10\0\0\0', ('mov', 'ecx, 0x10'))
        asm.raw(b'\xf3\xa5', ('rep movsd', 'dword ptr es:[edi], dword ptr [esi]'))
        asm.raw(b'\xbe\0\0\0\0', ('mov', 'esi, SYM'),
                [A.fx(1, 'abs32', [[cl.mb, 1]], g444['va'] - PREF + g444['lo'] + g444['S'])])
        asm.raw(b'\xbf\0\0\0\0', ('mov', 'edi, SYM'),
                [A.fx(1, 'abs32', [['SIDE_ARENA', 1]], al['VR_444']['side_off'] + (k_ - 2) * g444['S'])])
        asm.raw(b'\xb9\x06\0\0\0', ('mov', 'ecx, 6'))
        asm.raw(b'\xf3\xa5', ('rep movsd', 'dword ptr es:[edi], dword ptr [esi]'))
    asm.jmp(([[cl.mb, 1]], 0x101ba068 - PREF))
    code, fixups, labels = asm.assemble()
    n = sum(i.size for i in w)
    win_c.reserve(0x101ba05f, 0x101ba05f + n, 'INIT CViewRender')
    em.add('INIT', cl, 0x101ba05f, n, tramp=(asm, code, fixups, labels), tid='INIT.0x101b9e80', stage=['P1.2'],
           note='CViewRender init 0x101b9e80 exit: copy element 1 -> 2 of the matrix array 0x107a2680 (M1 store) and '
                'of VR_444 (side arena); the init values do not depend on the index (constants / 0x10366060(ptr))',
           probe='side-arena VR_444 slot 2 = {-1,-1,0,0,0,0} after init')

    # ---- P1.2 run 2: start state of elements 2..cap-1 (tools/specgen_init.py). The DLL patches before DllMain, so
    # every initializer runs on the store; elements 2..cap-1 start at zero and must get what element 1 gets.
    import specgen_init as SI
    blocks_i = SI.blocks_of(v2['entries'])
    LAZY = 0x101c826e          # lazy static init of [0x107a51e0,+0x98) in 0x101c81a0 (fixed below)
    bound_i = {int(r['site'], 16) for e in v2['entries'] if e['kind'] == 'redirect_range'
               for r in e['end_ptr_sites'] + e.get('bias_sites', [])} | \
              {int(e['va'], 16) for e in v2['entries'] if e['kind'] == 'immediate'} | {0x104fb8f9, 0x1051e387} | \
              {0x1006969d, 0x1026103c}   # P1.2 M3L slot loops staged below (run 6)
    if 'init' not in _SI_MEMO:
        _SI_MEMO['init'] = SI.analyse(cl, blocks_i, bound_i)
    rep_i, probs_i, unrolled = _SI_MEMO['init']
    # the only gap besides the unrolled stores: the walk of 0x101c81a0 (its counter is a register, fixed below)
    assert [p_[:2] for p_ in probs_i] == [('walking pointer passed to a callee without a redirected loop bound',
                                           '0x101c82a9')], probs_i
    assert sorted(unrolled) == [0x10506520, 0x10507a60], sorted(h(x) for x in unrolled)
    # M2 objects: the only fixed writes are single state (g_Input vtable at ctor / dtor, the frustum-set header)
    assert sorted((w['at'], w['els'][0][0]) for w in rep_i['fixed_writes'] if w['block'] in ('0x107b23d0', '0x107a5f10')) \
        == [('0x10131070', None), ('0x10508981', None), ('0x1050d53f', None)], rep_i['fixed_writes']
    # indexed / unknown-offset writes inside a loop whose bound is not redirected (non-zero value): none. The one
    # found before run 6 (0x1006961b, C_BasePlayer dtor s_pLocalPlayer[slot] clear) is fixed by M3L.0x1006969d below.
    assert [x['at'] for x in rep_i['indexed_in_loops'] if x['bound'] is None] == [], rep_i['indexed_in_loops']
    assert sorted((x['block'], x['value']) for x in unrolled[0x10506520]) == [(0x107a1ec0, 0x10586934)]
    assert sorted((x['block'], x['value']) for x in unrolled[0x10507a60]) == [
        (0x107a349c, 0x3f800000), (0x107a34a4, 0x3f800000), (0x107a34bc, 0x3f8ccccd), (0x107a34c4, 0x3f4ccccd)]
    report['p12_init_state'] = dict(rep_i, unrolled={h(f): [dict(x, block=h(x['block']), value=h(x['value']),
                                                                 at=h(x['at'])) for x in l]
                                                     for f, l in unrolled.items()},
                                    problems=[list(map(str, p_)) for p_ in probs_i],
                                    fixed=['INIT.0x10506520', 'INIT.0x10507a60', 'INIT.0x101c81a0'])
    cap_i = TRAP_N            # P4: the build's cap (3 = P1.2 build, 4 = P1.1-default / FINAL)

    def eax_free_after(fn_, a_):
        """eax is written before it is read on the straight-line run from a_ (the trampoline may clobber it)."""
        while a_ in fn_.ins:
            j = fn_.ins[a_]
            rd, wr = j.regs_access()
            if j.mnemonic == 'xor' and j.op_str == 'eax, eax':
                return True                                     # zeroing idiom: a write, no read of the value
            if any(F.reg_of(j, q) == 'eax' for q in rd):
                return False
            if any(F.reg_of(j, q) == 'eax' for q in wr):
                return True
            if j.mnemonic.startswith('j') or j.mnemonic in ('call', 'ret'):
                return False
            a_ += j.size
        return False
    # unrolled initializers: at entry write the element-1 constant of each field into elements 2..cap-1, then run
    # the function. Valid because (asserted by specgen_init) element 0 gets the same constant, the constant is not
    # inside any block window (no self- or index-dependent pointer), and the store element starts at zero.
    for f_, items in sorted(unrolled.items()):
        fn_ = cl.func(f_)
        w, why = win_c.take(fn_, f_)
        assert w is not None, why
        n = sum(i.size for i in w)
        assert eax_free_after(fn_, f_ + n), h(f_)
        asm = A.Asm(cl.mb)
        for x in sorted(items, key=lambda x: (x['block'], x['field'])):
            if x['reloc']:
                asm.raw(b'\xb8\0\0\0\0', ('mov', 'eax, SYM'), [A.fx(1, 'abs32', [[cl.mb, 1]], x['value'] - PREF)])
            else:
                asm.raw(b'\xb8' + struct.pack('<I', x['value']), ('mov', 'eax, ' + A.h(x['value'])))
            STORE_SAMPLE.add(x['block'])
            for k in range(2, cap_i):
                asm.raw(b'\xa3\0\0\0\0', ('mov', 'dword ptr [SYM], eax'),
                        [A.fx(1, 'abs32', [['STORE:' + h(x['block']), 1]], x['abase'] + k * x['stride'] + x['field'])])
        for i in w:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        asm.jmp(([[cl.mb, 1]], f_ + n - PREF))
        code, fixups, labels = asm.assemble()
        win_c.reserve(f_, f_ + n, 'INIT ' + h(f_))
        em.add('INIT', cl, f_, n, tramp=(asm, code, fixups, labels), tid='INIT.' + h(f_), stage=['P1.2'],
               note="unrolled initializer %s writes elements 0-1 only: write element 1's constants to element 2 "
                    "(%s)" % (h(f_), ', '.join('%s+%#x=%s' % (h(x['block']), x['field'], h(x['value'])) for x in items)),
               probe='store element 2 of %s holds the element-1 constants after static init'
                     % ', '.join(sorted({h(x['block']) for x in items})))
    # lazy static init in 0x101c81a0: `test [0x107a5278],cl; jne; or [0x107a5278],ecx; mov [ebp-0x3c],ecx` with
    # ecx = 1 (guard bit, 0x101c81e0) doubles as the dec/jns counter of the element walk over [0x107a51e0,+0x98)
    # (stride 0x4c: zero 6 floats + 0x103605d0(esi+4) = memset + 1.0 diagonal). The counter is not an immediate
    # (M3 misses it): stage it to cap-1 so the walk builds `cap` elements. 0x107a5278 is the guard, not an end bound.
    fz = cl.func(0x101c81a0)
    assert cl.bytes_at(LAZY, 9).hex() == '090d78527a10894dc4' and fz.ins[0x101c8277].bytes.hex() == 'bef4517a10'
    assert SI.value_of(cl, fz, fz.ins[0x101c8274], fz.ins[0x101c8274].operands[1])[:2] == ('imm', 1)
    assert cl.bytes_at(0x101c82b1, 8).hex() == '83c64cff4dc479c7'         # add esi,0x4c; dec [ebp-0x3c]; jns
    assert not any(e['lo'] == '0x107a51e0' and (e['end_ptr_sites'] or e.get('bias_sites'))
                   for e in v2['entries'] if e['kind'] == 'redirect_range')
    w, why = win_c.take(fz, LAZY, need=9)
    assert w is not None and [i.address for i in w] == [LAZY, 0x101c8274], why
    asm = A.Asm(cl.mb)
    asm.copy(w[0], cl.relocs_in(w[0].address, w[0].size))                  # or [guard], ecx
    asm.raw(b'\xc7\x45\xc4' + struct.pack('<I', cap_i - 1), ('mov', 'dword ptr [ebp - 0x3c], %d' % (cap_i - 1)))
    asm.jmp(([[cl.mb, 1]], 0x101c8277 - PREF))
    code, fixups, labels = asm.assemble()
    win_c.reserve(LAZY, LAZY + 9, 'INIT 0x101c81a0')
    em.add('INIT', cl, LAZY, 9, tramp=(asm, code, fixups, labels), tid='INIT.0x101c81a0', stage=['P1.2'],
           note='lazy static init of [0x107a51e0,+0x98) (stride 0x4c, diagonal-1.0 init per element): walk counter '
                '[ebp-0x3c] = ecx (1, the guard bit) -> cap-1 = %d' % (cap_i - 1),
           probe='store element 2 of 0x107a51e0 initialised (diagonal 1.0) after first use')
    # with the staged counter init (0x101c8274, now inside the INIT window) as its bound the walk is accepted
    assert (SI.loop_bound(fz, type('T', (), {'ev': {'cmp': []}})(), 0x101c82a9, {0x101c8274}) or '').startswith(
        'loop 101c8280-101c82b7: counter'), 'lazy-init walk bound'

    # ---- P1.2 run 4: constructor initialisation of the M4 entity-tail groups (tools/specgen_tails.py). M6
    # allocates the tail zeroed; a group whose elements 0-1 get anything but 0 in the constructors needs its tail
    # elements (slots 2..cap-1, at player/witch + T + tail_off + (slot-2)*stride) initialised the same way.
    import specgen_tails as ST
    G_t = ST.groups_of(dict(entity_tail=dict(groups={
        k: dict(T=h(v['T']), tail_off=h(v['toff']), size=h(v['size']),
                entity_range=h(M.group_by_name(k)['lo']) + '-' + h(M.group_by_name(k)['hi'])) for k, v in tl.items()})))
    TP_CTOR = 0x1025be90
    ctors_t = {'player': [(0x10069eb0, 'C_BasePlayer'), (0x10224ed0, 'C_CSPlayer'), (TP_CTOR, 'C_TerrorPlayer')],
               'witch': [(0x10317a10, 'C_Witch')]}
    facs_t = sorted({SFAC.prove.func_of(int(x['site'], 16))[0] for x in alloc_sites})
    assert len(facs_t) == 13 and None not in facs_t, facs_t
    if 'tails' not in _SI_MEMO:
        _SI_MEMO['tails'] = ST.analyse(cl, G_t, ctors_t, facs_t)
    tail_rep, tail_untracked, tail_unk = _SI_MEMO['tails']
    assert not tail_untracked and not tail_unk, (tail_untracked, tail_unk)
    nz = {k for k, v in tail_rep.items() if v['cls'] == 'NONZERO'}
    assert nz == {'TP_LABEL', 'CS_NODES'}, nz
    # CS_NODES (reviewed, C): its only non-zero item is `push edi; call 0x100325e0` (list unlink of element 1) at
    # 0x102252ac, guarded by `mov eax,[edi+8]; cmp eax,ebx; je` with [edi+8] = element 1 +8 = [esi+0x19fc] set to
    # ebx = 0 at 0x102250d6 in the same constructor: not taken at construction. Every write stores 0.
    assert [w['at'] for w in tail_rep['CS_NODES']['writes'] if w['kind'] in ('arg', 'this-call')] == ['0x102252ac']
    assert all(w['val'][:2] == ['imm', '0x0'] for w in tail_rep['CS_NODES']['writes'] if w['kind'] == 'fixed')
    assert cl.bytes_at(0x1022529e, 7).hex() == '8b47083bc3740f' and cl.bytes_at(0x102250d6, 6).hex() == '899efc190000'
    # TP_LABEL: elements are built by the C_TerrorPlayer constructor loop 0x1025c560 (`mov [ebp-8],1 ... dec; jns`,
    # 2 iterations, stride 0x18): per element +8 and +0x10 an embedded timer {vtable 0x1059e9e4, -1.0f}; its
    # vtable call [vt+4] (0x10223da0) is `ret 4` (no effect). +0 / +4 are 0 (0x1025c937.., ebx = 0).
    tpl = tail_rep['TP_LABEL']
    assert tpl['nonzero_ctors'] == ['C_TerrorPlayer']
    assert cl.bytes_at(0x1025c554, 7).hex() == 'c745f801000000' and cl.bytes_at(0x1025c5a3, 9).hex() == \
        '8345fc18ff4df879b4'                                               # add [ebp-4],0x18; dec [ebp-8]; jns
    assert cl.bytes_at(0x10223da0, 3).hex() == 'c20400' and cl.im.u32(0x1059e9e4 + 4) == 0x10223da0
    consts = {}
    for w in tpl['writes']:
        if w['kind'] == 'fixed' and w['val'][:2] != ['imm', '0x0']:
            assert w['element'] == 0 and 0x1025c560 <= int(w['at'], 16) <= 0x1025c5aa, w   # inside the 2-trip loop
            consts[int(w['field'], 16)] = int(w['val'][1], 16)
        elif w['kind'] in ('this-call', 'arg'):
            assert int(w['at'], 16) in (0x1025c581, 0x1025c5a1), w                         # the no-op vt+4 calls
        else:
            assert w['val'][:2] == ['imm', '0x0'], w
    assert consts == {8: 0x1059e9e4, 0xc: 0xbf800000, 0x10: 0x1059e9e4, 0x14: 0xbf800000}, consts
    report['p12_tail_init'] = dict(groups={k: dict(cls=v['cls'], lo=h(v['lo']), stride=h(v['stride']),
                                                   tail=h(v['tail']), writes=v['writes'])
                                           for k, v in tail_rep.items()},
                                   fixed='INIT.0x1025cb3c (TP_LABEL slot-2 tail element)')
    # fix: at the C_TerrorPlayer constructor epilogue (eax = esi = this, 0x1025cb30) write the constants into the
    # tail element of every slot 2..cap-1. this is the complete object: TP_LABEL's offsets and T are relative to it
    # (C_TerrorPlayer and its subclasses keep C_BasePlayer at offset 0; the M4 tail is at player + T).
    EPI = 0x1025cb3c
    ft = cl.func(TP_CTOR)
    assert cl.bytes_at(0x1025cb30, 0x13).hex() == '8bc63bca7406899ec01a00005f5e5b8be55dc3'
    w, why = win_c.take(ft, EPI)
    assert w is not None and sum(i.size for i in w) == 5, why
    asm = A.Asm(cl.mb)
    for k in range(2, TRAP_N):
        el = tpl['tail'] + (k - 2) * tpl['stride']
        for f_, v_ in sorted(consts.items()):
            d_ = el + f_
            if v_ == 0x1059e9e4:
                asm.raw(b'\xc7\x80' + struct.pack('<I', d_) + b'\0\0\0\0', ('mov', 'dword ptr [eax + %s], SYM' % A.h(d_)),
                        [A.fx(6, 'abs32', [[cl.mb, 1]], v_ - PREF)])
            else:
                asm.raw(b'\xc7\x80' + struct.pack('<II', d_, v_), ('mov', 'dword ptr [eax + %s], %s' % (A.h(d_), A.h(v_))))
    for i in w:
        asm.copy(i, cl.relocs_in(i.address, i.size))
    asm.jmp(([[cl.mb, 1]], EPI + 5 - PREF))
    code, fixups, labels = asm.assemble()
    win_c.reserve(EPI, EPI + 5, 'INIT C_TerrorPlayer tail')
    em.add('INIT', cl, EPI, 5, tramp=(asm, code, fixups, labels), tid='INIT.0x1025cb3c', stage=['P1.2'],
           note='C_TerrorPlayer ctor epilogue: TP_LABEL tail element (player+0x2950) of slot 2 gets the two embedded '
                'timers its elements 0-1 get from the ctor loop 0x1025c560 (vtable 0x1059e9e4, -1.0f at +8/+0xc, '
                '+0x10/+0x14); every other field of every M4 group starts at 0 (specgen_tails)',
           probe='[player+0x2958] = vtable 0x1059e9e4 after construction')

    # ---- P1.2 run 6 (B): constructor initialisation of the side-arena groups (singleton per-slot arrays whose
    # slots 2-3 live in the zeroed side arena). Same rule as the M4 tails: a group whose elements 0-1 get anything
    # but 0 from the object's constructor needs its slot-2 element initialised the same way.
    side_ctors = {'0x107b2e18': ('pred', 0x1017c9d0, 'CPrediction ctor'),
                  '0x107c64e0': ('vr', 0x1022e580, 'CViewRender ctor'),
                  '0x107c5d20': ('rag', 0x10285330, '0x107c5d20 ctor')}
    for obj_, (o_, c_, _) in side_ctors.items():        # the static initializer: `mov ecx, obj; call|jmp ctor`
        assert any(cl.bytes_at(s_ - 1, 1) == b'\xb9' and cl.im.dis(s_ + 4, 8)[0].op_str == h(c_)
                   for s_, t_, k_ in cl.rel.refs(int(obj_, 16), int(obj_, 16) + 1) if k_), obj_
    G_s = {}
    for k_, g_ in al.items():
        gv = M.group_by_name(k_)
        G_s[k_] = dict(lo=gv['lo'], hi=gv['lo'] + 2 * gv['S'], stride=gv['S'], tail=g_['side_off'],
                       owner=side_ctors[h(gv['va'])][0])
    if 'side' not in _SI_MEMO:
        _SI_MEMO['side'] = ST.analyse(cl, G_s, {o_: [(c_, nm_)] for o_, c_, nm_ in side_ctors.values()},
                                      [0x1050db00, 0x10514080, 0x10513ab5])
    side_rep, side_untr, side_unk = _SI_MEMO['side']
    assert not side_untr and not side_unk, (side_untr, side_unk)
    assert {k_ for k_, v_ in side_rep.items() if v_['cls'] == 'NONZERO'} == {'VR_USERVIEW'}, \
        {k_: v_['cls'] for k_, v_ in side_rep.items()}
    # VR_USERVIEW = CViewRender m_UserView[2] (CViewSetup, +0x4, 0xd0): 0x101cb470 (called by the CViewRender ctor)
    # writes the same constants into both elements (DOF distances 20/100/250/1000, radii 10/5, int 2 at +0x84,
    # byte 4 at +0xcc); slot 2's element (side arena +side_off) stays 0. Write them there at 0x101cb470's epilogue.
    uv = side_rep['VR_USERVIEW']
    f_el = {}
    for w_ in uv['writes']:
        assert w_['kind'] == 'fixed' and w_['val'][0] == 'imm', w_
        f_el.setdefault(int(w_['field'], 16), {})[w_['element']] = (int(w_['val'][1], 16), w_['txt'].split()[1])
    assert all(set(v_) == {0, 1} and v_[0] == v_[1] for v_ in f_el.values()), f_el      # same in both elements
    uv_c = {f_: v_[0] for f_, v_ in f_el.items() if v_[0][0]}                            # non-zero fields
    assert sorted((f_, v_) for f_, (v_, _) in uv_c.items()) == [
        (0x68, 0x41a00000), (0x6c, 0x42c80000), (0x70, 0x437a0000), (0x74, 0x447a0000), (0x78, 0x41200000),
        (0x7c, 0x40a00000), (0x84, 2), (0xcc, 4)], uv_c
    UVE = 0x101cb7e9
    fu = cl.func(0x101cb470)
    assert cl.bytes_at(UVE, 5).hex() == '8bc65e5bc3'
    w, why = win_c.take(fu, UVE)
    assert w is not None and sum(i.size for i in w) == 5, why
    asm = A.Asm(cl.mb)
    for k in range(2, TRAP_N):
        for f_, (v_, sz_) in sorted(uv_c.items()):
            d_ = al['VR_USERVIEW']['side_off'] + (k - 2) * G_s['VR_USERVIEW']['stride'] + f_
            if sz_ == 'byte':
                asm.raw(b'\xc6\x05\0\0\0\0' + bytes([v_]), ('mov', 'byte ptr [SYM], %s' % A.h(v_)),
                        [A.fx(2, 'abs32', [['SIDE_ARENA', 1]], d_)])
            else:
                asm.raw(b'\xc7\x05\0\0\0\0' + struct.pack('<I', v_), ('mov', 'dword ptr [SYM], %s' % A.h(v_)),
                        [A.fx(2, 'abs32', [['SIDE_ARENA', 1]], d_)])
    for i in w:
        asm.copy(i, cl.relocs_in(i.address, i.size))       # mov eax, esi; pop esi; pop ebx; ret
    code, fixups, labels = asm.assemble()
    win_c.reserve(UVE, UVE + 5, 'INIT VR_USERVIEW')
    em.add('INIT', cl, UVE, 5, tramp=(asm, code, fixups, labels), tid='INIT.0x101cb7e9', stage=['P1.2'],
           note='CViewRender base init 0x101cb470 epilogue: m_UserView[2] (side arena VR_USERVIEW) gets the '
                'non-zero defaults its elements 0-1 get (20,100,250,1000,10,5 floats, +0x84 = 2, +0xcc = 4)',
           probe='side arena VR_USERVIEW slot 2 +0x68 = 20.0f after static init')
    report['p12_side_init'] = {k_: dict(cls=v_['cls'], writes=v_['writes']) for k_, v_ in side_rep.items()}

    # ---- P1.2 run 3: every 2-iteration loop, any counter shape (tools/specgen_loops.py)
    import specgen_loops as SL
    # M3L: per-user loops of CInput (this = g_Input, m_PerUser stride 0xcc) whose counters M3 does not match.
    #   Init_All 0x10134a20: `mov dword ptr [ebp-8],2 ... dec dword ptr [ebp-8]; jne` allocates m_pCommands
    #     (new CUserCmd[150], 0x3394) at +0xb8 and m_pVerifiedCommands (0x35ec) at +0xbc per user (run 3 crash:
    #     user 2's m_pCommands NULL in 0x101341f0).
    #   Shutdown_All 0x10134970: `mov ebx,2 ... dec ebx; jne` frees the same two buffers per user (NULL-checked).
    # Both follow the cap together: 2 / 3 / 4 users (g_Input is moved whole to 0x370 = 4 users, M2).
    for va_, old_, sh_, what_ in ((0x10134a34, 'c745f802000000', 'c745f8', 'Init_All 0x10134a20 per-user alloc'),
                                  (0x101349a9, 'bb02000000', 'bb', 'Shutdown_All 0x10134970 per-user free')):
        p12_raw('M3L', va_, old_, sh_ + '03000000', 'M3L.' + h(va_), what_ + ' countdown 2 -> cap (dec; jne)',
                by_stage={'P1.2': sh_ + '03000000', 'FINAL': sh_ + '04000000'})
    # ---- P1.2 run 6: slot loops over this-relative M4 members that M3/M4 left at 2 (v2 code_sites). Each one that
    # clears or unlinks per-slot state at destruction / reset must also do it for slots 2..cap-1.
    #   (A) C_BasePlayer dtor 0x100695a0, loop 0x10069610 `inc ebx; cmp ebx,2; jl` (0x1006969d): clears
    #       s_pLocalPlayer[slot] (M1 0x10726bd8, store of 4) when it is this, else 0x10021f50 on that player; turns
    #       off the slot's flashlight: BP_FLASH byte [esi+ebx+0x14d8] (M4 group, tail player+0x29e8+(slot-2)) and
    #       0x100ee520(slot) = 0x10754720 + slot*0x38 (M1 range of 4: its lazy init 0x100ee533 is M3 object_count).
    #       Run 6 crash: slot 2's s_pLocalPlayer dangled after changelevel.
    #   (A') C_TerrorPlayer vf52 0x10260fa0, loop 0x10261025 (`cmp edi,2` 0x1026103c): resets the TP_LABEL element
    #       (+0x2810 float / +0x2814 byte, ebx walks by 0x18) and calls 0x1025dce0(slot) (M4-biased, unlinks the
    #       slot's TP_NODES): slot 2's nodes would stay linked into another entity's list.
    # Both: bound -> cap (M3L), the member writes go to the tail for slot >= 2 (M4P trampolines; ud2 for >= cap).
    def m4p_tramp(va_, old_hex, low_parts, high_parts, slot_reg, tid, note):
        fn_ = cl.func(cl_func_of(va_))
        n_ = len(old_hex) // 2
        assert cl.bytes_at(va_, n_).hex() == old_hex, (tid, cl.bytes_at(va_, n_).hex())
        w_, why_ = win_c.take(fn_, va_, need=n_)
        assert w_ is not None and sum(i.size for i in w_) == n_, (tid, why_)
        assert not fn_.flags_live(va_ + n_) or low_parts[-1][1][0] == 'cmp', tid
        asm = A.Asm(cl.mb)
        asm.cmp_imm(slot_reg, 2)
        asm.jcc('l', 'low')
        asm.cmp_imm(slot_reg, TRAP_N)
        asm.jcc('ge', 'trap')
        for b_, exp_ in high_parts:
            asm.raw(b_, exp_)
        asm.jmp(([[cl.mb, 1]], va_ + n_ - PREF))
        asm.label('low')
        for i in w_:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        asm.jmp(([[cl.mb, 1]], va_ + n_ - PREF))
        asm.label('trap')
        asm.raw(b'\x0f\x0b', ('ud2', ''))
        code_, fix_, lab_ = asm.assemble()
        win_c.reserve(va_, va_ + n_, tid)
        em.add('M4P', cl, va_, n_, tramp=(asm, code_, fix_, lab_), tid=tid, stage=['P1.2'], depends=['M4', 'M6'],
               note=note, probe='none (slot >= 2 only inside the staged loop); ud2 = slot >= cap')

    def cl_func_of(va_):
        return {0x1006962e: 0x100695a0, 0x10069692: 0x100695a0, 0x1026102b: 0x10260fa0}[va_]
    g_fl = G_t['BP_FLASH']
    assert (g_fl['lo'], g_fl['stride'], g_fl['tail']) == (0x14d8, 1, 0x29e8)
    fl_b = g_fl['tail'] - 2 * g_fl['stride']                 # [esi + slot + fl_b] = tail element of slot
    fd = cl.func(0x100695a0)
    assert fd.ins[0x1006969c].bytes.hex() == '43' and cl.bytes_at(0x100696a0, 2).hex() == '0f8c' and \
        fd.ins[0x1006960c].bytes.hex() == '33db'
    assert cl.bytes_at(0x10069610, 7).hex() == '8b0c9dd86b7210' and cl.bytes_at(0x10069638, 6).hex() == '53e8e24e0800'
    m4p_tramp(0x1006962e, '80bc1ed814000000', [(None, ('cmp', ''))],
              [(b'\x80\xbc\x1e' + struct.pack('<I', fl_b) + b'\x00', ('cmp', 'byte ptr [esi + ebx + %s], 0' % A.h(fl_b)))],
              'ebx', 'M4P.0x1006962e', 'C_BasePlayer dtor: BP_FLASH byte of slot >= 2 read from the tail')
    m4p_tramp(0x10069692, 'c6841ed814000000', [(None, ('mov', ''))],
              [(b'\xc6\x84\x1e' + struct.pack('<I', fl_b) + b'\x00', ('mov', 'byte ptr [esi + ebx + %s], 0' % A.h(fl_b)))],
              'ebx', 'M4P.0x10069692', 'C_BasePlayer dtor: BP_FLASH byte of slot >= 2 cleared in the tail')
    p12_raw('M3L', 0x1006969d, '83fb02', '83fb03', 'M3L.0x1006969d',
            'C_BasePlayer dtor slot loop (s_pLocalPlayer[slot] clear, flashlight off) 2 -> cap',
            by_stage={'P1.2': '83fb03', 'FINAL': '83fb04'})
    g_lb = G_t['TP_LABEL']
    assert (g_lb['lo'], g_lb['stride'], g_lb['tail']) == (0x2810, 0x18, 0x2950)
    fv = cl.func(0x10260fa0)
    assert cl.bytes_at(0x1026101d, 8).hex() == '33ff8d9e14280000' and cl.bytes_at(0x10261028, 3).hex() == '578bce' \
        and cl.bytes_at(0x10261033, 0xe).hex() == 'e8a8ccffff4783c31883ff027ce4'
    lb_b = g_lb['tail'] - 2 * g_lb['stride']                 # [esi + slot*0x18 + lb_b] = tail element of slot
    m4p_tramp(0x1026102b, 'f30f1143fcc60300', [(None, ('mov', ''))],
              [(b'\x6b\xc7\x18', ('imul', 'eax, edi, 0x18')),
               (b'\xf3\x0f\x11\x84\x06' + struct.pack('<I', lb_b), ('movss', 'dword ptr [esi + eax + %s], xmm0' % A.h(lb_b))),
               (b'\xc6\x84\x06' + struct.pack('<I', lb_b + 4) + b'\x00',
                ('mov', 'byte ptr [esi + eax + %s], 0' % A.h(lb_b + 4)))],
              'edi', 'M4P.0x1026102b', 'C_TerrorPlayer vf52: TP_LABEL element of slot >= 2 reset in the tail '
                                       '(eax is dead here: the next instruction is call 0x1025dce0)')
    p12_raw('M3L', 0x1026103c, '83ff02', '83ff03', 'M3L.0x1026103c',
            'C_TerrorPlayer vf52 slot loop (TP_LABEL reset + 0x1025dce0(slot) unlink) 2 -> cap',
            by_stage={'P1.2': '83ff03', 'FINAL': '83ff04'})
    # (A'') C_CSPlayer dtor 0x102270e0: two unrolled-by-loop unlinks (0x10227202, 0x10227252; `mov edi,1 ... dec;
    #   jns`) of the CS_NODES intrusive-list nodes {next, prev, owner} of slots 0-1 (array A +0x19dc, B +0x19f4,
    #   stride 0xc; owner list head at owner+0x3a0). Slot 2's nodes live in the tail (A +0x2980, B +0x2998 =
    #   lo + 2*0xc + bias 0xf8c) and are linked during play (M4-biased sites): unlink them too, with the same
    #   routine the ctor uses (0x100325e0: thiscall list head, arg node, ret 4), then clear the owner.
    g_cn = G_t['CS_NODES']
    assert (g_cn['lo'], g_cn['tail']) == (0x19dc, 0x2980)
    tail_nodes = [g_cn['tail'] + d_ + (k_ - 2) * 0xc for k_ in range(2, TRAP_N) for d_ in (0, 0x18)]  # A, B per slot
    assert cl.bytes_at(0x1022724d, 5).hex() == 'bf01000000' and cl.bytes_at(0x10227244, 3).hex() == '4f79bb' and \
        cl.bytes_at(0x10227294, 3).hex() == '4f79bb' and cl.bytes_at(0x10227247, 6).hex() == '8d86f4190000' and \
        cl.bytes_at(0x102271f7, 6).hex() == '8d860c1a0000'
    assert cl.bytes_at(0x1003260b, 3).hex() == 'c20400' and cl.bytes_at(0x1003262f, 3).hex() == 'c20400'
    fcs = cl.func(0x102270e0)
    UNL = 0x10227297
    w, why = win_c.take(fcs, UNL, need=12)
    assert w is not None and [i.address for i in w] == [UNL, 0x10227299], why
    asm = A.Asm(cl.mb)
    for k_, nd in enumerate(tail_nodes):
        asm.raw(b'\x8b\x86' + struct.pack('<I', nd + 8), ('mov', 'eax, dword ptr [esi + %s]' % A.h(nd + 8)))
        asm.raw(b'\x85\xc0', ('test', 'eax, eax'))
        asm.jcc('e', 'skip%d' % k_)
        asm.raw(b'\x8d\x96' + struct.pack('<I', nd), ('lea', 'edx, [esi + %s]' % A.h(nd)))
        asm.raw(b'\x52', ('push', 'edx'))
        asm.raw(b'\x8d\x88\xa0\x03\x00\x00', ('lea', 'ecx, [eax + 0x3a0]'))
        asm.call(([[cl.mb, 1]], 0x100325e0 - PREF))
        asm.raw(b'\xc7\x86' + struct.pack('<II', nd + 8, 0), ('mov', 'dword ptr [esi + %s], 0' % A.h(nd + 8)))
        asm.label('skip%d' % k_)
    for i in w:
        asm.copy(i, cl.relocs_in(i.address, i.size))
    asm.jmp(([[cl.mb, 1]], UNL + 12 - PREF))
    code, fixups, labels = asm.assemble()
    win_c.reserve(UNL, UNL + 12, 'M4U CS dtor')
    em.add('M4U', cl, UNL, 12, tramp=(asm, code, fixups, labels), tid='M4U.0x10227297', stage=['P1.2'],
           depends=['M4', 'M6'],
           note='C_CSPlayer dtor: unlink the slot-2 CS_NODES nodes (tail +0x2980 / +0x2998) from their owner lists '
                'like the slot 0-1 loops do (0x100325e0, then owner = 0); ecx/edx are dead after the window',
           probe='slot-2 CS nodes unlinked at player destruction (no dangling list after changelevel)')

    # ---- P1.2 run 7: CPrediction Split_t pointers computed from a slot PARAMETER the M4 solver does not know.
    # CPrediction::Update vf3 0x1017b780 loops First/NextValid slots and calls vf23 0x1017c800(slot, ...) ->
    #   0x1017c5f0 (_Update: `lea ecx,[eax+edx*4+0x18]` = &m_Split[slot] at 0x1017c6a7, writes +0 first-time byte
    #   and +4 commands predicted) and -> 0x1017c490 (ComputeFirstCommandToExecute: `lea edi,[ebx+eax*4+0x18]` at
    #   0x1017c4aa, reads +4/+8/+0xc and resets +4 = +8 = +0xc = 0). Unbiased, slot 2 used g_Prediction+0x40 (the
    #   saved CGlobalVars copy) while PostNetworkDataReceived (vf6, M4-biased) adds the ack to the side copy: the
    #   ack (+8) grows without bound and previous-ack-had-errors (+0xc) stays 1 (run 7 CPOS data).
    # Split_t (0x14): +0 byte first-time-predicted, +4 commands predicted, +8 server commands acknowledged,
    #   +0xc previous ack had errors, +0x10 float (vf21). Fix: slot >= 2 gets SIDE_ARENA + side_off + (slot-2)*0x14.
    side_ps = al['PRED_SPLIT']['side_off'] - 2 * 0x14            # + slot*0x14 = the side element of the slot
    G_PRED = 0x107b2e18

    def pred_tramp(va_, n_, slot_reg, this_reg, lea_hi, flags, tid, note):
        fn_ = cl.func(cl_pred_fn[va_])
        w_, why_ = win_c.take(fn_, va_, need=n_)
        assert w_ is not None and sum(i.size for i in w_) == n_, (tid, why_)
        assert bool(fn_.flags_live(va_ + n_)) == flags, tid
        pre_, last_ = w_[:-1], w_[-1]                             # last_ = the Split_t lea
        assert last_.mnemonic == 'lea' and last_.op_str.endswith('*4 + 0x18]'), (tid, last_.op_str)
        asm = A.Asm(cl.mb)
        for i in pre_:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        if flags:
            asm.pushfd()
        asm.cmp_imm(slot_reg, 2)
        asm.jcc('l', 'low')
        asm.cmp_imm(slot_reg, TRAP_N)
        asm.jcc('ge', 'trap')
        asm.cmp_imm(this_reg, 0, fix=([[cl.mb, 1]], G_PRED - PREF))
        asm.jcc('ne', 'trap')
        if flags:
            asm.popfd()
        b_, txt_ = lea_hi
        asm.raw(b_, ('lea', txt_), [A.fx(3, 'abs32', [['SIDE_ARENA', 1]], side_ps)])
        asm.jmp(([[cl.mb, 1]], va_ + n_ - PREF))
        asm.label('low')
        if flags:
            asm.popfd()
        asm.copy(last_, cl.relocs_in(last_.address, last_.size))
        asm.jmp(([[cl.mb, 1]], va_ + n_ - PREF))
        asm.label('trap')
        asm.raw(b'\x0f\x0b', ('ud2', ''))
        code_, fix_, lab_ = asm.assemble()
        win_c.reserve(va_, va_ + n_, tid)
        em.add('M4P', cl, va_, n_, tramp=(asm, code_, fix_, lab_), tid=tid, stage=['P1.2'], depends=['M4'],
               note=note, probe='CPrediction Split_t of slot 2 (side arena +0x6fec): +8 reset to 0 every update')
    cl_pred_fn = {0x1017c4a3: 0x1017c490, 0x1017c6a4: 0x1017c5f0}
    assert cl.bytes_at(0x1017c49a, 0x14).hex() == '8b75088bd98d04b657c745fc000000008d7c8318'
    assert cl.bytes_at(0x1017c5c9, 0xb).hex() == '33c0894704' + '89470c894708'
    assert cl.bytes_at(0x1017c619, 3).hex() == '8b7d08' and cl.bytes_at(0x1017c6a1, 0xa).hex() == '8b45f88d14bf8d4c9018'
    assert cl.bytes_at(0x1017b8d0, 3).hex() == '8b525c' and cl.im.u32(0x105a41bc + 0x5c) == 0x1017c800 and \
        cl.bytes_at(0x1017c8f7, 5)[0] == 0xe8 and cl.bytes_at(0x1017c622, 1)[0] == 0xe8
    pred_tramp(0x1017c4a3, 11, 'esi', 'ebx', (b'\x8d\x3c\x85\0\0\0\0', 'edi, [eax*4 + SYM]'), True, 'M4P.0x1017c4a3',
               'CPrediction ComputeFirstCommandToExecute 0x1017c490: &m_Split[slot] (edi) of slot >= 2 -> side arena '
               '(the +4/+8/+0xc reset reaches slot 2); flags of `cmp [ebp+0xc],0` preserved for the je')
    pred_tramp(0x1017c6a4, 7, 'edi', 'eax', (b'\x8d\x0c\x95\0\0\0\0', 'ecx, [edx*4 + SYM]'), False, 'M4P.0x1017c6a4',
               'CPrediction _Update 0x1017c5f0: &m_Split[slot] (ecx -> [ebp-0xc]) of slot >= 2 -> side arena '
               '(first-time byte and commands predicted of slot 2)')
    # every Split_t pointer computation in the CPrediction call tree is now biased (scan: lea r,[r+r*4] then
    # [this + r*4 + 0x18..0x28]); vf22 0x1017cac0's [slot*4 + 0x10782a38] is the cl_showerror debug overlay
    # counter (only when cl_showerror >= 1): not changed (H, debug only).

    # ---- P1.2 run 8: per-renderable split-screen draw mask (slot 2 drew no entity / prop / viewmodel).
    # Chain (all confirmed statically):
    #   C_BaseEntity UpdateVisibility 0x100488f0: clears the CBitVec at ent+0x160, sets bit `slot` for every
    #     First/NextValid slot that may see it (reaches slot 2 in P1.2), then 0x10044370 / 0x10044a80.
    #   ShouldDrawForSplitScreenUser = IClientRenderable vf 0xa4 (0x10045d80: bit slot of renderable+0x15c =
    #     ent+0x160; 0x1015b2d0 particles: owner slot or -1; 0x10155b30 / 0x100e0ed0: true).
    #   5 mask builders `for (i = 0; i < cap; i++) if (vf 0xa4(i)) m |= 1 << i` (rol): 0x10044370 -> leaf system vf 0x74
    #     (EnableSplitscreenRendering), 0x10044a80 / 0x10156910 / 0x10159810 -> AddRenderable (vf 0x10 / vf 0),
    #     0x1015bab0 -> vf 0x74. Their bounds are v4 M3 slot loops (3 in P1.2): bit 2 IS built and passed.
    #   CClientLeafSystem (one instance 0x107527b8) keeps the mask in RenderableInfo_t (0x4c, m_Renderables memory
    #     [this+0x24]) word +0x16 bits 10-11 (Enable 0x100bd3f0 `shl 0xa; and 0xc00`, AddRenderable 0x100c27f0 `and 3
    #     ... shl 0xa`). The word is full (0-9 flags, 12-13 translucency 0x3000, 14-15 model type 0xc000).
    #   Readers test it against 1 << active slot (vf 0x1f8): BuildRenderablesList filter 0x100bc700 (called by
    #     0x100c1fe0, drops the renderable from the view's list) and vf13 0x100c1ed0 (list at +0x190, view models /
    #     hands). Slot 2: 4 & 3 = 0, every leaf-system renderable dropped from view 3.
    #   And 0x10034280 / 0x10046480 do `and dword [ent+0x160], 3` (CBitVec<2> end mask before an all-clear test):
    #     that erases bit 2 itself.
    # Fix (P1.2 only, nothing redirects slot 2 to slot 0/1 state):
    #   M3V x2: end mask 3 -> 7 (P1.2) / 0xf (FINAL).
    #   A zero table LEAF_SPLIT_HI (STORE, copy 0, 0x10000 bytes: one byte per ClientRenderHandle_t, u16) holds mask
    #   bits 2-3 (mask >> 2 & 3); M4L x4: the two writers store it, the two readers OR it in as bits 2-3.
    LEAF = 0x107527b8
    LT = LEAF                                   # store id (copy 0: no bytes of the object are copied or moved)
    STORE_SAMPLE.add(LT)
    T_SYM = [['STORE:' + h(LT), 1]]
    assert cl.im.u32(0x106c5110) == LEAF and cl.relset.is_reloc(0x106c5110)
    assert all(cl.bytes_at(s_ - 1, 1) not in (b'\xa3',) and cl.bytes_at(s_ - 2, 1) not in (b'\x89', b'\xc7')
               for s_, t_, k_ in cl.rel.refs(0x106c5110, 0x106c5114) if k_), 'g_pClientLeafSystem written'
    assert sorted(s_ for s_, t_, k_ in cl.rel.refs(0x10564c94, 0x10564c95)) == [0x100c05d3, 0x100c1082]
    def bx(a_, x_):
        got_ = cl.bytes_at(a_, len(bytes.fromhex(x_))).hex()
        assert got_ == x_, (h(a_), got_)
    bx(0x104fdb40, 'b9' + struct.pack('<I', LEAF).hex())
    assert cl.im.dis(0x104fdb45, 5)[0].op_str == h(0x100c1060)
    t0_, tn_ = cl.im.text
    txt_ = cl.bytes_at(t0_, tn_)
    assert [k_ for k_ in range(tn_ - 5) if txt_[k_] in (0xe8, 0xe9) and
            t0_ + k_ + 5 + struct.unpack_from('<i', txt_, k_ + 1)[0] == 0x100c1060] == [0x104fdb45 - t0_]  # 1 ctor call
    LEAF_MEM = LEAF + 0x24                       # CUtlLinkedList<RenderableInfo_t> m_Renderables: memory pointer
    bx(0x100c27f7, '8d7924'); bx(0x100c281f, '0fb7f36bf64c0337')    # lea edi,[ecx+0x24] .. imul 0x4c; add esi,[edi]
    # writers
    bx(0x100bd3f0, '558bec668b4508baffff0000663bc2741f0fb7c06bc04c0341248b4d0cc1e10a66334816ba000c00006623ca66314816'
                   '5dc20800')
    bx(0x100c2894, '8b45148d0c85000000008b451883e2030bcac74610ffffffffc7460cffffffffc7460800000000'
                   '03c903c983e0030bc8c1e10a66894e168b178b421c')
    # readers
    bx(0x100bc72e, 'ffd2ba010000008bc833f6d3e233ff3975087e2a8b450c538b0cb0f6c10175130fb75916c1eb0a83e30384da7505ff490c')
    bx(0x100c1ef8, 'ba01000000d3e2'); bx(0x100c1f03, '8955f8')            # edx = [ebp-8] = 1 << slot
    bx(0x100c1f16, '8b8b900100000fb734416bf64c0373240fb74616c1e80a83e00384c20f8485000000')
    assert cl.im.dis(0x100c214b, 5)[0].op_str == h(0x100bc700)
    INV19 = pow(19, -1, 1 << 32)
    # the filter's list (BuildRenderablesList 0x100c1fe0, vector [ebp-0x1a064]) holds only tagged leaf markers and
    # &m_Renderables[h]: its only producers are the 3 InsertBefore 0x100c0350 calls (2 tagged `or r,1`, 1 from the
    # m_Renderables chain [esi+0x30] / link +0x4a: [esi+0x24] + h*0x4c); the filters before it only compact entries
    # (every list store writes ecx loaded from the list). So M4L.0x100bc74e's alignment / range traps cannot fire on
    # a valid entry.
    def e8_callers(tgt_):
        return [t0_ + k_ for k_ in range(tn_ - 5) if txt_[k_] == 0xe8 and
                t0_ + k_ + 5 + struct.unpack_from('<i', txt_, k_ + 1)[0] == tgt_]
    assert e8_callers(0x100c0350) == [0x100c20de, 0x100c2110, 0x100c2397], list(map(h, e8_callers(0x100c0350)))
    assert e8_callers(0x100bc700) == [0x100c214b]
    bx(0x100c20ce, '83ca01'); bx(0x100c2380, '83c901')
    bx(0x100c20e3, '8b7e3081ffffff000074378b46246bff4c03c78d95c87ffeff8985c87ffeff')
    bx(0x100c2115, '8b46240fb77c384a')
    for f_ in (0x100bbcf0, 0x100bbc90, 0x100bc700):
        fz_ = cl.func(f_)
        st_ = [fz_.ins[a_] for a_ in sorted(fz_.ins) if fz_.ins[a_].mnemonic == 'mov' and
               fz_.ins[a_].op_str.startswith('dword ptr [') and '*4]' in fz_.ins[a_].op_str]
        assert st_ and all(i_.op_str.endswith(', ecx') for i_ in st_), h(f_)
        assert all(any(fz_.ins[b_].mnemonic == 'mov' and fz_.ins[b_].op_str.startswith('ecx, dword ptr [') and
                       '*4]' in fz_.ins[b_].op_str for b_ in sorted(fz_.ins) if b_ < i_.address) for i_ in st_), h(f_)

    def leaf_tramp(va_, n_, fnva, build, tid, note, probe):
        fn_ = cl.func(fnva)
        w_, why_ = win_c.take(fn_, va_, need=n_)
        assert w_ is not None and sum(i.size for i in w_) == n_, (tid, why_)
        asm = A.Asm(cl.mb)
        build(asm, w_)
        asm.label('trap')
        asm.raw(b'\x0f\x0b', ('ud2', ''))
        code_, fix_, lab_ = asm.assemble()
        win_c.reserve(va_, va_ + n_, tid)
        em.add('M4L', cl, va_, n_, tramp=(asm, code_, fix_, lab_), tid=tid, stage=['P1.2'], depends=['M3', 'M3V'],
               note=note, probe=probe)

    def w1(asm, w_):                             # Enable(handle [ebp+8] = ax, flags [ebp+0xc]); ecx = this
        assert [i.mnemonic for i in w_] == ['movzx', 'imul', 'add', 'mov']
        asm.cmp_imm('ecx', 0, fix=([[cl.mb, 1]], LEAF - PREF))
        asm.jcc('ne', 'trap')
        asm.copy(w_[0], cl.relocs_in(w_[0].address, w_[0].size))                                           # movzx eax, ax
        asm.raw(b'\x8b\x55\x0c', ('mov', 'edx, dword ptr [ebp + 0xc]'))
        asm.raw(b'\xc1\xea\x02', ('shr', 'edx, 2'))
        asm.raw(b'\x83\xe2\x03', ('and', 'edx, 3'))
        asm.raw(b'\x88\x90\0\0\0\0', ('mov', 'byte ptr [eax + SYM], dl'), [A.fx(2, 'abs32', T_SYM, 0)])
        for i in w_[1:]:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        asm.jmp(([[cl.mb, 1]], 0x100bd40d - PREF))
    leaf_tramp(0x100bd401, 12, 0x100bd3f0, w1, 'M4L.0x100bd401',
               'CClientLeafSystem::EnableSplitscreenRendering 0x100bd3f0: also store mask bits 2-3 of the handle in '
               'LEAF_SPLIT_HI[handle] (edx is reloaded at 0x100bd414)', 'LEAF_SPLIT_HI[h] = mask >> 2 & 3 after Enable')

    def w2(asm, w_):                             # AddRenderable: handle bx, flags [ebp+0x18], this [ebp-4]
        assert [i.mnemonic for i in w_] == ['mov', 'mov'] and w_[0].op_str == 'word ptr [esi + 0x16], cx'
        asm.raw(b'\x81\x7d\xfc\0\0\0\0', ('cmp', 'dword ptr [ebp - 4], SYM'), [A.fx(3, 'abs32', [[cl.mb, 1]], LEAF - PREF)])
        asm.jcc('ne', 'trap')
        asm.copy(w_[0], cl.relocs_in(w_[0].address, w_[0].size))
        asm.raw(b'\x8b\x55\x18', ('mov', 'edx, dword ptr [ebp + 0x18]'))
        asm.raw(b'\xc1\xea\x02', ('shr', 'edx, 2'))
        asm.raw(b'\x83\xe2\x03', ('and', 'edx, 3'))
        asm.raw(b'\x0f\xb7\xcb', ('movzx', 'ecx, bx'))
        asm.raw(b'\x88\x91\0\0\0\0', ('mov', 'byte ptr [ecx + SYM], dl'), [A.fx(2, 'abs32', T_SYM, 0)])
        asm.copy(w_[1], cl.relocs_in(w_[1].address, w_[1].size))                                           # mov edx, [edi]
        asm.jmp(([[cl.mb, 1]], 0x100c28cd - PREF))
    assert not cl.func(0x100c27f0).flags_live(0x100c28cd)
    leaf_tramp(0x100c28c7, 6, 0x100c27f0, w2, 'M4L.0x100c28c7',
               'CClientLeafSystem::AddRenderable 0x100c27f0: after the +0x16 word store, LEAF_SPLIT_HI[handle bx] = '
               'flags >> 2 & 3 (every new handle overwrites its byte; ecx is reloaded at 0x100c2908)',
               'LEAF_SPLIT_HI[h] = 1 for an entity visible to slot 2 (P1.2)')

    def r1(asm, w_):                             # filter: ecx = RenderableInfo_t *, edx = 1 << slot, ebx scratch
        assert [i.mnemonic for i in w_] == ['movzx', 'shr', 'and', 'test']
        for i in w_[:3]:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        asm.cmp_imm('edx', 4)
        asm.jcc('b', 'done')                                             # slots 0-1: the stored 2 bits
        asm.cmp_imm('edx', 1 << TRAP_N)
        asm.jcc('ae', 'trap')
        asm.raw(b'\x51', ('push', 'ecx'))
        asm.raw(b'\x2b\x0d\0\0\0\0', ('sub', 'ecx, dword ptr [SYM]'), [A.fx(2, 'abs32', [[cl.mb, 1]], LEAF_MEM - PREF)])
        asm.raw(b'\xf6\xc1\x03', ('test', 'cl, 3'))
        asm.jcc('ne', 'trap')
        asm.raw(b'\xc1\xe9\x02', ('shr', 'ecx, 2'))
        asm.raw(b'\x69\xc9' + struct.pack('<I', INV19), ('imul', 'ecx, ecx, %s' % A.h(INV19)))   # / 19 (exact)
        asm.cmp_imm('ecx', 0xffff)
        asm.jcc('a', 'trap')
        asm.raw(b'\x0f\xb6\x89\0\0\0\0', ('movzx', 'ecx, byte ptr [ecx + SYM]'), [A.fx(3, 'abs32', T_SYM, 0)])
        asm.raw(b'\xc1\xe1\x02', ('shl', 'ecx, 2'))
        asm.raw(b'\x0b\xd9', ('or', 'ebx, ecx'))
        asm.raw(b'\x59', ('pop', 'ecx'))
        asm.label('done')
        asm.copy(w_[3], cl.relocs_in(w_[3].address, w_[3].size))                                           # test dl, bl
        asm.jmp(([[cl.mb, 1]], 0x100bc75a - PREF))
    leaf_tramp(0x100bc74e, 12, 0x100bc700, r1, 'M4L.0x100bc74e',
               'BuildRenderablesList filter 0x100bc700: slot >= 2 tests mask bits 2-3 from LEAF_SPLIT_HI[(ptr - '
               'm_Renderables) / 0x4c]; ud2 for a pointer outside m_Renderables or a slot >= cap',
               'an entity visible to slot 2 stays in view 3\'s render list')

    def r2(asm, w_):                             # vf13: ecx = handle list, eax = index, ebx = this, edx = 1 << slot
        assert [i.mnemonic for i in w_] == ['movzx', 'imul', 'add', 'movzx', 'shr', 'and', 'test']
        asm.cmp_imm('ebx', 0, fix=([[cl.mb, 1]], LEAF - PREF))
        asm.jcc('ne', 'trap')
        asm.cmp_imm('edx', 1 << TRAP_N)
        asm.jcc('ae', 'trap')
        asm.copy(w_[0], cl.relocs_in(w_[0].address, w_[0].size))                                           # movzx esi, word [ecx+eax*2] = handle
        asm.raw(b'\x0f\xb6\x8e\0\0\0\0', ('movzx', 'ecx, byte ptr [esi + SYM]'), [A.fx(3, 'abs32', T_SYM, 0)])
        for i in w_[1:6]:
            asm.copy(i, cl.relocs_in(i.address, i.size))
        asm.raw(b'\xc1\xe1\x02', ('shl', 'ecx, 2'))
        asm.raw(b'\x0b\xc1', ('or', 'eax, ecx'))
        asm.copy(w_[6], cl.relocs_in(w_[6].address, w_[6].size))                                           # test dl, al
        asm.jmp(([[cl.mb, 1]], 0x100c1f32 - PREF))
    leaf_tramp(0x100c1f1c, 22, 0x100c1ed0, r2, 'M4L.0x100c1f1c',
               'CClientLeafSystem vf13 0x100c1ed0 (+0x190 list: view models): mask bits 2-3 from LEAF_SPLIT_HI[handle] '
               '(ecx is reloaded at 0x100c1f16 / 0x100c1f38, eax at 0x100c1fbd)',
               'slot 2 view model (hands) in view 3\'s list')
    for va_ in (0x1003429e, 0x100464d6):
        p12_raw('M3V', va_, '83a66001000003', '83a66001000007', 'M3V.' + h(va_),
                'CBitVec end mask on ent+0x160 (split visibility bits) 3 -> cap bits (keeps bit 2)',
                by_stage={'P1.2': '83a66001000007', 'FINAL': '83a6600100000f'})
    # P4 run 2 (shadows of zombies/players frozen or showing other shadows' atlas content in views 3-4):
    # C_BaseEntity::CreateShadow 0x1004bf80 builds m_ShadowBits (ent+0x1e4, CBitVec<2>) over the valid slots, then
    # masks it with 3 (0x1004c053, 0x1004c0a9, and CBitVec::Compare 0x100452b0 on both operands): bits 2-3 are
    # erased. The bits go to CClientShadowMgr::CreateShadow 0x100d44b0 (ClientShadow_t +0xa4/+0xa8).
    # CVisibleShadowList::EnumShadow 0x100cc360 lists a shadow once per frame (m_nRenderFrame +0x9c), in the first
    # view that sees it; DrawRenderToTextureShadow 0x100d0b70 returns early when the view's slot bit is clear.
    # So a shadow first seen by view 3/4 was never re-rendered: stale texture, and its atlas fragment (1024x1024
    # _rt_Shadows, LRU) is taken by other shadows. M3V x4: end mask 3 -> cap bits. Compare covers 1 byte (bits 0-7).
    for va_, old_ in ((0x1004c053, '83a3e401000003'), (0x1004c0a9, '832603'), (0x100452cb, '832103'), (0x100452e5, '832703')):
        p12_raw('M3V', va_, old_, old_[:-2] + '07', 'M3V.' + h(va_),
                'CBitVec end mask on m_ShadowBits ent+0x1e4 (shadow split bits) 3 -> cap bits',
                by_stage={'P1.2': old_[:-2] + '07', 'FINAL': old_[:-2] + '0f'})
    # invariant: these 6 are every `and dword ptr [mem], 3` (CBitVec<2> end mask, memory form) in client.dll .text
    # (0x10380900 is the tail of `jae rel32` at 0x103808ff, not an instruction)
    _t0, _tn = cl.im.text
    _tx = cl.bytes_at(_t0, _tn)
    _md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    _m3 = set()
    for _m in re.finditer(rb'(?s)\x83(?:[\x20-\x23\x26\x27]|[\x60-\x63\x65-\x67].|\x64\x24.|[\xa0-\xa3\xa5-\xa7].{4}|\x25.{4}|\xa4\x24.{4})\x03', _tx):
        _i = next(_md.disasm(_tx[_m.start():_m.start() + 12], _t0 + _m.start()), None)
        if _i is not None and _i.mnemonic == 'and' and _i.size == len(_m.group(0)) and _i.op_str.startswith('dword') \
                and 'ebp -' not in _i.op_str and 'esp' not in _i.op_str:
            _m3.add(_i.address)
    assert _m3 == {0x1003429e, 0x100464d6, 0x1004c053, 0x1004c0a9, 0x100452cb, 0x100452e5, 0x10380900}, sorted(map(h, _m3))
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(LT), name='LEAF_SPLIT_HI', old_size='0x0',
                       new_size='0x10000', align=16, ref_sites=[], stage=['P1.2'], p1_group='M2Z',
                       p1_note='zero table, no copy and no reference rewrite: split draw mask bits 2-3 per '
                               'ClientRenderHandle_t of the leaf system 0x107527b8 (lo names the owner only)'))
    assert sum(1 for e_ in merged if e_.get('lo') == h(LT)) == 1

    # ---- P1.2 run 9: game instructor hints of slot 2. The per-slot CLocatorPanel* array 0x107c9308[2] (M1 range,
    # store of 4) is reached only through 4 accessors that bounds-check the active slot against 2 before indexing:
    #   0x102b3160 Locator_AddTarget (creates the slot's panel lazily, then allocates the target), 0x102afc60
    #   handle -> target, 0x102b1c60 (activate / release target) and 0x102b2a60 (panel of the slot).
    # Slot 2: `cmp eax,2; jae fail` -> no locator target -> CIconLesson::Start 0x10054cd0 logs "Could not get a handle
    # for new locator target" and the lesson never shows. g_GameInstructor[] itself is built for slot 2 (M3P
    # 0x104fb8f9), each instructor finds its slot by the M3 loop 0x100825ef. M3G: the 4 bounds 2 -> cap.
    # Ctor/dtor of CLocatorPanel (0x102b2ab0 / 0x102b1d10) store/clear [slot*4 + 0x107c9308] unguarded (store of 4).
    LOC_G = {0x102b317f: 0x102b3160, 0x102afc8b: 0x102afc60, 0x102b1c8f: 0x102b1c60, 0x102b2a8b: 0x102b2a60}
    for va_, f_ in sorted(LOC_G.items()):
        fz_ = cl.func(f_)
        A_ = sorted(fz_.ins)
        k_ = A_.index(va_)
        assert fz_.ins[va_].bytes.hex() == '83f802' and fz_.ins[A_[k_ + 1]].mnemonic == 'jae', h(va_)
        assert any(fz_.ins[A_[k_ - d_]].op_str.endswith('+ 0x1f8]') for d_ in range(2, 7)), h(va_)  # active slot
        assert any('0x107c9308]' in fz_.ins[A_[k_ + d_]].op_str for d_ in (2, 3, 4)), h(va_)  # indexes the panels
        p12_raw('M3G', va_, '83f802', '83f803', 'M3G.' + h(va_),
                'CLocatorPanel[slot] accessor %s: active-slot bound `cmp eax,2; jae` -> cap' % h(f_),
                by_stage={'P1.2': '83f803', 'FINAL': '83f804'})

    # ---- P1.2 run 10 (a): CPrediction vf22 0x1017cac0 (cl_showerror >= 1 overlay) keeps a per-slot line counter
    # int[2] at 0x10782a38 (`[esi*4 + 0x10782a38]`, read 0x1017ce64 / write 0x1017ceb1, esi = slot parameter of
    # the vf22 call 0x1017bcad). Slot 2 wrote 0x10782a40, the first dword of the static object built at 0x10504b5b.
    # Fix: a P1.2-only store of 4 ints for it (merged_v2 relocate_object, M1 semantics: copy 8 bytes, zero the rest).
    SHOWERR = 0x10782a38
    assert sorted((s_, t_) for s_, t_, k_ in cl.rel.refs(SHOWERR, SHOWERR + 8)) == [(0x1017ce67, SHOWERR), (0x1017ceb4, SHOWERR)]
    assert cl.bytes_at(0x1017ce64, 7).hex() == '8b0cb5382a7810' and cl.bytes_at(0x1017ceb1, 7).hex() == '890cb5382a7810'
    assert cl.bytes_at(0x10504b5a, 5).hex() == 'b9402a7810'                 # 0x10782a40 = next object (its ctor)
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(SHOWERR), name='PRED_SHOWERROR_LINE',
                       old_size='0x8', new_size='0x10', align=4, stage=['P1.2'], p1_group='M2S',
                       ref_sites=[dict(site=h(0x1017ce67), target=h(SHOWERR)), dict(site=h(0x1017ceb4), target=h(SHOWERR))],
                       p1_note='CPrediction cl_showerror overlay line counter int[2] -> 4 (run 10 sweep)'))
    # ---- P1.2 run 10 (b): C_ColorCorrection per-slot members (docs 14.9). Six [2] arrays: +0x764 b, +0x768 f,
    # +0x770 b, +0x774 f, +0x77c f, +0x784 f (0x790-byte object, factory 0x1006db70 `push 0x790`). Users: the ctor
    # 0x1006da50 (zeroes them in a 2-trip loop), 0x1006dbc0 (fade set, from TerrorClientMode) and 0x1006dd20 (weight
    # update of every CC entity for the active slot, called by CColorCorrectionMgr::UpdateColorCorrection 0x100db4f0
    # from CViewRender::RenderView vf6 0x101d6d80: reset -> entities -> volumes -> commit, once per view). Until now
    # M7.G3/G4 skipped slot 2, so view 3 got no CC-entity weights. Fix: the arrays move to a 4-element block appended
    # at +0x790 (object 0x7d8): every access is rewritten in place (same lengths, no trampolines), the ctor loop
    # runs 4, the factory allocates 0x7d8, and G3/G4 run slot < cap (trap >= cap) in P1.2.
    CC_T = 0x790
    CC_ARR = [(0x764, 1, 0x00), (0x768, 4, 0x04), (0x770, 1, 0x14), (0x774, 4, 0x18), (0x77c, 4, 0x28), (0x784, 4, 0x38)]
    CC_NEW = CC_T + 0x48

    def cc_new(d_):
        return next((CC_T + nb_ + (d_ - b_) for b_, sz_, nb_ in CC_ARR if b_ <= d_ < b_ + 2 * sz_), None)
    # C_ColorCorrection is constructed only by its factory and not subclassed; its vtable methods touch only the
    # non-slot members +0x760/+0x762/+0x763/+0x78c in this window (this-adjusted for the sub-vtables)
    assert cl.bytes_at(0x1006db74, 5).hex() == '6890070000' and cl.im.dis(0x1006db87, 5)[0].op_str == h(0x1006da50)
    t0_, tn_ = cl.im.text
    txt_ = cl.bytes_at(t0_, tn_)
    assert [t0_ + k_ for k_ in range(tn_ - 5) if txt_[k_] in (0xe8, 0xe9) and
            t0_ + k_ + 5 + struct.unpack_from('<i', txt_, k_ + 1)[0] == 0x1006da50] == [0x1006db87]
    for v_, (nm_, fs_) in cl.im.vtables().items():
        if nm_ != 'C_ColorCorrection':
            continue
        o_ = cl.im.u32(cl.im.u32(v_ - 4) + 4)
        for f_ in fs_:
            try:
                fz_ = cl.func(f_)
            except Exception:
                continue
            for i_ in fz_.ins.values():
                for op_ in i_.operands:
                    if op_.type == X.X86_OP_MEM and op_.mem.base and 0x760 <= op_.mem.disp + o_ < 0x790:
                        assert op_.mem.disp + o_ in (0x760, 0x762, 0x763, 0x78c), (h(f_), h(i_.address), i_.op_str)
    cc_w = []
    for f_ in (0x1006dbc0, 0x1006dd20):
        for a_, i_ in sorted(cl.func(f_).ins.items()):
            for op_ in i_.operands:
                if op_.type != X.X86_OP_MEM or cc_new(op_.mem.disp) is None:
                    continue
                regs_ = {i_.reg_name(op_.mem.base) if op_.mem.base else None,
                         i_.reg_name(op_.mem.index) if op_.mem.index else None}
                assert 'esi' in regs_ and i_.disp_size == 4, (h(a_), i_.op_str)
                nb_ = bytearray(i_.bytes)
                nb_[i_.disp_offset:i_.disp_offset + 4] = struct.pack('<I', cc_new(op_.mem.disp))
                cc_w.append((a_, i_.bytes.hex(), nb_.hex(), i_.op_str))
    assert [len([x for x in cc_w if f_ <= x[0] < f_ + 0x160]) for f_ in (0x1006dbc0, 0x1006dd20)] == [12, 7], cc_w
    # ctor 0x1006da50: `lea ecx,[esi+0x770]; lea eax,[esi+0x774]; lea edi,[edx+2]` then per element
    # [ecx-0xc]=b0, [ecx]=b1, [eax-0xc]=f0, [eax]=f1, [eax+8]=f2, [eax+0x10]=f3 (ecx += 1, eax += 4)
    CC_CTOR = [(0x1006dad2, '8d8e70070000', '8d8e' + struct.pack('<I', CC_T + 0x14).hex()),
               (0x1006dad8, '8d8674070000', '8d86' + struct.pack('<I', CC_T + 0x18).hex()),
               (0x1006dade, '8d7a02', '8d7a04'),                                     # 4 elements (all storage)
               (0x1006dae1, '8851f4', '8851ec'),                                     # b0 = b1 - 0x14
               (0x1006dae4, 'f30f1140f4', 'f30f1140ec'),                             # f0 = f1 - 0x14
               (0x1006daef, 'f30f114008', 'f30f114010'),                             # f2 = f1 + 0x10
               (0x1006daf4, 'f30f114010', 'f30f114020')]                             # f3 = f1 + 0x20
    assert cl.bytes_at(0x1006dae9, 2).hex() == '8811' and cl.bytes_at(0x1006daeb, 4).hex() == 'f30f1100'
    assert cl.bytes_at(0x1006dafc, 4).hex() == '414f75e1'                            # inc ecx; dec edi; jne
    for a_, old_, new_ in CC_CTOR:
        p12_raw('M4C', a_, old_, new_, 'M4C.' + h(a_), 'C_ColorCorrection ctor 0x1006da50: per-slot arrays -> 4-element '
                'block at +0x790 (zeroed for slots 0..3)', by_stage={'P1.2': new_, 'FINAL': new_})
    for a_, old_, new_, t_ in cc_w:
        p12_raw('M4C', a_, old_, new_, 'M4C.' + h(a_), 'C_ColorCorrection per-slot member `%s` -> +0x790 block' % t_,
                by_stage={'P1.2': new_, 'FINAL': new_})
    p12_raw('M6C', 0x1006db74, '6890070000', '68' + struct.pack('<I', CC_NEW).hex(), 'M6C.0x1006db74',
            'C_ColorCorrection factory: allocate 0x7d8 (+0x48 per-slot block of 4)',
            by_stage={'P1.2': '68' + struct.pack('<I', CC_NEW).hex(), 'FINAL': '68' + struct.pack('<I', CC_NEW).hex()})

    # ---- P1.2 run 11: rumble per-player state (docs 14.11). The rumble manager (static 0x10730218, no vtable, no
    # ctor: .bss) keeps per player 3 channels x 0x14 at this + slot*0x3c (+0x0..0x78) and a scale float at
    # this + 0x2d44 + slot*4 (0x10732f5c); between them an effect table (this+0x78/0xf0/0x168, indexed by effect, not
    # slot, 0x10094b30) and other members, so the object cannot grow in place. M7 G5-G8 skipped slots >= 2.
    # Fix (P1.2): the channel blocks and the scale get stores of 4 (RB 0xf0, RS 0x10; M1 semantics: copy, zero the
    # rest); the 10 absolute references are rewritten (ref sites) and every this-relative block / scale address form
    # (11, M4R) is a trampoline that replaces `this` by the store base (ud2 unless this == 0x10730218); G5-G8 (the
    # only slot entry points) run slot < cap and trap slot >= cap.
    RMB, RMS = 0x10730218, 0x10732f5c
    assert not any(cl.bytes_at(RMB, 0x2d4c))                                # .bss: zero at load, no static ctor
    rb_refs = sorted(s_ for s_, t_, k_ in cl.rel.refs(RMB, RMB + 0x78) if t_ != RMB)
    assert rb_refs == [0x10094df7, 0x10094dfe, 0x10094e05, 0x10094e88, 0x10094e8f, 0x10094e96], list(map(h, rb_refs))
    # `mov ecx, this` only (two callers + the static initializer 0x104fc9b0 -> ctor 0x10095090)
    assert sorted(s_ for s_, t_, k_ in cl.rel.refs(RMB, RMB + 1)) == [0x10094e4b, 0x10095084, 0x104fc9b1]
    rs_refs = sorted(s_ for s_, t_, k_ in cl.rel.refs(RMS, RMS + 8))
    assert rs_refs == [0x10094aa0, 0x10094aaf, 0x10094e0f, 0x10094ea0], list(map(h, rs_refs))
    for site_ in [0x10094e4b, 0x10095084, 0x104fc9b1]:
        assert cl.bytes_at(site_ - 1, 5).hex() == 'b9' + struct.pack('<I', RMB).hex()
    # the ctor gives the channel blocks only zeros (2-trip loop at 0x100950b0, eax = this+8 by 0x3c) and never writes
    # the scale (+0x2d44/+0x2d48): zeroed store elements 2-3 equal elements 0-1 at start
    assert cl.bytes_at(0x104fc9b5, 5)[0] == 0xe9 and cl.im.dis(0x104fc9b5, 5)[0].op_str == h(0x10095090)
    assert cl.bytes_at(0x100950a6, 0x25).hex() == ('8d46088d4b018d64240033d2c6400400891088501889501488502c895028'
                                                   '83c03c2bcb75e5')    # lea eax,[esi+8]; ecx=2; zero 6 fields; dec
    assert not any(op_.type == X.X86_OP_MEM and op_.mem.disp in (0x2d44, 0x2d48)
                   for i_ in cl.func(0x10095090).ins.values() for op_ in i_.operands)
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(RMB), name='RUMBLE_CHANNELS', old_size='0x78',
                       new_size='0xf0', align=4, stage=['P1.2'], p1_group='M2R',
                       ref_sites=[dict(site=h(x_), target=h(cl.im.u32(x_))) for x_ in rb_refs],
                       p1_note='rumble manager per-player channels 2 x 0x3c -> 4 (run 11); `mov ecx, this` stays'))
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(RMS), name='RUMBLE_SCALE', old_size='0x8',
                       new_size='0x10', align=4, stage=['P1.2'], p1_group='M2R',
                       ref_sites=[dict(site=h(x_), target=h(RMS)) for x_ in rs_refs],
                       p1_note='rumble manager per-player scale float[2] (this+0x2d44) -> 4 (run 11)'))
    STORE_SAMPLE.update({RMB, RMS})
    # the manager's methods: this == RMB at every entry (callers: 0x10094e20 / 0x10095070 load it, the rest are
    # reached only from those)
    for tgt_, callers_ in ((0x10094c80, [0x10094e4f]), (0x10094eb0, [0x10095088]), (0x100948a0, [0x10094f5a, 0x10094f70, 0x10094f8e]),
                           (0x100948e0, [0x10094fc3]), (0x10094ac0, [0x10094f14]), (0x10094b30, [0x10094cc8])):
        got_ = [t0_ + k_ for k_ in range(tn_ - 5) if txt_[k_] in (0xe8, 0xe9) and
                t0_ + k_ + 5 + struct.unpack_from('<i', txt_, k_ + 1)[0] == tgt_]
        assert got_ == callers_, (h(tgt_), list(map(h, got_)))
    RM_SITES = {   # site: (function, store, origin of the per-player array in the object)
        0x100948b0: (0x100948a0, RMB, 0), 0x100948f4: (0x100948e0, RMB, 0), 0x10094921: (0x100948e0, RMB, 0),
        0x10094993: (0x100948e0, RMB, 0), 0x10094998: (0x100948e0, RMB, 0), 0x10094af0: (0x10094ac0, RMB, 0),
        0x10094af5: (0x10094ac0, RMB, 0), 0x10094ca8: (0x10094c80, RMB, 0), 0x10094cf7: (0x10094c80, RMS, 0x2d44),
        0x10094ee5: (0x10094eb0, RMB, 0), 0x10094ef4: (0x10094eb0, RMS, 0x2d44)}
    # completeness: in these functions every memory operand / lea with a based, scaled-index address is one of the
    # sites (0x10094b30's effect-table forms are slot-free and excluded by function)
    for f_ in sorted({v_[0] for v_ in RM_SITES.values()}):
        fz_ = cl.func(f_)
        based_ = sorted(a_ for a_, i_ in fz_.ins.items() for op_ in i_.operands
                        if op_.type == X.X86_OP_MEM and op_.mem.base and op_.mem.index and
                        i_.reg_name(op_.mem.base) not in ('esp', 'ebp') and
                        op_.mem.base != op_.mem.index)              # `lea r,[r+r*k]` is index arithmetic
        assert set(based_) == {a_ for a_, v_ in RM_SITES.items() if v_[0] == f_}, (h(f_), list(map(h, based_)))

    def rm_tramp(va_):
        f_, store_, origin_ = RM_SITES[va_]
        fz_ = cl.func(f_)
        w_, why_ = win_c.take(fz_, va_)
        assert w_ is not None, (h(va_), why_)
        i_ = w_[0]
        op_ = next(o_ for o_ in i_.operands if o_.type == X.X86_OP_MEM)
        base_, idx_ = i_.reg_name(op_.mem.base), i_.reg_name(op_.mem.index)
        assert base_ in ('ecx', 'edi', 'ebx') and op_.mem.scale == 4 and not any('esp' in x_.op_str for x_ in w_)
        b_ = bytearray(i_.bytes)
        mo_ = 3 if b_[0] == 0xf3 else 1                                     # movss f3 0f 1x / lea 8d / 80 / f6
        sib_ = mo_ + 1
        assert b_[mo_] & 7 == 4 and (b_[sib_] & 7) in (1, 3, 7), i_.bytes.hex()   # SIB, base ecx/ebx/edi
        rest_ = b_[sib_ + 1 + (i_.disp_size if i_.disp_size else 0):]
        nb_ = bytes(b_[:mo_]) + bytes([(b_[mo_] & 0x38) | 4, (b_[sib_] & 0xf8) | 5]) + b'\0\0\0\0' + bytes(rest_)
        mem_txt_ = '[%s*4 + SYM]' % idx_
        txt_new_ = re.sub(r'\[[^\]]*\]', mem_txt_, i_.op_str)
        flags_ = bool(fz_.flags_live(va_))
        asm = A.Asm(cl.mb)
        if flags_:
            asm.pushfd()
        asm.cmp_imm(base_, 0, fix=([[cl.mb, 1]], RMB - PREF))
        asm.jcc('ne', 'trap')
        if flags_:
            asm.popfd()
        asm.raw(nb_, (i_.mnemonic, txt_new_), [A.fx(mo_ + 2, 'abs32', [['STORE:' + h(store_), 1]], op_.mem.disp - origin_)])
        for x_ in w_[1:]:
            asm.copy(x_, cl.relocs_in(x_.address, x_.size))
        n_ = sum(x_.size for x_ in w_)
        asm.jmp(([[cl.mb, 1]], va_ + n_ - PREF))
        asm.label('trap')
        asm.raw(b'\x0f\x0b', ('ud2', ''))
        code_, fix_, lab_ = asm.assemble()
        win_c.reserve(va_, va_ + n_, 'M4R ' + h(va_))
        em.add('M4R', cl, va_, n_, tramp=(asm, code_, fix_, lab_), tid='M4R.' + h(va_), stage=['P1.2'], depends=['M7'],
               note='rumble %s `%s %s` -> store %s (this == 0x10730218 checked)' % (
                   'channel block' if store_ == RMB else 'scale', i_.mnemonic, i_.op_str, h(store_)),
               probe='slot-2 rumble state in the %s store' % ('channel' if store_ == RMB else 'scale'))
    for va_ in sorted(RM_SITES):
        rm_tramp(va_)

    # ---- P1.2 run 12: CClient_Precipitation per-viewer members (docs 14.12). The object (0x760 bytes, allocated
    # only at 0x101f0d1f / 0x101f0f94 by `push 0x760; call 0x10042ac0` (zero-filling), ctor 0x101f0270, dtor
    # 0x101ef7e0, not subclassed) keeps six [2] arrays: particle state 0x28 at +0x6a4, list nodes 0xc at
    # +0x704/+0x71c/+0x734 ({prev, next, owner}; linked into the owner entity's +0x3a0 list), float pairs 8 at +0x74c
    # and bytes at +0x75c (+0x6f4..+0x703 and +0x75e are per-object members). M7 G9/G10 skipped slots >= 2. Fix (as
    # M4C): the arrays move to 4-element arrays appended at +0x760 (object 0x8b8); every access is rewritten in place
    # (M4X: same lengths, no trampolines), picked from the M4 solver's address value of each access (an access whose
    # address is this + k*slot + T with the window constant added by that instruction); pointer-relative accesses keep
    # their displacement and are checked against the rewritten instruction that formed their base (value origin).
    # The particle byte +0x14 is reached as `lea r,[s+s*4+0xd7]; [this+r*8]`: its new array base 0x764 keeps
    # (base + 0x14) % 8 == 0 so 0xd7 -> 0xef stays exact. The ctor's node/byte loop and the dtor's four unlink /
    # release loops run 4; INIT writes the ctor's non-zero element constants into elements 2-3; G9/G10 run slot < cap.
    PR_ARR = [(0x6a4, 0x28, 0x764), (0x704, 0xc, 0x804), (0x71c, 0xc, 0x834), (0x734, 0xc, 0x864), (0x74c, 8, 0x894),
              (0x75c, 1, 0x8b4)]
    PR_OLD, PR_NEW = 0x760, 0x8b8
    assert all(a_[2] + 4 * a_[1] <= b_[2] for a_, b_ in zip(PR_ARR, PR_ARR[1:])) and PR_ARR[-1][2] + 4 <= PR_NEW
    assert PR_ARR[0][2] >= PR_OLD and (PR_ARR[0][2] + 0x14) % 8 == 0 and PR_NEW % 8 == 0

    def pr_arr(d_):
        return next((x_ for x_ in PR_ARR if x_[0] <= d_ < x_[0] + 2 * x_[1]), None)

    def pr_map(d_):
        x_ = pr_arr(d_)
        return d_ if x_ is None else x_[2] + d_ - x_[0]
    # allocation / class facts
    PR_CTOR, PR_DTOR = 0x101f0270, 0x101ef7e0
    for a_ in (0x101f0d1f, 0x101f0f94):
        assert cl.bytes_at(a_, 5).hex() == '6860070000' and cl.im.dis(a_ + 5, 5)[0].op_str == h(ALLOC), h(a_)
    assert [t0_ + k_ for k_ in range(tn_ - 5) if txt_[k_] in (0xe8, 0xe9) and
            t0_ + k_ + 5 + struct.unpack_from('<i', txt_, k_ + 1)[0] == PR_CTOR] == [0x101f0d32, 0x101f0fa7]
    assert cl.bytes_at(0x10042ad7, 0xb).hex() == '578bf06a0056e8cec04300'   # push n; push 0; push p; call memset 0x1047ebb0
    assert sorted(s_ for v_ in (0x10593da4, 0x10593cec, 0x10593cb4, 0x10593ca0)
                  for s_, t_, c_ in cl.rel.refs(v_, v_ + 1) if c_) == \
        [0x101ef7f9, 0x101ef800, 0x101ef807, 0x101ef80e, 0x101f0280, 0x101f0287, 0x101f028e, 0x101f0295]  # ctor + dtor only
    # every function that touches the object: the class methods (each vtable, this-adjusted) and the closure of their
    # direct calls with ecx = this; only the users below may use an array displacement
    PR_USERS = {0x101ed780: {0}, 0x101f2430: set(), 0x101f05e0: {0}, 0x101f0670: {0}, 0x101f0840: {0},
                PR_CTOR: set(), PR_DTOR: set()}     # slot params of 0x101f0670 / 0x101f0840: `push edi` (slot) at
    #                                                 0x101f2cf9 / 0x101f2d4f is the solver's untracked-push sweep site
    pr_work = [(f_, cl.im.u32(cl.im.u32(v_ - 4) + 4)) for v_, (nm_, fs_) in cl.im.vtables().items()
               if nm_ == 'CClient_Precipitation' for f_ in fs_] + [(f_, 0) for f_ in PR_USERS]
    pr_seen, pr_hits = set(), collections.defaultdict(list)
    while pr_work:
        f_, o_ = pr_work.pop()
        if (f_, o_) in pr_seen:
            continue
        pr_seen.add((f_, o_))
        fz_ = cl.func(f_)
        for a_, i_ in fz_.ins.items():
            for op_ in i_.operands:
                d_ = (op_.mem.disp + o_ if op_.type == X.X86_OP_MEM and op_.mem.base else
                      (op_.imm & 0xffffffff) + o_ if op_.type == X.X86_OP_IMM and i_.mnemonic in ('add', 'sub') else None)
                if d_ is not None and (pr_arr(d_) or d_ == 0x6f4 and i_.mnemonic == 'lea'):
                    pr_hits[f_].append(a_)
        if o_:
            continue
        for tgt_, v_ in F.Analysis(fz_, solver.ctx(f_, [])).thisargs:
            if F.isL(v_) and v_[1:5] == (0, 1, 0, ()) and v_[5] == frozenset([0]):
                pr_work.append((tgt_, 0))
    assert set(pr_hits) == set(PR_USERS), sorted(map(h, pr_hits))
    # the users of the object list 0x107a7e28 (simulate-all 0x101eec20, list remove 0x101ee9c0) take no array member
    assert sorted({cl.im.func_of(s_) for s_, t_, c_ in cl.rel.refs(0x107a7e28, 0x107a7e2c)}) == \
        [0x101eec20, 0x101ef7e0, 0x101f0270, 0x101f1e00, 0x1050d0b8]     # + the list's static init/atexit stubs
    for f_ in (0x101eec20, 0x101ee9c0, 0x101f1e00):
        assert not any(op_.type == X.X86_OP_MEM and op_.mem.base and pr_arr(op_.mem.disp)
                       for i_ in cl.func(f_).ins.values() for op_ in i_.operands), h(f_)
    # the rewrite list, from the solver's address value of every memory operand / lea / add imm in the users
    pr_rw, pr_unk, pr_ok, pr_esc, pr_rel = {}, [], set(), set(), []
    for f_, sp_ in PR_USERS.items():
        fz_ = cl.func(f_)
        an_ = F.Analysis(fz_, dict(solver.ctx(f_, []), slot_params=set(solver.params.get(f_, ())) | sp_))
        for a_ in sorted(fz_.ins):
            i_, st_ = fz_.ins[a_], an_.st_in.get(a_)
            if st_ is None:
                continue
            cands_ = []
            for op_ in i_.operands:
                if op_.type == X.X86_OP_MEM and (op_.mem.base or op_.mem.index) and not op_.mem.segment:
                    ad_ = an_.addr(i_, st_, op_.mem)
                    cands_.append(('mem', ad_[1] if ad_ and ad_[0] == 'LIN' else None, F.s32(op_.mem.disp), op_))
            if i_.mnemonic in ('add', 'sub') and i_.operands[0].type == X.X86_OP_REG and \
                    i_.operands[1].type == X.X86_OP_IMM:
                v_ = an_.rd(i_, st_, i_.operands[0].reg)
                k_ = F.s32(i_.operands[1].imm) * (1 if i_.mnemonic == 'add' else -1)
                cands_.append(('imm', F.ladd(v_, F.L(const=frozenset([k_]))) if F.isL(v_) else None, k_, None))
            if i_.mnemonic == 'push' and i_.operands[0].type == X.X86_OP_REG:
                v_ = an_.rd(i_, st_, i_.operands[0].reg)
                if F.isL(v_) and v_[2] == 1 and v_[5] and len(v_[5]) == 1 and pr_arr(next(iter(v_[5]))):
                    pr_rel.append((a_, f_, tuple(v_[6])))            # node pointer escapes to the unlink 0x100325e0
                    pr_esc.add(a_)
                    nx_ = a_ + i_.size
                    while nx_ in fz_.ins and fz_.ins[nx_].mnemonic != 'call':
                        nx_ += fz_.ins[nx_].size
                    pr_esc.add(nx_)
            for kind_, v_, d_, op_ in cands_:
                if not (F.isL(v_) and v_[2] == 1 and v_[3] == 0):
                    continue
                if v_[5] is None or len(v_[5]) != 1:
                    pr_unk.append(a_)
                    continue
                T_ = next(iter(v_[5]))
                C0_ = T_ - d_
                nd_ = pr_map(T_) - pr_map(C0_)
                if nd_ != d_:
                    assert C0_ == 0 and pr_arr(T_) and (i_.disp_size == 4 if kind_ == 'mem' else i_.imm_size == 4), \
                        (h(a_), i_.op_str)
                    nb_ = bytearray(i_.bytes)
                    off_ = i_.disp_offset if kind_ == 'mem' else i_.imm_offset
                    nb_[off_:off_ + 4] = struct.pack('<I', nd_)
                    pr_rw[a_] = (f_, i_.bytes.hex(), nb_.hex(), '%s %s' % (i_.mnemonic, i_.op_str))
                    pr_ok.add(a_)
                elif pr_arr(C0_) and kind_ == 'mem' and i_.mnemonic != 'lea':
                    pr_rel.append((a_, f_, tuple(sorted(
                        o2_ for r_ in (op_.mem.base, op_.mem.index) if r_
                        for n_ in [F.reg_of(i_, r_)] if F.isL(st_[0][n_]) and st_[0][n_][5] != frozenset([0])
                        for o2_ in st_[0][n_][6]))))
                    pr_ok.add(a_)
    # the particle byte +0x14 through a scaled index: `lea r,[s+s*4+0xd7]` (r used once, by [this+r*8])
    PR_IDX = {0x101ed8e1: 0x101ed8e9, 0x101edc2b: 0x101edc32, 0x101edcda: 0x101edce1, 0x101edd02: 0x101edd11}
    fz_ = cl.func(0x101ed780)
    for l_, u_ in PR_IDX.items():
        i_ = fz_.ins[l_]
        assert i_.mnemonic == 'lea' and i_.disp_size == 4 and i_.operands[1].mem.disp == 0xd7 and \
            i_.operands[1].mem.scale == 4, (h(l_), i_.op_str)
        r_ = i_.reg_name(i_.operands[0].reg)
        u2_ = fz_.ins[u_]
        assert u2_.operands[0].mem.scale == 8 and u2_.reg_name(u2_.operands[0].mem.index) == r_ and \
            regs_dead(fz_, u_ + u2_.size, {r_}), h(u_)
        assert all(r_ not in fz_.ins[x_].op_str for x_ in fz_.ins if l_ < x_ < u_), h(l_)
        nb_ = bytearray(i_.bytes)
        nb_[i_.disp_offset:i_.disp_offset + 4] = struct.pack('<I', (pr_map(0x6a4 + 0x14) - 0) // 8)
        assert (pr_map(0x6b8)) == 8 * ((pr_map(0x6b8)) // 8)
        pr_rw[l_] = (0x101ed780, i_.bytes.hex(), nb_.hex(), 'lea %s (particle byte +0x14 / 8)' % i_.op_str)
    # no other scaled constant reaches the window: every lea / disp whose value x 2/4/8 lands in an array is listed
    for f_ in PR_USERS:
        for a_, i_ in cl.func(f_).ins.items():
            for op_ in i_.operands:
                if op_.type == X.X86_OP_MEM and op_.mem.index and op_.mem.scale > 1 and a_ not in pr_rw:
                    assert not any(pr_arr(op_.mem.disp * s_) for s_ in (2, 4, 8) if op_.mem.disp > 0x20), h(a_)
    # ctor 0x101f0270 node/byte loop (eax = this + 0x70c + i*0xc, i = [ebp-4] in ecx): the cross-array offsets of the
    # other two node arrays (+0x18 / +0x30) become +0x30 / +0x60; the byte store and the trip count 2 -> 4 (the
    # 4-trip unlink of zero-filled nodes is a no-op, like elements 0-1)
    PR_CTOR_LOOP = {0x101f0498: 0x18, 0x101f049f: 0x14, 0x101f04a2: 0x10, 0x101f04b3: 0x14, 0x101f04d2: 0x14,
                    0x101f04d7: 0x18, 0x101f04da: 0x30, 0x101f04e1: 0x2c, 0x101f04e4: 0x28, 0x101f04f5: 0x2c,
                    0x101f0514: 0x2c, 0x101f0519: 0x30}
    fz_ = cl.func(PR_CTOR)
    for a_, d_ in PR_CTOR_LOOP.items():
        i_ = fz_.ins[a_]
        mo_ = next(op_ for op_ in i_.operands if op_.type == X.X86_OP_MEM)
        assert i_.disp_size == 1 and mo_.mem.disp == d_ and i_.reg_name(mo_.mem.base) == 'eax' and not mo_.mem.index,             (h(a_), i_.op_str)
        nd_ = pr_map(0x70c + d_) - pr_map(0x70c)
        assert 0 < nd_ < 0x80 and pr_arr(0x70c + d_)[0] != 0x704
        nb_ = bytearray(i_.bytes)
        nb_[i_.disp_offset] = nd_
        pr_rw[a_] = (PR_CTOR, i_.bytes.hex(), nb_.hex(), '%s %s (ctor loop, cross-array)' % (i_.mnemonic, i_.op_str))
    assert cl.bytes_at(0x101f051f, 7).hex() == '889c0e5c070000' and cl.bytes_at(0x101f052d, 3).hex() == '83f902'
    assert cl.bytes_at(0x101f0526, 0xa).hex() == '4183c00c894dfc83f902' and cl.bytes_at(0x101f0530, 2).hex() == '0f8c'
    pr_rw[0x101f051f] = (PR_CTOR, '889c0e5c070000', '889c0e' + struct.pack('<I', pr_map(0x75c)).hex(), 'byte[i] (ctor loop)')
    pr_rw[0x101f052d] = (PR_CTOR, '83f902', '83f904', 'ctor loop: 2 -> 4 elements (all storage)')
    # every other loop-carried (unknown-offset) this-relative operand in the ctor loop is intra-node (-8/-4/0) or a
    # listed cross-array one
    PR_CTOR_LOOP_ALL = set(PR_CTOR_LOOP) | {0x101f0454, 0x101f045a, 0x101f0461, 0x101f0466, 0x101f046d, 0x101f0475,
                                           0x101f0480, 0x101f0490, 0x101f0493, 0x101f0496, 0x101f04a9, 0x101f04ad,
                                           0x101f04c3, 0x101f04d5, 0x101f04eb, 0x101f04ef, 0x101f0505, 0x101f0517,
                                           0x101f051f, 0x101f0527}
    # dtor 0x101ef7e0: four countdown loops from an end pointer (`lea r,[edi+end]; mov c,1; ...; dec c; jns`):
    # end -> new array end (4 elements), count 1 -> 3
    PR_DTOR_LOOPS = [(0x101ef83c, 0x734, 0x101ef842), (0x101ef88c, 0x71c, 0x101ef892), (0x101ef8dc, 0x704, 0x101ef8e2),
                     (0x101ef92c, 0x6a4, 0x101ef932)]
    fz_ = cl.func(PR_DTOR)
    for l_, base_, c_ in PR_DTOR_LOOPS:
        x_ = pr_arr(base_)
        i_ = fz_.ins[l_]
        assert i_.mnemonic == 'lea' and i_.operands[1].mem.disp == base_ + 2 * x_[1] and i_.disp_size == 4, h(l_)
        assert cl.bytes_at(c_, 5)[1:].hex() == '01000000' and cl.bytes_at(c_, 1)[0] in (0xbe, 0xbf), h(c_)
        nb_ = bytearray(i_.bytes)
        nb_[i_.disp_offset:i_.disp_offset + 4] = struct.pack('<I', x_[2] + 4 * x_[1])
        pr_rw.pop(l_, None)                    # replaces the value-based entry (an end pointer is not an element)
        pr_rw[l_] = (PR_DTOR, i_.bytes.hex(), nb_.hex(), 'dtor loop end pointer -> 4 elements')
        pr_rw[c_] = (PR_DTOR, cl.bytes_at(c_, 5).hex(), cl.bytes_at(c_, 1).hex() + '03000000', 'dtor loop count 2 -> 4')
    assert [fz_.ins[a_].op_str for a_ in (0x101ef84a, 0x101ef89a, 0x101ef8ea, 0x101ef93a)] == \
        ['eax, 0xc', 'eax, 0xc', 'eax, 0xc', 'esi, 0x28']
    PR_DTOR_LOOP_ALL = {a_ for a_ in fz_.ins if 0x101ef847 <= a_ < 0x101ef949}     # the four loop bodies
    # the unknown-offset operands are exactly those of the two hand-checked loop sets
    assert set(pr_unk) <= PR_CTOR_LOOP_ALL | PR_DTOR_LOOP_ALL, sorted(map(h, set(pr_unk) - PR_CTOR_LOOP_ALL -
                                                                        PR_DTOR_LOOP_ALL))
    # every pointer-relative access / node escape has its base formed by a rewritten instruction or an index lea
    for a_, f_, orgs_ in pr_rel:
        assert orgs_ and all(o_ in pr_rw or o_ in PR_IDX for o_ in orgs_), (h(a_), orgs_)
    # ctor start state: the element constants are xmm1 = [0x1053d150] at particle +4/+0xc and pair +0 of elements 0-1
    # (xmm1 is written once); every other array store is ebx (0) or xmm0 (0 until 0x101f03fb, no array store after)
    fz_ = cl.func(PR_CTOR)
    x1w_ = [a_ for a_, i_ in fz_.ins.items() if i_.op_str.startswith('xmm1,')]
    assert x1w_ == [0x101f02b8] and fz_.ins[0x101f02b8].op_str == 'xmm1, dword ptr [0x1053d150]'
    assert cl.relset.is_reloc(0x101f02bc) and not (cl.im.text[0] <= 0x1053d150 < cl.im.text[0] + cl.im.text[1])
    x1s_ = sorted(fz_.ins[a_].operands[0].mem.disp for a_ in fz_.ins
                  if fz_.ins[a_].op_str.endswith(', xmm1') and fz_.ins[a_].operands[0].type == X.X86_OP_MEM)
    assert x1s_ == [0x6a8, 0x6b0, 0x6d0, 0x6d8, 0x74c, 0x754], list(map(h, x1s_))
    assert fz_.ins[0x101f0299].op_str == 'xmm0, xmm0' and fz_.ins[0x101f03fb].op_str.startswith('xmm0,')
    for a_, i_ in fz_.ins.items():
        if i_.mnemonic in ('mov', 'movss') and i_.operands[0].type == X.X86_OP_MEM and \
                pr_arr(i_.operands[0].mem.disp) and i_.reg_name(i_.operands[0].mem.base) == 'esi':
            src_ = i_.op_str.split(', ')[-1]
            assert src_ in ('ebx', 'bl', 'xmm1') or (src_ == 'xmm0' and a_ < 0x101f03fb), (h(a_), i_.op_str)
    assert not any(fz_.ins[a_].op_str.startswith(('ebx,', 'bl,', 'esi,')) for a_ in fz_.ins if 0x101f02a6 < a_ < 0x101f0536)
    for a_, (f_, old_, new_, t_) in sorted(pr_rw.items()):
        p12_raw('M4X', a_, old_, new_, 'M4X.' + h(a_), 'CClient_Precipitation per-viewer arrays -> 4-element block at '
                '+0x760: `%s`' % t_, by_stage={'P1.2': new_, 'FINAL': new_})
    for a_ in (0x101f0d1f, 0x101f0f94):
        p12_raw('M6X', a_, '6860070000', '68' + struct.pack('<I', PR_NEW).hex(), 'M6X.' + h(a_),
                'CClient_Precipitation allocation 0x760 -> 0x8b8 (4-element per-viewer block)',
                by_stage={'P1.2': '68' + struct.pack('<I', PR_NEW).hex(), 'FINAL': '68' + struct.pack('<I', PR_NEW).hex()})
    # INIT: after the ctor loop (0x101f0536 `mov eax,[0x107a7e34]`: eax/flags dead, esi = this) elements 2-3 get the
    # xmm1 constant at particle +4/+0xc and pair +0 (all other fields are zero from the allocation, as for 0-1)
    PR_INIT = 0x101f0536
    assert cl.bytes_at(PR_INIT, 5).hex() == 'a1347e7a10'
    w_, why_ = win_c.take(fz_, PR_INIT)
    assert w_ is not None and sum(i_.size for i_ in w_) == 5, why_
    an_ = F.Analysis(fz_, solver.ctx(PR_CTOR, []))
    assert an_.st_in[PR_INIT][0]['esi'][:6] == F.L(this=1)[:6]
    asm = A.Asm(cl.mb)
    asm.raw(b'\xa1\0\0\0\0', ('mov', 'eax, dword ptr [SYM]'), [A.fx(1, 'abs32', [[cl.mb, 1]], 0x1053d150 - PREF)])
    for k_ in (2, 3):
        for d_ in (PR_ARR[0][2] + k_ * 0x28 + 4, PR_ARR[0][2] + k_ * 0x28 + 0xc, PR_ARR[4][2] + k_ * 8):
            asm.raw(b'\x89\x86' + struct.pack('<I', d_), ('mov', 'dword ptr [esi + %s], eax' % A.h(d_)))
    for i_ in w_:
        asm.copy(i_, cl.relocs_in(i_.address, i_.size))
    asm.jmp(([[cl.mb, 1]], PR_INIT + 5 - PREF))
    code_, fix_, lab_ = asm.assemble()
    win_c.reserve(PR_INIT, PR_INIT + 5, 'INIT CClient_Precipitation elements 2-3')
    em.add('INIT', cl, PR_INIT, 5, tramp=(asm, code_, fix_, lab_), tid='INIT.0x101f0536', stage=['P1.2', 'FINAL'],
           note='CClient_Precipitation ctor: per-viewer elements 2-3 get the ctor constant [0x1053d150] at particle '
                '+4/+0xc and float pair +0 (elements 0-1 get it from 0x101f0315..0x101f042f); other fields zero',
           probe='[obj+0x7bc] == [obj+0x768] after construction')
    PR_FUNCS = set(PR_USERS)
    CAP_RUN_STORAGE = {0x1006dbc0: 'C_ColorCorrection per-slot block (M4C, run 10)',
                       0x1006dd20: 'C_ColorCorrection per-slot block (M4C, run 10)'}
    CAP_RUN_STORAGE.update({f_: 'rumble per-player stores (STORE 86/87 + M4R, run 11)' for f_ in
                            (0x100948a0, 0x100948e0, 0x10094a70, 0x10094ac0, 0x10094b30, 0x10094c80, 0x10094dc0,
                             0x10094e20, 0x10094eb0)})
    # run 12 slot-argument sweep of 0x101f0670 / 0x101f0840 (slot = arg 0, live for slot 2 once G10 runs it): every
    # slot push goes to 0x101f05e0 (M4X user) or 0x1015bab0, which stores the slot as the particle's split owner
    # +0x4e4 (compared at 0x1015bab9, written only there and at 0x1015c195) and rebuilds the draw mask with the
    # M3-bounded builder loop 0x1015bae0 (run 8 vis_heads); it has no slot-indexed access and passes the slot on to
    # nothing (vf 0xa4 = ShouldDrawForSplitScreenUser: owner compare, as SLOT_CALLS 0x10151180)
    PR_SLOT_CALLS = {0x101f0823: 0x1015bab0, 0x101f084f: 0x101f05e0, 0x101f0ce2: 0x1015bab0, 0x101f0cee: 0x1015bab0,
                     0x101f0cfa: 0x1015bab0}
    got_ = {}
    for f_ in (0x101f0670, 0x101f0840):
        an_ = F.Analysis(cl.func(f_), dict(solver.ctx(f_, []), slot_params={0}))
        assert not an_.fail and not an_.esc and len(an_.spush) == len(an_.pcalls), h(f_)
        got_.update({s_: c_ for c_, k_, s_ in an_.pcalls if k_ == 0})
    assert got_ == PR_SLOT_CALLS, {h(k_): h(v_) for k_, v_ in got_.items()}
    an_ = F.Analysis(cl.func(0x1015bab0), dict(solver.ctx(0x1015bab0, []), slot_params={0}))
    assert not an_.acc and not an_.esc and not an_.pcalls and not an_.spush and not an_.fail
    assert cl.bytes_at(0x1015bab9, 6).hex() == '3b83e4040000' and cl.bytes_at(0x1015bac1, 6).hex() == '8983e4040000'
    assert cl.bytes_at(0x1015baf9, 3).hex() == '83fe02'      # builder loop bound (M3, P1.2: 3)
    # no code recovers the object from an element / node pointer (`sub r,base` / `lea r,[r-base]` off a non-frame
    # register, for any old element base)
    PR_BASES = {x_[0] + k_ * x_[1] for x_ in PR_ARR for k_ in (0, 1)}
    for b_ in sorted(PR_BASES):                   # whole .text, every encoding that ends in the imm32 / disp32
        for pat_ in (struct.pack('<I', b_), struct.pack('<i', -b_)):
            k_ = txt_.find(pat_)
            while k_ >= 0:
                for back_ in (1, 2, 3):
                    try:
                        i_ = cl.im.dis(t0_ + k_ - back_, 15)[0]
                    except Exception:
                        continue
                    if i_.address + i_.size != t0_ + k_ + 4:
                        continue
                    if i_.mnemonic == 'sub' and i_.operands[1].type == X.X86_OP_IMM and                             (i_.operands[1].imm & 0xffffffff) == b_:
                        assert i_.reg_name(i_.operands[0].reg) in ('esp', 'ebp'), ('container_of?', h(i_.address))
                    if i_.mnemonic == 'lea' and F.s32(i_.operands[1].mem.disp) == -b_ and i_.operands[1].mem.base:
                        assert i_.reg_name(i_.operands[1].mem.base) in ('esp', 'ebp'), ('container_of?', h(i_.address))
                k_ = txt_.find(pat_, k_ + 1)
    PR_ACC_OK = pr_ok | set(pr_rw) | set(PR_IDX.values()) | pr_esc
    report['p12_precipitation'] = dict(
        layout={h(o_): dict(stride=h(s_), new=h(n_)) for o_, s_, n_ in PR_ARR}, size=[h(PR_OLD), h(PR_NEW)],
        rewrites=len(pr_rw), funcs=sorted({h(f_) for f_, _ in pr_seen}),
        users=sorted(map(h, PR_USERS)), pointer_relative=len(pr_rel), loop_carried=sorted(map(h, pr_unk)))

    # ---- P1.2 run 17 (live crash, runs 14/16): CInput joystick state 0x1012f900 / 0x1012fb10 (called from
    # 0x1012fd00 with the slot in edi; 0x1012fd00 is reached from 0x101300d0 and CInput vf 0xd4 0x10135f50) index a
    # per-slot {...} 0xc array 0x10758e80[2] by max(slot, 0): `xor eax,eax; test edi,edi; setle al; dec eax;
    # and eax,edi; lea r,[eax+eax*2]; lea r,[r*4 + 0x10758e80]`. Slot 2 hit 0x10758e98 = the static ConVar
    # joy_variable_frametime (vtable / m_pNext zeroed -> CCvar::FindVar AV in vstdlib). Fix: a store of 4 (M1
    # semantics; .bss, no writer but the two pointer forms, no static init).
    JOY = 0x10758e80
    assert sorted(s_ for s_, t_, k_ in cl.rel.refs(JOY - 0x10, JOY + 0x18) if JOY <= t_ < JOY + 0x18) == [0x1012f928, 0x1012fb41]
    assert cl.bytes_at(0x1012f925, 7).hex() == '8d0485808e7510' and cl.bytes_at(0x1012fb3e, 7).hex() == '8d0c8d808e7510'
    assert not any(cl.bytes_at(JOY, 0x18))
    assert cl.bytes_at(0x10500b9c, 5).hex() == 'b9988e7510'                 # 0x10758e98 = joy_variable_frametime ctor
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(JOY), name='JOY_SLOT_STATE', old_size='0x18',
                       new_size='0x30', align=4, stage=['P1.2', 'FINAL'], p1_group='M2J',
                       ref_sites=[dict(site=h(0x1012f928), target=h(JOY)), dict(site=h(0x1012fb41), target=h(JOY))],
                       p1_note='CInput joystick per-slot state 2 x 0xc -> 4 (run 17: slot 2 overwrote ConVar '
                               'joy_variable_frametime 0x10758e98)'))

    # ---- P4 run 3: C_SoundscapeSystem for slots 2-3 (was guard-disabled, sections 14.11-14.12). The static object
    # 0x10733778 (0x180) ends with its 2 per-slot blocks (0xa8 at +0x30); the ConVar 0x107338f8 follows, so it cannot
    # grow in place. Whole-object relocation: a store of 0x30 + 4*0xa8 with every absolute reference rewritten
    # (all 39 are relocations in code; targets +0, +0x1c, +0x28, +0x30, +0xd0, +0xd4). The runtime patches at map
    # time, before the static initializer 0x104fcbe0 runs the ctor 0x1009c1b0 through the rewritten reference, so the
    # object is constructed in the store. Every block access is this-relative or `slot*0xa8 + abs` (rewritten), so
    # no per-access rewrite is needed; the .bss object is all zero in the file (asserted) and is never touched.
    # M3N x6: the counted loops over the blocks -> cap (ctor count-1, dtor count-1 and its end offset, and the three
    # ACTIVE_SPLITSCREEN_PLAYER_GUARD loops 0x1009b953 / 0x1009ba4e / 0x1009bc9b). G1/G2/G11-G14 become cap_run.
    SND, SND_OLD, SND_NEW = 0x10733778, 0x180, 0x30 + 4 * 0xa8
    snd_refs = sorted((s_, t_) for s_, t_, k_ in cl.rel.refs(SND, SND + SND_OLD + 1) if SND <= t_ < SND + SND_OLD)
    assert len(snd_refs) == 39 and {t_ - SND for _, t_ in snd_refs} == {0, 0x1c, 0x28, 0x30, 0xd0, 0xd4}, len(snd_refs)
    assert all(cl.im.in_text(s_) for s_, _ in snd_refs) and not any(cl.bytes_at(SND, SND_OLD))
    assert sorted(s_ for s_, t_, k_ in cl.rel.refs(SND + SND_OLD, SND + SND_OLD + 1) if t_ == SND + SND_OLD) == \
        [0x104fcc17, 0x1051e8f1] and cl.bytes_at(0x104fcc16, 1) == b'\xb9' and cl.bytes_at(0x1051e8f0, 1) == b'\xb9'  # ConVar this, not an end pointer
    merged.append(dict(kind='relocate_object', module='client.dll', lo=h(SND), name='SOUNDSCAPE_SYSTEM',
                       old_size=h(SND_OLD), new_size=h(SND_NEW), align=16, stage=['P1.2', 'FINAL'], p1_group='M2N',
                       ref_sites=[dict(site=h(s_), target=h(t_)) for s_, t_ in snd_refs],
                       p1_note='C_SoundscapeSystem whole object, per-slot blocks 2 x 0xa8 -> 4 (constructed in the '
                               'store by the static initializer)'))
    for va_, old_, n3_, n4_, note_ in (
            (0x1009c1dd, '8d7e01', '8d7e02', '8d7e03', 'ctor 0x1009c1b0: block count-1 (vtable + CUtlVector zeroing)'),
            (0x1009c31f, 'c745fc01000000', 'c745fc02000000', 'c745fc03000000', 'dtor 0x1009c310: block count-1'),
            (0x1009c326, '8db30c020000', '8db3b4020000', '8db35c030000', 'dtor: end offset 0x30 + n*0xa8 + 0x8c'),
            (0x1009b953, '83fb02', '83fb03', '83fb04', '0x1009b850 per-slot loop (stop sounds / purge)'),
            (0x1009ba4e, '83f802', '83f803', '83f804', '0x1009b980 per-slot loop'),
            (0x1009bc9b, '83fe02', '83fe03', '83fe04', '0x1009bc40 per-slot loop (Init)')):
        p12_raw('M3N', va_, old_, n3_, 'M3N.' + h(va_), 'C_SoundscapeSystem ' + note_, by_stage={'P1.2': n3_, 'FINAL': n4_})
    # invariants: no other small-immediate slot bound and no stack array indexed by a register in the soundscape TU
    snd_fns = [f_ for f_ in cl.starts if 0x1009ac00 <= f_ < 0x1009e600]
    snd_cmp = set()
    for f_ in snd_fns:
        for a_, i_ in cl.func(f_).ins.items():
            if i_.mnemonic == 'cmp' and i_.op_str.endswith(', 2') and not i_.op_str.startswith(('byte', 'dword', 'word')):
                snd_cmp.add(a_)
            assert not re.search(r'\[e[bs]p [-+] 0x[0-9a-f]+ \+ e..(\*\d)?\]|\[e[bs]p \+ e..\*\d [-+]', i_.op_str), (h(a_), i_.op_str)
    assert snd_cmp - {0x1009e44b, 0x1009e4e2} == {0x1009b953, 0x1009ba4e, 0x1009bc9b}, sorted(map(h, snd_cmp))  # e44b/e4e2: argc
    snd_fns = sorted(set(snd_fns) | {g_['fn'] for g_ in GUARDS if 0x1009ac00 <= g_['fn'] < 0x1009e600})
    CAP_RUN_STORAGE.update({f_: 'C_SoundscapeSystem relocated whole (STORE SOUNDSCAPE_SYSTEM, P4 run 3)' for f_ in snd_fns})

    # a fifth inlined NextValidSplitScreenSlot (found by the loop scan): 0x101b3a50 `lea eax,[esi+1]; cmp eax,2;
    # jge` at 0x101b3aff, loop compare 0x101b3b1f in v2 M3 (v2 attributed it to 0x101b3710, so the M3S second-compare
    # check did not look here). Staged P1.2/FINAL only: the P1.1 bytes stay those of run 7.
    assert cl.func(0x101b3a50).ins[0x101b3afc].bytes.hex() == '8d4601' and \
        cl.bytes_at(0x101b3b15, 7).hex() == '85148d84217a10' and cl.bytes_at(0x101b3b1f, 3).hex() == '83f802'
    p12_raw('M3S', 0x101b3aff, '83f802', '83f803', 'M3S.0x101b3aff',
            'inlined NextValid in 0x101b3a50: entry compare `cmp eax,2; jge` -> cap (its loop compare 0x101b3b1f is M3)',
            by_stage={'P1.2': '83f803', 'FINAL': '83f804'})
    if 'loops' not in _SI_MEMO:
        t0_, tn_ = cl.im.text
        ents_ = sorted(set(cl.starts) | {t for t, s_, c_ in cl.rel.sites if t0_ <= t < t0_ + tn_})
        _SI_MEMO['loops'] = SL.scan(cl, ents_)
    all_loops = _SI_MEMO['loops']
    patched_w = [(int(e['va'], 16), int(e['va'], 16) + e['len']) for e in em.entries
                 if e['module'] == 'client.dll' and e['group'] in ('M3P', 'INIT', 'M3S', 'M3L', 'M4P', 'M4X', 'M3N')]
    covered_ = lambda i: i is not None and (SI.covers(i, bound_i) or any(a_ < i.address + i.size and i.address < b_
                                                                          for a_, b_ in patched_w))
    # run 8 invariants. (a) every 2-trip loop that calls vf 0xa4 (ShouldDrawForSplitScreenUser) is one of the 5
    # builders, bounded by M3. (b) every 2-trip loop stepping a bit (rol r,1 / shl r,cl) has a disposition.
    # (c) in every decoded function, only the 2 writers and 2 readers touch RenderableInfo_t +0x16 bits 10-11.
    vis_heads, bit_loops = set(), {}
    for x in all_loops:
        if x['n'] != 2:
            continue
        fz_ = cl.func(x['fn'])
        body = [fz_.ins[y] for y in sorted(fz_.ins) if x['head'] <= y <= x['latch']]
        if any(i_.mnemonic == 'mov' and i_.op_str.endswith('+ 0xa4]') for i_ in body) and \
                any(i_.mnemonic == 'call' for i_ in body):
            vis_heads.add(x['head'])
            assert any(covered_(i_) for i_ in body), h(x['head'])
        if any(i_.mnemonic == 'rol' and i_.op_str.endswith(', 1') or i_.mnemonic == 'shl' and i_.op_str.endswith(', cl')
               for i_ in body):
            bit_loops[(x['fn'], x['head'])] = any(covered_(i_) for i_ in body)
    assert vis_heads == {0x10044395, 0x10044ac0, 0x10156990, 0x10159842, 0x1015bae0}, sorted(map(h, vis_heads))
    BIT_LOOPS = {
        (0x10044370, 0x10044395): 'M3 split draw mask builder (v4 slot_loop, 3 in P1.2)', (0x10044a80, 0x10044ac0): 'M3 split draw mask builder (v4 slot_loop, 3 in P1.2)',
        (0x10156910, 0x10156990): 'M3 split draw mask builder (v4 slot_loop, 3 in P1.2)', (0x10159810, 0x10159842): 'M3 split draw mask builder (v4 slot_loop, 3 in P1.2)',
        (0x1015bab0, 0x1015bae0): 'M3 split draw mask builder (v4 slot_loop, 3 in P1.2)',
        (0x1017de30, 0x1017de45): 'prediction datamap flattening over 2 field categories ("FIELD_EMBEDDED in flat '
                                  'list"), mask = [this+4] + 1: not a slot loop',
        (0x1017ff20, 0x1017ff35): 'same datamap pass (0x10180370 calls 0x1017de30 / 0x1017ff20 / 0x1017ff60)',
        (0x1017ff60, 0x1017ff80): 'same datamap pass',
        (0x101b3710, 0x101b37a7): 'M3 slot loop (v4, 3 in P1.2): the per-slot objects from 0x10230890 get vf '
                                  '0x84(slot bit of the active-slot CBitVec 0x107a2184); not a draw mask',
        (0x102b88e0, 0x102b8901): '(H) bit packing with shl r,cl on non-slot counts (no split slot query)',
    }
    assert set(bit_loops) == set(BIT_LOOPS), sorted((h(a_), h(b_)) for a_, b_ in set(bit_loops) ^ set(BIT_LOOPS))
    assert all(bit_loops[k_] == BIT_LOOPS[k_].startswith('M3 ') for k_ in BIT_LOOPS), bit_loops
    import re as _re
    split_bits = set()
    for f_, fz_ in list(cl._fn.items()):
        A_ = sorted(fz_.ins)
        for k_, a_ in enumerate(A_):
            i_ = fz_.ins[a_]
            if i_.mnemonic in ('shl', 'shr') and i_.op_str.endswith(', 0xa'):
                ctx_ = [fz_.ins[A_[j_]] for j_ in range(max(0, k_ - 2), min(len(A_), k_ + 4))]
                if any(_re.search(r'\+ 0x16\]', c_.op_str) for c_ in ctx_):
                    split_bits.add(a_)
    assert split_bits == {0x100bd40d, 0x100c28c4, 0x100bc752, 0x100c1f2a}, sorted(map(h, split_bits))
    report['p12_split_draw'] = dict(builders=sorted(map(h, vis_heads)), bit_loops={
        '%s/%s' % (h(a_), h(b_)): v_ for (a_, b_), v_ in BIT_LOOPS.items()}, split_bit_sites=sorted(map(h, split_bits)))
    # run 9 invariant: no M1/M2-indexed reference is guarded by an uncovered slot bound. For every M1/M2 ref site,
    # any `cmp r|mem, 1|2` followed by a jcc in the 10 instructions before it is an M3 immediate or a patched entry.
    patched_all = [(int(e_['va'], 16), int(e_['va'], 16) + e_['len']) for e_ in em.entries if e_['module'] == 'client.dll']
    m3_va = {int(e_['va'], 16) for e_ in merged if e_['kind'] == 'immediate'}
    guard_hits = {}
    starts_s = sorted(cl.starts)
    for e_ in merged:
        if e_['kind'] not in ('redirect_range', 'relocate_object'):
            continue
        for r_ in e_['ref_sites']:
            site_ = int(r_['site'], 16)
            j0_ = bisect.bisect_right(starts_s, site_) - 1
            if j0_ < 0:
                continue
            try:
                fz_ = cl.func(starts_s[j0_])
            except Exception:
                continue
            A_ = sorted(fz_.ins)
            k_ = next((j_ for j_, a_ in enumerate(A_) if a_ <= site_ < a_ + fz_.ins[a_].size), None)
            if k_ is None:
                continue
            for j_ in range(max(0, k_ - 10), k_):
                c_ = fz_.ins[A_[j_]]
                if c_.mnemonic == 'cmp' and _re.match(r'(e\w\w|dword ptr \[[^\]]+\]), [12]$', c_.op_str) and \
                        j_ + 1 < len(A_) and fz_.ins[A_[j_ + 1]].mnemonic.startswith('j'):
                    guard_hits[c_.address] = c_.address in m3_va or any(
                        a_ < c_.address + c_.size and c_.address < b_ for a_, b_ in patched_all)
    assert all(guard_hits.values()) and set(LOC_G) <= set(guard_hits), \
        sorted(h(a_) for a_, v_ in guard_hits.items() if not v_)
    report['p12_slot_guards'] = sorted(map(h, guard_hits))
    win_i = [(b['lo'] - b['W'], b['hi'] + b['W']) for b in blocks_i]
    cinput_m = {f for v in (0x105a3b74, 0x1057575c) for f in cl.im.vtables()[v][1]}
    code_sites = {int(e['va'], 16) for e in v2['entries'] if e['kind'] == 'code_site' and e['module'] == 'client.dll'}

    # per-slot strides (M1 strides >= 0x10, CInput 0xcc, soundscape 0xa8, frustum 0x140, 0x4c): a 2-iteration loop
    # that steps by one of them without any other per-slot evidence must be reviewed here
    slot_strides = {int(t_, 16) for e in v2['entries'] if e['kind'] == 'redirect_range' for t_ in e['strides']
                    if int(t_, 16) >= 0x10} | {0xcc, 0xa8, 0x140, 0x4c}
    REVIEWED_2 = {
        ('0x102635f0', '0x10263680'): '(H) stride 0x4c = C_Infected wound data (2 wounds), phase2b false positive',
        ('0x10317360', '0x103173f1'): '(H) stride 0x4c = C_Infected wound data (2 wounds), phase2b false positive',
        ('0x103176c0', '0x10317742'): '(H) stride 0x4c = C_Infected wound data (2 wounds), phase2b false positive',
        ('0x100044e0', '0x10004503'): '(C) two this-relative containers (+0x40, +0xac), no slot index, no block ref',
        ('0x10004830', '0x10004848'): '(H) same container-pair pattern as 0x100044e0 (stride 0x1c), no block ref',
        ('0x100057b0', '0x100059a6'): '(H) same container-pair pattern as 0x100044e0 (stride 0x1c), no block ref',
        ('0x10005ac0', '0x10005e40'): '(H) same container-pair pattern as 0x100044e0 (stride 0x1c), no block ref',
        ('0x1017ff60', '0x1017ff80'): '(H) bit-mask walk ([ebp-4] = 1 tested against a count), no slot index',
    }

    def slot_feats(x):
        fn_ = cl.func(x['fn'])
        body = [fn_.ins[a_] for a_ in fn_.ins if x['head'] <= a_ <= x['latch']]
        pre = [x[k] for k in ('init', 'limit') if x.get(k) is not None]
        why = []
        if any(cl.relset.is_reloc(k) and any(lo_ <= cl.im.u32(k) < hi_ for lo_, hi_ in win_i)
               for i_ in body + pre for k in range(i_.address, i_.address + i_.size - 3)):
            why.append('M1/M2 block reference')
        an_ = base.get(x['fn'])
        if an_ is not None and not isinstance(an_, tuple) and any(x['head'] <= a_['at'] <= x['latch'] for a_ in an_.acc):
            why.append('slot-derived access')
        if x['fn'] in cinput_m and any('0xcc' in i_.op_str for i_ in body):
            why.append('CInput m_PerUser walk (0xcc)')
        if any(i_.op_str.endswith('+ 0x1f8]') for i_ in body):
            why.append('active-slot query in the body')
        if any(i_.mnemonic == 'call' and i_.op_str in ('0x101b2bf0', '0x101b2ac0') for i_ in body):
            why.append('First/NextValid iterator')
        if (x['n'] == 2 or x['fn'] in {c_ for cs_ in ctors_t.values() for c_, _ in cs_}) and any(
                o_.type == X.X86_OP_MEM and o_.mem.base and i_.reg_name(o_.mem.base) not in ('esp', 'ebp') and
                (ST.grp(G_t, o_.mem.disp & 0xffffffff) or any(g_['lo'] <= o_.mem.disp <= g_['hi'] + 4
                                                               for g_ in G_t.values()))
                for i_ in body + [fn_.ins[y] for y in sorted(y for y in fn_.ins if y < x['head'])[-6:]]
                for o_ in i_.operands):
            # phase2l run 6: a this-relative M4 member walk / index (0x100695a0, 0x10260fa0) is per-slot storage too
            why.append('M4 entity-tail group member')
        if x['n'] == 2 and not why and any(i_.mnemonic in ('add', 'sub', 'imul') and i_.operands and
                                           i_.operands[-1].type == X.X86_OP_IMM and
                                           i_.operands[-1].imm & 0xffffffff in slot_strides for i_ in body):
            why.append('steps by a per-slot stride')
        gate = [h(c_) for c_ in code_sites if x['head'] <= c_ <= x['latch'] + 8 or any(
            SI.covers(i_, {c_}) for i_ in pre)]
        if x['fn'] == 0x102270e0 and x['head'] in (0x10227202, 0x10227252):
            gate.append('CS_NODES slots 0-1; the slot-2 tail nodes are unlinked by M4U.0x10227297')
        if (x['fn'], x['head']) == (TP_CTOR, 0x1025c560):
            gate.append('TP_LABEL elements 0-1; the slot-2 tail element is initialised by INIT.0x1025cb3c')
        if (h(x['fn']), h(x['head'])) in REVIEWED_2:
            gate.append('reviewed: ' + REVIEWED_2[(h(x['fn']), h(x['head']))])
        if 'First/NextValid iterator' in why:
            gate.append('bounded by the NextValid wrapper 0x101b2bf0 (M3S)')
        if x['fn'] in reach:
            gate.append('M7-guarded function')
        return why, gate
    loop_rep = collections.Counter()
    per_slot, unknown_slot = [], []
    for x in all_loops:
        if x['n'] is not None and x['n'] != 2:
            continue
        if x['n'] == 2 and (covered_(x.get('init')) or covered_(x.get('test')) or covered_(x.get('limit'))):
            loop_rep['2: bound redirected (M3/M3P/M3L/INIT/END/bias)'] += 1
            continue
        if x['n'] is None:
            fz_ = cl.func(x['fn'])
            pre3 = [fz_.ins[y] for y in sorted(y for y in fz_.ins if y < x['head'])[-3:]]
            if any(covered_(i_) for i_ in SL.exit_setters(fz_, x['head'], x['latch']) + pre3):
                loop_rep['unknown trips: an exit test / counter init holds a redirected bound'] += 1
                continue
        why, gate = slot_feats(x)
        if not why:
            loop_rep['%s: no per-slot storage' % ('2' if x['n'] == 2 else 'unknown trips')] += 1
            continue
        rec = dict(fn=h(x['fn']), head=h(x['head']), latch=h(x['latch']), n=x['n'], shape=x.get('shape'),
                   counter=x.get('counter'), init_at=h(x['init_at']) if x.get('init_at') else None,
                   why_unknown=x.get('why') if isinstance(x.get('why'), str) else None, per_slot=why, gated=gate)
        (per_slot if x['n'] == 2 else unknown_slot).append(rec)
        if x['n'] is None:
            # a per-slot loop of unknown trip count that may still run twice: an immediate 1/2 in an exit-test flag
            # setter or in a write within 3 instructions before the head (a counter / bound the shapes missed)
            fn_ = cl.func(x['fn'])
            prev3 = [fn_.ins[y] for y in sorted(y for y in fn_.ins if y < x['head'])[-3:]]
            tests = [fn_.ins[y] for y in fn_.ins if x['head'] <= y <= x['latch'] and fn_.ins[y].mnemonic in
                     ('cmp', 'sub', 'dec', 'test')]
            rec['suspect'] = [h(i_.address) + ' ' + i_.mnemonic + ' ' + i_.op_str for i_ in prev3 + tests
                              if any(o_.type == X.X86_OP_IMM and o_.imm in (1, 2) for o_ in i_.operands)
                              and i_.mnemonic in ('mov', 'cmp', 'sub')]
        loop_rep['%s: per-slot, %s' % ('2' if x['n'] == 2 else 'unknown trips', 'gated' if gate else 'NOT gated')] += 1
    print('loops:', len(all_loops), dict(loop_rep))
    # every 2-iteration loop touching per-slot storage is classified: its bound is redirected (M3/M3S/M3P/M3L/INIT/
    # END/bias), or it is a v2 code_site loop kept at 2 by design (soundscape B7, flashlight: open for P1.2)
    assert sorted((x['fn'], x['head']) for x in per_slot) == sorted([
        # (P4 run 3: the soundscape loops 0x1009b870 / 0x1009bc60 / 0x1009c330 are now M3N-bounded)
        ('0x1025be90', '0x1025c560'), ('0x102270e0', '0x10227202'), ('0x102270e0', '0x10227252'),
        # C_TerrorPlayer dtor: unlink TP_NODES of slots 1, 0 (v2 code_sites 0x1025f7bd / 0x1025f812). Redundant: the
        # staged M4.loop 0x1025f671 runs 0x1025dce0(slot) for every slot < cap first, which unlinks the same nodes
        # (+0x28c8 / +0x28e0 + slot*0xc, owner +8) and clears their owners; slot >= 2 nodes are biased to the tail.
        ('0x1025f5d0', '0x1025f777'), ('0x1025f5d0', '0x1025f7d0')] +
        list(REVIEWED_2)) and all(x['gated'] for x in per_slot), \
        [x for x in per_slot if not x['gated']] or sorted((x['fn'], x['head']) for x in per_slot)
    suspects = [y for y in unknown_slot if y.get('suspect') and not y['gated']]
    report['loop_scan'] = dict(loops=len(all_loops), counts=dict(loop_rep), two_iteration_per_slot=per_slot,
                               new_m3l=['0x10134a34', '0x101349a9'],
                               unknown_trip_per_slot_ungated=[y for y in unknown_slot if not y['gated']],
                               unknown_trip_suspects=suspects)
    print('unknown-trip per-slot loops, ungated, with a 1/2 immediate (H):', len(suspects))

    # ---- HUD hook point (optional)
    va = 0x101e1680
    w, why = win_c.take(cl.func(va), va)
    assert w is not None, why
    n = sum(i.size for i in w)
    em.add('HUD', cl, va, n, raw=b'\xe9\0\0\0\0' + b'\xcc' * (n - 5), tid='HUD.0x101e1680', stage=['OPTIONAL'],
           rep_fix=[A.fx(1, 'rel32', [['DLL_HELPER_HudSplitConditions', 1]], 0)],
           note='replace the whole function: jmp to the helper (thiscall, no stack args, returns with ret)',
           probe='HUD panels of player 3 placed in its quadrant')
    em.helpers.add('DLL_HELPER_HudSplitConditions')

    # ---- verification: expected bytes, overlaps, capstone round trip
    problems = []
    # merged v2 entries: immediates' expected bytes, and every M1/M2 reference dword holds its target on disk
    v2_checked = 0
    for e in merged:
        mod = mods[e['module']]
        if e['kind'] == 'immediate':
            va = int(e['va'], 16)
            if mod.bytes_at(va, len(e['expected']) // 2).hex() != e['expected']:
                problems.append(f"v2 immediate {e['va']}: expected bytes mismatch")
            v2_checked += 1
        elif e['kind'] in ('redirect_range', 'relocate_object'):
            for r_ in e['ref_sites']:
                site, tgt = int(r_['site'], 16), int(r_['target'], 16)
                if mod.im.u32(site) != tgt or not mod.relset.is_reloc(site):
                    problems.append(f"v2 ref {r_['site']}: dword != {r_['target']} or not relocated")
                v2_checked += 1
            for r_ in e.get('end_ptr_sites', []):
                if not mod.relset.is_reloc(int(r_['site'], 16)):
                    problems.append(f"v2 end pointer {r_['site']}: not a relocated dword")
                v2_checked += 1
            for r_ in e.get('bias_sites', []):
                site, v = int(r_['site'], 16), int(r_['value'], 16)
                lo = int(e['lo'], 16)
                if mod.im.u32(site) != v or not mod.relset.is_reloc(site) or r_['addend'] != (
                        v - lo + (int(e['hi'], 16) - lo if r_['note'].endswith('(new_size - old_size)') else 0)):
                    problems.append(f"v4 bias site {r_['site']}: dword/addend mismatch")
                v2_checked += 1
    report['v2_checked'] = v2_checked

    # recall: slot sources not inside any analysed function body
    missed = []
    analysed = [an.fn for an in base.values() if not isinstance(an, tuple)]
    covered = set()
    for fn_ in analysed:
        covered |= set(fn_.ins)
    for x in cl.im.xrefs(F.ENG_PTR):
        if not any(x - k in covered for k in range(1, 8)):
            missed.append(dict(kind='engine pointer xref', at=h(x), fn_of=h(cl.im.func_of(x) or 0)))
    for w_ in F.SLOT_WRAPPERS:
        for c in calls.get(w_, []):
            if c not in covered:
                missed.append(dict(kind='slot wrapper call', at=h(c), fn_of=h(cl.im.func_of(c) or 0)))
    report['recall_missed_sources'] = missed

    # cap-2 reachability of slot >= 2 (loops that M3/M3S/M4.loop extend to 4 iterate 0..3 regardless of the cap)
    hit_fns = {}
    for f, an in base.items():
        if isinstance(an, tuple):
            continue
        fx_ = fctx_of(cl, f)
        kinds = set()
        for a in an.acc:
            c = classify(a['val'], fx_, m1_ranges)
            if m4_group(c):
                kinds.add('M4:' + c['group'])
            elif c['kind'] == 'GUARD':
                kinds.add('guard:' + c['group'])
        for e in an.uesc:
            c = classify(e['val'], fx_, m1_ranges)
            if m4_group(c):
                kinds.add('M4:' + c['group'])
        if f in {g['fn'] for g in GUARDS if g['kind'] == 'param'}:
            kinds.add('guard-counter:' + next(g['id'] for g in GUARDS if g['fn'] == f))
        for rv in report['coverage_review']:
            if rv['verdict'] == 'BLOCKER' and rv['where'].split()[0] == h(f):
                kinds.add('BLOCKER')
        if kinds:
            hit_fns[f] = kinds
    changed = True
    while changed:                       # propagate through slot-parameter calls
        changed = False
        for f, an in base.items():
            if isinstance(an, tuple):
                continue
            for callee, k, site in an.pcalls:
                if callee in hit_fns and not hit_fns[callee] <= hit_fns.get(f, set()):
                    hit_fns.setdefault(f, set()).update(hit_fns[callee])
                    changed = True
    GUARD_CTORS = {0x100a97d0: 'ACTIVE_SPLITSCREEN_PLAYER_GUARD ctor', 0x100a86c0: 'ACTIVE_SPLITSCREEN guard ctor'}
    # ---- phase2l: who sets the active slot. IVEngineClient vf 0x1fc (SetActiveSplitScreenPlayerSlot; the engine
    # clamps the slot to cap-1) called through [0x10735e3c], or the ACTIVE_SPLITSCREEN_PLAYER_GUARD ctors.
    sa_memo = {}

    def sets_active_direct(fn_):
        ins_ = sorted(fn_.ins.items())
        for k_, (a_, i_) in enumerate(ins_):
            if i_.mnemonic == 'call' and i_.operands[0].type == X.X86_OP_IMM and \
                    (i_.operands[0].imm & 0xffffffff) in GUARD_CTORS:
                return f'{h(a_)} calls {GUARD_CTORS[i_.operands[0].imm & 0xffffffff]}'
            if any(o.type == X.X86_OP_MEM and o.mem.disp == 0x1fc and o.mem.base for o in i_.operands) and any(
                    F.ENG_PTR in (o.mem.disp & 0xffffffff for o in p_.operands if o.type == X.X86_OP_MEM)
                    for _, p_ in ins_[max(0, k_ - 6):k_]):
                return f'{h(a_)} engine vf 0x1fc (SetActiveSplitScreenPlayerSlot)'
        return None

    def sets_active(f_, depth=0):
        """Function f_ (or a direct callee, depth 4) sets the active slot: reason string or None."""
        if f_ in sa_memo:
            return sa_memo[f_]
        if depth > 4:
            return None
        sa_memo[f_] = None
        try:
            fn_ = cl.func(f_)
        except Exception:
            return None
        r_ = sets_active_direct(fn_)
        if r_ is None:
            for a_, i_ in fn_.ins.items():
                if i_.mnemonic == 'call' and i_.operands[0].type == X.X86_OP_IMM:
                    c_ = sets_active(i_.operands[0].imm & 0xffffffff, depth + 1)
                    if c_:
                        r_ = f'{h(a_)} -> {c_}'
                        break
        sa_memo[f_] = r_
        return r_

    def body_sets_active(fn_, lo_, hi_):
        """Direct active-slot set (or a direct callee that sets it) inside the loop body [lo_, hi_]; also counts
        indirect calls there (not followed)."""
        why_, ind_ = [], 0
        for a_, i_ in sorted(fn_.ins.items()):
            if not lo_ <= a_ <= hi_:
                continue
            if i_.mnemonic == 'call':
                if i_.operands[0].type == X.X86_OP_IMM:
                    t_ = i_.operands[0].imm & 0xffffffff
                    c_ = GUARD_CTORS.get(t_) or sets_active(t_)
                    if c_:
                        why_.append(f'{h(a_)} -> {c_}')
                else:
                    if any(o.type == X.X86_OP_MEM and o.mem.disp == 0x1fc for o in i_.operands):
                        why_.append(f'{h(a_)} vf 0x1fc')
                    # g_pMemAlloc (`mov ecx,[0x105292b4]; ...; call [vt+n]`) free/alloc calls do not set the slot
                    prev = [p_ for b_, p_ in sorted(fn_.ins.items()) if a_ - 0x18 <= b_ < a_]
                    if not any('0x105292b4' in p_.op_str for p_ in prev):
                        ind_ += 1
        for a_, i_ in sorted(fn_.ins.items()):   # `mov r,[eng]; mov r,[r]; mov r,[r+0x1fc]; call r`
            if lo_ <= a_ <= hi_ and i_.mnemonic == 'mov' and any(
                    o.type == X.X86_OP_MEM and o.mem.disp == 0x1fc and o.mem.base for o in i_.operands):
                why_.append(f'{h(a_)} loads vf 0x1fc')
        return why_, ind_

    def loop_body(fn_, va_):
        """[header, back edge] of the loop whose bound/counter instruction is at va_."""
        ci_ = fn_.ins[va_]
        if ci_.mnemonic == 'mov':                    # counter: ... dec <counter>; jns header
            cop = ci_.op_str.split(',')[0]
            seq = sorted(fn_.ins.items())
            k_ = next(k for k, (a_, i_) in enumerate(seq) if a_ > va_ and i_.mnemonic == 'dec' and i_.op_str == cop)
            j_ = next(i_ for _, i_ in seq[k_ + 1:k_ + 4] if i_.mnemonic == 'jns')   # dec may be followed by a mov
            return j_.operands[0].imm & 0xffffffff, j_.address
        nx_ = fn_.ins.get(va_ + ci_.size)
        hd_ = nx_.operands[0].imm & 0xffffffff if nx_ is not None and nx_.mnemonic.startswith('j') and \
            nx_.operands and nx_.operands[0].type == X.X86_OP_IMM else va_
        return (hd_, va_) if hd_ <= va_ else (va_, va_)

    t0_, tn_ = cl.im.text
    code_ptrs = sorted({t for t, s, c in cl.rel.sites if t0_ <= t < t0_ + tn_} | set(cl.starts))

    def fn_with(va_, fva_):
        k = bisect.bisect_right(code_ptrs, va_)
        for cand in [fva_] + solver.pad_starts(va_) + code_ptrs[max(0, k - 12):k][::-1]:
            try:
                f_ = cl.func(cand)
            except Exception:
                continue
            if va_ in f_.ins:
                return f_, cand
        return None, fva_

    # every M3 immediate: class + whether its loop body sets the active slot (report); every loop that is widened IN
    # P1.1 (object counts, M5 counters, M4.loop, M1 end/bias pointer walks) must not set the active slot
    m3_review, widened = [], []
    for e in merged:
        if e.get('m3_class'):
            va = int(e['va'], 16)
            fn_, fva = fn_with(va, int(e['func'], 16))
            if fn_ is None:
                why_, ind_, fs_ = ['loop not reached by any CFG'], None, None
            else:
                why_, ind_ = body_sets_active(fn_, *loop_body(fn_, va))
                fs_ = sets_active_direct(fn_)
            m3_review.append(dict(va=e['va'], cls=e['m3_class'], fn=h(fva), body_sets_active=why_[:4],
                                  indirect_calls_in_body=ind_, function_sets_active=fs_))
            if e['m3_class'] == 'object_count':
                widened.append((va, fva, e['va'] + ' (M3 object count)'))
    for e in em.entries:
        if e['id'].startswith('M5.') and 0xb8 <= int(e['expected'][:2], 16) <= 0xbf:
            widened.append((int(e['va'], 16), cl.im.func_of(int(e['va'], 16)), e['id']))
    for lp in v2.get('v4_report', {}).get('loops', []):
        s_ = int(lp['site'], 16)
        i_ = next(i for k in range(1, 8) for i in cl.im.dis(s_ - k, 16)[:1]
                  if i.address + i.size >= s_ + 4 and f'{i.mnemonic} {i.op_str}' == lp['insn'])
        if lp['kind'] == 'bound':
            widened.append((i_.address, cl.im.func_of(i_.address), f"M1 end/bias bound {lp['site']}"))
        else:
            widened.append((i_.address, cl.im.func_of(i_.address), f"M1 end/bias dtor walk {lp['site']}"))
    cap2_active = []
    for va, fva, name in widened:
        fn_, fva = fn_with(va, fva)
        if fn_ is None:
            problems.append(f'cap-2 active-slot review: {name} not in any CFG'); continue
        ci_ = fn_.ins[va]
        if ci_.mnemonic == 'mov' and ci_.operands[0].type == X.X86_OP_REG and \
                ci_.operands[1].type == X.X86_OP_IMM and ci_.operands[1].imm > 0x1000:   # dtor walk: pointer init
            j_ = next(i for a_, i in sorted(fn_.ins.items()) if a_ > va and i.mnemonic == 'jns')
            lo_, hi_ = j_.operands[0].imm & 0xffffffff, j_.address
        else:
            lo_, hi_ = loop_body(fn_, va)
        why_, ind_ = body_sets_active(fn_, lo_, hi_)
        cap2_active.append(dict(loop=name, fn=h(fva), body=[h(lo_), h(hi_)], sets_active=why_[:4],
                                indirect_calls_in_body=ind_))
        if why_:
            problems.append(f'cap-2 active-slot review: {name} is widened in P1.1 and its body sets the active '
                            f'slot ({why_[0]}): the engine clamps the slot, so this aliases player 2')
    report['m3_classes'] = m3_review
    report['m1_iterated_elements'] = elem_report

    # ---- P1.2: slot-2 accesses of the staged slot loops. The loop index is a slot source of its own (the main
    # scan seeds only engine/wrapper sources and slot parameters), so each slot loop body is analysed with its
    # index as the slot, and every direct callee that receives it (depth 2) with that parameter as the slot.
    gparam = {g['fn']: g for g in GUARDS if g['kind'] == 'param'}
    p12_acc = []
    an_memo = {}

    def callee_acc(f_, k_, depth, path):
        key = (f_, k_)
        if key in an_memo or depth > 2:
            return
        an_memo[key] = True
        if f_ in gparam and gparam[f_]['arg'] == k_:
            p12_acc.append(dict(path=path + [h(f_)], at=h(f_), insn='(param guard %s)' % gparam[f_]['id'],
                                kind='GUARDED_PARAM'))
            return
        try:
            fn_ = cl.func(f_)
            an_ = F.Analysis(fn_, dict(solver.ctx(f_, []), slot_params=set(solver.params.get(f_, ())) | {k_}))
        except Exception as ex:
            p12_acc.append(dict(path=path + [h(f_)], at=h(f_), insn=repr(ex)[:80], kind='ERROR'))
            return
        fx_ = fctx_of(cl, f_)
        for a in an_.acc:
            p12_acc.append(dict(path=path + [h(f_)], at=h(a['at']), insn=a.get('insn') or
                                f"{fn_.ins[a['at']].mnemonic} {fn_.ins[a['at']].op_str}",
                                val=F.fmt(a['val']) if hasattr(F, 'fmt') else str(a['val']),
                                cls=classify(a['val'], fx_, m1_ranges), biased=biased(a['val'])))
        for c_, kk, site in an_.pcalls:
            callee_acc(c_, kk, depth + 1, path + [h(f_)])

    for e in merged:
        if e.get('m3_class') != 'slot_loop':
            continue
        va = int(e['va'], 16)
        fn_, fva = fn_with(va, int(e['func'], 16))
        if fn_ is None:
            p12_acc.append(dict(path=[e['va']], at=e['va'], insn='loop not in any CFG', kind='ERROR')); continue
        lo_, hi_ = loop_body(fn_, va)
        reg = F.reg_of(fn_.ins[va], fn_.ins[va].operands[0].reg)
        an_ = F.Analysis(fn_, dict(solver.ctx(fva, []), loopslot=(lo_, reg)))
        fx_ = fctx_of(cl, fva)
        for a in an_.acc:
            if lo_ <= a['at'] <= hi_ + 8:
                i_ = fn_.ins[a['at']]
                p12_acc.append(dict(path=[e['va']], at=h(a['at']), insn=f'{i_.mnemonic} {i_.op_str}',
                                    val=str(a['val']), cls=classify(a['val'], fx_, m1_ranges), biased=biased(a['val'])))
        for c_, kk, site in an_.pcalls:
            if lo_ <= site <= hi_ + 8:
                callee_acc(c_, kk, 1, [e['va']])
    report['p12_slot_loop_accesses'] = p12_acc
    # the 18 engine-pointer sources outside every analysed CFG (§9.3): place them with the code-pointer entries
    for x in report['recall_missed_sources']:
        a0 = int(x['at'], 16)                      # the xref dword; take the instruction that holds it
        fn_, fva = None, None
        for k_ in range(1, 8):
            fn_, fva = fn_with(a0 - k_, int(x['fn_of'], 16))
            if fn_ is not None and fn_.ins[a0 - k_].size >= k_ + 4:
                break
            fn_ = None
        if fn_ is None:
            p12_acc.append(dict(path=[x['at']], at=x['at'], insn='source not in any CFG', kind='ERROR')); continue
        if fva in an_memo:
            continue
        an_memo[fva] = True
        an_ = F.Analysis(fn_, solver.ctx(fva, []))
        fx_ = fctx_of(cl, fva)
        for a in an_.acc:
            i_ = fn_.ins[a['at']]
            p12_acc.append(dict(path=['source ' + x['at'], h(fva)], at=h(a['at']), insn=f'{i_.mnemonic} {i_.op_str}',
                                val=str(a['val']), cls=classify(a['val'], fx_, m1_ranges), biased=biased(a['val']),
                                fn=h(fva)))
        for c_, kk, site in an_.pcalls:
            callee_acc(c_, kk, 1, ['source ' + x['at'], h(fva)])

    def bitvec(fva_, at_):
        """`op [base + (slot>>5)*4 + d], 1<<slot`: the word index is slot>>5 = 0 for every slot 0..3, so the access
        is the same word as slot 0 (bit sets of up to 32 slots). Proven when a `shr/sar r,5` precedes it."""
        try:
            seq = sorted(cl.func(fva_).ins.items())
        except Exception:
            return False
        k = next((k for k, (a_, _) in enumerate(seq) if a_ == at_), None)
        return k is not None and any(i_.mnemonic in ('shr', 'sar') and i_.op_str.endswith(', 5')
                                     for _, i_ in seq[max(0, k - 24):k])

    def p12_status(fva_, at_, insn_, kind_, cls_):
        if kind_ in ('M1', 'COVERED', 'GUARDED_PARAM'):
            return 'auto', kind_
        if at_ in KNOWN_OK_ACCESS:
            return 'auto', 'KNOWN_OK_ACCESS'
        pos_ = [int(v, 16) for v in (cls_ or {}).get('pos', []) if isinstance(v, str)]
        if kind_ == 'UNKNOWN' and pos_ and any(all(r[0] <= v < r[1] for v in pos_) for r in KNOWN_OK_ABS):
            return 'auto', 'already 4 wide (KNOWN_OK_ABS)'
        if fva_ in PR_FUNCS:      # run 12: G9/G10 run slot 2; every access of these functions is in the M4X proof
            assert at_ in PR_ACC_OK, (h(fva_), h(at_), insn_)
            return 'auto', 'CClient_Precipitation per-viewer block (M4X, run 12)'
        if fva_ in reach_skip:
            return 'auto', 'under an M7 guard (slot >= 2 disabled)'
        if fva_ in reach:         # run 12: live for slot 2 in P1.2 through a cap_run guard: per-slot storage only
            assert fva_ in CAP_RUN_STORAGE, (h(fva_), h(at_), insn_)
            return 'auto', CAP_RUN_STORAGE[fva_]
        if fva_ in FIRSTVALID_ONLY:
            return 'auto', FIRSTVALID_ONLY[fva_]
        if kind_ == 'NONLINEAR' and bitvec(fva_, at_):
            return 'auto', 'bit set word index slot>>5 = 0'
        if at_ in P12_REVIEWED:
            want_, conf_, why_ = P12_REVIEWED[at_]
            assert want_ in insn_, (h(at_), insn_, want_)
            return 'reviewed ' + conf_, why_
        return None, None

    p12_rows = []
    for x in unknown:
        p12_rows.append((int(x['fn'], 16), int(x['at'], 16), x['insn'], x['cls'].get('kind'), x['cls'], 'main scan'))
    for x in p12_acc:
        k_ = x.get('kind') or x['cls']['kind']
        f_ = int(x.get('fn') or x['path'][-1], 16) if x['path'][-1].startswith('0x') and k_ != 'ERROR' else None
        if k_ != 'ERROR' and len(x['path']) == 1:   # slot-loop body: the loop's function
            f_ = fn_with(int(x['path'][0], 16), cl.im.func_of(int(x['path'][0], 16)))[1]
        p12_rows.append((f_, int(x['at'], 16), x['insn'], k_, x.get('cls'), ' > '.join(x['path'])))
    p12_report = []
    for f_, at_, insn_, kind_, cls_, via in p12_rows:
        st_, why_ = p12_status(f_, at_, insn_, kind_, cls_) if kind_ != 'ERROR' else (None, insn_)
        if kind_ == 'ERROR' and at_ in P12_SOURCES:
            want_, conf_, w2 = P12_SOURCES[at_]
            i_ = cl.im.dis(at_ - 2, 8)[0]
            assert f'{i_.mnemonic} {i_.op_str}' == want_, (h(at_), i_.op_str)
            st_, why_ = 'reviewed ' + conf_, w2
        p12_report.append(dict(fn=h(f_ or 0), at=h(at_), insn=insn_, kind=kind_, via=via, status=st_, why=why_))
    report['p12_slot2_proof'] = p12_report
    # facts the reviewed reasons rely on, asserted
    assert any(int(r_['site'], 16) == 0x100687da for e_ in merged if e_['kind'] == 'redirect_range'
               for r_ in e_['ref_sites']), '0x100687d7: disp is not an M1 ref'
    assert [c for c in calls.get(0x10131e90, [])] == [0x1050d535] and cl.bytes_at(0x1050d530, 5).hex() == 'b9d0237b10'
    # every code reference of the CInput / CCSInput vtables: the CCSInput ctor 0x10131e90 (one caller, this =
    # g_Input), its static-init vtable store on g_Input, and the vtable reset 0x10131070 (only from g_Input's atexit dtor 0x10523d40)
    vrefs = sorted(s_ for v_ in (0x1057575c, 0x105a3b74) for s_, t_, c_ in cl.rel.refs(v_, v_ + 1) if c_)
    assert vrefs == [0x10131072, 0x10131e9c, 0x1050d545], [h(x) for x in vrefs]
    assert cl.bytes_at(0x10131070, 7).hex() == 'c7015c575710c3' and calls.get(0x10131070) == [0x10523d45] and         cl.bytes_at(0x10523d40, 5).hex() == 'b9d0237b10' and not cl.rel.refs(0x10131070, 0x10131071),         'CInput vtable reset reached with a this other than g_Input'    # only g_Input's atexit dtor
    assert any(e_['kind'] == 'relocate_object' and e_['lo'] == '0x107b23d0' for e_ in merged)
    for a_ in (0x10131559, 0x10134833):
        prev_ = [i_ for i_ in cl.im.dis(a_ - 0x40, 0x40) if i_.address < a_][-8:]
        assert any(i_.op_str.endswith(', 0x96') and i_.mnemonic == 'imul' for i_ in prev_) and             any(i_.op_str.endswith(', 0x58') and i_.mnemonic == 'imul' for i_ in prev_), h(a_)
    assert cl.bytes_at(0x1001ec48, 4).hex() == '3bf07d11'
    assert [cl.im.cstr(cl.im.u32(0x106e6f4c + 4 * k)) for k in range(4)] == ['', 'cmd2 ', 'cmd3 ', 'cmd4 '] and         cl.im.u32(0x106e6f4c + 16) == 0
    for x in p12_report:
        if not x['status']:
            problems.append(f"P1.2 slot-2 access not proven: {x['fn']} {x['at']} {x['insn']} ({x['via']})")
    report['cap2_active_slot'] = cap2_active
    cap2 = []
    loops = [(int(e['va'], 16), int(e['func'], 16), e['va']) for e in merged
             if e['kind'] == 'immediate' and e['module'] == 'client.dll' and 'func' in e and 'P1.1' in e['stage']]
    for va, fva, name in loops:
        fn, fva = fn_with(va, fva)
        if fn is None:
            cap2.append(dict(loop=name, fn=h(fva), verdict='unknown', why='loop not reached by any CFG')); continue
        ci = fn.ins.get(va)
        nx = fn.ins.get(va + ci.size)
        if ci.mnemonic == 'mov':
            cap2.append(dict(loop=name, fn=h(fva), verdict='n/a', why='counter loop (mov r,1 -> 3; dec/jns) walking '
                             'M1 storage (no slot index)')); continue
        if nx is None or ci.operands[0].type != X.X86_OP_REG:
            cap2.append(dict(loop=name, fn=h(fva), verdict='unknown', why='loop compare not on a register')); continue
        reg = F.reg_of(ci, ci.operands[0].reg)
        hdr = nx.operands[0].imm & 0xffffffff if nx.mnemonic.startswith('j') and nx.operands and \
            nx.operands[0].type == X.X86_OP_IMM and (nx.operands[0].imm & 0xffffffff) <= va else va
        ctx = solver.ctx(fva, [])
        ctx = dict(ctx, clamps=dict(ctx['clamps']))
        an = F.Analysis(fn, dict(ctx, loopslot=(hdr, reg)))
        why = set()
        fx_ = fctx_of(cl, fva)
        for a in an.acc:
            if not (hdr <= a['at'] <= va + 8):
                continue
            c = classify(a['val'], fx_, m1_ranges)
            if a['at'] in KNOWN_OK_ACCESS or (c['kind'] == 'UNKNOWN' and c.get('pos') and all(
                    any(r_[0] <= int(p_, 16) < r_[1] for r_ in KNOWN_OK_ABS) for p_ in c['pos'])):
                continue
            if m4_group(c) or c['kind'] in ('GUARD', 'UNKNOWN'):
                why.add(f"{c['kind']}:{c.get('group', '')} access {h(a['at'])}")
        for callee, k, site in an.pcalls:
            if hdr <= site <= va + 8:
                if callee in hit_fns:
                    why.add(f"slot passed to {h(callee)} ({', '.join(sorted(hit_fns[callee]))})")
                if callee in GUARD_CTORS:
                    why.add(f'{GUARD_CTORS[callee]} with the loop index at {h(site)}: every active-slot site')
        cap2.append(dict(loop=name, fn=h(fva), index=reg, header=h(hdr),
                         verdict='may reach slot>=2 storage at cap 2' if why else 'no M4/guard/blocker use found',
                         why=sorted(why)[:12]))
    report['cap2_slot_ge2'] = cap2
    # probes of patches that loops extended to 4 reach with slot 2/3 even at cap 2 (P1.1 counters are not 0)
    cap2_fns = {}
    for x in cap2:
        for w_ in x.get('why', []):
            if w_.startswith('slot passed to '):
                cap2_fns.setdefault(int(w_.split()[3], 16), []).append(x['loop'])
    for e in em.entries:
        f_ = int(e['proof']['fn'], 16) if 'proof' in e else (
            next((g['fn'] for g in GUARDS if e['id'].startswith(f"M7.{g['id']}.")), None))
        if f_ in cap2_fns:
            e['probe'] += (f" NOTE: loop(s) {', '.join(cap2_fns[f_])} extended to 4 call this function with slots 2/3 "
                           f"at cap 2 as well, so this counter is expected to be non-zero in P1.1 (entity tail / "
                           f"guard only; no side-arena page is reached).")
            e['cap2_hits_expected'] = True
    for e in em.entries:
        mod = mods[e['module']]
        va = int(e['va'], 16)
        if mod.bytes_at(va, e['len']).hex() != e['expected']:
            problems.append(f"{e['id']}: expected bytes mismatch")
    spans = []
    for e in em.entries:
        va = int(e['va'], 16)
        spans.append((e['module'], va, va + e['len'], e['id']))
    for mod, rs in reserved.items():
        for lo, hi, o in rs:
            spans.append((mod, lo, hi, o))
    spans.sort()
    for a, b in zip(spans, spans[1:]):
        if a[0] == b[0] and b[1] < a[2]:
            problems.append(f'overlap: {a[3]} [{h(a[1])},{h(a[2])}) and {b[3]} [{h(b[1])},{h(b[2])})')
    tids = [e['id'] for e in em.entries if 'trampoline' in e]
    helpers = sorted(em.helpers)
    verified = 0
    for n in (0, 1):
        syms = sample_syms(n, tids, helpers)
        for e in em.entries:
            mod = mods[e['module']]
            if 'trampoline' in e:
                asm = e['_asm']
                t = e['trampoline']
                code = bytes.fromhex(t['code'])
                pr = A.verify(asm, code, t['fixups'], t['labels'], syms['TRAMP:' + e['id']], syms)
                if pr:
                    problems.append(f"{e['id']} (sample {n}): " + '; '.join(pr[:3]))
                else:
                    verified += 1
                if n == 0:
                    img = A.apply_fixups(code, t['fixups'], syms['TRAMP:' + e['id']], syms)
                    t['disasm_sample'] = [f'{i.address:08x} {i.mnemonic} {i.op_str}'
                                          for i in A.MD.disasm(img, syms['TRAMP:' + e['id']])]
            # site replacement: must decode to jmp <tramp/helper> at the relocated site address
            if e['replacement_fixups']:
                site = int(e['va'], 16) - PREF + syms[mod.mb]
                img = A.apply_fixups(bytes.fromhex(e['replacement']), e['replacement_fixups'], site, syms)
                i = next(A.MD.disasm(img, site))
                tgt = e['replacement_fixups'][0]['expr'][0][0]
                if not (i.mnemonic in ('jmp', 'call') and i.operands[0].imm & 0xffffffff == syms[tgt]):
                    problems.append(f"{e['id']}: site jump does not reach {tgt}")
    print('trampoline round trips OK:', verified, 'problems:', len(problems))
    for p in problems[:40]:
        print('  PROBLEM', p)

    # ---- output
    for e in em.entries:
        e.pop('_asm', None)
    counts = collections.Counter(e['group'] for e in em.entries)
    m4_kinds = collections.Counter(e['id'].split('.')[1] for e in em.entries if e['group'] == 'M4')
    # ---- P4: FINAL (cap 4) = every P1.2 item at bound 4. Cap-dependent bytes: replacement_by_stage['FINAL'] /
    # new_by_stage['FINAL'] / addend_by_stage['FINAL'], the 4-build default trampoline (trap >= 4, INIT for 2..3) and
    # trampoline_by_stage['FINAL'] from the FINAL build (cap_run guards run slots < 4). Soundscape guards still skip.
    for e_ in em.entries:
        if 'P1.2' in e_['stage'] and 'FINAL' not in e_['stage']:
            e_['stage'] = list(e_['stage']) + ['FINAL']
    for x_ in merged:
        if 'P1.2' in x_['stage'] and 'FINAL' not in x_['stage']:
            x_['stage'] = list(x_['stage']) + ['FINAL']
    merged_counts = collections.Counter(e['p1_group'] for e in merged if e['stage'] != ['NONE'])
    spec = dict(
        status='PROPOSED - NOT APPLIED. Static spec for review; the runtime DLL applies nothing without approval '
               'of each stage (P1.0 verify-only, P1.1 cap 2, P1.2 cap 3).',
        build=v2['build'], generator='tools/gen_patchspec.py', generated=time.strftime('%Y-%m-%d %H:%M:%S'),
        conventions=dict(
            expected='file bytes at the preferred base 0x10000000; before comparing, the runtime adds the '
                     'load delta to each dword at expected_reloc_offsets',
            fixups='field = (sum(sign*SYMBOL) + addend) / div; rel32 fields hold value - (field address + 4)',
            symbols=dict(CLIENT_BASE='client.dll load address', SERVER_BASE='server.dll load address',
                         SIDE_ARENA='page-aligned arena for singleton split storage (layout below)',
                         CTR_BASE='uint32 counters[] (index list below)',
                         **{'TRAMP:<id>': 'address where the runtime placed that entry\'s trampoline'},
                         **{hh: 'runtime DLL helper, see docs/phase2i-patchspec.md' for hh in helpers}),
            site_replacement='E9 rel32 to the trampoline, rest of the stolen window filled with CC (int3)',
            trap='ud2 inside a trampoline: slot outside 0..3 or a singleton method called with another this'),
        layout=dict(entity_tail=dict(T_player=h(M.T_PLAYER), T_witch=h(M.T_WITCH),
                                     player_alloc=h(M.T_PLAYER + tsizes[M.T_PLAYER]),
                                     witch_alloc=h(M.T_WITCH + tsizes[M.T_WITCH]),
                                     groups={k: dict(T=h(v['T']), tail_off=h(v['toff']), size=h(v['size']),
                                                     bias_bytes=h(v['B']), scale_lcm=v['k'],
                                                     entity_range=h(M.group_by_name(k)['lo']) + '-' +
                                                     h(M.group_by_name(k)['hi']))
                                             for k, v in tl.items()}),
                    side_arena=dict(size=h(arena_size), groups={k: dict(side_off=h(v['side_off']), size=h(v['size']),
                                                                         slot2_page=v['slot2_page'],
                                                                         slot3_page=v['slot3_page'],
                                                                         slot3_bytes_on_slot2_page=v['residual'],
                                                                         residual_why=residual_why(k, v),
                                                                         scale_lcm=v['k'],
                                                                         object=h(M.group_by_name(k)['va']),
                                                                         object_range=h(M.group_by_name(k)['lo']) + '-' + h(M.group_by_name(k)['hi']))
                                                                for k, v in al.items()})),
        counters=em.ctrs,
        counts=dict(new=dict(counts), m4=dict(m4_kinds), merged_v2=dict(merged_counts)),
        entries=em.entries,
        merged_v2=merged,
        verification=dict(expected_bytes='asserted against ' + CLIENT + ' and ' + SERVER,
                          trampolines_round_tripped=verified, problems=problems),
    )
    report.update(dict(
        scanned_functions=len(base), access_classes=dict(classified), m4_functions=m4_records,
        unknown_accesses=unknown, guard_coverage=gcov, guards=guard_recs, factories=alloc_sites,
        slot_params={h(f): sorted(v) for f, v in solver.params.items()},
        clamps={f'{h(a)} {r}': dict(values=[h(x) for x in v[0]], why=v[1]) for (a, r), v in CLAMPS.items()},
        problems=problems))
    print('entries:', dict(counts), 'm4:', dict(m4_kinds), 'merged:', dict(merged_counts))
    print('blockers:', len(report['blockers']), 'open:', len(report['open']), 'unknown accesses:', len(unknown))
    print(f'build (trap >= {TRAP_N}) done in {time.time() - t_start:.1f}s')
    return spec, report, problems


def main():
    """Two builds that differ only in the trampoline trap bound: 3 for P1.2 (a slot >= the cap traps), 4 for P1.1
    (bytes kept as verified by P1.1 run 7) and FINAL. Every trampoline whose code differs gets
    trampoline_by_stage['P1.2'] = the TRAP_N = 3 build (round-tripped by that build's own verification)."""
    global TRAP_N, FINAL_BUILD
    TRAP_N = 3
    s3, r3, p3 = build()
    TRAP_N, FINAL_BUILD = 4, True                 # P4: FINAL build (cap_run guards run slots < 4)
    s4, r4, p4 = build()
    FINAL_BUILD = False
    TRAP_N = 4
    spec, report, problems = build()
    t4 = {e['id']: e for e in s4['entries']}
    assert sorted(t4) == sorted(e['id'] for e in spec['entries']), 'the FINAL build emits different entries'
    nfin = 0
    for e in spec['entries']:
        x = t4[e['id']]
        assert (x['va'], x['len'], x['expected'], x['replacement'], x['stage']) == \
            (e['va'], e['len'], e['expected'], e['replacement'], e['stage']), e['id']
        if e.get('trampoline') and x['trampoline'] != e['trampoline']:
            assert 'FINAL' in e['stage'] and e['group'] == 'M7', e['id']      # only the cap_run guards differ
            e.setdefault('trampoline_by_stage', {})['FINAL'] = x['trampoline']
            nfin += 1
    assert s4['counters'] == spec['counters'] and not p4, p4
    t3 = {e['id']: e for e in s3['entries']}
    assert sorted(t3) == sorted(e['id'] for e in spec['entries']), 'the two builds emit different entries'
    nst = 0
    for e in spec['entries']:
        x = t3[e['id']]
        assert (x['va'], x['len'], x['expected'], x['replacement'], x['stage']) ==             (e['va'], e['len'], e['expected'], e['replacement'], e['stage']), e['id']
        if e.get('trampoline') and x['trampoline'] != e['trampoline'] and 'P1.2' in e['stage']:
            e.setdefault('trampoline_by_stage', {})['P1.2'] = x['trampoline']
            nst += 1
    assert s3['counters'] == spec['counters']
    spec['verification']['p12_trap_build'] = dict(trap=3, trampolines_rebuilt=nst, problems=p3,
                                                  round_trips=s3['verification']['trampolines_round_tripped'])
    spec['verification']['final_build'] = dict(trap=4, cap_run_guards_rebuilt=nfin, problems=p4,
                                               round_trips=s4['verification']['trampolines_round_tripped'])
    print('FINAL build: cap_run guard trampolines', nfin, 'problems', len(p4))
    problems = problems + ['P1.2 trap build: ' + q for q in p3]
    spec['verification']['problems'] = problems
    report['problems'] = problems
    json.dump(spec, open(os.path.join(OUTDIR, 'patchspec_p1.json'), 'w'), indent=1)
    json.dump(report, open(os.path.join(OUTDIR, 'specgen_report.json'), 'w'), indent=1, default=str)
    print('P1.2 trap build: trampolines with stage code', nst, 'problems', len(p3))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
