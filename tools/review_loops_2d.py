"""Phase 2d manual review of the leftover loops, recorded as code (reproducible).
Inputs : research/phase2c/loop_triage_reviewed.json, research/phase2d/loop_storage_v0.json
Output : research/phase2d/loop_triage_v1.json

v1 categories (only SPLIT_SAFE loops get an immediate in patchlist_v1):
  SPLIT_SAFE          per-slot loop; body indexes no storage, or only global storage covered by a redirect range /
                      g_Input relocation. Raising 2->4 is safe once those ranges are redirected.
  SPLIT_GATED_ENTITY  per-slot loop over per-viewer fields inside an entity; raise only together with the entity
                      field redirect (Phase 2c type (c)), otherwise it writes over neighbouring entity fields.
  SPLIT_GATED_STACK   per-slot loop that indexes a 2-entry local (stack) array; needs a code change (bigger frame /
                      trampoline). Raising the bound alone overruns the stack frame.
  SPLIT_GATED_OBJECT  per-slot loop over a per-slot block inside an object reached through `this`/a heap pointer;
                      needs that object relocated/resized first.
  SPLIT_KEEP2         per-slot loop that is safe to leave at 2 (slots 2-3 simply skip it) and unsafe to raise.
  SPLIT_UNRESOLVED    per-slot-looking loop whose storage size could not be settled statically; leave at 2.
  MEMBER_PAIR_UNPROVEN loop over a 2-element member array (CUtlVector purge / list unlink / texture refs) with no
                      slot evidence; leave at 2.
  NOT_SPLIT / ACHIEVEMENT  as in Phase 2c.
Every decision cites what was read (see docs/phase2d-leftover-static-reads.md)."""
import json, os, collections

R2C = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2c')
R2D = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2d')

D = {}   # bound_insn -> (category, reason)
def put(cat, why, *vas):
    for v in vas:
        D[v] = (cat, why)

# ---- SPLIT_WEAK (16)
put('NOT_SPLIT', 'loop index is the viewmodel index: callee 0x10067330 reads m_hViewModel[i] at this+0x1410 (MAX_VIEWMODELS=2)',
    '0x1001f00f', '0x1002088a', '0x10020be9', '0x100679fc')
put('NOT_SPLIT', 'left/right hand index (strings left_/right_; callee 0x10352ef0 reads [this+i*4+0x40])', '0x1005021f')
put('NOT_SPLIT', 'buffer/parser read loop (CUtlBuffer-style flags at [esi+0x15]); no slot use', '0x1035689a')
put('SPLIT_SAFE', '(H: owner name from caller only) CHLClient per-slot reset: callee 0x10094dc0(slot) clears 0x10730218[slot] (stride 0x3c) and 0x10732f5c[slot]; both redirected in v1', '0x100b15cf')
put('SPLIT_SAFE', 'CInput: callee 0x10131470 = GetPerUser(slot) (imul 0xcc + this+0x34); covered by g_Input relocation', '0x10134cb3')
put('SPLIT_SAFE', 'prediction: callee 0x100418a0(slot) = &0x10724b4c[slot] (stride 0x1c); range base corrected in v1', '0x1017b9ac')
put('SPLIT_SAFE', 'shadow mgr: callee 0x100ee520(slot) = &0x10754720[slot] (stride 0x38, GetActive fallback); range added in v1', '0x100d036c')
put('SPLIT_GATED_ENTITY', 'callee 0x1025dce0(slot) uses C_TerrorPlayer per-slot members +0x28d0/+0x28e8 (stride 0xc)', '0x1025f671')
put('SPLIT_GATED_ENTITY', 'steps C_TerrorPlayer +0x2810/+0x2814 by 0x18 (per-viewer label) and calls 0x1025dce0(slot)', '0x1026103c')
put('NOT_SPLIT', 'Phase 2f: prediction datamap copy types, not slots (0x1017d770 prints "Sorted %s for copy type: %s, packing: %s"; mask bit i = copy type i, PC_COPYTYPE_COUNT=2)',
    '0x1017de61', '0x1017ff49', '0x1018006c', '0x1018025d')

# ---- strong SPLIT whose body indexes non-covered storage (from loop_storage_v0 + reading)
put('NOT_SPLIT', 'C_Infected wound pair: [esi+0x1244/0x1248], wound blocks stride 0x4c at +0x11a0, callee 0x10263520 (wound FP func)', '0x1031779f')
put('NOT_SPLIT', 'weapon member scan [ecx+eax*4+0xcf0], runs once (xor eax,eax; dec/jns); patch_for matched an unrelated mov', '0x1030bc1a')
put('ACHIEVEMENT', 'CAchievementMgr member arrays (+0x2b6 bytes, +0x40 stride 0x1c); not expanded - expand or guard for slot>=2, never alias (Phase 2f)', '0x10004812')
put('SPLIT_GATED_ENTITY', 'flashlight per-viewer byte [esi+ebx+0x14d8] (entity field) + 0x10726bd8[slot]', '0x1006969d')
put('NOT_SPLIT_LIKELY', 'Phase 2g S14: no slot API in function; only evidence was the circular loop-index rule (shadow mgr computation 0x100da4f0, CPlayerLabel helper 0x102c7410, C_Chainsaw effect 0x102f7220, studio render 0x10325670); stays at 2',
    '0x100dae8a', '0x102c7472', '0x102f730e', '0x10325a16')
put('SPLIT_GATED_OBJECT', 'C_SoundscapeSystem (g at 0x10733778): per-slot block this+0x30 stride 0xa8 sits mid-object (fields follow at 0x107338f8..) and IS indexed by the active slot (0x1009b4b0 absolute; 0x1009bf10/0x1009c0d0/0x1009c420/0x1009cf80 this-relative). Needs object relocation with code changes; range excluded from v1 redirects to avoid split storage',
    '0x1009b953', '0x1009ba4e', '0x1009bc9b')
put('SPLIT_SAFE', 'Phase 2g S6: local CUtlVector [ebp-0x34] is filled by 0x10230890 from the per-slot root-panel array 0x107b46a0 (loop end 0x107b46a8 = end pointer); yields 4 once that range is moved', '0x101b37cd')
put('SPLIT_GATED_OBJECT', 'unlinks per-slot list nodes in an object at +0x740/+0x734/+0x71c/+0x6f4 (stride 0xc/0x28)', '0x101ef889')
# analyser false positives re-read: `add ecx,0x1072cec0` / cookie loads are not pointer steps; storage is covered
for v in ('0x1007ff12', '0x1007ffa2', '0x10080032', '0x100825ef'):
    put('SPLIT_SAFE', 'storage is &0x1072cec0[slot] (stride 0x114, redirected); analyser flagged the `add r,G` as a step', v)
put('SPLIT_SAFE', 'CInput guard loop; GetPerUser(-1) block covered by g_Input relocation', '0x10130031')
put('SPLIT_SAFE', 'covered global 0x107a7a78[slot]; [ecx] step is a vtable load', '0x101eff86')

put('NOT_SPLIT', 'double-precision numeric code (tables at 0x107dc0e0..0x107dc1a8, nested 3-loop); loop-origin "slotarray" evidence was circular', '0x1032d818')
put('NOT_SPLIT', 'double-precision numeric code (stack tables esp+0x90/esp+0x100, globals 0x107d....); loop-origin evidence circular', '0x10330d1b')
put('NOT_SPLIT', 'name lookup in a 2-entry static {name,value} table via 0x103d17e0 (string compare)', '0x1015db56')

# ---- REVIEW (36)
put('SPLIT_SAFE', 'builds a slot bitmask: mask |= 1<<i if obj->vf[0xa4](i); local int only', '0x100443ac', '0x10044ad9', '0x101569b0', '0x10159859', '0x1015baf9')
put('SPLIT_SAFE', 'function-static per-slot array 0x10754720 [2]x0x38 init (accessor 0x100ee520 indexes by GetActive); range added', '0x100ee5b4')
put('SPLIT_SAFE', 'function-static per-slot array 0x107a4690 [2]x0x598 init (accessor tail imul 0x598 by GetActive); range added', '0x101c5c9d')
put('NOT_SPLIT', 'not a loop: `cmp edx,2; jl` jumps to a shared epilogue', '0x1017bfcf')
put('NOT_SPLIT', 'count is computed ((0x100/x)^2-1), shadow texture allocator', '0x100cfd1f')
put('NOT_SPLIT', 'triple nested -1..1 neighbourhood loop (3D grid)', '0x10376a79', '0x10376a82', '0x10376b66', '0x10376b6f')
put('SPLIT_GATED_ENTITY', 'same function as 0x1025f671; unlinks C_TerrorPlayer list nodes +0x28e0/+0x28fc (stride 0xc)', '0x1025f7bd', '0x1025f812')
put('SPLIT_GATED_OBJECT', 'same function as SPLIT loop 0x101ef889; per-slot list nodes/handles in that object', '0x101ef8d9', '0x101ef929', '0x101ef946')
put('MEMBER_PAIR_UNPROVEN', '2-element member array (CUtlVector purge / list-node unlink / CTextureReference pair) with no slot evidence',
    '0x101b4deb', '0x101f052d', '0x10363cc3', '0x1017e530', '0x101ac059', '0x101ac561', '0x101d29c2', '0x10227244',
    '0x10227294', '0x102c79c6', '0x102c7b00', '0x10354907', '0x10354a09', '0x103549b2', '0x102861da', '0x102861ef',
    '0x1028628a', '0x1028629f')

# ---- STATIC_INIT (8)
put('SPLIT_SAFE', 'static ctor of prediction pair 0x10724b4c (starts at +8 = 0x10724b54)', '0x104fa077')
put('SPLIT_SAFE', 'static dtor of prediction pair; end pointer 0x10724b84 redirected', '0x1051dd59')
put('SPLIT_SAFE', 'static dtor of 0x10757740 [2]x0xa8 objects; end pointer 0x10757890 (site 0x1051f843) redirected', '0x1051f85d')
put('MEMBER_PAIR_UNPROVEN', 'static pair 0x107a5f20 [2]x0x140 (ctor 0x10363bf0); no slot-indexed access found even after recall fix', '0x1050897d')
put('MEMBER_PAIR_UNPROVEN', 'static pointer pairs 0x10781520/28/30/38 released via 0x1015d4f0; no slot-indexed access found',
    '0x10520e3f', '0x10520e6f', '0x10520e9f', '0x10520ecf')

STRONG_DEFAULT = 'SPLIT_SAFE'


def main():
    rows = json.load(open(os.path.join(R2C, 'loop_triage_reviewed.json')))
    stor = {x['bound_insn']: x['storage'] for x in json.load(open(os.path.join(R2D, 'loop_storage_v0.json')))}
    # scanner accesses whose taint origin is the loop itself: anything not a plain global must have a decision above
    scan = json.load(open(os.path.join(R2D, 'client_slotscan3.json')))
    origin_nonG = collections.defaultdict(list)
    for a in scan['raw']:
        if a['kind'] != 'G' or a['base'] in ('0x0', 0):
            origin_nonG[a['origin'].split('@')[-1].strip()].append(a['ins'])
    used = set()
    for r in rows:
        b = r['bound_insn']
        if b in D:
            r['category_v1'], r['review_v1'] = D[b]; used.add(b)
        elif r['category'] == 'SPLIT':
            s = stor.get(b, ['NONE'])
            assert set(s) <= {'NONE', 'GLOBAL_COVERED'}, (b, s)   # every other storage kind must have a decision above
            assert not origin_nonG.get(b), (b, origin_nonG[b][:3])
            r['category_v1'], r['review_v1'] = STRONG_DEFAULT, 'storage ' + ','.join(s)
        else:
            r['category_v1'], r['review_v1'] = r['category'], 'unchanged from 2c'
    missing = set(D) - used
    assert not missing, missing
    left = [r['bound_insn'] for r in rows if r['category_v1'] in ('REVIEW', 'SPLIT_WEAK', 'STATIC_INIT_LIKELY_SPLIT')]
    assert not left, left
    json.dump(rows, open(os.path.join(R2D, 'loop_triage_v1.json'), 'w'), indent=1)
    print(dict(collections.Counter(r['category_v1'] for r in rows)))


if __name__ == '__main__':
    main()
