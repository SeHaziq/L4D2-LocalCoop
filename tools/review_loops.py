"""Manual-review step for loop triage (Phase 2c), recorded as code so it is reproducible.
Reads research/phase2c/loop_triage.json (after triage_loops.py + refine_counter_loops) and writes
loop_triage_reviewed.json. Every decision here was made by reading the loop's function/strings/classes."""
import json, os, collections

R = os.path.join(os.path.dirname(__file__), '..', 'research', 'phase2c')
NOT = ['0x104d70da', '0x104d713f', '0x104d71ae', '0x104d723d', '0x104d7510', '0x104d7951', '0x104397d5', '0x1042aeed',
       '0x1043443b', '0x1047fb96', '0x10480ec6', '0x1020c5a9', '0x1020c5df', '0x101f5132', '0x101f5240', '0x101f3f30',
       '0x102072aa', '0x10263cc2', '0x103177e2', '0x10359c19', '0x103598a1', '0x10280c48']
NOTWHY = ('library/effects/animation code (protobuf, vgui widgets, CRT, muzzle flash, blood/debris FX, infected wounds, '
          'curve sampling, anim state); no slot signal')
ACH_FUNCS = {'0x10005ac0', '0x100057b0', '0x100044e0', '0x10005f30'}
WOUND_FUNC = '0x10317360'

rows = json.load(open(os.path.join(R, 'loop_triage.json')))
for r in rows:
    if r['category'] == 'SPLIT' and set(r['evidence']) <= {'slotcall'}:
        if r['func'] == WOUND_FUNC:
            r.update(category='NOT_SPLIT', review='manual: infected wound loop (index = wound #)', proposed_patch=None)
        else:
            r.update(category='SPLIT_WEAK', review='only evidence is a call to a slot-parameter function; confirm loop var is the slot arg')
        continue
    if r['category'] != 'UNKNOWN':
        r['review'] = 'auto'; continue
    if r['bound_insn'] in NOT:
        r.update(category='NOT_SPLIT_LIKELY', review='manual: ' + NOTWHY)
    elif 'CAchievementMgr' in r['classes'] or 'CAchievementMgr' in ' '.join(r['strings']) or r['func'] in ACH_FUNCS:
        r.update(category='ACHIEVEMENT', review='manual: achievement manager per-slot containers; not expanded - must be expanded or guarded for slot>=2 (no aliasing, Phase 2f)')
    elif r['static_init']:
        r.update(category='STATIC_INIT_LIKELY_SPLIT', review='manual: CRT static ctor/dtor 2-object loop')
    else:
        r.update(category='REVIEW', review='manual: plausible per-slot; needs per-loop reading')
json.dump(rows, open(os.path.join(R, 'loop_triage_reviewed.json'), 'w'), indent=1)
print(dict(collections.Counter(r['category'] for r in rows)))
