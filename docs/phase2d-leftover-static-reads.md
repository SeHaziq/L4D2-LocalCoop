# Phase 2d: leftover static reads (client.dll, build 10097)

Date: 2026-11-20. Static analysis only. Nothing was launched, injected or patched. The game install was only read.
The build is the one fingerprinted in `research/build_fingerprint.txt`.

This phase closes the items Phase 2c left open:
- the 36 REVIEW loops;
- the 16 SPLIT_WEAK loops;
- the 8 static-init pairs;
- the 13 ambiguous end-of-array loads;
- the prediction accessor `0x100418a0`.

It also re-checks every loop that `patchlist_v0` proposed to change.

**Outcome:** `patchlist_v0` had real errors. It is superseded by `research/phase2d/patchlist_v1.json`, which is still
PROPOSED and NOT APPLIED.

## 1. Corrections to Phase 2b/2c (confirmed by reading the code)

| # | v0 problem | Evidence | Fix in v1 |
|---|---|---|---|
| 1 | Scanner recall gap: index math written as `shl r,4 ; sub r,slot` or `add r,r` dropped the slot taint | `0x10094dc0` (×0x3c), `0x100418a0` (×0x1c), `0x100ee5d2` (×0x38) | `slotscan.py` now propagates `add r,r2` / `sub r,r2` between slot multiples. Rescan: `research/phase2d/client_slotscan3*.json` |
| 2 | Prediction range had the wrong base (`0x10724b54`) | The accessor `0x100418a0` returns `0x10724b4c + slot*0x1c` | Range is now `[0x10724b4c, 0x10724b84)`. 3 end-pointer sites added (`0x1051dd04`, `0x1004b9d7`, `0x1004c197`) |
| 3 | Three per-slot globals were missing | See §3 | Added as redirect ranges |
| 4 | 11 of the 13 "ambiguous" end loads were treated as end pointers | Each is `mov ecx,X ; call/jmp ctor\|dtor`, i.e. the `this` of the **next** object. Redirecting them would have broken that object | Classified NEXT_VAR (`END_OVERRIDE` in `build_patchlist.py`). Only `0x1051f843` and `0x10520631` (backward dtor loops) are end pointers |
| 5 | Raising some "confirmed" loop bounds alone would overrun memory | `tools/loop_storage.py` shows 13 strong loops that index stack arrays, entity fields or object-internal blocks | Removed from immediates; listed as gated `code_site` items (§2) |
| 6 | One counter patch landed in another function | The patch at `0x1030bbde` belongs to function `0x1030bbd0`, but its loop is in `0x1030bc00`: `patch_for` searched 0x60 bytes back across a function boundary | Loop reclassified NOT_SPLIT. The builder now asserts that patch and loop are in the same function |
| 8 | "slotarray" evidence was circular: any 2-iteration loop that indexes anything counted as per-slot | `0x1032d818` and `0x10330d1b` are double-precision math; `0x1015db30` is a 2-entry name table looked up by string compare | All three are NOT_SPLIT. Range `0x106d7fe8` removed. Every SPLIT_SAFE loop's own scanner accesses are now asserted to be covered globals |
| 9 | Range merging joined neighbouring arrays into one linear range, so the new A[2] would map onto B[0]. Some v0 ranges were also too wide and reached into unrelated variables (e.g. TerrorClientMode to `0x107c3550` instead of `0x107c34d0`) | Scanner entries such as `0x107a25dc` are field +4 of `0x107a25d8`, not new arrays | The builder folds same-stride field entries into their array. A real overlap of different arrays is flagged `conflict` (1 left: `0x10759f00`/`0x10759f10`, stride 0xc, CInput area, needs a hand read) |
| 10 | Redirecting the soundscape block would have split its storage | `0x107337a8` is reached both absolutely (`0x1009b4b0`) and as `this+0x30` (`0x1009bf10`, `0x1009c0d0`, `0x1009c420`, `0x1009cf80`), both by active slot | Range excluded. Soundscape loops are SPLIT_GATED_OBJECT. It needs an object relocation with code changes |
| 7 | Entity per-viewer field inventory (2c: 16 fields) was incomplete | Loops that step a pointer through a member (`lea r,[obj+off] … add r,stride`) are invisible to index-taint | New fields listed in §4. Still incomplete by method, see §6 |

## 2. Loop triage v1 (`research/phase2d/loop_triage_v1.json`, decisions in `tools/review_loops_2d.py`)

| Category | Count | Meaning |
|---|---|---|
| SPLIT_SAFE | 72 | Raising 2→4 is safe once the v1 ranges and the `g_Input` relocation are applied. Each has an immediate in v1 |
| SPLIT_GATED_ENTITY | 5 | Iterates per-viewer entity fields. Raise only together with the entity-field redirect |
| SPLIT_GATED_STACK | 4 | Indexes a 2-entry local array (`0x100dae8a`, `0x102c7472`, `0x102f730e`, `0x10325a16`). Needs new code |
| SPLIT_GATED_OBJECT | 8 | Per-slot block reached via `this`/heap: `0x101b37cd` (local CUtlVector), `0x101ef7e0` list nodes, and `C_SoundscapeSystem` (`0x10733778`, block at +0x30, stride 0xa8, mid-object, indexed by active slot) |
| SPLIT_UNRESOLVED | 4 | `0x1017de30`/`0x1017ff20`/`0x1017ff60`/`0x10180190`: the mask is `[this+4]+1` tested against `1<<i`, and what `[this+4]` holds is not settled. Left at 2 |
| MEMBER_PAIR_UNPROVEN | 23 | 2-element member arrays (CUtlVector purge, list unlink, CTextureReference pairs), plus the static pairs `0x107a5f20` and `0x10781520–38`. No slot evidence, even after the recall fix. Left at 2 |
| ACHIEVEMENT | 21 | Achievement manager. Not expanded; must be expanded or guarded for players 3–4. Aliasing was ruled out by the user (Phase 2f) |
| NOT_SPLIT / NOT_SPLIT_LIKELY | 19 / 22 | Viewmodel index: `0x10067330` reads `[this+i*4+0x1410]` as `GetViewModel(i)`, and MAX_VIEWMODELS=2 is confirmed in the ASW SDK `shareddefs.h:226`; the field name is inferred from behaviour. Also: left/right hand, wounds, 3D neighbour grid, computed counts, one non-loop, numeric code, name table |

Notes on the evidence and its limits:
- **REVIEW mask builders:** `mask |= 1<<i if obj->vf[0xa4](i)` at 5 sites. These are SPLIT_SAFE.
- **"NONE" storage limit:** "NONE" means the loop body indexes nothing with the counter. Callees are trusted to be covered by the redirect ranges. A callee that indexes its own 2-entry storage is only caught if the scanner saw it.

## 3. Per-slot globals added in v1

| Range | Stride | Evidence |
|---|---|---|
| `0x10724b4c`–`0x10724b84` | 0x1c | Prediction accessor `0x100418a0`. Static ctor `0x104fa050`, dtor `0x1051dd00`. Two `cmp esi,0x10724b84; jl` walks |
| `0x10754720`–`0x10754790` | 0x38 | Shadow manager function-static (`0x100ee520`), indexed by its slot arg or GetActive when the arg is -1. Guard flag at `0x10754790` |
| `0x10730218`–`0x10730290` | 0x3c | Per-slot block (owner H: named "CHLClient" only from its caller). `0x10094dc0` clears it per slot. `0x10094c80` is called with `this=0x10730218`. No references between `0x10730290` and `0x10730400` |
| `0x107a4690`–`0x107a51c0` | 0x598 | Function-static (`0x101c5c70`), indexed by GetActive (`imul eax,0x598`) |

## 4. Additional per-viewer entity/object members (type (c), not in 2c's 16)

| Owner | Offsets | Evidence |
|---|---|---|
| C_TerrorPlayer | +0x28d0, +0x28e8 (stride 0xc) | `0x1025dce0(slot)`: handles released per slot |
| C_TerrorPlayer | +0x28e0, +0x28fc (stride 0xc) | List-node unlink loops in `0x1025f5d0` |
| C_CSPlayer-level (unproven slot) | +0x19f4, +0x1a0c (stride 0xc) | Same unlink pattern in `0x102270e0` |
| Object handled by `0x101ef7e0` | +0x6f4…+0x758 | Per-slot nodes next to SPLIT loop over `0x107a7a78` |
| Object handled by `0x101f0270` | +0x70c (stride 0xc) | Same unlink pattern (unproven slot) |

**Pattern:** per-viewer intrusive list nodes. Each is a {next, prev, owner} triple, and the owning list head sits at +0x3a0 of
another object. The fix design for entity fields needs these too.

## 5. Patch list v1 (`research/phase2d/patchlist_v1.json`)

| Kind | v0 | v1 |
|---|---|---|
| Redirect ranges | 53 (485 refs, 15 end-ptr) | 71 (439 refs, 8 end-ptr; 1 flagged conflict) |
| Relocated objects | 1 (`g_Input`) | 1 |
| Immediates (all verified on disk, 0 mismatches) | 75 | 73 (72 client + server cap) |
| Code sites (type (c)) | 45 | 62 (+17 gated loops) |

Range changes:
- 13 v0 ranges are gone. They were split into separate arrays, narrowed, re-based (prediction), or excluded (soundscape, name table).
- 31 ranges are new to v1. Most come from splitting the merged CInput/kbutton block at `0x10759d78`–`0x1075a0b0` into separate `[2]×0xc` objects.

The builder now asserts each of these:
- every immediate matches the bytes on disk;
- each counter patch is in the same function as its loop;
- each counter patch is the last write to its register before the loop head;
- no two immediates share an address.

Immediates changed between v0 and v1:
- **16 removed:**
  - 4 gated stack loops;
  - 5 gated object loops (3 soundscape, `0x101b37cd`, `0x101ef842`);
  - 1 gated entity loop (flashlight `0x1006969d`);
  - 6 not-split (weapon `0x1030bbde`, wound, achievement, 2 numeric, name table).
- **14 added:**
  - 5 mask builders;
  - 4 confirmed weak loops;
  - 5 static or function-static init/dtor loops.

## 6. What is still open

- **The method has a blind spot.** Per-slot storage reached only through pointer stepping, or through `this` of an object, is found only where a 2-iteration loop touches it. A per-slot member accessed only through `GetActive()*stride + this` *is* found by the scanner. A member accessed only through a pointer the caller computed is not. Runtime is the only full check: a write-watch on old storage while 4 slots are active.
- 4 SPLIT_UNRESOLVED and 23 MEMBER_PAIR_UNPROVEN loops are left at 2. One range conflict (`0x10759f00`/`0x10759f10`) needs a hand read before it is redirected. Any of them that is truly per-slot will show up as a slot-2/3 fault at runtime.
- The `g_Input` tail being unused is still static-only.
- The type (c) work is unchanged in kind but larger:
  - entity fields;
  - `CViewRender`;
  - 4 stack frames;
  - 2 objects;
  - server `push 1` sites;
  - HUD conditions.

**Verdict:** unchanged: conditionally feasible, with no hard blocker found.

> **Superseded by Phase 2f** (`docs/phase2f-prototype1-plan.md`). The earlier prerequisites here (entity field aliasing and slot clamping, type (d)) are **withdrawn**: the user ruled out aliasing player 3/4 onto player 1/2 state. **`patchlist_v1` must not be applied:**
> - the ranges `0x10730218` and `0x10732f5c` would split one object;
> - three kbutton ranges are misaligned with the kbutton objects;
> - the `0x10759f00`/`0x10759f10` conflict is open.
>
> The Phase 2e dry run verified bytes in memory, not the semantics of the patches.

## Reproduce

```
python tools/slotscan.py <client.dll> 0x10735e3c research/phase2d/client_slotscan3
python tools/slotscan_extra.py <client.dll> 0x10735e3c research/phase2d/client_slotscan3
python tools/loop_storage.py <client.dll> research/phase2c/loop_triage_reviewed.json research/phase2d/ranges_v0.json research/phase2d/loop_storage_v0.json
python tools/review_loops_2d.py
python tools/build_patchlist.py
python tools/loop_storage.py <client.dll> research/phase2d/loop_triage_v1.json research/phase2d/patchlist_v1.json research/phase2d/loop_storage_v1.json   # re-check vs v1 ranges
```

`ranges_v0.json` lists the v0 redirect ranges plus `g_Input.m_PerUser` (`0x107b2404`–`0x107b259c`). It is kept as the input that produced `loop_storage_v0.json`.
