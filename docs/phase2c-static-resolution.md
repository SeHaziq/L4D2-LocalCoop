# Phase 2c — Static Resolution of the Hard Items and a Proposed Patch List

> **Superseded in part by Phase 2d** (`docs/phase2d-leftover-static-reads.md`): `patchlist_v0` has known errors (wrong prediction base, 11 next-object loads treated as end pointers, 16 unsafe or wrong loop immediates incl. one cross-function patch, range merges that mapped neighbouring arrays together). Use `research/phase2d/patchlist_v1.json`.

Date: 2026-11-20
Build: 2.2.4.3 / exe 10097. client.dll and server.dll SHA-256 hashes are recorded in [patchlist_v0.json](../research/phase2c/patchlist_v0.json).

Scope: static analysis only. No game process was started and nothing in the installation was touched. **The patch list is a proposal: nothing has been applied, and no tool here writes it into anything.**

This builds on [phase2b-client-static-analysis.md](phase2b-client-static-analysis.md).

---

## Summary

| Item from Phase 2b | Before | After 2c |
|---|---|---|
| Entity per-slot fields (blocker 1) | High / unknown | **Medium, understood.** 16 real fields with 42 indexed access sites in about 20 functions. All are per-viewer presentation caches, not gameplay state. One suspected group was a false positive. |
| `g_Input` embedded arrays (blocker 2a) | Needs new code (c) | **Mechanical, types (a)+(b).** The whole object can move to a 4-slot buffer: 4 absolute references, and no code touches the 12-byte tail. |
| `CViewRender` embedded arrays (blocker 2b) | Needs new code (c) | **Still (c), sized.** About 36 index sites in about 9 functions. The arrays sit mid-object, so it needs per-site redirection. |
| Loop bounds | 112 + 66 candidates, untriaged | **74 confirmed per-slot loops, each with a generated patch** (expected bytes verified against the on-disk DLL). 16 weak, 36 still to review, 20 achievement-manager loops, 8 static-init loops, 24 not split. |
| Range-end references | 235 unclassified | 209 next-variable (no change), 3 loop end-pointers, 12 static-destructor end-pointers, 1 ambiguous, 10 unresolved. |
| Patch list | none | [patchlist_v0.json](../research/phase2c/patchlist_v0.json): 53 redirect ranges (485 reference sites + 15 end-pointer sites), 1 object relocation, 75 immediates, 45 code-site work items. |

Overall: **still conditionally feasible, with lower risk than after 2b.** No hard blocker was found. The remaining new-code work is roughly:
- **entity per-viewer caches:** 42 sites;
- **`CViewRender`:** about 36 sites;
- **server visibility:** 2 sites;
- **HUD conditions:** 1 function;
- **letterbox settings:** 1 function.

---

## 1. Entity per-slot fields: meaning and every access site

The fields have no names in the DLL's metadata: the networked-property and prediction tables don't list them (tool: `tools/fieldnames.py`). They are client-only. Their meaning was read from the code (dump: [research/phase2b/dis_entity_fields.txt](../research/phase2b/dis_entity_fields.txt)).

Every instruction in client.dll that indexes these offsets as an array (`[obj + idx*k + off]`) was then counted ([entity_perslot_sites.json](../research/phase2b/entity_perslot_sites.json)).

| Class | Offsets (stride) | Meaning (from code) | Indexed sites | Conf. |
|---|---|---|---|---|
| `C_BasePlayer` | `+0x764` (b), `+0x768` (f), `+0x770` (b), `+0x774` (f), `+0x77c` (f), `+0x784` (f), all ×2 per slot | Per-viewer **render-alpha fade** state machine: target flag, fading flag, current/start alpha, fade start time (`gpGlobals->curtime`), duration. Driven by `TerrorClientMode` vf29/vf42 via `0x1006dbc0`, read by `0x1006dd20`. | 20 | C (code), P (purpose) |
| `C_BasePlayer` | `+0x14d8` (b) | Per-viewer **flashlight enabled**. Matches ASW `C_BasePlayer::m_bFlashlightEnabled[MAX_SPLITSCREEN_PLAYERS]`. Destroys the flashlight effect when it is cleared. | 8 | C-ASW |
| `C_TerrorPlayer` | `+0x194c` (b) | Per-viewer "within N units of this local player" flag, compared against a ConVar distance (`0x10222f10`). | 4 | C |
| `C_TerrorPlayer` | `+0x1574`, `+0x1ba8`, `+0x1bac` (4) | Per-viewer **frame stamps** (`gpGlobals->framecount`) written or compared in render-path virtuals. | 3 | C |
| `C_TerrorPlayer` | `+0x2810` / `+0x2814` (struct stride `0x18`) | Per-viewer **player-label** data (alpha, visible flag). `CPlayerLabel` multiplies by it (`0x102c61ab`). | 4 (+ struct-relative accesses) | C |
| `C_Infected` / `C_Witch` | `+0x1304`, `+0x1300`, `+0xccc` (4) | Per-viewer frame stamps | 3 | C |
| `C_Infected` | `+0xa30`… (`0x4c`) | **Not split-screen.** Indexed by wound number in 2-iteration loops (two gore wounds). This was a scanner false positive, now excluded. | — | C |

What this means:
- Every real field is presentation state used by rendering, fades, labels and the flashlight. **No gameplay or server-visible state was found.**
- **Fixed layout:** each field is mid-object. The allocation sizes are `C_BasePlayer` `0x1850`, `C_TerrorPlayer` `0x2940` / `0x2948` and `C_Infected` `0x12e8`.
- **Minimum for Prototype 1** (control only, no rendering): stop slot 2–3 writes from corrupting neighbouring fields. Either alias them onto slot 0/1 storage, which is cosmetically wrong but memory-safe, or give them real storage.
- **For Phase 3** (four views): real per-slot storage is required. Aliasing would make, for example, the witch's per-frame stamp skip work in views 3–4.
- **Proposed design:** a per-site trampoline at each of the 42 sites, redirecting slot ≥ 2 to a side table keyed by entity index. Or enlarge every concrete class's allocation (each factory's `push <size>`) and redirect slot ≥ 2 to that tail. The second needs a per-class tail offset, so the side table is simpler.

---

## 2. `g_Input` and `CViewRender` layouts

### 2.1 `g_Input` (`CCSInput`, static at `0x107b23d0`)

- **Layout:**
  - `+0x34`: `m_PerUser[2]`, stride `0xcc`, ending at `+0x1cc`;
  - `+0x1cc`: a `0xc`-byte tail, which in ASW is `m_hInputContext` plus a `CThreadFastMutex`;
  - then the `sv_showimpacts` ConVar at `0x107b25a8`.
- **Absolute references to the object:** 4.
  - Two are in the static constructor: `mov ecx, g_Input` at `0x1050d531` and the vtable store at `0x1050d53f`.
  - One is the `atexit` destructor at `0x10523d41`.
  - One is data: the `input` interface pointer at `0x106e2f04`, which has 85 code users.
- **Tail usage:** no access to `+0x1cc..+0x1d7` in the 55 `CInput`/`CCSInput` virtual methods, nor in the 77 helpers reached through `input` or called from the methods.
- **`m_PerUser` indexing:** 38 `imul …, 0xcc` sites in 19 functions. All are relative to `this`, so they work unchanged after the object moves.
- **Fix:**
  - (a) allocate `0x34 + 4·0xcc + 0xc = 0x370` bytes;
  - (a) redirect the 4 references;
  - (b) widen the per-user constructor/destructor counts and the `Init_All`/`Shutdown_All` counters.

  This needs no new code, provided the tail really is unused. *Verify at runtime with a write watchpoint on the old tail.*

### 2.2 `CViewRender` (`CTerrorViewRender`, static `g_ViewRender` at `0x107c64e0`)

- **Size:** at most `0x520`; the next referenced address is `0x107c6a00`.
- **References:** 5 absolute references, all to the object base. Static constructor at `0x10514080`, vtable `0x105c1424`.
- **Per-slot members** (ASW names in brackets):
  - `+0x4`: `m_UserView[2]` (`CViewSetup`, `0xd0` each);
  - `+0x41c` / `+0x420`: stride 8;
  - `+0x444`: stride `0x18` (`m_FreezeParams[2]`).

  Other members follow each array. The methods use member offsets up to about `+0x474`.
- **Fix:** relocating the object doesn't help, because fields after each array would shift. Instead, use per-site redirection for slot ≥ 2 into side storage at:
  - 24 `imul …, 0xd0` sites in 7 functions (an upper bound: some may be other `CViewSetup` arrays);
  - 10 `[x*8 + 0x41c/0x420]` sites in 2 functions;
  - about 2–6 `+0x444` sites.

  Type (c), about 36 sites.

---

## 3. Loop triage

Full table: [loop_triage_reviewed.json](../research/phase2c/loop_triage_reviewed.json). Tool: `tools/triage_loops.py`.

Each loop has its form, function, RTTI class, strings, evidence and (if SPLIT) the proposed immediate patch.

Evidence rules:
- calls the slot guard (`0x100a97d0`) or the entity-guard variant (`0x100a9870`);
- inlined `engine->SetActiveSplitScreenPlayerSlot` (`+0x1fc`);
- indexes a known per-slot array with the loop variable;
- tests the valid-slot bitmask;
- a static-array base inside a known per-slot range.

| Category | Count | Meaning / action |
|---|---|---|
| SPLIT | 74 | Strong evidence. A bound patch has been generated (`cmp r,2`→4, `cmp r,1`→3, `mov r,1`→3 for `dec/jns`, `[ebp-x]=2`→4). **Each one widens loops that touch arrays which must be expanded first**; the patch list keeps the function and evidence for that check. |
| SPLIT_WEAK | 16 | The only evidence is a call to a slot-parameter function. Confirm the loop variable is that argument before patching. |
| REVIEW | 36 | Plausible per-slot: `CHLClient`, prediction, `CTerrorRenderTargets` (per-view render targets), player labels, precipitation, blood-overlay screen effects. Not yet read. |
| ACHIEVEMENT | 20 | `CAchievementMgr` per-slot containers (8 in ASW). Candidate for alias (type d). |
| STATIC_INIT_LIKELY_SPLIT | 8 | CRT static constructor/destructor 2-object loops. Per-slot for prediction/HUD (P); the others are still unproven. |
| NOT_SPLIT(_LIKELY) | 24 | protobuf, vgui widgets, CRT, muzzle flash, blood/debris effects, infected wounds, curve sampling, animation state. |

Also found: guard variants `0x100a9870` (entity-based, 26 callers) and `0x100a9920` (destructor, 213 callers). In addition, 17 `CHLClient` methods inline the active-slot switch rather than using the guard class.

---

## 4. Range-end references

[range_end_refs.json](../research/phase2c/range_end_refs.json) holds the 235 relocated references pointing exactly at `base + 2·stride` of a per-slot range:

| Class | Count | Action |
|---|---|---|
| NEXT_VAR | 209 | Address of the following variable. **Leave unchanged.** |
| END_PTR | 3 | Loop end-pointers, for example `cmp eax, 0x10726be0` (local players) and `cmp ebx, 0x107b46a8` (root panels). Rescale to the new end. |
| Static-destructor end loads | 12 | `mov reg, <end>` in the `atexit` region (MSVC destroys static arrays from the end). Rescale to the new end. |
| Ambiguous | 1 | `0x101b9f76 mov ebx, 0x107a2680`: the end of the 7 view-vector arrays. Read by hand. |
| Unresolved | 10 | The instruction boundary wasn't found by the quick disassembly. Read by hand. |

---

## 5. Proposed patch list v0

The list is [patchlist_v0.json](../research/phase2c/patchlist_v0.json), generated by `tools/build_patchlist.py`. Its status field reads `PROPOSED - NOT APPLIED`, and it records the client and server SHA-256 hashes.

| Kind | Count | Notes |
|---|---|---|
| `redirect_range` (a) | 53 ranges, 485 reference sites, 15 end-pointer sites | Every relocated reference into each 2-entry range moves to new 4-entry storage at the same offset. Excluded: `g_ScreenSpaceBounds` (already 4), infected wound data (not split), and unproven static pairs. |
| `relocate_object` (a) | 1 | `g_Input` → `0x370` bytes, 4 references. |
| `immediate` (b) | 75 | 74 loop bounds and counters, plus server `GetMaxSplitscreenPlayers` 2→4. **All 75 expected byte strings match the DLLs on disk.** |
| `code_site` (c) | 45 | 42 entity per-viewer sites, 2 server `push 1` visibility/transmit sites, 1 HUD-condition function. `CViewRender` (about 36) and letterbox are listed in section 2.2 / Phase 2b, not yet per-site. |

Applying (a) and (b) must happen at client.dll's entry point, before the CRT static constructors run (Phase 2b §4.3). (a) must land together with the matching (b) changes, or the widened loops will index unexpanded storage.

---

## 6. Updated scope and blockers

| # | Blocker | Status after 2c |
|---|---|---|
| 1 | Entity per-slot fields | **Medium.** 16 fields, 42 sites, all presentation caches. Aliasing is acceptable for Prototype 1; side-table trampolines are needed for Phase 3. |
| 2a | `g_Input` | **Low.** Types (a)+(b) only; tail unused (verify with a watchpoint). |
| 2b | `CViewRender` | **Medium.** About 36 sites need per-site redirection (Phase 3 rendering). |
| 3 | Server visibility merge | Medium. 2 sites, a small code patch. |
| 4 | Inventory completeness | Medium. 36 REVIEW + 16 WEAK loops, 11 unresolved/ambiguous references, H-only static pairs. |
| 5–10 | Build lock, controller routing, HUD/letterbox, audio, performance, toolchain | Unchanged from Phase 2b. |

Prototype 1 (three players connected, player 3 controllable, no rendering work) now needs roughly:
- (a)/(b) from the list for the input, client-mode, local-player, prediction and HUD/VGUI arrays;
- the `g_Input` relocation;
- entity-field aliasing at 42 sites;
- the 2 server sites.

Everything except the aliasing and server sites is generated data rather than hand-written code.

---

## 7. Recommended next milestone

1. **(Static, short)** Read the 36 REVIEW and 16 WEAK loops, the 11 unresolved/ambiguous references, and the 8 static-init pairs. That closes the inventory used by Prototype 1.
2. **(First runtime step, needs your approval)** The debugger launcher in **dry-run mode**:
   - starts L4D2 offline with `-insecure`;
   - stops at client.dll's entry point;
   - checks module hashes;
   - verifies every patch-list expected byte **in memory**;
   - applies nothing, then lets the game run.

   This validates the patch timing and the byte checks with zero behavioural change.
3. Then Prototype 1 (apply (a)+(b) for Work Package A, the `g_Input` relocation, entity aliasing and the server sites). That would be a separate approval.

## Reproducing

```
venv\Scripts\python tools\triage_loops.py <client.dll> research\phase2b\client_slotscan2.json research\phase2b\client_slotscan2_extra.json research\phase2c\loop_triage.json
venv\Scripts\python -c "import sys; sys.path.insert(0,'tools'); from triage_loops import refine_counter_loops; refine_counter_loops(r'<client.dll>','research/phase2b/client_slotscan2.json','research/phase2c/loop_triage.json')"
venv\Scripts\python tools\review_loops.py
venv\Scripts\python tools\build_patchlist.py
```

`review_loops.py` encodes the manual-review decisions, and each row's `review` field records the reason.
