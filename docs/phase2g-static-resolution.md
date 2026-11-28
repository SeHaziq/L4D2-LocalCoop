# Phase 2g: static items S1–S14 for Prototype 1

Date: 2026-11-20. Static analysis only. Nothing was launched or patched. It resolves the 14 open items of `docs/phase2f-prototype1-plan.md` §8.

New tools:
- `tools/kbuttons.py`
- `tools/viewrender_sites.py`
- `tools/build_patchlist.py --v2`

Decisions are recorded in `tools/review_loops_2d.py`. Outputs are in `research/phase2g/`.

## Results

| # | Item | Result (confirmed unless marked H) | Consequence for P1 |
|---|---|---|---|
| S1 | kbutton table | **40 `kbutton_t` objects**, 0x18 bytes each (2 × {down[2], state}): 6 at `0x107584b8–0x10758548` and 34 contiguous at `0x10759d78–0x1075a0a8`. Found from the `push offset` argument of KeyDown `0x10131160`, KeyUp `0x101311f0`, GetPerUser `0x10131130`/`0x10131380`, and `input->KeyState`. 305 code references; no data-section pointer to any kbutton; no code walks the block with stride 0x18 (the one 0x18 loop nearby walks a different table at `0x1075b5bc`) | M1 moves each kbutton as a whole object to 4 × 0xc. v1's misaligned kbutton ranges are replaced |
| S2 | `0x10759f00`/`0x10759f10` conflict | `0x10759f00` is the `state` field (+8) of the kbutton at `0x10759ef8`; `0x10759f10` is the next kbutton. Same for `0x1075a050` (+8 of `0x1075a048`) | Resolved; no conflict left in the v2 global set |
| S3 | Object `0x10730218` | **Controller rumble manager.** Debug strings `"Rumble Stop %d %d"`, `"Rumble Stop ALL %d"`. Per player: 3 channels × 0x14 at `+0xc` (stride 0x3c), rumble scale float at `0x10732f5c` (`+0x2d44`), flag at `0x10732f64`. Slot-indexed sites in `0x10094dc0`, `0x10094e20`, `0x10094a70` (slot parameter, absolute addresses) and `0x10094c80`/`0x10094eb0` (this-relative); callers are ClientModeShared vf47, C_Vomit, claws and CHLClient | M4 split storage for players 3–4 (rumble on pads 3–4). Both v1 ranges are excluded from M1. Loop `0x100b15cf` (per-player rumble reset) depends on it |
| S4 | CPrediction member block | `g_Prediction` (CCSPrediction) static at `0x107b2e18`, size ≥ 0x98. `Split_t` per player at `this+0x8 + slot*0x14` (field `+0x10` read by vf15 `0x1017a8d0`). Slot-indexed sites: vf15 (GetActive) and `0x1017bda0` (parameter 0, found by seeding every CPrediction method parameter as a possible slot) | M4: 2 index-creation sites |
| S5 | CUserMessages handler set | `Register 0x101ac500` allocates through `0x100011d0` (non-zeroing): `push 0x30` at `0x101ac534`; ctor loop `mov edx,1` at `0x101ac545` initialises `CUtlVector m_Handlers[2]` at `+8`. Dtor `0x101ac000` walks backwards from `lea esi,[ecx+0x30]` (`0x101ac003`) with `mov ebx,1` (`0x101ac006`). HookMessage `0x101ac240` indexes by GetActive | M5: 4 immediates: `0x30→0x58` twice, `1→3` twice; all fit their encodings |
| S6 | `0x10230890` filler | Copies the per-player root-panel array `0x107b46a0[2]` (loop end `cmp ebx,0x107b46a8`, already an end pointer) into the vector | Loop `0x101b37cd` becomes SPLIT_SAFE once `0x107b46a0` is moved |
| S7 | Entity sites | See next section | M6 tail + M4 bias branches; fade gets a guard |
| S8 | CViewRender | **35 index-creation sites in 8 functions** (`research/phase2g/viewrender_sites.json`): `imul r,r,0xd0` (`m_UserView`), `[r*8+0x41c/0x420]`, `+0x444` (0x18) in `0x101ba210`, `0x101ba840`, `0x101baff0`, `0x101bb230` (15), `0x101bb520`, `0x101bb820`, `0x101ca070`, `0x101d6d80` | M4 branches at those 35 sites. The 409 derived accesses follow automatically if each scaled register feeds only its block (generator proof) |
| S9 | Achievements | None of the 780 achievement functions does slot-indexed member access; they reach players through `GetLocalPlayer(slot)`. Manager per-player containers are only loop-indexed (left at 2). `CAchievementMgr::vf1` hooks a user message once per slot (loop `0x10002974`) | No guard needed; players 3–4 get no achievement progress (gap, not corruption). The vf1 loop depends on M5 |
| S10 | Server detours | **`ClientSetupVisibility`** (`0x100f24a0`): the player-2 block `0x100f2643–0x100f2714` does `engine vf117(edict, 1)` → `GetBaseEntity` (vf `0x14`) → alive check (vf `0x168`) → `EyePosition` (vf `0x230`) → `0x100c7ea0(&pvs, …)`, using locals `ebp-0x1038`, `-0x1044`, `-0x102c`. **`CBasePlayer` vf345** (`0x1016b380`, 0xe7 bytes, `ret 0xc`): the same for player 2 via engine vf `0xf0` | M8 (a): replace the `0x100f2643` block with a helper that loops players 2–4 and jumps to `0x100f2714`. M8 (b): reimplement vf345 whole with the same loop |
| S11 | HUD conditions | `0x101e1680`: if split active → `if_split_screen_active`; `ss_verticalsplit` picks vertical/horizontal, then slot 0 gets left/top and **any other slot** gets right/bottom | Replace the function with a quadrant policy (P1: TL/TR/BL by slot). Cosmetic, no memory risk |
| S12 | Controller → player | Engine `keys.cpp`: a joystick button's slot = joystick index (`0x101a2470`: `(code−0x72)/32` etc.), dispatched by `0x101a2ee0(slot,…)`; keyboard/mouse go to `in_forceuser`. Per-player controller ConVars exist ×4 (tier1 clone loop) | Pad 3 drives slot 2 natively; no patch. Axis routing confirmed only at runtime |
| S13 | Guards | Entry points that reach every soundscape/fade slot-indexed site (caller trees): **G1** `0x1009e2d0` (soundscape per-player update, cdecl void; caller `add esp,4`), **G2** `0x1009c6f0` (`C_SoundscapeSystem::vf14`, `ret 4`), **G3** `0x1006dbc0` (fade set, `ret 8`, result unused), **G4** `0x1006dd20` (fade list update, cdecl; caller reloads its own local) | Each guard: if the active slot ≥ 2 → return. Disables soundscape DSP and observed-target fade for players 3–4; nothing aliased |
| S14 | 4 stack-array functions | None uses any slot API. Their per-player evidence was the circular loop-index rule. `0x100da4f0` shadow-manager computation, `0x102c7410` CPlayerLabel target-ID health helper, `0x102f7220` chainsaw effect, `0x10325670` model rendering | NOT_SPLIT_LIKELY; stay at 2 (correct either way) |

## S7: entity per-viewer fields (final layout)

Entity offset = instruction displacement + the `this` adjustment of the function's vtable. Writers reached through secondary vtables (`this-offset` 0x4 or 0x638, from RTTI) explain the earlier "offset-by-4" puzzles.

| Field (players 1–2 stay in place) | Entity offset | Size [2] | Sites (vtable this-offset) |
|---|---|---|---|
| Flashlight per viewer (C_BasePlayer) | `0x14d8` | b[2] | `0x10067b00`, `0x10068e10`, `0x100695a0` |
| C_CSPlayer per-viewer flag | `0x194c` | b[2] | `0x10222f10` (0), `0x10223e50` (vf28 via +4: `0x1948`) |
| C_CSPlayer per-viewer list nodes A/B | `0x19dc`, `0x19f4` | 2 × 0xc each | `0x10226130`; nodes {next, prev, owner@+8} linked into lists at another entity's `+0x3a0`. No container-of arithmetic on these offsets in client.dll |
| C_TerrorPlayer draw stamp | `0x1bac` | i[2] | `0x10258570` (DrawModel vf9 via +4: `0x1ba8`), `0x102526c0` (vf0 via +0x638: `0x1574`), reader `0x10252690` |
| C_TerrorPlayer name label | `0x2810` | 2 × 0x18 | `0x102523f0`, `0x102525c0`, `0x10257830`, `0x10257ce0`, `0x102c5dd0` |
| C_TerrorPlayer per-viewer list nodes A/B | `0x28c8`, `0x28e0` | 2 × 0xc each | `0x1025dce0(slot)`, unlink loops `0x1025f5d0` |
| Witch draw stamp | `0x1304` | i[2] | `0x10317af0` (vf9 via +4: `0x1300`), `0x10317bb0` (vf0 via +0x638: `0xccc`), reader `0x1026ed20` |
| Observed-target fade (C_BaseAnimating) | `0x764–0x78b` | 6 arrays | `0x1006dbc0`, `0x1006dd20`: **guard G3/G4** (any entity type, no tail) |

- **Player tail.** Copies for players 3–4 only, at T = 0x2950:
  - 2 + 2 + 8 + 4 × 0x18 + 0x30 = 0x9c bytes, padded to 0xa0;
  - all 10 player classes allocate 0x29f0.

  Allocation sites:

  | Class | Site | Size |
  |---|---|---|
  | C_TerrorPlayer | `0x1025f589` | 0x2940 |
  | C_SurvivorBot | `0x102d5889` | 0x2948 |
  | 7 special infected | `0x103189d9` … `0x10318d99` | 0x2940 |
  | C_CSPlayer | `0x102262b9` | 0x1a80 |
  | C_BasePlayer | `0x1006a259` | 0x1850 |
  | C_BasePlayer (second site, to confirm) | `0x1006a2a5` | — |

- **Witch tail.** At 0x1310 (8 bytes), so the allocation becomes 0x1318 (site `0x10317c09`).
- **All instances come from the factories.** Each constructor's only callers are its factory or a derived constructor (`0x1025be90`, `0x10224ed0`, `0x10069eb0`, `0x10317a10`, `0x103167e0`).
- **The tail starts zeroed.** `0x10042ac0` calls `memset(0)`.
- **Mechanism.** An index-bias branch at each slot-indexed site: for slot ≥ 2, the scaled index gets `T + tail_off − field_off − this_adj − 2·stride` added. The generator must prove each biased register feeds only one field.

## Updated category counts (`research/phase2d/loop_triage_v1.json`)

| SPLIT_SAFE | SPLIT_GATED_ENTITY | SPLIT_GATED_OBJECT | MEMBER_PAIR_UNPROVEN | ACHIEVEMENT | NOT_SPLIT | NOT_SPLIT_LIKELY |
|---|---|---|---|---|---|---|
| 73 | 5 | 7 | 23 | 21 | 23 | 26 |

## v2 global set (`research/phase2g/patchlist_v2_globals.json`, `build_patchlist.py --v2`)

- **Status:** P1 component, NOT APPLIED. It covers M1 (global moves), M2 (`g_Input`) and M3 (loop bounds) only.
- **Contents:** 85 redirect ranges (including the 40 kbutton objects), 542 address references, 8 end pointers, 74 immediates. All immediates match the bytes on disk.
- **Checks:** `range_this_check.py` finds 0 unsafe `this` uses, and there are 0 range conflicts.
- **Server cap:** the builder's server-cap immediate is 2→4. P1.2 uses 2→3 (`b803000000c3`), applied separately.

## Remaining open items (none block writing the P1 spec generator)

1. **Generator proofs (part of building `patchspec_p1`).** Each M4 bias register must feed only its block. Every derived access must trace back to a branched site.
2. **C_BasePlayer second allocation site.** Confirm whether `0x1006a2a5` is a second factory.
3. **`0x101ef7e0` object.** The per-slot list nodes at `+0x6f4…+0x758` belong to an object not yet named. Its loops stay at 2 and no slot-indexed access was found.
4. **Runtime-only checks:** analog-axis routing for pad 3, matchmaking with 3 local users, 3-view performance, HUD positions.
