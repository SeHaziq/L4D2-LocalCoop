# Phase 2l: P1.1 player-2 HUD regression, root cause (static, 2026-11-26)

**What was seen** (`docs/phase2k-p11-test-procedure.md`, runs 4–5): in P1.1, player 2's weapon/loadout and utilities panel and health panel are missing, and the healing progress UI is misplaced. The unpatched baseline is correct. Player 1 is unaffected.

**Cause (confirmed from code): the engine clamps an out-of-range active slot to the last valid slot, so every P1.1-widened slot loop runs its slot-2 and slot-3 iterations as player 2.**

## Evidence

1. **Engine `SetActiveSplitScreenPlayerSlot`.** It is reached as `IVEngineClient` vf `0x1fc` (vtable `0x10359dec`, object `0x10425504`, interface `VEngineClient013`). That forwards to `CSplitScreen` vf `0x18` at `engine 0x10082ff0`, whose `this` is `[0x104268e4]` = `0x104268e8`, vtable `0x103673bc`:

   ```
   mov esi,[0x1042ffc4]      ; max split-screen players (2 at cap 2)
   dec esi                   ; esi = max-1
   cmp eax,esi ; jg keep     ; requested slot > max-1  -> esi stays max-1
   ...  esi = slot (negative -> 0)
   ```

   **A request for slot 2 or 3 at cap 2 activates slot 1.**

2. **The client's active-slot guard** (`ACTIVE_SPLITSCREEN_PLAYER_GUARD`, ctor `0x100a97d0`, dtor `0x100a9920`) calls engine vf `0x1fc` with the loop's slot (`0x100a982d`).

3. **48 of the 77 P1.1 M3 loop-bound patches** sit in functions that set the active slot:
   - 20 call vf `0x1fc` directly;
   - 28 call the guard ctor/dtor.

   The survey is heuristic: function starts were found from int3 padding, and calls by a linear scan of up to 0x800 bytes.

   Examples:
   - the input/`g_Input` per-user loops `0x10130031`, `0x10134d90`, `0x10134f52` and `0x10135590`;
   - the HUD-related `0x101b22ac`, `0x101b29ed`, `0x101b2a58`, `0x101b3c1c`, `0x101d8bd9` and `0x101dd39a`;
   - the rumble-stop loop `0x100b15cf`.

   M3 changes `i < 2` into `i < 4`, so each of these loops now runs its body four times. The third and fourth passes run with **player 2 active**, while loop-indexed data uses elements 2–3. A plausible example (H): a HUD pass for "slot 2", which has no local player, hides or re-lays-out the panels of the active slot, which is player 2.

## Why the P1.1 checks did not catch it

- **M4 and guards don't trigger.** Inside those iterations `GetActiveSplitScreenPlayerSlot` returns 1, so the M4 bias sites and M7 entry guards see slot 1. Nothing touches slot-2/3 storage or the side arena, and no counter moves.
- **The §3.3 cap-2 loop review got the active slot wrong.** It followed the loop index into callees that take it as a parameter, but assumed the engine would make slot 2 active or reject it. It does neither: it clamps.
- **This is aliasing, the thing the project rules forbid.** Player 2's state is driven by iterations meant for players 3–4. It is invisible to memory checks because every access is a legal slot-1 access.

## Consequence for P1.2 and later

The same clamp applies at any cap. At cap 3 (P1.2), slot-3 iterations would run as player 3. A loop bound must never exceed the current cap.

## Status (2026-11-26, user approved the fix)

- **Step 1 and 3** (M3 reclassification, clamp-aware loop review): sent to the patch-spec generator session. Pending.
- **Step 2** (tripwire): implemented and tested offline. The hook sits on the **CSplitScreen vtable** (`0x103673bc` + 0x18 = `0x103673d4`), not the IVEngineClient one, so engine-internal callers are covered too. `0x10082ff0` has no other reference in engine.dll. `[0x1042ffc4]` is written once, at `0x10122400`, from the game's max split players clamped to 1..4, so it is the cap and not the current player count. Details and results: `docs/phase2k-p11-build.md` (row TRIP).
- **Step 1 result (patch-spec generator):** M3 = 13 object counts (kept in P1.1) + 64 slot loops (bound = stage cap, absent in P1.1). Spec re-exported, `SPEC 31706212…1c46`, 694 writes (engine 1, server 2, client 691).
- **Independent check (this session):** none of the 13 object-count loop bodies, or their direct callees two levels deep, calls the guard `0x100a97d0`/`0x100a9920` or an `[…+0x1fc]` vtable slot (`tools/objcount_check.py`, heuristic linear scan). Self-test `research/phase2k/selftest_m3c/`: `patched_mask=7`, `slot_hooked=1`, checker **PASS, 0 problems**. Trap test: exit **`0xDEAD4005`**.
- **Step 4** (rerun P1.1): ready, needs approval.

## Proposed fix

1. **Make the M3 slot-loop bounds follow the stage cap.**
   - Split M3 into two classes:
     - **slot loops:** a body that sets the active slot or indexes per-slot state;
     - **object counts:** ctor/dtor `mov r,1 → 3` counters that construct or destroy the 4 storage elements.
   - Slot-loop bounds equal the cap: **P1.1 = 2 (no patch), P1.2 = 3, final = 4.**
   - Object counts stay at 4 from P1.1, so the storage is complete.
   - Keep M3S (the NextValid entry compares). NextValid only returns valid slots, so it never yields an invalid one.
   - Per-user `Init_All`/`Shutdown_All` loops that set the active slot are slot loops. Their counts must match the cap, and objects 2–3 that were never initialised must never be used. The generator must prove that.
2. **A permanent tripwire for this class.** Redirect `IVEngineClient` vf `0x1fc` (the vtable entry at `0x10359dec + 0x1fc`, in engine memory) to a DLL helper.
   - The helper traps (`ud2` → log, terminate) when the requested slot is ≥ the engine max `[0x1042ffc4]`.
   - Otherwise it tail-calls the original.
   - This turns the silent clamp into a loud failure for every client caller. It is an engine-memory runtime patch, so it needs approval like the others.
3. **Re-run the cap-2 loop review with the clamp modelled.** "Active slot inside a loop iteration = min(i, cap−1)", so any widened slot loop shows up as aliasing.
4. **Then rerun P1.1** with the HUD and controls comparison against the baseline.
