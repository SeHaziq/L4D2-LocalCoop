# Phase 2o: rare lighting / visual glitch (investigation, read-only)

Started 2026-11-29. **No fix until the user says so.**

## Report

Seen in P1.2 runs 9 and 11, rarely: "weird lighting", only on the first map (`c1m1_hotel`). It is not game-breaking.

Not yet known:
- which view(s) it appears in;
- whether it depends on position (e.g. near the hotel fire and smoke) or on time;
- whether it also happens with 1 or 2 players in the patched game, or in the unpatched baseline.

## Checked so far (2026-11-29)

| Check | Result |
|---|---|
| Run 11 `SLOTCALL` pairs (per-player code paths through the active-slot switch) | 89 callers ran with both slot 1 and slot 2. The callers seen with slot 1 only are: soundscape and precipitation (disabled for players 3–4 by M7 guards by design); the healing and buildable HUD panels (event-driven); and `cdll_client_int`. **No render path skips player 3** |
| `colorcorrectionmgr.cpp` `0x100db790` | Its slot loop `0x100db874` is staged in P1.2 |
| `viewpostprocess.cpp` `0x101c9310` | Its `cmp [..+0x30],2` compares a ConVar value, not a slot |

## Candidates (H, not confirmed), sent to the patch-spec generator for static ranking

1. **Colour-correction entities' per-slot member arrays.** `C_ColorCorrection` / `C_ColorCorrectionVolume` keep their weights and enabled flags per split slot as members of a non-player entity, so the M4 entity tail does not cover them. If slot 2 indexes element 2 of a 2-element member array, it reads or writes the neighbouring member. That would be both a lighting glitch and a state-isolation failure (criterion 5). `c1m1_hotel` uses colour correction.
2. Tone mapping / auto-exposure per split slot (`viewpostprocess`, `C_EnvTonemapController`).
3. Fog controller per player.
4. Post-process controller per slot.
5. Flashlight / projected texture per split.
6. HDR / bloom exposure sampling that assumes 2 views (viewport-offset math for the T layout).
7. The unpatched panel-visibility loop `0x101b37cd`.

## Next (read-only)

- The generator's static ranking, plus addresses to sample live.
- A screenshot from the user of the glitch, noting which view and where on the map.
- Optional: a 2-player patched run on `c1m1_hotel`, to tell a 3-player-specific fault from an existing quirk of the map.

## Static ranking from the patch-spec generator (2026-11-29, read-only)

**Leading cause: colour correction is switched off for player 3 by design, by guards M7.G3 / M7.G4** (group "GUARD_FADE", a misleading name).

- `C_ColorCorrection` keeps per-slot member arrays of 2 at `+0x764..+0x78c`:
  - `+0x764` bytes[2], `+0x768` floats[2], `+0x770` bytes[2], `+0x774` floats[2], `+0x77c` floats[2], `+0x784` floats[2].
- Two functions use them: `0x1006dbc0` (enable / fade set) and `0x1006dd20` (per-frame update of every colour-correction entity). The update pushes each entity's weight into the colour-correction manager (`[0x106d2a70]` → `0x106d2a74`, via `0x100dba50`). The manager keeps **one shared list, not one per slot**.
- G3 / G4 return early for slot ≥ 2, so player 3's fades and weights are never computed. **View 3 renders with the weights left by players 1–2 that frame.** It gets the wrong tint or brightness whenever player 3 is in a different colour-correction zone or fade than players 1–2. `c1m1_hotel` has fire and smoke colour-correction entities, which fits "rare, first map only".
- Removing the guards alone would make slot 2 index element 2 of those 2-element member arrays, i.e. the next member. A real fix needs per-slot storage for this entity, like the player-entity tail, plus a larger allocation.

Other candidates, as ranked by the generator:

| Candidate | Finding |
|---|---|
| `C_ColorCorrectionVolume` (touch handlers) | Not traced (H). It feeds the same shared list |
| Tone mapping / auto-exposure | No unclassified slot-derived access; the exposure state looks shared |
| Fog | Taken from the slot's own local player; no 2-element arrays |
| Post-process controller | No slot indexing |
| Flashlight `0x100ee520` | Already 4 slots |
| HDR / bloom with the T layout | Driven by each view's rect; nothing sized for 2 found (H) |
| Loop `0x101b37cd` | **Already patched in P1.2** (`W 1b37cd 83fe02 → 83fe03`). The earlier note in `docs/README.md` and `phase2n` was wrong; corrected |

## Live evidence already in the reports

The guard counters (`CTR 0x47` = G3, `0x48` = G4) confirm that the guards fire on `c1m1_hotel`:

| Run | G3 | G4 |
|---|---|---|
| 9 | 11 | 106163 |
| 11 | 5 | 35646 |

So colour correction is active on that map, and player 3's update is skipped every frame. This supports the leading cause. It does not prove that this is what the user saw.

## Ways to confirm without changing code

During a run, in the console (`sv_cheats 1` is already set for `in_forceuser`):
- `mat_colorcorrection 0`: if the glitch disappears, it is colour correction (candidate 1 or 2);
- `mat_dynamic_tonemapping 0`: tests tone mapping;
- `fog_override 1; fog_enable 0`: tests fog.

Revert each afterwards. These ConVars are written to the testbed's `config.cfg`, and the Steam Cloud copy is auto-restored after the run.
