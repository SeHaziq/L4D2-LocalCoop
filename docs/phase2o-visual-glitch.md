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
