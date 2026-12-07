# Phase 5: players 3–4 green/black after a chapter change (2026-12-07)

**Status: fixed in the spec, verified live on the testbed. Not committed. The rebuilt installer has not been run.**

## Report

4 local players, 4K TV, installed mod. After a saferoom transition, the screens of players 3 and 4 were solid green or black. The HUD still drew and the players could shoot. Players 1 and 2 were fine.

## Cause

- `CViewRender` keeps freeze-frame state per split slot: `{take, until}` at `+0x41c`, stride 8.
- At the end of a map the game calls `FreezeFrame` for every slot. That sets `until` to a map-clock time.
- While `until > curtime`, the view draws the saved freeze-frame texture instead of the world. The HUD is drawn after it.
- `CViewRender::LevelInit` (`0x101b9e80`, vtable entry `0x1058ca6c`) resets this state with unrolled stores for slots 0–1 only (`0x101ba0ae`…`0x101ba0ed`).
- Slots 2–3 live in the side arena (group `VR_41C`, `SIDE_ARENA + 0x2ff4`, 0x10 bytes). Nothing reset them.
- So after every level change, views 3–4 showed a stale texture until the new map's clock passed the old `until`. The texture content is whatever the buffer held: green after a transition, black after a hard `changelevel`.

Dying or being downed is not the trigger. Any chapter change after the first transition does it.

## Evidence (run `p4_hudrepro1`)

| Check | Result |
|---|---|
| Saferoom transition c1m1 → c1m2 | Views 3–4 solid olive, HUD on top |
| Hard `changelevel` afterwards | Views 3–4 black |
| `mat_colorcorrection 0`, `mat_postprocess_enable 0`, `fog_enable 0`, `r_drawworld 0` | No change: not colour correction, post-process, fog or world draw |
| Script `ScreenFade` to red on all players | Red on view 1, nothing on views 3–4: not a screen fade |
| Live memory, `SIDE_ARENA + 0x2ff4` | `until` = 172.3 for slots 2 and 3 |
| Live memory, `CViewRender + 0x41c` | 0 for slots 0 and 1 |
| When the views came back | About 170–200 s after each map start, on three maps |

## Fix

New runtime-owned record `FREEZERESET` in `tools/export_patch_spec.py` (FINAL stage only).

- Site: `0x101ba0ae`, `mov [esi+0x41c], al` (6 bytes) → `jmp` to trampoline 122.
- Trampoline: the displaced store, then four `mov [SIDE_ARENA + 0x2ff4 + 4k], eax`, then `jmp 0x101ba0b4`. `eax` is 0 there (`xor eax, eax` at `0x101ba0a0`).
- The exporter asserts the site bytes, the `xor`, the vtable entry and the `VR_41C` group size.
- Ported site on Steam build 26770911: `0x101ba12e`.

No DLL change. Only the spec changed.

| File | Change |
|---|---|
| `tools/export_patch_spec.py` | `FREEZERESET` block |
| `research/phase2k/patch_spec_p4.txt` | 1114 W / 123 T / 90 S (was 1113 / 122 / 90) |
| `research/phase2k/patch_spec_p4_b26770911.txt` | Same, ported; SPEC `ba61ff81…` |
| `build/L4D2LocalCoop-Setup.exe` | Rebuilt with the ported spec |

Previous specs are kept as `patch_spec_p4_pre_freezereset.txt` and `patch_spec_p4_b26770911_pre_freezereset.txt`.

## Verification

| Check | Result |
|---|---|
| `selftest.exe` + `check_p11_selftest.py`, testbed, `selftest_p4_freeze/` | CHECK PASS, 0 problems |
| Same on the real install (read-only mapping), `selftest_p4_b26770911_freeze/` | CHECK PASS, 0 problems |
| Live run `p4_hudrepro2`, testbed, 4 players, 2560x1440 | AUTOMATED PASS, 0 exceptions |
| Saferoom transition c1m1 → c1m2 in that run | All 4 views render about 45 s after load |
| Hard `changelevel c1m2_streets` in that run | All 4 views render |

Not tested: the rebuilt installer on the real install, and a real 3840x2160 display (the test monitor is 1440p).

## How to reproduce a chapter change without playing

The launcher takes a fixed console password from the environment, so a second shell can drive the session.

```powershell
$env:L4D2_NETCON_PW = "anypassword"; toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py p4 research\phase2k\p4_runN.json --players 4 --hold-1p 10 --hold-2p 900 --benign research\phase2k\p11_baseline.json
```

Then, over netcon (`tools/netcon.py 27999 <password> "<command>"`, host `172.19.192.1`):

| Goal | Command |
|---|---|
| Cheats, quiet map | `sv_cheats 1; director_stop; nb_delete_all` |
| Down player N | `cmdN hurtme 150` |
| Kill player N | `cmdN kill` |
| Real saferoom transition | `warp_all_survivors_to_checkpoint`, then `ent_fire prop_door_rotating_checkpoint close` (send `open` first if the door is already closed) |
| Screenshot | `hideconsole; gameui_hide`, then in a later command `jpeg <name> 80` → `left4dead2/screenshots/` |

Players with no input go idle after a few minutes; this changes what their view shows.

## Open

- **Health panel "goes below the screen" when a player is downed or dies** (same report, 4K TV). Not reproduced at 1280x720 or 2560x1440: the downed and dead panels stay at the same place as the alive panel. Parked by the user.
- Players 2 and 4 showed a name label over the health number after a revive plus transition (`k_d` screenshot in run `p4_hudrepro2`). Not investigated.
