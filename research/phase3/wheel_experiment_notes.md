# Phase 5c: per-player settings wheel (2026-12-07)

**Status: built. Drawing and the per-player commands are verified on the testbed. Opening and picking with a real pad are NOT tested (no pad on the test machine). Not committed.**

## What it is

A small menu each guest player opens in their own split view while the others keep playing. It reuses the game's own radial menu (the voice-command wheel), which is data-driven and already drawn per view.

- **Open:** hold START on pad 2, 3 or 4.
- **Pick:** push the stick toward an entry, release START. The stock setting `cl_fastradial 1` runs the highlighted entry on release.
- **Player 1:** START is unchanged (full-screen pause menu). Player 1 uses the normal Options menu.

| Direction | Entry | Command |
|---|---|---|
| Centre | Close | `echo` |
| North | Game menu | `gameui_activate` |
| North-east | Look: fast | `joy_pitchsensitivity 1.5; joy_yawsensitivity -2.25` |
| East | Look: normal | `joy_pitchsensitivity 1; joy_yawsensitivity -1.5` |
| South-east | Look: slow | `joy_pitchsensitivity 0.6; joy_yawsensitivity -0.9` |
| South | Invert look | `incrementvar joy_inverty 0 1 1` |
| South-west | Rumble on/off | `incrementvar joy_vibration 0 1 1` |
| West | Swap sticks | `incrementvar joy_movement_stick 0 1 1` |
| North-west | Take a break | `go_away_from_keyboard` |

## How it is built

| Part | File | Change |
|---|---|---|
| Menu definition | `tools/build_menu_vpk.py` → `scripts/radialmenu.txt` in `build/l4d2_4p_menu.vpk` | Stock file plus one group `Settings,Survivor,Alive` (`WHEEL` list, `patch_radial`) |
| Open on START | `src/l4d2_4p/l4d2_4p.cpp`, `helper_pad_slot` | Outside the lobby, button 7 of pad 1–3 (code `0x72 + 32*pad + 7`) sends `cmdN +mouse_menu Settings` on press and `cmdN -mouse_menu` on release through the engine client interface (vf `0x1ac`), and swallows the event. Logs `WHEEL …` |

No spec change. No config change: nothing is written to `config.cfg`, so the stock game without the mod is unaffected.

## Findings behind the design

- `+mouse_menu <group>` opens the wheel only in the calling player's view (`cmd3 +mouse_menu QA`, run `p4_panel1`).
- The menu file is read once at start: a changed `radialmenu.txt` needs a game restart.
- A custom group name works (`Settings`), with plain text labels.
- Per-player variables: `cmd4 joy_pitchsensitivity 1.5` set `joy_pitchsensitivity4` only. `cmd3 incrementvar joy_inverty 0 1 1` set `joy_inverty3` only. **`cmd3 toggle joy_inverty` changed player 1's `joy_inverty`**, so `toggle` is not used.
- The group applies to living survivors. A dead or idle player cannot open it.
- The radial think function (`0x102ba190`) moves the cursor from a controller stick, then hit-tests the buttons. A direction can also be armed directly with `0x102b8fd0(panel, dir)`; the accept function (`0x102ba900`) falls back to that armed direction.

## Verified

| Check | Result |
|---|---|
| Offline self-test with the new DLL (`selftest_p4_wheel/`) | CHECK PASS, 0 problems |
| `cmd3 +mouse_menu Settings`, 4 players (run `p4_panel2`) | Wheel with the 9 entries in player 3's view only |
| Per-player set and `incrementvar` over `cmdN` | Correct copy changes (see above) |

## Not verified

- **START on a real guest pad opening the wheel.** The hook code is new and has not seen a pad event.
- **Picking an entry with the stick.** Stock code; whether it follows a guest's XInput pad in split screen is unknown.
- **That a picked entry runs for the player who opened the wheel.** Opening and releasing over the console with no cursor on a button ran nothing (run `p4_panel3`), so this could not be checked without a pad or mouse.
- Steam Input pad codes (`0x132`+) are not mapped to START.
- The rebuilt installer has not been run.

## If stick picking does not work

Arm the direction from the runtime instead: while the wheel is open, map the guest's d-pad or stick events in `helper_pad_slot` to `0x102b8fd0(panel, dir)` for that player's radial panel. The accept path already honours an armed direction.

## Limits

- Labels are fixed text: the wheel cannot show the current value.
- Three look-speed steps, no free value.
- No saving per player: guest values reset to the defaults each game start (player 1's are saved by the game as usual; whether the game saves the 2–4 copies was not checked).
- No button remapping in the wheel.
