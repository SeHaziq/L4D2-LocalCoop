# Per-player control settings: what the game already supports (2026-12-07)

**Research only. Nothing built.** Checked on the patched testbed with 4 local players (run `p4_hudrepro2`), over the console.

## Short answer

- **Controllers: yes.** Each pad already has its own button binds and its own look settings. They are reachable from the console today. What is missing is a menu and a place to save them.
- **Keyboard and mouse: one player only.** The engine has one keyboard and one mouse. `in_forceuser N` (0-based) picks which player gets them. Two players on two keyboards is not possible without new input code.

## Controller: per-player settings that exist

These console variables have one copy per player. Player 1 uses the plain name, players 2–4 the suffix `2`, `3`, `4`. The copies for players 3–4 exist only with the mod loaded.

| Variable | Meaning |
|---|---|
| `joy_inverty` | Invert look up/down |
| `joy_pitchsensitivity`, `joy_yawsensitivity` | Look speed, vertical and horizontal |
| `joy_movement_stick` | Which stick moves (southpaw) |
| `joy_legacy` | Legacy stick layout |
| `joy_vibration` | Rumble |
| `sc_enable`, `sc_pitch_sensitivity`, `sc_yaw_sensitivity`, `sc_mouse_sensitivity` | Steam Input pads: on/off, stick look speed, gyro/touchpad speed |
| `m_pitch`, `m_filter` | Mouse pitch and smoothing (only matter for the keyboard-and-mouse player) |

Set them either by full name (`joy_inverty3 1`) or through the player prefix (`cmd3 joy_inverty 1`). Verified: `cmd4 joy_inverty 1` set `joy_inverty4` to 1 and left `joy_inverty` at 0.

Shared by all players (one copy): `joy_response_look`, `joy_response_move`, `joy_accelscale`, `joy_accelmax`, dead-zone thresholds, `sensitivity`, crosshair and camera variables.

## Controller: per-player button binds

- Each pad has its own key codes (pad `k`, button `n` = `0x72 + 32k + n`), and the bind table is per key code. So binds are separate per pad.
- `cmdN bind <button> <command>` binds on player N's pad. Verified: `cmd3 bind JOY1 +jump` listed as `[178:2] "JOY1" = "+jump"`, `cmd3 bind POV_UP slot1` as `[250:2]`.
- The stock layouts are in `cfg/joy_preset_1.cfg` … `joy_preset_4.cfg` and `cfg/360controller.cfg`. `cmdN exec joy_preset_2.cfg` should apply a layout to one pad (not tested).
- The engine can save per player: `writeconfig <controller index> <file.cfg>`, and it writes binds as `cmdN bind "…" "…"` (strings in `engine.dll`; not tested).

## Gaps found

- In the current config only player 1's pad has a full bind set. Pad 2 has only `JOY8` (pause). How pads 2–4 get their actions today (Steam Input action sets or another path) was not checked.
- There is no `joy_cfg_preset` variable in this build, so layouts are applied only by running the preset files.
- The game's Options menu edits player 1 only (not checked in code; it is the stock PC menu).

## What a feature would need

1. A per-player settings screen in the lobby or pause menu: invert, look speed, southpaw, rumble, button layout preset.
2. Each choice sends `cmdN <variable> <value>` or `cmdN exec joy_preset_K.cfg`.
3. Saving: one file per player with `writeconfig N`, executed with `cmdN exec` when that player joins.

All three use stock console commands. No new binary patch is expected for controllers.

## Start menu per player (2026-12-07, run `p4_startmenu1`)

**Result: the stock Start (pause) menu already works per player, including players 3–4. No patch was needed.** One menu is on screen at a time; it belongs to the player who opened it.

How the stock code does it (`gameui.dll`, not patched by the mod):

| Step | Code | Effect |
|---|---|---|
| Start pressed | `gameui_activate` handler `0x10086995`: `SetGameUIActiveSplitScreenPlayerSlot(engine active slot)` (`0x10087a40`, global `0x102046f8`) | The menu takes the slot of the player whose command opened it |
| Any pad button in a menu | `CBaseModFrame::OnKeyCodePressed` `0x1000eb80` → `SetLastActiveUserId(pad of the key code)` (`0x10009b00`, panel `+0x284`) | The menu remembers which pad is driving it |
| An Options page opens | `0x10029e11`, `0x1002a334`, `0x1002a9f4`: slot = last active user | The page edits that player's settings |
| A setting changes | `0x100844a0`: `cmd%d <variable> <value>`; variable lookup `0x10087ba0` builds `name`, `name2`, `name3`, `name4` | Only that player's copy changes |

Live check on the testbed, 4 players:

| Check | Result |
|---|---|
| `cmd2` / `cmd3` / `cmd4 gameui_activate` | Menu slot = 1 / 2 / 3 |
| Menu opened as player 4, last user set to pad 4, Options → Keyboard/Mouse → Reverse Mouse = Enabled (mouse clicks) | `m_pitch4` = -0.022; `m_pitch`, `m_pitch2`, `m_pitch3` unchanged |

Not checked (no pad on the test machine):
- START on a real guest pad, and a guest pad moving through the menu. The "last user" value was written by hand to stand in for a pad press.
- The gamepad rows (look sensitivity, reverse up-down axis, swap sticks, vibration): they are greyed out while the game sees no pad.
- Whether guest settings are kept after a restart (`host_writeconfig_ss %d` exists in `gameui.dll`).

Notes:
- On PC the gamepad settings are on the **Keyboard/Mouse** page; there is no separate Controller page.
- A page that stays loaded can show an old value after the menu is hidden and reopened (seen once: Reverse Mouse showed Enabled while `m_pitch4` was back to 0.022).
- The earlier settings-wheel experiment was dropped; notes in `research/phase3/wheel_experiment_notes.md`.

## Menu owner lock and per-player Take a Break (2026-12-07, runs `p4_startmenu2`, `p4_startmenu3`)

**Status: built in the runtime DLL. State reading and Take a Break are verified on the testbed. Dropping other players' pad input is NOT tested (no pad on the test machine). Not committed.**

Rule wanted: the player who presses START owns the menu. Other players' START does nothing, only the owner moves through the menu and closes it, and Take a Break idles only the owner.

### Owner lock

- Stock already keeps the first opener: `CGameUI::OnGameUIActivated` (`0x100872f0`) stores the engine's active slot in `0x102046f8` only when the menu was not up (flag bit 2 at static `CGameUI` `0x101fa118` + 8). `OnGameUIHidden` (`0x10086a10`) clears both.
- New in `helper_pad_slot` (`src/l4d2_4p/l4d2_4p.cpp`, `menu_owner()`): while that flag is set and the lobby is not up, every pad event from a slot other than the owner is swallowed. Logs `MENULOCK pad N dropped …`.
- If the `CGameUI` vtable pointer is not the expected one (another `gameui.dll` build), the lock is off.
- `gameui.dll` is byte-identical in the testbed and the current Steam build.

| Check (4 players, console) | Result |
|---|---|
| Gameplay, no menu | open 0 |
| `cmd2 gameui_activate` | open 1, owner slot 1 |
| then `gameui_activate` (player 1), then `cmd4 gameui_activate` | owner stays 1 |
| `gameui_hide` | open 0, owner 0 |

### Take a Break

- Stock fault: the menu's GoIdle (`0x1005eedb`) sends plain `go_away_from_keyboard`. With player 3 owning the menu it idled **player 1**; with player 2 owning it idled nobody.
- `cmdN go_away_from_keyboard` from the console idles exactly player N.
- Fix: new command `l4d2_4p_idle` in the runtime. The pushed string at `gameui 0x1005ef10` is pointed at it (bytes checked first). It re-sends `cmd<N> go_away_from_keyboard` for the menu's last active user (panel `+0x284`). Registered lazily, because `gameui.dll` loads after the lobby command. Logs `IDLE cmdN …`.

| Check (mouse click on Take a Break, last user set by hand) | Result |
|---|---|
| Menu owned by player 3 | Only "Player 3 is now idle", log `IDLE cmd3 go_away_from_keyboard` |
| Menu owned by player 1 | Only "Nep is now idle", log `IDLE cmd1 …` |

### Limits and open points

- **Pads only.** The keyboard and mouse still reach a menu owned by another player.
- The -insecure warning at start and the main menu count as "menu up, owner player 1": guest pads do nothing there (the lobby has its own rule and is not affected).
- If the owner's pad disconnects with the menu up, only the keyboard can close it.
- The game refuses a third idle once two of four players are idle (seen; rule not traced).
- Not tested: a real guest pad being dropped, and that pad index equals player slot for Steam Input pads.
- Offline self-test with this DLL: CHECK PASS (`selftest_p4_menulock/`). Installer rebuilt, not run.

## Vote and Exit to Main Menu check (2026-12-07, run `p4_vote1`)

4 players on the testbed, commands over the console, menu clicks with the mouse. No code change.

| Check | Result |
|---|---|
| `callvote ChangeDifficulty Hard` as player 1 | Vote panel in all 4 views, inside each view. Caller's view has no prompt; the other three show "PRESS F1 to vote YES / F2 to vote NO" |
| `cmd2 Vote Yes`, `cmd3 Vote No` | "VOTE PASSED! Changing difficulty to Advanced…" in all 4 views; `z_difficulty` = Hard |
| Vote called by player 2, then players 3, 4 and 1 vote No | Boxes fill per player (yes, blank, no, no); vote fails, difficulty unchanged |
| Start menu → Call a Vote | Flyout with Change Difficulty, Start New Campaign, Restart Campaign; Return to Lobby, Kick Player, Change All Talk greyed |
| Change Difficulty | Centred dialog "Choose new difficulty level", current level shown; Cancel closes the menu |
| Exit to Main Menu | Full-screen confirm "Are you sure you want to leave the game?" with Cancel / OK |
| OK | Normal full-screen main menu, no split lines, Local Co-op card present |

Notes:
- An idle player's view does not show the vote panel; that player's vote still counts over the console.
- The first vote passed with 2 Yes and 1 No before player 4 voted; the pass rule was not traced.
- A third vote right after the second did not start (likely the vote cooldown; not traced).
- The prompt shows keyboard keys (F1/F2); what a pad player sees was not checked (no pad).
- Exit to Main Menu ends the game for all four players (one shared game).

## Vote prompt with a pad (2026-12-07, runs `p4_vote2`, `p4_vote3`)

- User report with a DualSense as player 1: the vote panel said "press UNBOUND" for Yes.
- Cause: the PC vote panel prints the key bound to `Vote Yes` / `Vote No`. Only `F1` / `F2` are bound, so with a pad active the lookup finds nothing.
- Pad voting itself is built in: `CHudVote::KeyInput` (client `0x102daa00`) takes key `0x79` (pad START; Steam Input `0x14d`) as Yes and `0x78` (BACK; `0x14c`) as No.
- Fix (addon only, `tools/build_menu_vpk.py`, `patch_vote`): in `resource/ui/hud/votehud.res` the two stock PC labels get width 0, and two fixed labels replace them: "START or F1 = vote YES", "BACK or F2 = vote NO".
- Checked: the new text shows in all 4 views (`p4_vote3`).
- Known flaw: the fixed labels stay visible for the caller and after a player has voted (the stock ones hide).
- Not confirmed: that START / BACK on the pad actually cast the vote, for player 1 and for guest pads.

## Pad session fixes (2026-12-07, runs `p4_pad1`, `p4_pad2`)

User session with one DualSense. Four reports, four changes. **Not committed. Installer rebuilt, not run.**

| Report | Cause | Change | Checked |
|---|---|---|---|
| Teammate strip sits on player 1's own health panel when others are idle | In a view with a neighbour beside it, own health (left edge) and the strip (left edge) share the same height | `helper_hudcond` adds `if_split_screen_qtop` / `_qbottom` for such views; `hudlayout.res` puts the strip at `c-112` / `r112`, above own health | Yes, screenshot: strip directly above own health in player 1's view |
| "Reverse gamepad up-down axis" does nothing | The menu did save it (`joy_inverty2` = 1). The Steam Input stick-look code (client `0x101367xx`) applies `joy_pitchsensitivity` / `joy_yawsensitivity` per slot but never `joy_inverty`; only the XInput path does | Spec record `SCINVERT` (`tools/export_patch_spec.py`): trampoline at `0x10136a90` negates pitch when that slot's `joy_inverty` is set. Ported site `0x10136b00` | Offline self-tests PASS on both builds. **Not tested with a pad** |
| Gamepad should be enabled by default | `joystick` defaults to 0 | `joystick 1` in the Local Co-op menu command line and the `localcoop` mode block | Value only; the launcher-driven testbed run does not go through the menu |
| Players 2–4 should not be able to change mouse settings | Stock page has no such rule | Runtime replaces the Keyboard/Mouse page's Activate (gameui `0x10060c10`, vtable entry `0x10178f24`) with a wrapper: for slot > 0 it greys Edit Keys/Buttons, the six mouse rows, Developer Console and Gamepad enable (page vf `0x380`). Log line `KBM guest rows hook` | Yes, screenshot as player 2: those rows greyed, stick rows usable. Player 1 unchanged by design, not re-checked |

Findings:
- The sensitivity sliders do write the player's own copy (`joy_yawsensitivity2` = -1.5 after the user's change), and the Steam Input look code reads the per-slot copy. Why the user saw no change in sensitivity is **not explained**.
- One DualSense reached the game twice: as XInput user 0 (player 1 key codes `0x72`…) and as a Steam Input device mapped to joystick 1 (player 2 codes `0x92`…, axes `0x10e`–`0x111`). So one pad can drive two players, and menu changes may land on the other player than the one being steered. This is the known XInput + Steam Input double path.
- The teammate strip shows only in player 1's view in 4-player layout (seen in every 4-player screenshot). Players 2–4 get no strip. Not fixed.
- Mouse click on the page's Done button did not close it in the testbed (Escape did). Not checked whether that is stock.
- `SCINVERT` relies on the `joy_inverty` reference being initialised by the XInput look function; if that never runs, invert stays off.

### Follow-up the same day (run `p4_pad3`): invert still dead, Done dead for guests

| Report | Cause | Change | Checked |
|---|---|---|---|
| Reverse up-down axis still does nothing | The first `SCINVERT` trampoline read the game's `joy_inverty` reference, which only the XInput look code initialises (`0x101305ac`). With a Steam Input pad that code never runs: live read of `client+0x759d30` was all zero, so the trampoline always skipped | Trampoline now does the game's own lazy init (flag bit 2 at `0x10759d70`, `0x103d4810(ref, "joy_inverty")`), checks the sentinel `0x10888960`, then negates | Self-tests PASS on both builds. **Still not confirmed with a pad** |
| Done cannot be clicked in a guest's options | Stock fault: three option pages turn the "Back" command into `OnKeyCodePressed(0x73)`, player 1's B (gameui `0x10028d9b`, `0x1002be75`, `0x1006194e`); the page drops keys from a pad that is not the last active user (`0x10060872`) | Runtime rewrites the three call sequences to `push esi; call kbm_back`, which sends `0x73 + 32 * last user`. Log `KBM Back for the last active user: 3 of 3 sites` | Yes: Done closes the Keyboard/Mouse page with player 2 as last user (mouse click) |

### Follow-up 2 (run `p4_pad4`): player 2's pad also moved player 1

- User confirmed the invert patch works with the pad.
- New report: player 2's pad also steered player 1.
- Cause: the `joystick 1` default added earlier the same day. `joystick` switches on the XInput stick-look for joystick 0. In the user's session (`p4_pad3`) two Steam Input controllers were active (codes `0x14d`, `0x16b`) plus one XInput device (user 0). The pad that Steam Input delivers as player 2 was also that XInput user 0, so with `joystick 1` it steered player 1 as well.
- Change: `joystick 1` removed from the menu command line and the mode block. Instead the runtime wrapper `kbm_activate` always enables the six stick rows on the Keyboard/Mouse page, for every player, whatever `joystick` is. Steam Input pads read those settings regardless of `joystick`.
- The session had saved `joystick "1"` into both config files (Steam Cloud copy and the real install's `cfg/config.cfg`). Set back to `"0"` by hand, one byte each; copies of the files before the edit are in `backup/config_before_joystick0_20261207/`.
- Checked: with `joystick` 0, player 2's page shows the stick rows usable and the mouse rows greyed; Done closes it.
- Not confirmed with pads: that player 2's pad no longer moves player 1.
- Consequence: a setup with plain XInput pads and no Steam Input needs "Gamepad: Enabled" set by player 1 in Options, as in the stock game.
- Guard snapshot re-taken as `original_slim_2026-12-07b` (the user had run the real game again).

### Follow-up 3 (runs `p4_pad4`, `p4_pad5`): the real cause of "player 2's pad moves player 1"

- Removing `joystick 1` did not stop it (user test, `joystick` = 0).
- Cause: with Steam running, a pad the game reads through the Steam Input API is also offered as a virtual XInput pad. `XInputGetState`, ordinal 100 and `XInputGetCapabilities` in the game's `XInput1_4.dll` start with `e9` (jump to Steam's overlay hooks). The game polls XInput too, so player 2's pad arrived a second time as XInput user 0 = player 1. Runtime log: `PADS xinput users connected mask 1` appears when the pad wakes.
- Live experiment in `p4_pad4`: the three entry points patched from outside to return `ERROR_DEVICE_NOT_CONNECTED`. User: player 1 stays still, pads keep working.
- Fix in the runtime (`xinput_block`, `src/l4d2_4p/l4d2_4p.cpp`): on the first Steam Input key code (`0x132`–`0x2a1`) seen in `helper_pad_slot`, the same three entry points of every loaded XInput DLL get `mov eax, 1167; ret`. Log `XINPUT blocked for this process`. A setup with only XInput pads never sends such a code and is not touched.
- The "Gamepad" row stays greyed for players 2–4 (user request), and `joystick` is left alone by the mod.
- The block also fires on any pad event once the game's Steam controller interface reports at least one controller (client `[0x106c49a4]+0x58`, vf `0x18`), checked at most twice a second. Until the first pad event of a session the XInput copy is still live.

### Player 3 cannot open the Start menu (2026-12-08, run `p4_pad6`)

- User: player 3's START (DualShock 4) does not open the menu, but START votes.
- Cause: key binds are per pad. `key_listboundkeys` showed full sets for pad 0 and pad 1 only (stock `cfg/360controller.cfg` binds pad 1 and, with `cmd2`, pad 2). Player 3's START arrived as key `0xb9` (19 presses in the log) with nothing bound. Voting worked because the vote panel reads START itself.
- Live test: `cmd3 bind START gameui_activate` and `cmd4 bind START gameui_activate` over the console registered as `[185:2]` and `[217:3]`.
- Fix (runtime, `pads34_bind` in `src/l4d2_4p/l4d2_4p.cpp`): the 18 stock `cmd2 bind` lines are sent for `cmd3` and `cmd4` once the client's engine pointer exists (retried twice a second from the active-slot path). Log `PADS34 binds sent`.
- First attempt, a cfg inside the addon VPK run with `exec`, failed: `exec: couldn't exec l4d2_4p_pads` (run `p4_pad7`). Removed.
- Verified (run `p4_pad9`): `key_listboundkeys` shows 18 binds for slot 2 and 18 for slot 3, START at `[185:2]` and `[217:3]`. The user confirmed player 3's START opens the menu with the bind in place.
- Not verified with a pad: player 4, and that the binds do not double up with the Steam Input actions (player 2 has both and works).
- These binds are saved into the user's `config.cfg` by the game; the stock game has no players 3–4, so they are inert there.
