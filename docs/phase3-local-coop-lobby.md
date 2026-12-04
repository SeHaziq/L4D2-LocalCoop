# Phase 3: local co-op (couch) entry flow — design (2026-12-02)

Status (updated 2026-12-02, paused by the user after run p4_menu22): **built and working live** — see "Current state" below. Sections 1-8 are the original phase-1 design and are kept as written; sections 9-12 are the build and run log in order. Every claim is marked **confirmed** (read from a file or code, or seen live) or **(H)** (hypothesis).

## Current state (2026-12-02)

What works, confirmed live (runs p4_menu15 to p4_menu22, testbed build 2.2.4.3):
- **Entry:** Play Campaign -> **Local Co-op** (row under Single Player). It runs `#l4d2_4p_lobby`, a console command of the runtime DLL, which creates an **offline** session for game mode `localcoop` and opens the **stock lobby window** on it. No Steam lobby and no network session.
- **Join:** pad 0 and the keyboard are the host and drive the menu. Any input from another pad joins it as "Player N" (row named by pad, pad k plays screen k); B on that pad leaves. Guest pads do not move the menu cursor while the lobby is up.
- **Characters:** guests cycle their survivor with the left stick (d-pad too where the pad sends it); the host uses the stock Choose Character. No two players hold the same survivor (a guest's cycle skips taken ones; a host pick bumps a guest to random). Picks carry into the game (user report, p4_menu16 and p4_menu20).
- **Start:** only the host's Start The Game starts (guests are not marked ready, so the stock majority auto-start does not fire). The player count is the host plus joined pads; tested with 2 and 3 players.
- **HUD:** every split view shows its own health and the teammate strip inside its own area, aligned (user: "Look right", p4_menu22). The strip lists bots and remote players, not local split-screen partners (stock behaviour).
- **Stable:** the lobby crash on the host's character change (a hidden GameSettings window closing the session) is fixed by the runtime.

Where the pieces are:
- Addon `build/l4d2_4p_menu.vpk`, built by `tools/build_menu_vpk.py` (owner: this session): `campaignflyout.res` (the row), `modes/localcoop.txt` (game mode, base coop; ConVars sv_lan, split mode, gyro off), `scripts/hudlayout.res` (stock copy with only the `CHudTeamDisplay` block changed), `addoninfo.txt`. Installed in `<testbed>/left4dead2/addons/`.
- Runtime DLL `build/l4d2_4p.dll` and the FINAL spec `research/phase2k/patch_spec_p4.txt` (owner: main session): engine records `18edb6`/`18edb8` (count read at map start), the pad hook, the lobby command, the session command override, the GameSettings guard, the HUD condition helper.

Open, not done:
- Controllers: non-XInput pads reach the game only through Steam Input in the test process. A native XInput pad plus a Steam Input pad collide on joystick 0 (use one kind at a time). The DualSense sends nothing when the testbed is started by the launcher (works when the game is started through Steam). Postponed by the user.
- 4 players through the lobby not yet tried live; idle players and the side-by-side 2-player split not checked; first-game (L4D1) survivor names are not in the guest cycle yet.
- Without the runtime loaded, the addon's `hudlayout.res` drops the stock 2-player team-strip rule; remove the addon for any unpatched baseline run.
- "Offline" here means Steam offline mode, `-insecure`, no VAC session, no Steam lobby; the Steam client and its overlay DLL are in the test process and supply controller input (12.8).

## 1. Short version

- **Recommended:** a "Couch co-op" entry under Play Campaign, a lobby where each pad joins and picks a character, then the native campaign / difficulty screen, then one map load that starts with N views.
- **Intro cutscene:** N views from the start (first choice of the user). Fallback if it looks bad or runs badly: one view during the intro, split after it.
- **Build order:** step 0 is a menu button that starts 4 players with files only (no code). Step 1 adds the player count. Step 2 adds the real lobby.
- **Biggest unknowns:** nobody has yet seen a single-load N-player start or the intro with N views in this project; the lobby needs hooks in a fourth module (`gameui.dll`).

## 2. What was found

### 2.1 Where the menu lives

| Fact | State |
|---|---|
| The main menu, flyouts, game settings and lobby code are in **`bin/gameui.dll`**, not `client.dll` (strings `SoloPlay`, `FlmCampaignFlyout`, `GameLobby` exist only there). Preferred base `0x10000000` | confirmed |
| The runtime patches 3 modules today (client, server, engine). `gameui.dll` is not one of them | confirmed (`g_mods[3]` in `src/l4d2_4p/l4d2_4p.cpp`) |
| Menu layout files are `resource/ui/l4d360ui/*.res`. The live copies of `mainmenu.res` and `campaignflyout.res` are in `update/pak01_dir.vpk` | confirmed |
| A menu button carries a `"command"` string. `MainMenu::OnCommand` (`gameui 0x10068220`) handles it. Buttons inside a flyout reach the same function (`SoloPlay_coop` is a flyout button and is handled there) | confirmed |
| **A command that starts with `#` is sent to the engine as a console command** (`0x1006939d`: `cmp byte [ebx],'#'` → engine interface vfunc `+0x1ac` with `command+1`). The menu's own `connect %s` uses the same call, so it is not a restricted path | confirmed |
| A command that matches no known name is looked up as a child `FlyoutMenu` of the main menu and opened (`0x100695d3`). Flyouts are declared in `mainmenu.res` with a `ResourceFile` | confirmed for buttons on the main menu; **(H)** for a flyout opened from a button inside another flyout |
| Files in `left4dead2/addons/*.vpk` override the stock `.res` files, also when the game runs with `-insecure` | **(H)** (standard for this game, not tested here) |

So a new menu entry that runs any console command needs **only resource files**.

### 2.2 The native split-screen start

| Fact | State |
|---|---|
| The engine has `ss_map <map>`: "Start playing on specified map with max allowed splitscreen players" (`engine 0x10197610`) | confirmed |
| `ss_map` loads the map and then sends `connect_splitscreen localhost:<port> <n>`, where `n` is the engine's `max_splitscreen_players` (`[0x1042ffc0]`, read at `0x1018edb8`). With `n ≤ 1` it sends plain `connect` | confirmed |
| With the FINAL spec that value is 4, so `ss_map c1m1_hotel` starts **4 players in one load** | (H): the value is 4 by M9; this path has never been run |
| The player count of `ss_map` cannot be chosen from the console | confirmed (one read, no argument) |
| `connect_splitscreen localhost N` after a 1-player `map` (today's launcher path) works for N = 2, 3, 4 | confirmed (P1.2 run 17, P4 runs 2–3) |
| Offline, the listen server drops clients unless `sv_lan 1` is set first | confirmed by the launcher's history; the menu path must set it too |
| `ss_force_primary_fullscreen` (the ConVar some Source games use to show one view during cutscenes) **does not exist** in this build | confirmed (absent from client, engine, server, gameui) |

### 2.3 The native lobby and the Xbox 360 split-screen menu

| Fact | State |
|---|---|
| `gameui.dll` still contains the console flow: `EnableSplitscreen` / `DisableSplitscreen` commands, the "press START" attract screen, a `BtnPlaySolo` mode for `[$X360SPLITSCREEN]`, per-controller command logging ("from user%d ctrlr%d") | confirmed |
| These depend on the console's signed-in-user layer. On PC `$X360SPLITSCREEN` is false and the user count is fixed at 1 | (H) (not traced; reviving it means reverse-engineering code that PC never runs) |
| The lobby screen (`gamelobby.res`, `GameLobby`) shows session members and a character drop-down. It is driven by a matchmaking session (`Members/machine%d/player%d`, `Game/avatar`) | confirmed |
| An offline session (`System { network offline }`, the Single Player path) has one machine with one player | confirmed for the settings string; (H) that it cannot be given 4 local members without the console layer |

**Decision: do not reuse the native lobby or the Xbox flow.** Both need the console user layer. The new lobby is a separate, small screen.

### 2.4 Character choice

| Fact | State |
|---|---|
| The server has a `jointeam` command and take-over code that accepts a character ("wants to be %s, who is currently a bot", "joining team %d as character %s") | confirmed (strings in `server.dll`) |
| `jointeam 2 <Nick|Rochelle|Coach|Ellis>` moves the calling player into that survivor, and `cmd2` / `cmd3` / `cmd4` send it for players 2–4 | (H) (well-known console use; the `cmdN` prefixes exist, confirmed) |
| The native route (session `Game/avatar` per member) is not usable for split players | (H), see 2.3 |

### 2.5 Intro cutscene

| Fact | State |
|---|---|
| The server freezes the team during the intro and releases it when the expected number of players is fully connected, or on a timeout (`[INTROS] Min start players is %d`, `… matches %d exptected players. Unfreezing team`, `Time is up`) | confirmed (strings) |
| Each player is put in an intro-camera state (`STATE_INTRO_CAMERA`, `m_bInIntro`), so with N local players each view shows the same camera | (H) |
| When players reconnect to a running map the intro is not replayed ("Players already connected, we're restarting on the same map") | confirmed string; (H) that today's launcher path therefore never showed the intro in split screen |

### 2.6 Pads

| Fact | State |
|---|---|
| The game polls 4 XInput users and also reads the Steam Input API. A pad that arrives only through Steam Input is invisible to XInput calls made by our DLL | confirmed (`docs/phase2p-pre-p4-closeout.md`) |
| Menu code receives button codes that carry the pad index (per-controller command log) | confirmed for the log string; (H) for the exact key-code layout |
| Pad index → player: pad 1 drives player 1, pad 2 player 2, and so on. Keyboard and mouse drive player 1, or another player with `in_forceuser` (needs `sv_cheats 1`) | confirmed in play for players 1–2 and for `in_forceuser`; (H) for pads 3–4 (the user has 2 pads) |

## 3. What is achievable, by cost

| Level | Can do | Cannot do |
|---|---|---|
| **(a) Resource / script / config only** | A menu entry under Play Campaign. Buttons that run console commands. Start a campaign with **4** players in one load (`#ss_map`), with `sv_lan 1`, split mode and gyro settings applied | Choose 2 or 3 players. Join players after the load. Any screen that changes while you use it (joined players, chosen characters). Per-pad navigation |
| **(b) Runtime DLL + patch spec** | Choose the player count (1 engine site). Send commands after the load (character choice, late join). A lobby screen with per-pad join, colour, number and character, drawn with the game's own VGUI. Hand over to the native campaign / difficulty screen | — |
| **Not achievable at sensible cost** | | The native lobby with 4 local members; the Xbox sign-in flow; Steam avatars or names per local player; one view during the intro by a ConVar |

## 4. Design

### 4.1 Menu entry

Play Campaign flyout (`campaignflyout.res`) gets one new button under "Single Player":

> **COUCH CO-OP** — "Play on this screen with 2–4 players"

The files ship as one addon VPK, `left4dead2/addons/l4d2_4p_menu.vpk`, built by a small script from `src/menu/`. No stock file is changed. Removing the VPK restores the stock menu.

### 4.2 Lobby screen

One screen, four cards side by side. Each card belongs to one pad and has that player's colour and number.

```
+------------------------------------------------------------------+
|  COUCH CO-OP                                                     |
|                                                                  |
|  +----------+  +----------+  +----------+  +----------+          |
|  |    1     |  |    2     |  |    3     |  |    4     |          |
|  |  (blue)  |  |  (red)   |  | (green)  |  | (yellow) |          |
|  | [portrait]| | [portrait]| |          |  |          |          |
|  | < NICK > |  | < ELLIS >|  | Press A  |  | Press A  |          |
|  |  READY   |  | choosing |  | to join  |  | to join  |          |
|  +----------+  +----------+  +----------+  +----------+          |
|                                                                  |
|  A join / ready    B leave    left-right character    START go   |
+------------------------------------------------------------------+
```

Rules:

- **Join:** press A on a pad. Card K belongs to pad K, so the number on the card is the number of the pad and of the view.
- **Character:** left / right cycles Nick, Rochelle, Coach, Ellis and "Any". A character taken by another player is skipped.
- **Ready:** A again. B goes back one step (ready → choosing → not joined). B on the first pad with nobody joined closes the lobby.
- **Player count** is the number of joined cards. There is no separate count picker.
- **Joined pads must be 1..N with no gap**, because the engine's players are slots 0..N−1. If pad 3 joins while pad 2 has not, the lobby says "Player 2: press A" and Start stays off.
- **Keyboard and mouse:** Enter joins the keyboard as the next free player. This is what makes 3 players possible with 2 pads. It uses `in_forceuser`, which needs `sv_cheats 1`.
- **Start:** when everyone joined is ready, player 1 presses START. With 1 player joined it behaves as the stock Single Player entry.

After Start the lobby opens the **native** Single Player settings screen (campaign, chapter, difficulty), so those are not rebuilt. Its Start Game button loads the map.

How it is built (level b):

| Part | How | State |
|---|---|---|
| Screen | A flyout or frame declared in `.res` (labels, portraits `s_panel_lobby_*`, colours). The DLL only changes text, images and visibility of named children | (H): needs a few `gameui` / VGUI calls (find child by name, set text, set image, show / hide) |
| Per-pad input | One hook where the menu receives pad button codes. While the lobby is open it takes the code, works out the pad, and updates that card. The stock menu does not see the press | (H): hook site in `gameui.dll` to be found; `gameui.dll` becomes a fourth patched module |
| Why not read XInput in the DLL | Pads that arrive through Steam Input would be missed, and the stock menu underneath would still react to the same presses | confirmed reason (2.6) |
| Hand-over | The DLL calls the menu's own command handler with `SoloPlay_coop` | (H) |

### 4.3 Starting the game with N views

One engine change makes every map start honour the lobby:

- Site: `engine 0x1018edb2`–`0x1018edc0` in the map-start function (`0x1018ea70`), where it chooses between `connect localhost:%d` and `connect_splitscreen localhost:%d %d`.
- Change: a trampoline asks the DLL for the armed player count. If it is 2–4, the engine sends `connect_splitscreen localhost:<port> <count>`. Otherwise the original code runs.
- Effect: the native Start Game (which uses plain `map`, (H)) and the console `map` / `ss_map` all start with the lobby's count, **in one load**. The count is cleared when the player returns to the main menu.
- It is an exporter-owned block like `LAYOUT`, FINAL stage only, with the site bytes asserted.

Also applied at start, by the lobby's config file: `sv_lan 1`, `ss_splitmode` (2 players), gyro off (`sc_mouse_sensitivity*  0`), and `sv_cheats 1` only when the keyboard is a separate player.

Layouts are the existing ones: 2 = top / bottom, 3 = T, 4 = 2×2 (`docs/phase2n-splitscreen-layout.md`).

**Characters.** After the players have spawned, the DLL sends `jointeam 2 <name>` for player 1 and `cmdK jointeam 2 <name>` for players 2–4, in lobby order. "Any" sends nothing. This needs a way for the DLL to queue console commands on the game's main thread (H): the engine's command-buffer function is called from an existing main-thread helper, not from the DLL's own thread.

How the DLL learns the lobby result: the lobby runs inside the DLL, so no channel is needed in step 2. In step 1 (no lobby yet) the menu buttons pass the count through a console variable that the DLL reads (H: which variable; see open question 5).

### 4.4 Intro cutscene

**Recommended: N views from the start.**

| Option | For | Against |
|---|---|---|
| **A. N views throughout (recommended)** | No extra code: it is what a single-load start does. No second loading screen. Everyone is in the game from the first frame and gets the character they chose before the team is released. It is the user's first choice | The same cutscene is shown N times in small views. The intro is rendered N times, so it may run slower. Never seen in this project (H) |
| B. One view until gameplay, by late join | Proven path (`map`, then `connect_splitscreen localhost N` is what every P4 run did). The cutscene is full screen | A second loading screen right after the cutscene. The DLL must detect the end of the intro (H). Players 2–4 take over bots after the intro, so the character switch is visible |
| C. One view until gameplay, by forcing the layout | No second load | A new kind of patch: the client would render 1 view while 4 players are active. High risk for the HUD and per-slot state. Not recommended |

Plan: build A. If the first live run shows the intro in N views is ugly or too slow, switch to B. B reuses the command queue that character choice already needs, so it is a small addition.

Only the first map of a campaign has an intro. Later maps and restarts are unaffected.

## 5. Build order (phase 2, after approval)

Each step is usable on its own and ends with a live run that the user approves.

| Step | What the user gets | Work | Files (owner) |
|---|---|---|---|
| **0** | Play Campaign → COUCH CO-OP → **4 players** on Dead Center, no console | Addon VPK: `campaignflyout.res` with the new button (`#exec couch4.cfg`), `cfg/couch4.cfg` (`sv_lan 1`, settings, `ss_map c1m1_hotel`). A VPK builder script. A launcher mode that starts the game and stays out of the way | new `src/menu/`, new `tools/build_menu_vpk.py` (this session); `tools/p11_launcher.py` (main session) |
| **1** | Choose **2, 3 or 4** players, and the campaign | The engine trampoline of 4.3 and the armed count in the DLL. Flyout: COUCH CO-OP → 2 / 3 / 4 PLAYERS → campaign list (generated `.res`) | exporter (patch-spec session), `src/l4d2_4p/l4d2_4p.cpp` (main session), `src/menu/` |
| **2** | The **lobby**: per-pad join, colour and number, character choice, then the native campaign / difficulty screen | `gameui.dll` as a fourth module (verify, fingerprint, patch). Lobby `.res`, input hook, child-panel updates, command queue, `jointeam` | DLL, exporter, checker, launcher (their owners), `src/menu/` |
| **3** | Polish | Keyboard as its own player; intro fallback B if needed; remember last characters; other game modes | as above |

Step 0 is also the cheapest test of the two biggest unknowns: the single-load N-player start and the intro in 4 views.

## 6. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Single-load start with N players was never run. The `CONNECT` fix of P4 run 2 was made for the reconnect path | Step 0 may fail at connect | Step 0 tests it before any code is written. Fallback: late join (option B path) |
| Intro with N views: unknown behaviour of per-slot code during the intro camera, and N× render cost | Glitches or low frame rate during the intro only | Step 0 shows it. Fallback B |
| The server may not release the team because it expects a different number of players | A long freeze at the start (until the timeout) | Read the `[INTROS]` log lines in the step-0 run |
| `gameui.dll` hooks (step 2) depend on VGUI internals not traced yet | Step 2 takes longer than steps 0–1 together | Steps 0–1 do not need them. Step 1 already gives count and campaign choice |
| Addon VPK precedence, and `#` commands from a flyout button | The button does not appear or does nothing | Step 0, first minute. Fallback: put the button on the main menu itself (confirmed mechanism) |
| Pad order: a pad delivered by Steam Input and one delivered as XInput can map to unexpected players (seen in run 17) | Card 2 reacts to the wrong pad | Both pads through one path (already the user's setup). The lobby shows which pad drives which card before the game starts, so a wrong order is visible early |
| `jointeam` to a survivor already taken by a human, or before the bot exists | A player keeps the default character | The lobby blocks duplicates; the DLL sends the commands only after all players have spawned |
| `sv_cheats 1` for a keyboard player | Achievements off for that session (the testbed is offline and `-insecure` anyway) | Only set when the keyboard joins as its own player |
| Steam Cloud config: `cfg` changes made by the menu path are shared with the real install | Settings leak to the real game | The launcher's existing restore covers `config.cfg`; the couch config files live in the addon VPK, not in `cfg/` on disk |
| Ownership: steps 1–2 touch files owned by two other sessions | Conflicting edits | Phase 2 starts with a hand-over through the user, per the project rules |

## 7. Open questions for the user

1. **Scope first:** start with step 0 (4 players from the menu, files only), or go straight to steps 0+1 (player count and campaign)?
2. **Intro:** option A (N views throughout) as recommended, with B as the fallback after seeing it?
3. **Lobby look:** four cards as drawn, colours blue / red / green / yellow for players 1–4? The same colours could later mark each view's border.
4. **Keyboard and mouse:** should the keyboard be able to join as its own player (needed for 3 players with 2 pads), or is it always player 1 together with pad 1?
5. **Step 1 channel** (technical): the menu must tell the DLL the player count before the lobby exists. Preferred: a console command registered by the DLL. Fallback: an existing unused console variable. Either is fine for the user; this is for the main session to choose.
6. **Campaign screen:** after the lobby, use the native Single Player settings screen (campaign, chapter, difficulty), as proposed? The alternative is a short campaign list of our own.
7. **Launch:** today the game is always started by the test launcher with a debugger attached. For normal play a plain "play" mode is needed (inject, no script, no debugger). Is that wanted now or later?

## 8. Evidence index

| Item | Where |
|---|---|
| `MainMenu::OnCommand` | `gameui 0x10068220`; `#` pass-through `0x1006939d`; `SoloPlay_` `0x1006873b`; `EnableSplitscreen` `0x10068e46`; flyout lookup `0x100695d3` |
| `ss_map` | `engine 0x10197610` → `0x101974f0`; connect choice `0x1018edb2`–`0x1018edf0`; count `[0x1042ffc0]` |
| Menu files | `update/pak01_dir.vpk`: `resource/ui/l4d360ui/mainmenu.res`, `campaignflyout.res`, `gamelobby.res`; `left4dead2/pak01_dir.vpk`: `gamesettings_coopcreate.res`, `attractscreen.res` |
| Intro / take-over strings | `server.dll` file offsets `0x671b00`–`0x671d48`, `0x668f54`, `0x668f90`; `jointeam` registration `0x1024b3d0` |
| Tools used | `tools/vpkls.py`, `tools/pe_strings.py`, capstone via `toolchain/py-venv` (read-only) |

## 9. Steps 0+1 as built (2026-12-02, approved by the user; not run live yet)

This replaces the step-1 mechanism of 4.3 and 5 with a smaller one. No DLL change is needed for steps 0+1.

**Menu addon (done, offline).** `tools/build_menu_vpk.py` → `build/l4d2_4p_menu.vpk` (single-file VPK v1, 2 files).
- It reads the stock `campaignflyout.res` from the testbed `update` VPK (read-only), and adds three buttons to the Play Campaign flyout: **COUCH CO-OP 2P / 3P / 4P**. Each patch asserts that the stock text matched exactly once.
- Each button runs `#sv_lan 1; ss_splitmode 1; sc_mouse_sensitivity 0; …2 0; …3 0; …4 0; ss_voice_hearpartner <N>; ss_map c1m1_hotel`.
- The builder checks the VPK by reading it back with `tools/vpkls.py`. `--map` changes the start map.
- Only confirmed mechanisms are used (flyout button → `MainMenu::OnCommand` → `#`). No nested flyout.

**Player count (requested from the patch-spec owner, not applied).** One engine record, FINAL stage:

| Item | Value |
|---|---|
| Site | `engine 0x1018edb8`: `a1 c0 ff 42 10` = `mov eax,[0x1042ffc0]` (the count `ss_map` joins with). The operand at RVA `0x18edb9` has a base relocation (confirmed) |
| Change | operand `0x1042ffc0` → `0x10640100`: `mov eax,[0x10640100]` |
| What `0x10640100` is | the integer value of the static ConVar `ss_voice_hearpartner` (object `0x106400d0`, registered at `0x1033e400`, flags 0, default `"0"`; value = `[obj+0x1c]+0x30`, and a static ConVar is its own parent). Confirmed by its one reader, `0x101181cf`: `mov ecx,[0x106400ec]; cmp [ecx+0x30],0` |
| Effect | `ss_map` joins with the value of `ss_voice_hearpartner`: 2–4 → that many players; 0 or 1 → plain 1-player connect (the following `cmp eax,1; jle` is unchanged). Plain `map` is untouched, so the launcher scenarios do not change |
| Side effect | The ConVar's own meaning ("route voice between split-screen players on the same system") turns on while it is non-zero. It only matters with microphones; (H) harmless |
| Without the record | `ss_map` joins the engine maximum, 4 with FINAL. So the 4P button works without it; 2P and 3P would start 4 players |

**Not done in these steps.**
- **Campaign choice.** The buttons start Dead Center. A second menu level needs a flyout opened from a flyout button; the code at `0x100695d3` only opens a flyout when a button with that command is a direct child of the main menu, so it needs a hidden anchor button there (H). To be tried after the first live run. Until then: change campaign with the in-game vote menu, or build with `--map`.
- Character choice, lobby (step 2).

**First live run (needs approval).**
1. Copy `build/l4d2_4p_menu.vpk` to `<testbed>/left4dead2/addons/` (the first write to the testbed by this work).
2. `toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py p4 research\phase2k\p4_menu1.json --menu-only 900` (existing option: injects the runtime, stays at the menu, no script).
3. In the game: Play Campaign → COUCH CO-OP 4P.
4. Look for: the buttons exist; one load ends with 4 views; how the intro looks in 4 views; `[INTROS]` lines in `console.log`; then 2P / 3P once the engine record is in the spec.

### 9.1 First live run (p4_menu1, 2026-12-02) and the fix

Confirmed live: the addon VPK loads with `-insecure`, the three buttons appear, the `#` command reaches the console and
`ss_map` loads the map. Failed: one view only. Console log: `Unknown command "ss_voice_hearpartner"`, then a plain
`connect` (`Players: 1`).

Causes, both confirmed in code:
- ConVars without `FCVAR_RELEASE` (0x80000) are hidden from the console in this build. `ss_voice_hearpartner` has flags 0.
- `host_state.max_splitscreen_players` (`0x1042ffc0`) is written once at `0x10122405` from a game-DLL query clamped to 1..4,
  and is 1 here, so unpatched `ss_map` always does a plain connect. The earlier claim "4P works without the record" was wrong.

Fix: the carrier is now `sv_rcon_banpenalty` (flags 0x80000, default "0", object `0x10673478`, value `0x106734a8`, one other
reader `0x1012abaf`; rcon is not used, the launcher uses netcon). Engine record operand becomes `0x6734a8` (6763688):
`W engine.dll 18edb8 a1c0ff4210 1 a100000000 F:1:a:1:6763688:EB*1`. All three buttons need this record. Not yet run live.

### 9.2 Second live run (p4_menu2, 2026-12-02)

`sv_rcon_banpenalty` is accepted and the record is applied, but still one view (`Players: 1`, plain connect).
Cause, confirmed in code: in this PC build `ss_map` is the same as `map`. The command helper `0x10195550` clears flag bits
8 (split screen) and 2 at entry (`and ebx, 0xfffffff5` at `0x10195567`), and the host-state byte `+0x329` (split-screen
connect, read and cleared at `0x101a0236`) has no writer. So `[ebp+0x14]` in `0x1018ea70` is always 0 and the `je` at
`0x1018edb6` always takes the plain connect. The handler at `0x10197610` named earlier is the autocomplete callback; the
command callback is `0x10195890`.

Fix requested: FINAL only, engine.dll RVA 0x18edb6 `74 24` -> `90 90` (no relocation). The choice then depends on the
carrier ConVar alone: 0 or 1 = plain connect (every normal `map` start), 2-4 = `connect_splitscreen`. Known limit: the
carrier keeps its value, so a normal campaign start after a couch start in the same game session also joins N players.

### 9.3 Third live run (p4_menu3, 2026-12-02)

With both engine records (`18edb6` and `18edb8`) the 3P button starts 3 players and the 4P button starts 4 (user report).
The single-load start with N views is confirmed.

## 10. One LOCAL CO-OP entry with players, campaign and characters (built 2026-12-02, not run)

User request: one main-menu entry instead of three buttons, opening a menu to choose the player count, the campaign and a
character per player. Built with addon files only (`tools/build_menu_vpk.py` -> `build/l4d2_4p_menu.vpk`, 11 files); no
DLL or spec change. The three COUCH CO-OP buttons in the Play Campaign flyout are gone (stock `campaignflyout.res` again).

Flow:
1. Main menu: **LOCAL CO-OP** (new row at ypos 255; Stats to Quit moved down one row).
2. Flyout: `START: 2 PLAYERS`, `START: 3 PLAYERS`, `START: 4 PLAYERS`, `PLAYER 1..4 CHARACTER`.
3. A START row opens the campaign list (14 campaigns); a campaign row starts its first map with that player count.
4. A CHARACTER row opens four rows (`NICK / BILL`, `ROCHELLE / ZOEY`, `COACH / LOUIS`, `ELLIS / FRANCIS`). Picking one
   closes the flyout; open LOCAL CO-OP again for the next player, then START. Characters are optional.

How it works:
- Flyouts: `MainMenu::OnCommand` (`gameui 0x100695d3`) opens the child `FlyoutMenu` named by the command at a direct child
  button of the main menu that has this command (confirmed in code; visibility is not checked). Each second-level flyout
  therefore has a hidden anchor button in `mainmenu.res` (stock precedent: hidden `BtnChangeGamers`). (H) until run:
  that a click inside a flyout opens the next flyout this way, and where it appears on screen.
- Start: same command as section 9 (`sv_rcon_banpenalty <N>; map <first map>`), confirmed live for 3 and 4 players.
- Characters: a character row sets two console aliases, `lc_p<N>a` = `[cmd<N> ]jointeam 2 <L4D2 name>` and `lc_p<N>b` =
  the same with the L4D1 name of that survivor slot. `scripts/vscripts/mapspawn_addon.nut` in the addon (the server loads
  `scripts/vscripts/%s_addon.nut`, string confirmed) runs all eight aliases through `SendToConsole` 15, 30 and 60 s after
  map spawn. (H): `jointeam 2 <name>` takes over that bot; `cmd2`..`cmd4` reach the split-screen slots; the delays fit
  the intro; an unset alias only prints "Unknown command".

Known limits: no state is shown in the menu (no check mark for the picked character or count); two players picking the
same character: the second pick fails; the count ConVar keeps its value until the game is restarted (section 9.2); the
character aliases also stay until restart. A lobby with one cursor per pad still needs the `gameui.dll` work of step 2.

## 11. Local Co-op row in Play Campaign, opening the stock lobby (built 2026-12-02, not run)

User feedback on section 10 (run p4_menu4): wrong place and wrong shape. Wanted: a row under Single Player in the Play
Campaign flyout that opens a lobby like the stock Campaign Lobby (choose map, choose character, start). Section 10 is
replaced; the main-menu row, the campaign lists, the character flyouts and the VScript are removed from the addon.

Built (addon files only, 7 files, no DLL or spec change):
- `campaignflyout.res`: row **Local Co-op** at ypos 40 under Single Player; the three rows below move down.
- Click opens a small flyout: **2 Players / 3 Players / 4 Players** (hidden anchor button in `mainmenu.res`, see 10).
- Each row runs the stock command `SoloPlay_localcoop<N>`. Confirmed in code (`gameui 0x1006873b`): `SoloPlay_<mode>`
  creates an offline session with `Game/mode = <mode>`; the lobby code handles `System/network = offline`
  (`0x100543c6`). So the stock lobby opens: Edit Game Settings (campaign, chapter, difficulty), Choose Character, Start.
- `modes/localcoop2.txt`, `3`, `4`: game modes with base `coop`. Engine and matchmaking load `modes/*.txt` (strings
  confirmed). Their `convar` block sets `sv_rcon_banpenalty <N>` (the player-count carrier of section 9) plus `sv_lan 1`,
  `ss_splitmode 1` and the gyro-off ConVars.

(H) until run: the flyout-from-flyout anchor and its position; that the mode `convar` block is applied before the engine
builds the connect command (`0x1018edb8`); that the engine accepts these ConVars in a mode block; that the session
start goes through the patched map-start path; how the lobby shows a mode without a localized name.

Not covered: the lobby shows one player. Character choice is for player 1 only; players 2-4 get the remaining
survivors. Four player slots with a character each, and one cursor per pad, need code in `gameui.dll` (step 2).
Stock files used as reference: `research/phase3/stock_gamemodes.txt`, `research/phase3/stock_mutationsoloflyout.res`.

### 11.1 Live run p4_menu5 (2026-12-02)

Section 11 works (user report and console log): the Local Co-op row, the count flyout opened from inside the Play
Campaign flyout (the hidden-anchor method is confirmed), the stock lobby in offline mode, and the start: `Players: 4`
on `c3m1_plankcountry`. So the mode `convar` block is applied before the engine builds the connect command.

## 12. Join in the lobby with L1+R1 (requested 2026-12-02; step 1 built, step 2 = research only)

User request: no player-count choice. Local Co-op opens the lobby in the style of the online lobby; the list on the
right shows who is in; a pad joins with L1+R1 and leaves with L1+R1 again.

Step 1 (built, not run): one row `Local Co-op` -> `SoloPlay_localcoop` -> lobby directly. One mode file
`modes/localcoop.txt`. The count is fixed at build time (`--players`, default 4) until the join code exists. The count
flyout, its anchor and the `mainmenu.res` override are removed (addon = 3 files).

Step 2 findings (static, testbed build 2.2.4.3; `gameui.dll` base 0x10000000):

| Finding | Status |
|---|---|
| The lobby list is the `GenericListPanel` `GplSurvivors` (`gamelobby.res`; name referenced at `0x10050cb3`) | confirmed |
| The lobby reads the players from the session settings KeyValues (`this+0x2f0`): `Members/machine%d` -> `numPlayers` -> `player%d` -> `game/Avatar` (loop `0x1004e1c0`-`0x1004e28c`; more readers at `0x1004d66e`, `0x1004cb41`, `0x1004ddc4`, `0x1004fb63`) | confirmed |
| Several players on one machine are part of that data model (`numPlayers` per machine, `player%d`) | confirmed |
| Character choice = session command KeyValues `Game::Avatar { run host, xuid <uint64>, avatar <name> }`, sent as `g_pMatchFramework->GetMatchSession()->Command(kv)` (`0x1004ff2e`-`0x1004ffcd`; framework pointer `[0x1022153c]`, vfunc `+0x24` then `+0xc`). The handler is in `matchmaking.dll` (strings `Game::Avatar`, `player%d/Game/avatar`) | confirmed |
| The framework is also reachable by interface name `MATCHFRAMEWORK_001` (engine, client, server and matchmaking strings) | confirmed |
| `matchmaking.dll` has `OnEngineSplitscreenClientAdded`, `members/machine0/numPlayers`, `OnPlayerUpdated`, `OnMatchSessionUpdate`/`updated` | confirmed (strings only) |
| Adding `player1..3` under `Members/machine0` of the offline session (through `UpdateSessionSettings`) makes the lobby list show them | (H) |
| `Game::Avatar` with the xuid of an added local player sets that player's character, and the server gives that survivor to that split-screen player | (H) |
| Pads: `inputsystem.dll` polls 4 XInput pads; `XInputGetState` pointer at inputsystem `0x10021074` (phase 1). Engine `keys.cpp` gives joystick index k to slot k (`0x101a2470`, phase 2g S12) | confirmed (earlier phases) |
| A pad that joins out of order (pad 3 joins, pad 2 does not) can be moved to the next free slot by wrapping the `XInputGetState` pointer (index remap; same for `XInputSetState`) | (H) |
| Which input path is live on this PC (XInput or Steam Input; the pads here are a Pro Controller, a DualSense and a DS4) | open |

Proposed build (all in the runtime DLL = `src/`, owner: main session; `gameui.dll` is read, probably not patched):
1. While the lobby is open (session exists, `System/network = offline`, `Game/mode = localcoop`): poll the pads, toggle a
   pad on L1+R1.
2. On a change: update `Members/machine0` (numPlayers, `player<k>` with a name such as "Player 2" and a made-up xuid)
   through the session interface, so the stock list redraws.
3. On start: write the joined count to the carrier ConVar (replaces the fixed value in the mode file) and install the
   pad index remap.
4. Later: character per player with `Game::Avatar` and that player's xuid, chosen with that pad.

Risks: the offline session may rebuild `Members` itself and drop the added players; main-thread safety of the session
calls; keyboard and mouse always drive slot 0, so the policy "keyboard player + pads" needs a decision.

### 12.1 Live run p4_menu7 (2026-12-02): pad codes, and a correction about the lobby screen

Pad codes (runtime log, 75 `PADEVT` lines; observe-only build, nothing visible in the menu by design):
- Two pads seen, both in the XInput code range; no Steam Input codes (`0x132`+).
- Pad 0: `0x72`/`0x73` (A/B), `0x76` + `0x77` (LB + RB) -> `PADJOIN pad 0 JOIN`, later `LEAVE`; `0xf2`/`0xf4` (d-pad), `0x104`/`0x105` (axis buttons).
- Pad 1 (slot 1): `0x92` (A), `0x10f`-`0x111` (axis buttons). No `0x96`/`0x97` (LB/RB) arrived from pad 1, so no join.
- No third or fourth pad.

Correction to sections 11 and 12: the screen that `SoloPlay_<mode>` opens is **not** the online lobby. It is the game
settings screen in offline mode (code around `gameui 0x10053b40`-`0x10054540`: `Game/difficulty`, `FlmCharacterFlyout`,
`System/network` compared with `offline`, `LIVE`, `lan`). It has no player list, as the user reported. The lobby with the
list (`GplSurvivors`, `Members` loop at `0x1004e1c0`) is a different window and is opened for a session in lobby state on
network `LIVE` or `lan`. gameui knows `lan` (`GameNetwork_lan`, `Update/System/network`, `icon_lan`).

Consequence: the online-style lobby for local co-op needs a `lan` (or `LIVE`) session, which no stock menu command
creates on PC: `SoloPlay_` always uses the settings string `0x1017ac0c` (`network offline`). Ways to get one, both code:
- runtime DLL registers a console command (the menu row can run it through `#`) that builds the settings KeyValues
  with gameui's own parser (`0x100c2640`, as `SoloPlay_` does) and calls `CreateSession` (`[0x1022153c]` vfunc `+0x30`);
- or a `gameui.dll` trampoline at `0x10068784` that picks a `network lan` settings string for mode `localcoop`.
(H): a `lan` session can be created with Steam not running; it opens the lobby window; its start goes through the
patched map-start path.

### 12.2 Live run p4_menu8 (2026-12-02): lobby probe failed, cause confirmed

Probe: runtime console command `l4d2_4p_lobby` (main session) creating a session with `System { network lan }`, run from
the Local Co-op row through `#`.
- Runtime log: `LOBBY command l4d2_4p_lobby registered`; `LOBBY CreateSession(network lan, mode localcoop)`; a session
  object was returned (two clicks, two objects).
- Console: `CSysSessionHost: CreateSession failed. Error 3` (twice). The game shows "Disconnected: Failed to create
  session. Please check your connection and try again."
- Error 3 is the Steam result "no connection". So a host session asks Steam for a lobby also when the network is
  `lan`, and that fails with Steam offline. The (H) "a lan session can be created with Steam not running" is **refuted**.

Consequence: the stock online lobby window cannot be opened for an offline session through the session system. Remaining
ways: (1) run with Steam online so the lobby is a real Steam lobby (conflicts with the project's offline rule; not
recommended without a separate decision); (2) keep the offline settings screen and add our own player list to it:
extra controls in the screen's `.res` (addon), filled and toggled by the runtime DLL from the joined pads; (3) open the
lobby window class directly on the offline session from the runtime (unknown, crash risk).

### 12.3 The stock lobby window on an offline session (static, 2026-12-02)

Read after the probe failure, to open the lobby window without any Steam session (`gameui.dll`, base 0x10000000):

| Finding | Status |
|---|---|
| Session event handler `0x1000ddb0`: on `OnMatchSessionUpdate` with `state = ready` it reads `System/network` and `Members/numPlayers` (default 1) from the session settings and opens window type **9**; only if network is `offline` **and** `Members/numPlayers <= 1` it opens type **0xb** instead (`0x1000de58`-`0x1000de83`) | confirmed |
| Type 9 = the lobby window: `OpenWindow` case at `0x1000ae1e` allocates 0x630 bytes and calls the constructor `0x10050ad0` with the name `GameLobby`. Type 0xb = the settings screen (what Local Co-op shows today) | confirmed (0xb by inference from the same branch) |
| So the stock code itself opens the lobby for an **offline** session that has more than one local player (the console split-screen path; title string `#L4D360UI_GameSettings_OfflineCoop` exists) | confirmed |
| `OpenWindow` = `0x1000ac00`, thiscall on the panel returned by `0x10009a90()`; arguments (pointer to type, parent, bool, settings KeyValues). The handler calls `0x1000a690(0)` first, then `OpenWindow(&type, 0, 1, settings)` at `0x1000df4a`-`0x1000df5c` | confirmed |
| The lobby window handles offline sessions on leave: `0x1004b4b4` compares `System/network` with `offline`, then closes the session (framework vfunc `+0x3c`) and returns to the main menu | confirmed |
| Lobby Start: `StartGame` sends the session command `Game::Ready { run host, xuid, ready yes }` (`0x1004f5e3`-`0x1004f645`); the session command `Start` is sent from `0x1004d96a` / `0x1004f841`. The offline settings screen starts with the same `Start` command (`0x10053d58`), and that start is confirmed live | confirmed (strings and call sites) |
| The offline session handles `Game::Ready`, or the lobby reaches `Start` without it | (H) |
| The offline session's settings contain `Members/machine0/...` and keep a `numPlayers` value above 1 that someone else wrote | (H) |

Plan from this (main session builds, one live probe): keep the offline session of `SoloPlay_localcoop`, make
`Members/numPlayers` at least 2 before the `ready` event, or call `OpenWindow` with type 9 from the runtime. No Steam
session is involved.

### 12.4 Live run p4_menu9 (2026-12-02): the stock lobby opens offline; why the list stayed at one player

Probe 2 (runtime `l4d2_4p_lobby`: offline session for mode `localcoop`, `Members/numPlayers` 2, `player1/name`, then
`OpenWindow` type 9). Result (user report + runtime log `LOBBY OpenWindow(9 GameLobby) -> 05412A00`): **the stock lobby
window opens on the offline session, with Steam offline.** Shown: one player, no free slots, no "Player 2", character
choice not usable, nothing visible on L1+R1 (join display is not built yet).

Why, from the lobby code (`gameui.dll`, confirmed):
- Init `0x1004fa40`: reads `Members/numSlots` and creates that many empty rows (`SurvivorListItem`, `0x1004fad7`). Then
  for every `machine%d` / `player%d` it calls `0x1004eee0(lobby, playerKV)` (`0x1004fba9`).
- `0x1004eee0`: reads the player's `xuid`; **xuid 0 returns at once** (`0x1004ef10`). Otherwise it takes the row with
  the same xuid, or the first empty row (row xuid 0); with no empty row it only logs and returns.
- So "Player 2" was skipped because it had no xuid, and there were no free rows because the offline session has no
  `numSlots` above its one player.
- Later changes are event driven: `OnPlayerUpdated { xuid }` -> `0x1004ca70` (finds the player KV by xuid under
  `Members`) -> `0x1004eee0`; `OnPlayerRemoved { xuid }` -> `0x1004ed00` (frees the row). Handler at `0x10050e38`-`0x10050ec9`.
- Start with several local players is foreseen: `0x1004d660`-`0x1004d7d1` sends `Game::Ready` for every `player%d` of
  every machine.

Needed next (runtime): `Members/numSlots` 4; each joined pad = `player<k>` with a unique non-zero `xuid` and a `name`;
after a change, raise `OnPlayerUpdated` / `OnPlayerRemoved` with that xuid so the stock list redraws.
Open: why the character drop-down is not usable in this lobby; whether Start works here (not reported in this run).

Pads in this run: pad 0 `LB`+`RB` again logged (`PADJOIN pad 0 JOIN` / `LEAVE`). Pad 1 sent `0x92`/`0x93` (A/B) and
stick codes `0x10e`-`0x111`, but again no `0x96`/`0x97` (LB/RB) in two runs.

### 12.5 Runs p4_menu10 to p4_menu12 (2026-12-02) and the simpler join rule

- p4_menu10 (first join build): the lobby opened and was replaced at once by the offline settings screen. Cause: the
  build wrote `Members/numPlayers` 1; the stock `ready` handler (`0x1000ddb0`) then opens window type 0xb. Fixed by the
  main session: numPlayers stays at 2 or more while the lobby is up, with a `player1` of xuid 0 when nobody joined.
- p4_menu11: closed by accident, no data. p4_menu12 (fixed build, DLL sha256 `8397aa8a…`): `LOBBY OpenWindow(9 GameLobby)`
  and `LOBBY sync: joined mask 0, 1 players`, twice; no `PADJOIN`. User: Player 2 did not appear.
- Pad 1 in three runs (p4_menu7, 9, 12): only `0x92`/`0x93` (A/B) and stick codes `0x10e`-`0x111` reach the engine key
  hook, never `0x96`/`0x97` (LB/RB). Pad 0's `0x76`/`0x77` arrive. So L1+R1 cannot work as the join gesture for that pad
  as things are; the cause upstream is not found.

User's new rule (2026-12-02), replacing L1+R1: the pad that selects Local Co-op is player 1; in the lobby, any input
from another pad adds that pad as a player; open question from the user: how each player picks a character.
Fits the data: A, B and stick events of pad 1 do reach the hook. Open points: how a pad leaves; the pad that selects
the row is not always pad 0, and without an input remap pad k still drives screen k; per-player character choice
(`Game::Avatar` with that player's xuid from that pad's own buttons, or `cmd<N> jointeam 2 <name>` after spawn).

### 12.6 Join rules decided, and why Choose Character does nothing (2026-12-02)

Rules (the user left the choice open; main session's recommendation taken): host = pad 0 + keyboard, always in; rows are
named by pad ("Player 2" = pad 2 = screen 2); any input from another pad joins it while the lobby is up; guest pads'
events are swallowed in the lobby so they do not move the menu cursor; B on a guest pad leaves; d-pad left/right on a
guest pad cycles its character. No input remap ("the pad that selects the row is player 1" would need one).

Static findings:
- A lobby row reads from its player KV: `xuid`, `Game/avatar` (default `random`, mapped to an image by `0x100117a0`),
  `name`, `Game/ready` (`yes` -> ready icon). Row fill `0x1004cee0`. Confirmed.
- Avatar values the stock menu sends (`character_<name>` in `dropdowncoopcharacters.res`): `gambler` (Nick), `producer`
  (Rochelle), `coach`, `mechanic` (Ellis), empty = random. Confirmed.
- The offline session's `Command` (matchmaking vtable `0x10054e60`, entry `+0xc` = `0x10025840`) handles only `Start`;
  every other command falls through. So `Game::Avatar` and `Game::Ready` are dropped offline. Confirmed. This explains
  why the host's Choose Character does nothing in this lobby, and predicts that Start The Game (which sends
  `Game::Ready`, `0x1004f5e3`) does nothing either. (H) until run.
- Proposed to the main session: a copied vtable on the session object the runtime creates, with its own `Command`
  that applies `Game::Avatar`, and turns the host's `Game::Ready` into `Start`.

Correction (same day) to the Start prediction in 12.6: the lobby's `StartGame` branch (`0x1004f50f`-`0x1004f5c1`) calls
`0x1004d7f0` directly when the session's system data has `type = host` and `Options/server` is not `group`; only a
non-host sends `Game::Ready`. `0x1004d7f0` closes seven window types, runs the ready loop `0x1004d610` and sends the
session command `Start` (`Match` for team modes), which the offline session handles. So Start The Game works from this
lobby if the offline session reports `type = host`. (H); not checked in matchmaking.
First-game avatar names (gameui strings `0x10066c75`-`0x10066ce5`): `namvet` (Bill), `teengirl` (Zoey), `biker`
(Francis), `manager` (Louis).

### 12.7 Live run p4_menu14 (2026-12-02): join and leave work in the stock lobby

Guest-pad build (DLL sha256 `2a001f00…`, spec `7b90a909…`). Confirmed live (user report + runtime log):
- Any input from pad 1 adds "Player 2" to the stock lobby list (`PADJOIN pad 1 JOIN (code 110, joined mask 2)`,
  `LOBBY sync: joined mask 2, 2 players`); B on that pad removes it (`PADJOIN pad 1 LEAVE`). Repeated four times.
- The session command hook works: host Choose Character arrives as `LOBBY session Game::Avatar xuid … coach -> player0`.
Not working:
- Guest character cycle: that pad sends no d-pad codes. In five runs it has only produced `0x92`, `0x93` and the stick
  axis buttons `0x10e`-`0x111`. Proposed: cycle on the stick's left/right axis buttons as well.
- The host's DualSense sent no events at all in this run, already at the main menu (it did in runs 7-12). Upstream of
  the mod; open.
Not tested: Start The Game, number of screens, survivors in game.

### 12.8 Where the pads come from: Steam is in the test process (2026-12-02)

- `tools/pad_probe.py` with no game running: XInput reports no pad on any of the four user indices. Windows lists the
  pads as Bluetooth HID devices ("DualSense Wireless Controller", "Wireless Controller"). Confirmed.
- In game the engine key hook still receives joystick codes (`0x72`-`0x131`), and the runtime log shows
  `GameOverlayRenderer.dll` loaded into the testbed process while `steam.exe` runs. So the pads reach the game through
  Steam (Steam Input in-process). Inferred from these two facts; not traced in `inputsystem.dll`.
- Fits the observations: in menus a guest pad delivers only select, back and stick (no shoulder or d-pad codes), and a
  pad Steam does not have active at game start sends nothing (the DualSense in run p4_menu14).

What "offline" means for this project, stated plainly: Steam is in offline mode, the game runs with `-insecure`, and
there is no VAC session and no Steam lobby. But the Steam client is running and its overlay module is inside the test
process and supplies controller input. Anyone using the mod with non-XInput pads needs Steam running with controller
support for those pads. The lobby design therefore relies only on what a guest pad is known to send: any input to
join, its back button (joystick button 1) to leave, and its stick left/right to pick a character.

### 12.9 Live run p4_menu15 (2026-12-02): lobby to game works end to end

Stick build (DLL sha256 `16d8cc7f…`). Confirmed live (user report + logs):
- Stock lobby on the offline session; pad 1 joins on any input; left stick cycles its character in its row
  (`PADJOIN pad 1 avatar coach|gambler|mechanic|producer|random`); host Choose Character
  (`Game::Avatar … gambler -> player0`); Start The Game (`Game::Ready … yes -> player0`,
  `LOBBY host ready: forwarding Start (2 players)`); console `Processing Split Screen connection packet.`,
  `Players: 2 (0 bots) / 4 humans`; two screens.
Not working: the picked characters do not show in the game (user report for player 2; host not reported). The test is
not clean for the guest: it left and rejoined before Start without picking again.
Static lead: `server.dll` has `Director::OnPlayerAvatarsUpdated for xuid %llx`, `%d: %s: team = '%s', avatar = '%s'`,
the console command `dump_avatar_info` and the key `avatarinfo` (also in `matchmaking.dll`). So the server takes an
avatar table keyed by xuid from the session. (H): the made-up guest xuid does not match the xuid the engine gives a
split-screen guest, so the lookup fails. Fallback: `cmd<N> jointeam 2 <Name>` after spawn.
Open: the DualSense sends nothing when the testbed game is started by the launcher (it works when the game is started
through Steam, user report); postponed by the user. Not tested: 3 or 4 players through the lobby, Start with no guest.

### 12.10 Live run p4_menu16 (2026-12-02): three players through the lobby; the lobby starts by itself

Same DLL (`16d8cc7f…`), launcher baseline re-taken by the main session (`original_slim_2026-12-02`) after the user had
started the real game through Steam. Three pads were active. Confirmed live: two guests join and pick, start gives
`Players: 3 (0 bots) / 4 humans` (three starts in this run).
Problem: the start was not requested. It came a constant ~5.85 s after the second guest joined, three times, with no
host pad event near it (the host pad's only events are at the main menu). The session hook logs the host's
`Game::Ready yes`, the runtime forwards `Start`, then `Game::Ready no`. With one guest (run p4_menu15) this did not
happen. (H): the runtime marks guests `Game/ready = yes`; with a majority ready the stock lobby's auto-start runs
(gameui strings `#L4D360UI_Lobby_Majority_Auto_Start`, `#L4D360UI_Lobby_Auto_Start`; ConVars `ui_lobby_start_enabled`,
`ui_lobby_idle_time`). Not traced in code.
Characters: user says "It pick properly"; whether that means in game is not yet clear. `dump_avatar_info` was not run.

### 12.11 Lobby crash when the host changes character (runs p4_menu17 and p4_menu18, 2026-12-02)

- Crash: access violation at `gameui.dll+0x4f4e0`, twice. Exception record (p4_menu17): `eax = 0`, command string
  `character_coach`. The lobby's command handler `0x1004f4a0` calls `GetMatchSession()` (framework vfunc `+0x24`), gets
  null and dereferences it. The lobby window was still up; the session had been closed. Confirmed.
- Who closed it (diagnostic build `0621c061…`, run p4_menu18): `LOBBY session destroyed callers: matchmaking.dll+1beb7
  gameui.dll+54ac2 …`, 0.5 s after three identical `Game::Avatar` commands with an empty avatar from the host.
  `gameui+0x54ac2` is the return address in a key handler at `0x10054a40` in the offline settings screen's code range:
  key code `0x73` (B) -> if its back-target window is the lobby (window type 9) it calls its own virtual `+0x468`,
  which ends in `CloseSession`. So a B press reaches a settings-screen-family window that sits with the lobby and
  whose Back closes the session. Which window instance: not traced.
- Not the auto-start timer: no `Game::Ready` or `Start` in either run. The no-auto-start change (guests not marked
  ready, build `62637673…`) held for the time the lobby was up.
- Unique survivors rule (user, 2026-12-02): no two players hold the same survivor; built in `0621c061…` (guest cycle
  skips taken ones; a host pick bumps the guest to random); not yet seen live.
- p4_menu18 also: a different second controller did not join. All 71 pad events of the run are joystick 0, although
  the user says both pads moved the menu. Both pads arrived as one joystick; upstream of the mod.

### 12.12 Live run p4_menu20 (2026-12-02): lobby crash fixed

Settings-guard build (DLL `e88f0fba…`): while the lobby is up the runtime clears the "owns the session" flag (`+0x2f4`)
of any GameSettings window (vtable gameui `0x10174604`). Live: at the host's Random pick the log shows
`LOBBY GameSettings window b=04704900 no longer owns the session`, i.e. a type 0xb GameSettings window does sit beside
the lobby then; no crash afterwards; join, host pick (Rochelle) and Start (2 players) worked; the host got the picked
survivor. Open (main session's area): the health HUD in 2-player split (teammate panels drawn once, crossing the split
line; none in the second view), 3-player not checked, idle players.

### 12.13 Teammate HUD strip per split view (2026-12-02)

Run p4_menu21 (HUD spec fix): the bottom view showed its teammates inside its own half, but lower than the own-health
panel, and the top view showed none. Cause (main session): `CHudTeamDisplay` is positioned in full-screen coordinates
and every view draws the same strip, clipped to its rect. Fix in two parts: the runtime gives each view
`if_split_screen_top|bottom|left|right` conditions (main session), and the addon now carries `scripts/hudlayout.res`
(stock copy from `update/pak01_dir.vpk`, only the `CHudTeamDisplay` block replaced: top `c-85`, bottom `r85`, left
`xpos 5 wide 300`, right `xpos c5 wide 300`; stock horizontal/vertical blocks removed). Stock behaviour kept: the strip
lists bots and remote players, never local split-screen partners. Not yet run.

### 12.14 Live run p4_menu22 (2026-12-02): teammate strip correct; paused

Both HUD parts installed (runtime `9817838c…`, specs `f7e0247a…`/`cd15c79d…`; addon with `scripts/hudlayout.res`).
User: "Look right". Each view shows the teammate strip in its own half, aligned with its own health. The user paused the
work here and will comment on the other parts later. Not checked in this run: idle, 3 and 4 players.

## 13. LOCAL CO-OP on the main menu with game modes (branch `localcoop-modes`, built 2026-12-04, not run)

User request: a console-style split-screen entry on the main menu that offers more than campaign (Realism, Survival,
coop Mutations). Work is on git branch `localcoop-modes`; `main` holds the snapshot of the working state (2-3 players
from the Play Campaign row, commit `ff7e800`).

Menu (addon `build/l4d2_4p_menu.vpk` 0.5, `tools/build_menu_vpk.py`):
- Main menu: **Local Co-op** row at ypos 255 under the mode carousel; Stats to Quit move down one row (20 units).
  The Play Campaign flyout is stock again (the old Local Co-op row is removed).
- Flyout `LocalCoopFlyout.res`: Campaign, Realism, Survival (stock localized names), Mutations.
- Mutations opens `LocalCoopMutationsFlyout.res` (two columns of 7) through a hidden anchor button in `mainmenu.res`
  (the method confirmed in 11.1): the 4-player mutations with base coop or survival: mutation2, 3, 4, 5, 7, 8, 9, 10,
  14, 16, 20, community2, community4, community5. Left out: maxplayers 1 (mutation1, 17) and versus/scavenge bases.
- Each row runs, through the menu's `#` prefix (gameui `0x1006939d` -> engine client vf `0x1ac`, the unrestricted
  client command, which splits on `;`): `sv_lan 1; ss_splitmode 1; sc_mouse_sensitivity[ ,2,3,4] 0;
  l4d2_4p_lobby <mode>`. The ConVars are the ones the `localcoop` mode file sets; stock modes have no such block.

Runtime (`src/l4d2_4p/l4d2_4p.cpp`): `l4d2_4p_lobby [mode]`. The engine ctor `0x10282ab0` sets
m_bUsingNewCommandCallback (`or byte [esi+0x20],2`), so the callback receives `const CCommand &`; argv[1] is read at
+0x40c and must point into the CCommand's own ArgvBuffer (+0x208..+0x408). Only the modes in `LOBBY_MODES` are
accepted; no argument or anything else = `localcoop` (old behaviour). The session settings use the stock mode name, so
mutation VScripts (keyed by mode name) still load. Campaign L4D2C1 chapter 1 is the default; the lobby's Edit Game
Settings changes it. Offline self-test with the FINAL spec: PASS, `research/phase2k/selftest_p4_modes/`.

(H) until run: the stock lobby/settings screen accepts realism, survival and mutation modes for an offline session;
survival chapter 1 of L4D2C1 is a valid survival map; the `#` line with `;` runs all parts; the new main-menu row sits
right under the carousel without overlapping it; mutation scripts behave with 3-4 split-screen players.

### 13.1 Carousel card and runs p4_modes1-3 (2026-12-04)

User feedback: the text row was wrong; wanted a console-style **featured card** in the mode carousel. Now Local Co-op is
the first `"mode"` card of `BtnGameModes` (art `vgui/menu_mode_offline_coop`, the stock X360 split-screen card), its
title opens `FlmLocalCoopFlyout`; the rest of `mainmenu.res` is stock (addon 0.6, commit `799f23e`).
Runs p4_modes1 and 2: menu only, no lobby opened. Run p4_modes3: lobby created for mode realism once and survival
three times (runtime log `LOBBY CreateSession(network offline, mode ...)`, so the `#...;l4d2_4p_lobby <mode>` line
works); survival started on `c7m1_docks` with `Players: 2 (0 bots) / 4 humans`, about 250 s in game, 0 fatal
exceptions, Steam Cloud restored. Console `Unknown command: survival_record` = stock, harmless. Not yet run: realism
start, mutations, 3-4 players.
