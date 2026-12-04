# Phase 2p: closing the P1.2 open items before P4 (started 2026-12-01)

User: finish everything not done before P4. Check everything, including controllers, multiple screens and glitches.

| Item | Owner | Status |
|---|---|---|
| Criterion 5, state isolation: the "slot passed to a virtual call" class | patch-spec generator | requested |
| Colour correction for player 3 (the c1m1 lighting glitch, `docs/phase2o-visual-glitch.md`) | patch-spec generator | requested |
| The other features M7 switches off for player 3: rumble, soundscape, precipitation | patch-spec generator | requested |
| Player 3's field of view on the wide bottom strip | patch-spec generator | requested (report only) |
| Criterion 7: every counter explained | this session | **done** (below) |
| Controllers: does the game detect them? | this session | static part done (below); live check pending |
| Window size option for 1920×1080 | this session | **done**: launcher `--width` / `--height` (default 1280×720) |

## Criterion 7: what every counter means (runs 9 and 11)

There are 86 counters; 46 were non-zero. Each is the hit count of one trampoline taken by slot 2.

**M4, 37 counters: expected slot-2 traffic through redirected storage.** Each counts how often player 3's data went through a redirect, which is correct behaviour.

| Group | Counters | What it is |
|---|---|---|
| `BP_FLASH` | 0–4 | per-player flashlight state in the player entity |
| `PRED_SPLIT` | 5–7 | prediction Split_t (side arena) |
| `VR_USERVIEW`, `VR_41C`, `VR_444` | 8–11, 30, 32–37 | CViewRender per-user view data (side arena). Several count exactly once per frame per view (106163 in run 9) |
| `CS_FLAG`, `CS_NODES` | 39–40, 59–61 | C_CSPlayer per-slot flag and list nodes (entity tail) |
| `TP_LABEL`, `TP_STAMP`, `TP_NODES` | 41–43, 45–50, 53, 56 | C_TerrorPlayer per-slot label, timer and list nodes (entity tail) |
| `RAGDOLL_VIEW` | 63–65 | per-view ragdoll data (side arena) |

**M7, 9 counters: features deliberately switched off for player 3.** These are not errors, but **they are missing features**:

| Guard | Run 9 / run 11 | What player 3 is missing |
|---|---|---|
| G1, G2 (`0x1009e2d0`, `0x1009c749`) | 16201 / 9717; 108403 / 36437 | **Ambient soundscape.** Player 3 hears only players 1–2's soundscape mix |
| G3, G4 (`0x1006dbc0`, `0x1006dd20`) | 11 / 5; 106163 / 35646 | **Colour correction.** This is the lighting glitch |
| G5–G8 (`0x10094dc0`, `…e20`, `…a70`, `…eb0`) | 2 / 3; 108403 / 36437; 106163 / 22506; 210 / 7 | **Controller rumble** |
| G10 (`0x101f2d83`) | 62453 / 23171 | **Rain / weather particles** in view 3 (fixed statically in run 12, docs §14.12: G9/G10 now cap-traps; not live-tested) |

No counter outside this list was non-zero, and no counter hit slot 3 (that would trap).

## Controllers (2026-12-01)

**What is connected** (`tools/pad_probe.py`, read-only): Windows lists three Bluetooth pads, a **Switch Pro Controller**, a **DualSense** and a **"Wireless Controller"** (a DualShock 4). **XInput reports 0 pads** on the desktop: none of them is an XInput device.

**How the game reads pads** (testbed `bin/inputsystem.dll`, static):
1. **XInput.** It loads `XInput1_4.dll` and polls **4 users** (`0x10006230` loop, `cmp esi,4`). `joy_xcontroller_found` is set to 1 when one is found.
2. **Steam Input API.** It uses `SteamInput006` / `SteamController008` (`SC_*` actions, action set `JoystickCamera`), so Steam can deliver PlayStation and Switch pads to the game directly. That needs Steam running and Steam Input active for app 550.
3. A WinMM legacy joystick (`joyGetPosEx`), only one device.
4. The engine routes joystick *k*'s buttons to split slot *k* (`docs/phase2g-static-resolution.md`). So XInput user *k* / controller *k* drives player *k + 1*.

**Steam settings** (read-only):
- PlayStation support: on (`SteamController_PSSupport` 2).
- Generic gamepad support: on.
- No per-game override for app 550, so Steam's default applies.
- Controller types used before: PS5, PS4, Switch Pro, Xbox.

**Why detection is unreliable in our tests.** The launcher starts the testbed `left4dead2.exe` directly under the debugger, not through Steam.
- Steam's translation of PlayStation / Switch pads into virtual XInput pads only applies reliably to games Steam itself launched.
- The game still calls the Steam Input API, and the Steam overlay was injected (`GameOverlayRenderer.dll` loaded). So some pads may be delivered that way and others not, which matches "not all controllers were detected".

**Live check added.** The DLL now logs, from inside the game process:
- `PADS`: which XInput users 0–3 are connected, on every change;
- `PADUSE`: which users sent input in each minute.

It cannot see pads that arrive only through the Steam Input API. Those show up as players responding to a pad while `PADS` says nothing is connected.

**Options for reliable 3–4 pads** (the user's choice; nothing is installed by the tools):
1. **Steam Input.** In Steam → Settings → Controller, enable PlayStation and Switch Pro support, and for Left 4 Dead 2 set Steam Input to "Enabled". The live run then shows whether all pads reach the game when it isn't started by Steam.
2. **An XInput emulation driver** that works without Steam (ViGEmBus plus a pad mapper such as DS4Windows for DualSense / DS4, or BetterJoy for the Switch Pro). Each pad then appears as XInput user 0–3, which the game reads natively. This is third-party software on the user's PC, so it is the user's decision.

For P1.2 the input matrix was shown with `in_forceuser 0/1/2` (keyboard and mouse moved between players). The per-pad test is still open.

## Close-out results (2026-12-01, `SPEC da26f1d9…3c29`)

The patch-spec generator's work, detailed in `docs/phase2i-patchspec.md` §14.9–§14.12:

| Item | Result |
|---|---|
| Criterion 5: slot passed as a call argument | **Swept.** 69 base sites plus a transitive fixpoint. 49 proven, 13 proven by design but partly hypothesis (engine API; one renderable vf), 5 guarded, 2 fixed. One new fix: CPrediction vf22 `0x1017cac0`. A third pass found nothing new |
| Colour correction (the lighting glitch) | **Fixed for P1.2.** C_ColorCorrection gets per-slot storage. G3/G4 now let slots below the cap through and trap at slot ≥ cap |
| Rumble | **Fixed for P1.2.** The manager's per-player blocks move to new 4-slot stores (86, 87) with 11 trampolines; G5–G8 trap at slot ≥ cap. Which physical pad vibrates depends on the pads' connection order (H) |
| Rain / weather | **Fixed for P1.2.** CClient_Precipitation's per-viewer arrays move into a larger object (`0x760` → `0x8b8`; 187 rewrites, M6X, one INIT); G9/G10 trap at slot ≥ cap |
| Ambient soundscape | **Still disabled for player 3** (G1, G2, G11–G14). The object is static and ends right before another static, its blocks need vtables and heap vectors, and 5 functions have unproven pointer-carried accesses. Concrete blockers are in §14.12 |
| Player 3 FOV | Report only. Player 3 gets `cl_fov` 90 with Hor+, about 11° wider horizontally than a native 2-player strip (75). A minimal change is proposed in §14.10 and **not applied** |

| Spec | Writes | Trampolines | Stores |
|---|---|---|---|
| P1.2 | 1054 | 117 | 88 |
| P1.1 | 693 | 86 | 84 (records unchanged) |

**Offline (this session, current DLL build):** both specs **PASS, 0 problems**. Trap test exit `0xDEAD4005`. `--layout-test` **PASS**. The LAYOUT trampoline is now `T116`; the launcher finds trampolines from the site jumps, so the index doesn't matter.

**FINAL (4 players) gaps, noted by the generator:** the G3–G10 FINAL bytes still use bound 2, and stores 86/87 plus the rumble trampolines exist only in P1.2. To be handled in P4.

**Not live-tested yet:** any of the fixes above, the controller logging, and 1920×1080.

## Steam updated the real install (found 2026-12-01)

Run 12 stopped before launch because the real install differs from snapshot `original_slim_2026-11-26b`. **Steam updated L4D2 on 2026-11-29 01:21** (`appmanifest_550.acf` buildid `26770911`). The changed files:
- `bin/engine.dll`, `bin/studiorender.dll`;
- `left4dead2/bin/client.dll`, `server.dll`, `matchmaking.dll`, `matchmaking_ds.dll`;
- `remotecache.vdf`.

`left4dead2.exe` is unchanged, and `steam.inf` still says PatchVersion 2.2.4.3. The project's tools never write to the real install; this was Steam.

**The testbed is not affected.** Its binaries are the 2026-11-15 files that every address in this project was taken from, and the launcher checks them against the fingerprint on every run. All work continues to target the testbed build.

**Consequence:** the mod as built applies to the testbed build only. On the updated real install, the runtime's verify gate (identity and `.text` hash) would refuse to patch. Moving to the new build means re-deriving the spec for the new binaries; that is a later decision.

## Run 12 (2026-12-01, `SPEC da26f1d9`): stopped by the launcher at 180 s; pad data collected

The real install was re-snapshotted as `original_slim_2026-12-01` (user approved) before the run. The launcher now uses it.

**What worked:**
- The runtime patched all three modules through the load notification: engine 1 write, client 1050 writes / 115 trampolines / 88 stores, server 3 writes.
- The game ran normally to the menu.

**What failed:** the launcher's debugger never received the hardware-breakpoint stops at the three module entry points. No `SINGLE_STEP` event at all, and no `apply_all` error. So it stopped the run at its 180 s timeout, before any map was loaded.
- This has not happened in any earlier run. The same launcher reached its entry stops in runs 1–11.
- The only differences in this run:
  - a controller was connected through Steam Input;
  - the new `PADS` diagnostics, which load `xinput1_4.dll` from the runtime's thread after about 1 s, i.e. after engine's entry (0.14 s).
- Cause unknown (H). **Next step:** rerun once unchanged to see if it repeats. If it does, rerun with the controller unplugged to isolate it.

**Pad data (inside the game process):**
- `PADS` mask went 0 at 1 s → `1000` at 2 s: **XInput user 0 connected**, i.e. one pad, delivered as a Steam Input virtual XInput pad.
- `PADUSE`: user 0 active 47 s in the first minute and 3 s in the second; users 1–3 nothing.
- The console shows `Steam API did not return glyph image for origin 0` twice: the Steam Input API is active.
- **Only one of the user's two pads reached the game as XInput.**

## Run 13 (2026-12-01): same stop. Root cause found (launcher), fixed

Run 13 repeated run 12 exactly: patching was OK and the entry stops were never reached.

**Cause (confirmed):** `p11_launcher.py` built `D.ModuleCheck` (the entry RVAs for the hardware breakpoints, and the clean images for the baseline check) from `dryrun_launcher.GAME`, which is the **original install**. `p1_launcher` sets `D.GAME = TESTBED`; `p11_launcher` never did. Until the Steam update of 2026-11-29 the two installs had identical binaries, so this was harmless. Since then the entry points differ:

| Module | Original (updated) | Testbed |
|---|---|---|
| engine.dll | `0x315f28` | `0x315db8` |
| client.dll | `0x48311b` | `0x48305b` |
| server.dll | `0x56089e` | `0x56071e` |

So the breakpoints sat at the wrong addresses and never fired.

**Fix:** `D.GAME = TESTBED` at module level in `p11_launcher.py`. Checked offline: the three entry RVAs now equal the testbed values. Earlier baseline and run results stay valid, because the binaries were byte-identical then; the launcher's fingerprint check of the testbed binaries passed in every run.

**Pads (run 13):** `PADS` mask was `1000` at 1 s and `0000` at 2 s. The Steam Input virtual pad appeared and then disappeared. `PADUSE` showed user 0 active for 1 s in the first minute. Pad delivery to the directly launched game is unstable (H: Steam Input attaches and detaches while the game starts).

## Run 14 (2026-12-01, `SPEC da26f1d9`, launcher fixed): entry stops OK; crash 6 s after player 3 joined

**Before the crash:**
- The launcher fix works: entry stops engine 0.2 s, client 2.0 s, server 2.1 s, all OK.
- 1 player on `c1m1_hotel` at 37.7 s; 2 players at 110.2 s; the 3-player connect started at about 258 s (`LAYOUT3 T` logged).
- **Pads:** `PADS` user 0 connected from 2 s and stayed. `PADUSE` user 0 was active 59 / 59 / 31 / 26 s per minute. **One pad worked throughout** (Steam Input virtual XInput user 0). The second pad never appeared.

**Crash (264.3 s):**
- An access violation reading `0x18` at `vstdlib.dll+0x2c69`, inside CCvar's find-by-name. It walks the 256-bucket hash of registered ConCommandBase objects and calls `GetName` (vf6). The object it reached has a **zero vtable**: a registered ConVar or ConCommand was overwritten after registration.
- `sv_found2` = 0: slot 2 had not spawned yet.
- New in this spec versus run 11 (which ran 3 players fine): the colour-correction, rumble and precipitation storage, plus the CPrediction vf22 fix.
- Suggestive but unproven: the rumble manager `0x10730218` (store 86) directly follows three static ConVars: `joy_vibration` `0x10730140`, `cl_rumblescale` `0x10730188`, `cl_debugrumble` `0x107301d0`.
- Sent to the patch-spec generator for read-only analysis.

**Launcher:** on every fatal fault it now records the registers, ASCII strings at each register and at `[ebp+8..+0x14]`, and the ebp frame chain. For this crash that gives the ConVar's name (`ebx`) and the caller.

**Run 14 crash, static triage by the patch-spec generator (read-only):**
- **Rumble, colour correction and the store pool: clean.** No slot-2 path writes into a static ConCommandBase.
- **No static ConVar lies inside any M1/M2 range or store** (1716 checked).
- The closest static hazard, CViewRender's embedded ConCommands right after VR_444, has been redirected since P1.1.
- **Most likely:** the zeroed ConCommandBase is **heap** memory (a split-screen `…3` clone or a dynamic command), hit by a heap overflow or use-after-free. The leading candidate is the new precipitation per-viewer list nodes during the full update when player 3 joins. Precipitation was only partly re-checked.

**Launcher, next fault:**
- records `esi` = the hash entry `{key, p}`;
- says which module or area `p` lies in;
- dumps `0x80` bytes from `p−0x20`.

The pattern around `p` tells apart zeros, precipitation list nodes `{prev, next, owner}`, or our own storage.

**Quick bisect:** a rerun with precipitation's G9/G10 back to skip (rain off for player 3). If the crash disappears, the precipitation change is the cause.

## Run 15 (2026-12-01/02, same spec as run 14): no crash

The run went 1 → 2 → 3 players (3 humans at 274.2 s), and the user stopped it at about 437 s.
- 0 exceptions; `HeapValidate` passed 42 times; M8 added slot 2's eye 1281 times.
- **The run-14 crash did not reproduce.** It is intermittent. The heap use-after-free hypothesis (precipitation nodes during the player-3 full update) is neither confirmed nor ruled out. The launcher's capture is armed for the next time it happens.
- **Pads:** user 0 connected at 88 s (not at start) and was active 37–60 s per minute after that. One pad only, again.

## Run 16 (2026-12-02, same spec, `--direct-3p`): crash captured; root cause found

3 humans at 111.7 s. The crash came at 123.3 s, the same signature as run 14: `vstdlib.dll+0x2c69`, reading `0x18`. The user confirmed the game crashed.

**Capture (new launcher fields):**
- `ebx` = `"joy_variable_frametime"` (the name being looked up).
- The hash entry's `p` = `client.dll+0x758e98`, i.e. the **static ConVar `joy_variable_frametime` at `0x10758e98`**. Its first 8 bytes (vtable, `m_pNext`) are `0`; the rest of the object is intact.
- Frames: `client+0x13410b` → `+0x13379e` → `+0x136315` → `+0x3d478c` (FindVar) → vstdlib.
- `PADS`: pad user 0 active at the time.

**Root cause (confirmed statically):**
- The CInput joystick functions `0x1012f900` and `0x1012fb10` index a **2-element per-slot array of 12-byte entries at `0x10758e80..0x10758e98`**, via `lea r,[max(edi,0)*0xc + 0x10758e80]` (sites `0x1012f925`, `0x1012fb3e`).
- The slot arrives in **`edi`, a register**. That is the class the generator documented as not seeded (`docs/phase2i-patchspec.md` §9.3), so neither site was patched.
- For player 3, element 2 is `0x10758e98`, i.e. the ConVar. The next FindVar of that ConVar crashes.
- This code only runs while a joystick drives the slot, which is why runs 11 and 15 did not crash. It is also a **state-isolation failure** (criterion 5) that P1.1-era analysis could not see.

Sent to the patch-spec generator:
- fix the array as an M1 range;
- sweep the whole "slot passed in a register" class, starting with the CInput joystick and mouse functions.

**Fix for runs 14/16 (`SPEC ff951f2d…d209`; P1.2 1056 writes / 117 trampolines / 89 stores; P1.1 693 / 86 / 84, unchanged):**
- **STORE 88:** `0x10758e80`, copy `0x18`, new size `0x30` (4 × 12 bytes).
- Both index bases are rewritten: `W 12f928` and `W 12fb41` → `S88`.
- The patch-spec generator's register-slot sweep found no other new defect, and its result is now asserted (`docs/phase2i-patchspec.md`).
- Offline: both specs **PASS, 0 problems**; trap test `0xDEAD4005`; `--layout-test` PASS.
- Not live-tested.

## Run 17 (2026-12-02, `SPEC ff951f2d`, `--direct-3p`): full AUTOMATED PASS, controller crash fixed

- 3 humans at 116.9 s; 3 players on `c1m2_streets` at 422.9 s; `session complete` at 713.5 s. **Every criterion passed** (first full P1.2 pass with a controller in use).
- 0 exceptions, no tripwire; `HeapValidate` passed 70 times; M8 added slot 2's eye 13171 times.
- **User:** it works. Players 1 and 2 are both controlled by controllers (PS4 and PS5 pads converted to XInput). Player 3 by controller is not tested (no spare pad).
- **Pads:** in-game XInput saw only user 0 (`PADUSE` up to 60 s per minute). The second pad reached the game by another route, most likely the Steam Input API (`SteamInput006`), which `PADS` cannot see.
- **Motion aiming:** the user's pads have gyro aiming on. That comes from the converter (Steam Input gyro setting or the DS4Windows profile), not the game or the mod. The user was told how to switch it off; the mod does not change it.

**Shadow / lighting issue, all views (patch-spec generator, read-only).** Verdict: **not a memory issue**, most likely a vanilla limit.
- `CClientShadowMgr` (`0x10752ff0`) has no slot-indexed state sized for 2 that is not already in the spec. Its only slot accesses are bit tests that are safe for slots 0–3.
- `0x100c59b0` sets the flashlight depth-texture pool to **1** texture (8 with `-tools`). The pool is re-locked per view: `0x101d6d80` → `0x101d1ca0` → vf40 `0x100cd5f0`, then vf27 `0x100caf80` unlocks.
- So each view has one flashlight shadow map. Every other flashlight visible in that view lights without a shadow ("Too many shadow maps this frame!"), which looks flat and too bright. With 3 flashlights it happens more often.
- Doors losing their shadow outside a flashlight may be the render-to-texture budget `r_shadowmaxrendered` (not traced, H).
- To confirm it is vanilla: an unpatched 2-player run in a dark spot with both flashlights on. Watch for the console message and shadows flipping off.

## Unpatched 2-player comparison (2026-12-02, `baseline_shadows`, testbed with no DLL)

- **Shadows:** the user did **not** see the missing-shadow / too-bright effect in unpatched 2-player play. This is inconclusive. The vanilla limit is 1 flashlight shadow map per view; 2 players means at most 2 flashlights per view, and the patched 3-player game has 3. Whether the patched 3-player game drops more shadows than that limit explains is still open. Deferred by the user ("solve later").
- **Gyro:** `sc_mouse_sensitivity 0` (and `sc_mouse_sensitivity2 0`) **turns gyro aiming off** for pads that come through the Steam Input API, while stick aiming stays on. Per-player copies exist: `sc_mouse_sensitivity`, `…2`, `…3`. These are archived ConVars, but the launcher's Steam Cloud auto-restore reverts them after test runs.
- **Controller mapping (vanilla behaviour, no mod loaded):** the DualSense the user meant for player 1 did not move player 1. Its touchpad click fired for **player 2**. Reading (H): one pad reaches the game as XInput user 0 (the converter's virtual pad), and the DualSense reaches it through the Steam Input API as a separate controller. The game numbers XInput pads first and Steam Input controllers after them, and joystick *k* drives player *k + 1*. So parts of one physical pad can land on two players, depending on which inputs each path delivers.
- **Recommended setup for clean 1 pad = 1 player:** expose **both** pads through **one** path. For example, both pads as XInput in the converter (DS4Windows supports DS4 and DualSense), PlayStation support off in Steam Input for this game, and `sc_enable 0` in the game so it ignores the Steam Input API. The `PADS` log should then show users 0 and 1 connected (mask `1100` in the log's user0..3 order).

## Controller tests with DS4Windows closed (2026-12-02)

- **Launcher additions:**
  - `--menu-only S`: stop at the main menu for manual checks.
  - `--players 2|3`: connect straight to N local players and stay at N.
- **Menu test (`p12_menu1`):** the user confirmed the pads work in the menu. `PADS` showed XInput user 0 from 1 s. When the user closed the game, the launcher restored Steam Cloud (`config.cfg`, `remotecache.vdf`) and the verify was clean.
  - A second launch, started while this one was still finishing its after-run checks, correctly refused to start (the original install differed until the restore). Wait for a run to finish before starting the next.
- **2-player run (`p12_run18_2p`):**
  - 2 humans at 115.5 s. The game closed at about 213 s; netcon refused, so the game had exited.
  - 0 exceptions, no tripwire; `HeapValidate` passed 21 times.
  - `PADS`: user 0 at 1 s, gone at 2 s, back at 137 s; active 33 s in the third minute.
  - With DS4Windows closed, at most one pad shows as XInput. Any second pad comes through the Steam Input API.
  - Waiting for the user's report on which pad drove which player.
