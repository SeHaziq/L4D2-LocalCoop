# Phase 2q: P4, four local players (started 2026-12-02)

The user started P4 after P1.2 run 17, the first full automated pass with pads in use. **Each live run needs the user's approval.** Success is the plan §4.5 criteria at 4 players: 4 split users in the engine; 4 distinct humans on the server; an input and view matrix for 4; state isolation; a session with a map change; and every log explained. A launch without a crash is not success.

## Deferred from P1.2 (user decision)

- **Ambient soundscape for players 3–4:** still guarded (`docs/phase2i-patchspec.md` §14.12).
- **Door / shadow flicker:** probably the per-view limit of one flashlight shadow map. Not seen in an unpatched 2-player run, but that run only had 2 flashlights. To fix later.
- **Player 3's field of view on the wide strip:** report only (§14.10).
- **DualSense in game:** with DS4Windows closed, the DualSense works in the menu but not in the game; the DS4 works fully. Treated as a Steam Input setting for this game (the user's view). More pads are needed for a 4-pad test; the user has 2.

## Work

| Item | Owner | Status |
|---|---|---|
| `FINAL` spec (`patch_spec_p4.txt`): every staged item at bound 4 (G3–G10, rumble stores, precipitation, colour correction, STORE 88, INIT slot-3 copies, M3 / M3L / M3P / M3V, end pointers), M9 server cap 2→4, slot-3 `SIDEPAGE`s, every invariant re-run at cap 4, soundscape still skipped | patch-spec generator | requested |
| Runtime accepts stage `FINAL`: stage 14, cap 4, the spec's `SIDEPAGE`s read/write | this session | **done** (built). Not testable offline until the spec exists |
| `CPOS` samples slot 3's prediction state (side arena `+0x6fec + 0x14`) | this session | done |
| Launcher mode `p4` (`patch_spec_p4.txt`, stage 14, cap 4): 1 → 2 → 4 players, or `--players 4` / `--players 2` for a direct join; `cmd4 getpos`; criterion `four_local_players` | this session | **done** (compiles) |
| Gyro aiming off by default: the launcher sends `sc_mouse_sensitivity 0` and `…2`, `…3`, `…4` at every session start (user request) | this session | **done** |

## 4-player layout

The game's own 4-player branch of `VGUI_UpdateScreenSpaceBounds` (`0x101b3567`) already lays out 2×2 quadrants, and the LAYOUT letterbox write (`1b2d83`, letterbox only for exactly 2 players) also lets 4 views fill their quadrants. So no layout change is expected; to be confirmed live.

## FINAL spec received (2026-12-02, `SPEC fca88fa6…64e8`, `docs/phase2i-patchspec.md` §15)

| Spec | Writes | Trampolines | Stores | Side pages read/write |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | none (records unchanged) |
| P1.2 | 1056 | 117 | 89 | slot-2 pages (records unchanged) |
| **FINAL** | 1056 | 117 | 89 | **all 10** |

**What FINAL does:**
- Bounds: slot loops, end pointers and bias sites at 4; M9 `GetMaxSplitscreenPlayers` → 4.
- Guards: G3–G10 run slots 0–3 and trap at ≥ 4. Soundscape (G1, G2, G11–G14) **still skips slots 2–3**.
- Slot 3 gets the same treatment as slot 2: every INIT writes elements 2 and 3; rumble, precipitation, colour-correction and joystick storage have 4 slots.
- The `cmd4 ` prefix exists.
- No layout change for 4: the native 2×2 branch plus the letterbox rule cover it.

**Offline (this session):**
- FINAL: stage 14, cap 4, side mask `0x3ff`, checker **PASS, 0 problems**; trap test `0xDEAD4005`; `--layout-test` PASS.
- P1.2 and P1.1: PASS, 0 problems.

**Not checked:** whether the server allows 4 humans (`maxplayers`, survivor-bot replacement). Run 9 reported "(4 max)", but it is unconfirmed. Not live-tested.

**First run plan:**
- `p11_launcher.py p4 … --direct-3p` is not used; use `--players 4` (straight to 4) or the default 1 → 2 → 4.
- The user has 2 pads, so players 3–4 use `in_forceuser 2` / `in_forceuser 3`.

## P4 run 1 (2026-12-02, FINAL `SPEC fca88fa6`, `--players 4`): 4-player connect rejected

- Entry checks OK; 1 player on `c1m1_hotel` at 41.8 s.
- `connect_splitscreen localhost 4` → `RejectConnection: loopback - STEAM certificate length error! 0/2048`, and the game went back to the menu.
- No exception, no tripwire.
- The identical direct join to 3 players (P1.2 run 17) was accepted ("invalid ticket … Processing Split Screen connection packet"), with the same player-1 SteamID pattern. So the difference is probably the 4th user (H): the connect packet built or parsed so that the certificate length reads 0.
- Sent to the patch-spec generator for read-only tracing: the client connect-packet writer and the server reader, per-slot userinfo / name data for slot 3.

**Connect fix (2026-12-02):**
- Cause, from the generator's static read: with 4 split users, the engine's connect packet (`SendConnectPacket` `0x100563a0`, 1200-byte buffer) overflows. That is because every split-screen ConVar clone of slots 1–3 is sent (`0x101920f0` mask `0x40200`). The Steam certificate written at the end is dropped, and the server reads its length as 0.
- **Fix A**, in the FINAL spec `SPEC 6bd360ed…`: `W engine.dll 192136 00020400 → 00020000`. Slots 1–3 send only userinfo clones, the same rule slot 0 follows.

Offline check of the current exports (this session):

| Spec | Writes | Trampolines | Stores | Checker |
|---|---|---|---|---|
| FINAL | 1110 | 121 | 90 | **PASS, 0 problems** |
| P1.2 | 1109 | 121 | 90 | **PASS, 0 problems** |
| P1.1 | 693 | 86 | 84 | **PASS, 0 problems** |

P1.2 grew from 1056 to 1109 writes since the last export. That came from the generator's later work, see `docs/phase2i-patchspec.md`.

## After the connect fix (2026-12-02, phase 3 runs p4_menu1–22)

Engine records in FINAL, all from `tools/export_patch_spec.py` and byte-asserted:
- `W 192136`: connect mask (above).
- `W 18edb8`: `ss_map` reads the player count from the carrier `sv_rcon_banpenalty` (m_nValue `EB+0x6734a8`) instead of max players.
- `W 18edb6 7424 → 9090`: `ss_map`'s split flag is always 0 on PC, so the count alone decides.
- TRAMP `1a308a`: Key_Event pad path → `H_PAD`.

New spec symbol: `EB` (engine.dll load address).

Runtime additions (details in `docs/phase2k-p11-build.md`, "Runtime as of phase 3"):
- `H_PAD`: pad observer and lobby guest input.
- `l4d2_4p_lobby`: offline session plus the stock lobby window.
- Session Command override: Game::Avatar and Game::Ready.
- GameSettings session-owner guard.
- `H_HUDCOND`: per-view HUD conditions.
- client.dll unload guard for the sampler thread: the p4_menu2 AV at exit.

Live results:
- **2 players and 3 players:** start from the Local Co-op lobby with the right number of screens (p4_menu15, p4_menu16). Picked survivors appear in game (p4_menu16; a clean check with non-default picks plus `dump_avatar_info` is still open).
- **Lobby crash:** the crash from a GameSettings window closing the session is fixed (p4_menu20).
- **4 players:** the user reported the 4-player HUD looking right in an earlier run. Not re-checked since the HUD changes.

Still open:
- 4-player run through the lobby;
- idle players;
- the 2-player vertical HUD;
- soundscape for players 3 and 4 (still guarded);
- door/shadow flicker;
- native XInput and Steam Input pads mixed (both arrive as joystick 0);
- the DualSense is detected only when Steam has it.
