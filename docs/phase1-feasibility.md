# Phase 1 — Feasibility Investigation: Native 4-Player Split-Screen for Left 4 Dead 2

Date: 2026-11-20
Status: Phase 1 complete, awaiting review. No game files were modified. The game was not launched.

---

## 1. Summary

**Verdict: Conditionally feasible — leaning toward blocked for a clean implementation.**

Four of the five layers that make up L4D2's native split-screen already support four local players, or can be made to with one tiny, well-located hook. The fifth layer, `client.dll`, cannot. It was compiled with a split-screen player count of 2. That number is baked into its data layout and loops, and Valve has never released L4D2 game source.

| Layer | Supports 4 local players? | Evidence level |
|---|---|---|
| `engine.dll` slot management | **Yes**. It clamps the game's requested count to the range 1–4. | Confirmed by disassembly |
| `inputsystem.dll` XInput polling | **Yes**. It initialises and polls 4 XInput pads. | Confirmed by disassembly |
| Engine command routing (`cmd1`..`cmd4`) | **Yes**. There are four per-slot handlers. | Confirmed by disassembly. Command names are inferred. |
| `server.dll` `GetMaxSplitscreenPlayers()` | **No, returns 2**. It is one function and easy to hook. | Confirmed by disassembly |
| `client.dll` per-slot state (view, input, HUD, local player, prediction, effects) | **No**. It was compiled for 2 slots. | Confirmed for the local-player array and slot arithmetic. The full scope is inferred from the Alien Swarm SDK. |

**The core blocker** is the per-slot state in `client.dll`. If we make the server report 4, the engine will create slots 2 and 3. The client then fails in two ways:

1. **Out-of-bounds writes.** Loops bounded by the engine's slot list (`FOR_EACH_VALID_SPLITSCREEN_PLAYER`) index slots 2–3 into arrays that have only 2 entries. That corrupts whatever memory sits next to those arrays.
2. **Silently missing state.** Loops bounded at compile time (`for (hh = 0; hh < 2; ++hh)`) never set up the HUD, view, input or prediction for slots 2–3. Those slots are left with null or uninitialised state.

Only two practical routes would get past this:

- **(A) Binary-level relocation of every per-slot array and loop bound in `client.dll`.** This is a large, fragile, build-specific patch set. Many arrays live inside classes, so moving them also changes object layouts. A lower-bound estimate is about 90 arrays, about 105 fixed loops, and about 500 call sites that ask for the active slot. Every L4D2 update would break it.
- **(B) Writing a new `client.dll`.** This means rewriting L4D2's client game code. That is explicitly out of scope ("not a rewrite of L4D2").

Neither route is proven impossible. However, neither is a "small, maintainable extension". The recommended next milestone (section 9) is a cheap, decisive experiment that settles which way this goes before any real investment.

---

## 2. Environment and access

- Access to `D:\SteamLibrary\steamapps\common\Left 4 Dead 2` was **confirmed**. Everything was read-only: listings, hashing, string extraction, VPK reads and static disassembly.
- Build tested: `PatchVersion=2.2.4.3` and `NetworkVersion=2.1.0.0` (from `left4dead2/steam.inf`).
- All game binaries are **32-bit x86 PE**, with image base `0x10000000`.
- SHA-256 hashes and PE timestamps are in [research/build_fingerprint.txt](../research/build_fingerprint.txt).
- **All addresses in this document are specific to this build.** RVA = VA − `0x10000000`.

### Relevant binaries

| File | Role in split-screen |
|---|---|
| `bin/engine.dll` | Split-screen slot manager (`CSplitScreen` / `ISplitScreen`), `ss_map`, `ss_connect`, `connect_splitscreen`, `ss_disconnect`, the `svc_SplitScreen` / `net_SplitScreenUser` network messages, and `cmdN` routing |
| `bin/inputsystem.dll` | Dynamically loads XInput (`XInput1_4.dll` / `XInput9_1_0.dll`) and polls the pads |
| `left4dead2/bin/server.dll` | Game server. Reports the max split-screen count through `IServerGameClients` |
| `left4dead2/bin/client.dll` | Client game. Handles views, HUD, input to user command, the letterbox/FOV config, and `ss_splitmode` |
| `bin/gameui.dll` | Main menu. Has a split-screen direction drop-down (vertical, horizontal or default) and `host_writeconfig_ss %d` |
| `left4dead2/bin/matchmaking.dll` | Session layer. Has an `OnEngineSplitscreenClientAdded` hook |
| `bin/shaderapidx9.dll`, `shaderapivk.dll`, `dxvk_d3d9.dll` | Render back ends. This build ships Vulkan/DXVK paths, which is relevant to Phase 3. |

### Relevant configs and resources

- `left4dead2/cfg/splitscreen_on.cfg` and `splitscreen_off.cfg`: performance settings applied when split-screen turns on or off.
- `cfg/*_pc_ss.ekv` and `cpu_level_*_ss.ekv`: split-screen performance levels. `server.dll` references `cfg/cpu_level_%d_pc_ss.ekv`.
- `cfg/360controller.cfg`: binds pad 1 with `bind` and pad 2 with `cmd2 bind ...`. Only two pads are configured.
- In VPK `left4dead2/pak01`, the file ` /splitscreen_config.txt` (path root is a space) has exactly three layouts, all for two players: `nonwidescreen` (top/bottom, 8:3), `widescreen_horizontal_split` (32:9) and `widescreen_vertical_split` (8:9). See [research/raw/splitscreen_config.txt](../research/raw/splitscreen_config.txt).
- `scripts/hudlayout.res` positions HUD elements with `if_split_screen_left/right/top/bottom/horizontal/vertical`. These are two-player conditions, and there are no quadrant conditions. See [research/raw/hudlayout_splitscreen_conditions.txt](../research/raw/hudlayout_splitscreen_conditions.txt).

---

## 3. How the existing two-player split-screen works

### Confirmed for L4D2 (strings and disassembly of the shipped binaries)

- **`ss_map <map>`** is an engine command: "Start playing on specified map with max allowed splitscreen players." The engine also contains the format string `connect_splitscreen localhost:%d %d`. This means `ss_map` starts a local listen server and then connects N local users to it in one go.
- **`connect_splitscreen serverpublic:port serverprivate:port <# of players>`** connects several local users to a server together.
- **`ss_connect`** adds one more local user to a game that is already connected. Its error messages include "no more split screen player slots!", "not connected to game", "game does not support split screen" and "not supported when running -tools mode". It searches for the first free slot, starting at slot 1, and refuses if `slot >= max_splitscreen_players`. Code: VA `0x10195981`–`0x101959bb`.
- **`ss_disconnect [slot]`** removes a local user.
- Each local user is a **genuine server-side client and player entity**, not just a duplicated camera. The relevant names are `RemoveSplitScreenUser`, `OnEngineSplitscreenClientAdded`, the `ss_added` event, `NET_SplitScreenUser` (which tells the server which local user the following user-command data belongs to), and `SVC_SplitScreen`.
- **Command routing:** `cmd%d bind "%s" "%s"` and `cmd%d +jlook` in `engine.dll` mean that `cmdN <command>` runs a command in the context of local slot N−1. The engine has four nearly identical handlers at VA `0x1015a9b0`, `0x1015aa00`, `0x1015aa50` and `0x1015aaa0`. Each checks `max_splitscreen_players` against slot 0, 1, 2 and 3. If the slot is valid, the handler runs the command in that slot's context. If not, it prints `ignore: %d '%s'`. These are inferred to be `cmd1`..`cmd4`. The disassembly confirms the four-slot structure, but not the registered command names.
- **`in_forceuser`** (in both engine and client) forces keyboard and mouse input to a given slot. This is a debug aid.
- **`ss_splitmode`** and **`ss_verticalsplit`** (client) choose the two-player orientation. The client class `CSplitScreenLetterBox` knows only `SPLITSCREEN_NONWIDESCREEN_HORIZONTAL_SPLIT`, `SPLITSCREEN_WIDESCREEN_HORIZONTAL_SPLIT` and `SPLITSCREEN_WIDESCREEN_VERTICAL_SPLIT`.
- **Other client commands and convars:** `ss_teleport`, `ss_mimic`, `ss_debug_draw_player`, `r_RainAllowInSplitScreen`, `fps_max_splitscreen` (engine) and `ss_voice_hearpartner` (engine).
- **Per-slot UI resources:** the client formats `%s_ss%d` and uses fonts named `SplitscreenPlayer1` and `SplitscreenPlayer2`. Only two exist.

### Inferred from the Alien Swarm SDK (a public, L4D-derived engine branch)

The Alien Swarm SDK is used here as the closest public relative. Valve released it, and it comes from the same engine branch as L4D2. Its `eiface.h` contains comments marked `// TERROR:`, which is L4D's internal codename. Sources: [pancho7532/alienswarm-sdk](https://github.com/pancho7532/alienswarm-sdk) (a mirror of the original SDK) and [Valve Developer Wiki: Alien Swarm engine branch](https://developer.valvesoftware.com/wiki/Alien_Swarm_(engine_branch)).

- `public/tier0/basetypes.h` defines `MAX_SPLITSCREEN_CLIENT_BITS 2` and `MAX_SPLITSCREEN_CLIENTS (1 << 2) // 4`. This is the engine-wide ceiling, and the slot index is a 2-bit field.
- `public/inputsystem/InputEnums.h` sets `MAX_JOYSTICKS = MAX_SPLITSCREEN_CLIENTS`, which is 4.
- `game/shared/shareddefs.h` defines `MAX_SPLITSCREEN_PLAYERS`. This is the **game-DLL** compile-time constant. It is 1 in the ASW SDK, and in L4D2 it is evidently 2 (see section 4).
- `IServerGameClients::GetMaxSplitscreenPlayers()` carries the comment "1 == no splits, 2 for 2-player split screen". This is how the game DLL tells the engine its limit.
- `IVEngineClient` provides `GetActiveSplitScreenPlayerSlot`, `SetActiveSplitScreenPlayerSlot`, `IsSplitScreenActive`, `IsValidSplitScreenSlot`, `FirstValidSplitScreenSlot` and `NextValidSplitScreenSlot`.
- Client code is written with a **single "active slot" context**. `ACTIVE_SPLITSCREEN_PLAYER_GUARD(slot)` temporarily switches the active slot. Most per-player client state is then indexed by that slot: `C_BasePlayer::GetLocalPlayer(slot)`, render origins and angles, `CInput` per-user data, `kbutton_t` per-user state, prediction, HUD and so on.

The architecture is therefore: **one process, one listen server, N engine-side local clients, and one client DLL that renders and processes each slot in turn.** This is the right kind of architecture for the goal. It is native, genuine players in a single process, not multi-instance.

---

## 4. Where the two-player limit actually lives (verified)

### 4.1 Engine: clamps to 1..4. Not the limit.

`engine.dll` at VA `0x101223c1`–`0x10122405` (RVA `0x1223c1`):

```
call [IServerGameClients vtable + 0x44]   ; GetMaxSplitscreenPlayers()
cmp eax, 4 ; jle  -> else eax = 4          ; clamp high to 4
cmp eax, 1 ; jge  -> else eax = 1          ; clamp low to 1
mov [0x1042ffc4], eax
mov [0x1042ffc0], eax                      ; engine's max_splitscreen_players
; then: if "-tools" on command line -> force 1 ("Clamping split screen users to 1 due to -tools mode")
; else if > 1 -> print "Game supporting (%d) split screen players"
```

- The interface pointer at `0x106bb8c4` is the engine's `IServerGameClients`. It is loaded through the `ServerGameClients003` interface of `server.dll`. There are two load sites, at VA `0x101fcc7f` and `0x101fcca4`, and they set an internal version flag of 4 and 3 respectively.
- **Implication:** the engine has **4 slots built in**. It accepts whatever the game DLL asks for, up to 4. The global `0x1042ffc0` is read by `ss_connect`, the four `cmdN` handlers and roughly 35 other sites.

### 4.2 Server: `GetMaxSplitscreenPlayers()` returns 2

In `server.dll`, the `ServerGameClients003` interface is registered at VA `0x10588360`. Its factory returns the object `0x1076e3ac`, whose static vtable is at `0x1060cad4`. **vtable[17]** is at VA `0x100eec40` (RVA `0xeec40`):

```
mov eax, 2
ret
```

**Index cross-check:** in the ASW SDK this method is index 18. In L4D2 it is index 17, verified two ways:

1. The engine calls `[vtable + 0x44]`, and `0x44 / 4 = 17`.
2. vtable[16] is `ret 8`, which is an empty two-argument method. That matches ASW's `NetworkIDValidated(const char*, const char*)`, the method just before `GetMaxSplitscreenPlayers`.

L4D2's interface evidently has one fewer earlier method than ASW's.

**Implication:** this is the only place that tells the engine "2". It is trivially hookable, either by replacing the vtable entry at runtime or by wrapping the interface. **But changing it alone is unsafe**, for the reason in 4.3.

### 4.3 Client: compiled with `MAX_SPLITSCREEN_PLAYERS == 2`. This is the real limit.

Two direct confirmations in `client.dll`:

1. **Local-player array has exactly 2 entries.** `C_BasePlayer::GetLocalPlayer(int slot)` at VA `0x100634e0`:
   ```
   if (slot == -1) slot = engine->[vtable+0x1f8]();   ; GetActiveSplitScreenPlayerSlot
   return [0x10726bd8 + slot*4];                      ; no bounds check
   ```
   An iteration over this array (VA `0x1006386e`) uses `0x10726be0` as its end pointer. That is 8 bytes, which means 2 pointers. The next variable starts at `0x10726be0`, so writing slot 2 or 3 would overwrite unrelated data.
2. **Slot arithmetic is modulo 2.** `ss_teleport` (VA `0x10130f5b`) computes the "other" player as `(slot + 1) & 0x80000001` with a sign fix-up, which is `(slot + 1) % 2`. That matches ASW's `(nSlot + 1) % MAX_SPLITSCREEN_PLAYERS` with the constant set to 2. Another 24 instances of the same `% 2` idiom exist in `client.dll`. Not all of them are split-screen code.

**Index cross-check for `+0x1f8`:** this is index 126. ASW has `GetActiveSplitScreenPlayerSlot` at index 127, again one off, consistent with the server interface. The usage pattern (called when `slot == -1` inside `GetLocalPlayer`) matches the ASW source exactly. This is a strong inference, but not a proof.

### 4.4 Scope of the client-side change (inference: a lower bound from the ASW SDK)

Grepping the ASW SDK client and shared game code (`src/game/client`, `src/game/shared`):

| Pattern | Count |
|---|---|
| Arrays declared `[MAX_SPLITSCREEN_PLAYERS]` | 89 |
| Loops `< MAX_SPLITSCREEN_PLAYERS` | 105 |
| `FOR_EACH_VALID_SPLITSCREEN_PLAYER(...)` (engine-bounded loops) | 58 |

These are spread over 42 files, including `c_baseplayer`, `view`, `viewrender`, `viewpostprocess`, `view_effects`, `in_main`, `in_joystick`, `input.h`, `kbutton.h`, `prediction`, `hud`, `hud_locator_target`, `weapon_selection`, `c_gameinstructor`, `flashlighteffect`, `c_colorcorrection`, `c_soundscape`, `c_rumble`, `particlemgr`, `c_pixel_visibility`, `gamemovement`, `baseviewport`, `vgui_int`, `usermessages` and `achievementmgr`.

L4D2's client is larger than ASW's, because it adds the director HUD, survivor and infected UI, the game instructor, glows and so on. **The real count is likely higher.**

In L4D2's own `client.dll`, the **about 500 call sites** that load the engine-client pointer (`0x10735e3c`) and then call vtable `+0x1f8` within three instructions give an approximate number of places that query the active slot. Each of those places could index a per-slot array. This is an approximate static count, not an audit.

Many of these arrays are **class members**, for example `CInput`'s per-user data, `kbutton_t` per-slot state and prediction state. Enlarging them would change object sizes and field offsets throughout the DLL. That is what makes route (A) so expensive.

### 4.5 Input: `inputsystem.dll` already handles 4 XInput pads (confirmed)

- XInput is loaded dynamically (`XInput1_4.dll`, with `XInput9_1_0.dll` as a fallback). `XInputGetState`, `XInputSetState` and `XInputGetCapabilities` are resolved with `GetProcAddress`. The `XInputGetState` pointer is stored at `0x10021074`.
- The device-init loop at VA `0x10006230`–`0x10006243` runs `for (i = 0; i < 4; ++i)`, with a per-device stride of `0x90`.
- The poll loop at VA `0x10006250`–`0x10006342` calls `XInputGetState(i, ...)` for `i < 4`. It handles `ERROR_DEVICE_NOT_CONNECTED` (`0x48f`), which is the disconnection path.
- Joystick button codes are per-pad. ASW has `JOYSTICK_BUTTON_INTERNAL(nJoystick, ...)` with `MAX_JOYSTICKS = 4`. Together with the engine's `[joy %d]%s is unbound` message, this suggests each pad's buttons route to that pad's slot, which is why `cmdN bind` exists.
- **Implication:** controller enumeration and per-pad events for 4 pads exist below the client. The two-player limit in input is in the client (`CInput` per-user arrays, `in_joystick`). It is not in the input system.
- Steam Input (`SteamController008`) is also present in engine and inputsystem. Whether it changes XInput slot assignment on this PC is untested.

### 4.6 Other two-player assumptions found (smaller, data or UI level)

- `splitscreen_config.txt`: only two-player layouts, with FOV and viewmodel FOV per layout. **No 2×2 entry**, and the client parser enumerates only the three known modes.
- `hudlayout.res`: two-player positioning conditions only.
- Fonts `SplitscreenPlayer1` and `SplitscreenPlayer2`: only two.
- `360controller.cfg`: binds `cmd2` only. A `cmd3` or `cmd4` file would be trivial *if* those slots existed.
- `gameui.dll`: the split-screen direction drop-down only. There is no player-count choice.

---

## 5. Answers to the investigation questions (Section 3A of the brief)

1. **How does the hidden two-player mode work?** One listen server plus N engine-side local clients. Each is a real player entity. One `client.dll` processes and renders each slot under an "active slot" context. See section 3.
2. **`ss_map` and `connect_splitscreen`:** `ss_map` starts a local server and runs `connect_splitscreen localhost:<port> <max players>`. `ss_connect` and `ss_disconnect` add and remove one user mid-game. **Confirmed** from engine strings and code.
3. **Local player contexts:** engine `CSplitScreen` slots, numbered 0–3. On the client, they are slot-indexed arrays with a guard-switched active slot. **The engine side is confirmed. The client mechanism is confirmed for local players and inferred from ASW for the rest.**
4. **Is two players hard-coded?** Yes, in two places. It is a returned constant in `server.dll`, which is easy to change. It is also a compile-time array size and loop bound in `client.dll`, which is hard to change. **Confirmed.**
5. **Can a third or fourth player theoretically be instantiated?** At the engine level, yes, because the engine allows up to 4 slots. At the client level, not safely without route (A) or (B).
6. **Which subsystems impose the limit?** `server.dll` (the reported count) and `client.dll` (the per-slot state for view, input, HUD, prediction and effects). Not the engine, and not the input system.
7. **What kind of limit is it?** Mainly **player management and rendering/input state in the client game DLL**. Networking supports 4 slots on the wire: the slot field is 2 bits in ASW, and the engine clamp of 4 is consistent with this in L4D2. Rendering of more than 2 viewports also has no existing layout or config support, which is a smaller but real gap.

---

## 6. Approaches evaluated

| Approach | Verdict |
|---|---|
| Change the server return value to 4 only | **Unsafe**. Predicted to corrupt client memory as soon as slot 2 connects. Useful only as a controlled experiment (section 9). |
| (A) Server hook plus relocating every two-entry per-slot array in `client.dll` and widening its loop bounds | **Plausible but very expensive.** About 90+ arrays, many of them class members, which shifts the layout. It would have to be done by hand for this exact build and redone after every update. It cannot be called "minimal". |
| (A′) Server hook plus **slot multiplexing**: keep the client at 2 slots and swap per-slot state in and out each frame, so the client thinks it has 2 while the engine has 4 | **Speculative.** Avoids layout changes, but needs a complete inventory of per-slot state to snapshot. Any missed state cross-contaminates players. Not proven, and probably no smaller than (A). |
| (B) New `client.dll` built from an SDK | **Out of scope.** No L4D2 client source exists publicly. The ASW SDK client is a different game, so this would be a rewrite of L4D2's client. It violates the brief. |
| Multi-instance or Nucleus Co-op | **Excluded by the brief.** Not considered. |
| Using the leaked source code of another Source game to guide patches | **Not used.** Proprietary leaked code was not consulted. All references here are to Valve's public ASW SDK. |

---

## 7. Confirmed facts, assumptions, unknowns

### Confirmed (L4D2 binaries, this build)

- The engine clamps the split-screen max to 1–4 and stores it at `0x1042ffc0`.
- The engine has four slot-checked command-routing handlers.
- `server.dll` `IServerGameClients` vtable[17] returns 2.
- The client local-player array has 2 entries with no bounds check.
- Client slot arithmetic is `% 2`.
- `inputsystem.dll` initialises and polls 4 XInput pads and handles disconnection.
- `splitscreen_config.txt`, `hudlayout.res`, the fonts, `360controller.cfg` and `gameui` are all two-player only.

### Inferred (from the ASW SDK; same engine family, different game)

- The names `MAX_SPLITSCREEN_CLIENTS = 4` and `MAX_SPLITSCREEN_PLAYERS`, and their game-DLL versus engine roles.
- The per-slot array inventory and its rough size.
- `[engine+0x1f8]` is `GetActiveSplitScreenPlayerSlot`.
- The four engine handlers are `cmd1`..`cmd4`.
- The network slot field is 2 bits wide.

### Unknown (untested)

1. Whether PC two-player split-screen still works on this build (2.2.4.3, with the Vulkan/DXVK back ends). Community reports predate these updates.
2. Exactly how and where the client crashes or misbehaves when a third slot is admitted.
3. The real size of L4D2's per-slot client state.
4. Whether `matchmaking.dll` or `gameui.dll` impose their own two-player caps on session creation. Nothing was found, but nothing was proven either.
5. How the client computes viewport rectangles for more than 2 players, and whether engine or materialsystem render paths assume at most 2 views.
6. Steam Input's effect on XInput slot ordering.
7. The CPU and GPU cost of 4 views. This is not measurable until 4 views exist.

---

## 8. Technical blockers

- **Blocker 1 (critical): `client.dll` per-slot state is compiled for 2 players.** There is no public source and no configuration path. Extending it needs either a large build-specific binary patch set or a rewrite. Both conflict with the brief's preference for "smallest maintainable extension".
- **Blocker 2 (moderate): there is no layout or config support for 3–4 viewports** (letterbox modes, HUD conditions, fonts). This is solvable with code and data once Blocker 1 is solved.
- **Constraint: VAC.** Any hook or patch must run only with `-insecure` and offline, as the brief requires.

---

## 9. Recommended next milestone (Phase 2, entry experiments)

The goal is to **turn the biggest unknown into evidence cheaply** before committing to route (A). Every step below needs your approval, because launching the game writes to `left4dead2/cfg/config.cfg` inside the install. The proposal is to back up `cfg/` to the workspace before the first launch.

1. **Baseline (no code):** launch with `-insecure -novid -console` and run `ss_map c1m1_hotel` with 2 pads. This confirms that native two-player split-screen works on this build, and records the console output, including the "Game supporting (2) split screen players" line.
2. **Third-slot probe (minimal, reversible, runtime-only):** a small injected DLL (`-insecure`, offline only) that replaces `server.dll` `IServerGameClients` vtable[17] in memory so it returns 3. It does not touch any file on disk. Then run `ss_map`, followed by `ss_connect`, under a debugger. Record whether a third player entity spawns on the server and exactly where the client faults. This measures Blocker 1 directly.
3. **Decision point:**
   - If the client survives with only cosmetic or HUD issues, which would mean fewer engine-bounded loops than predicted, route (A) becomes realistic. We would then build a per-slot inventory from the crash sites.
   - If it corrupts memory immediately, as predicted, decide between investing in route (A) as a version-locked patch set, or stopping.

**What is needed from you for Phase 2:**

- Approval to launch the game. It writes `config.cfg`, so say whether you prefer a `cfg/` backup first.
- Approval for runtime injection, offline with `-insecure` only, for experiment 2.
- 2 XInput controllers for experiment 1, and 3–4 for later phases.
- A C++ toolchain on this PC. Visual Studio with 32-bit MSVC is preferred, plus a debugger (x32dbg or VS).

---

## 10. Method and reproducibility

The tools are in [tools/](../tools). They are read-only and use Python 3 plus `capstone` and `pefile`:

- `pe_strings.py <regex> <pe>...` lists ASCII and UTF-16 strings that match a pattern, with file offsets.
- `vpkls.py ls <regex> <dir.vpk>...` lists files in a VPK, and `vpkls.py x <dir.vpk> <path> <out>` extracts one.
- `xref.py <pe> <bytes-before> <string>...` finds code that references a string and disassembles the code around it.

Raw outputs are in [research/raw/](../research/raw), and the binary fingerprint is in [research/build_fingerprint.txt](../research/build_fingerprint.txt).

### External references

- Alien Swarm SDK mirror: <https://github.com/pancho7532/alienswarm-sdk>. Files used: `src/public/tier0/basetypes.h`, `src/public/inputsystem/InputEnums.h`, `src/public/eiface.h`, `src/public/cdll_int.h`, `src/game/shared/shareddefs.h`, `src/game/client/in_main.cpp`, `src/game/client/view.cpp`, `src/game/client/cdll_client_int.cpp`/`.h`, and the full `src/game/client` and `src/game/shared` trees for the counts.
- Reactive Drop public source (an ASW-derived game, used only to locate files): <https://github.com/ReactiveDrop/reactivedrop_public_src>
- Valve Developer Wiki, Alien Swarm engine branch: <https://developer.valvesoftware.com/wiki/Alien_Swarm_(engine_branch)>
- Community two-player PC split-screen setup (background only, not relied on): <https://github.com/liamh101/Left-4-Dead-2-PC-Splitscreen>, and Steam discussion <https://steamcommunity.com/app/550/discussions/0/4355625041393711999>
