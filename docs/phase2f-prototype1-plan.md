# Phase 2f: Prototype 1 implementation and safety plan

Date: 2026-11-20. **Plan only. No live memory patch has been applied.** Build 2.2.4.3 / exe 10097 (`research/build_fingerprint.txt`).

New tools this phase (all read-only):
- `tools/range_this_check.py`
- `tools/entity_classes.py`
- `tools/entity_factories.py`
- `tools/sweep_fields.py`

Outputs are in `research/phase2f/`.

## 0. Summary

- **Nothing is expanded in the running game yet.** The v1 patch list was only checked byte-for-byte in memory (Phase 2e). That check did not test semantics, and this phase found it is **not safe to apply**:
  - It would split one object (`0x10730218` together with `0x10732f5c`).
  - Three kbutton ranges are misaligned with the kbutton objects.
  - One range conflict is unresolved.

  v1 is marked DO NOT APPLY.
- **The engine is already 4-player capable.** It sets its split-screen maximum from `server.dll`'s `GetMaxSplitscreenPlayers`, clamped to 1–4 (`engine.dll 0x10122140`). No engine patch is needed for 3 or 4 players.
- **`server.dll` has 3 hard limits:**
  - the 2-player cap;
  - two code paths that only handle the second split player (`push 1`).
- **`client.dll` is where the work is:**
  - global per-player arrays, which can be fully moved;
  - one global object (`g_Input`), which can be moved whole;
  - per-player blocks inside objects (entities and singletons). These cannot be moved whole without touching hundreds of unrelated instructions.
- **Recommended design: "split storage".** Players 1–2 keep their original storage, untouched. Players 3–4 get new storage that only the slot-indexed instructions reach, through a slot ≥ 2 branch at the point where each index or pointer is created.
  - Nothing aliases another player's state.
  - The existing 1P/2P behaviour cannot change, because those code paths execute the original instructions.
- **Recommended way to show a third player:** a staged Prototype 1.
  - All storage is built for 4 players, but the server cap stays at 2 first. This shows the patches change nothing for 1P/2P.
  - Then the cap goes to 3.
  - Runtime tripwires guard the experiment: no-access pages on unused player-4 storage, canaries in dead storage, and integrity checks.

## 1. The remaining player-slot problem

### 1.1 Status of each kind of storage

| Status | Structures |
|---|---|
| **4-capable in the shipped binaries (no change needed)** | Engine `CSplitScreen` and split max (clamp 4); inputsystem (4 XInput pads, Phase 1); tier1 per-player ConVar clones (`client.dll 0x103d4660` builds `"%s%d"` copies, loop `cmp esi,4` at `0x103d4710`); `g_ScreenSpaceBounds[4]` and the 2×2 layout code (`VGUI_UpdateScreenSpaceBounds 0x101b3450`, cases 1–4) |
| **Ready to apply (address references and bytes verified in memory, Phase 2e)** | 65 global per-player arrays (v1 ranges, excluding the 5 found unsafe and the 1 open conflict below). `g_Input` move (4 refs). Server cap immediate. 72 loop-bound immediates (after re-checking that the storage each one touches is covered) |
| **Found unsafe in v1 this phase** | `0x10730218` + `0x10732f5c`: one object at least 0x2d4c bytes long, with per-player members at `+0xc` (stride 0x3c) and `+0x2d44`; redirecting would move `this`. kbutton ranges `0x10759f58`, `0x10759f70`, `0x1075a050`: code uses `this=0x10759f58/0x10759f70/0x1075a060`, so ranges must be whole 0x18-byte kbutton objects. `0x10759f00`/`0x10759f10` overlap |
| **Not expanded, needs new storage plus code** | Entity per-viewer fields; `CViewRender`; `C_SoundscapeSystem`; the object at `0x10730218`; the `CPrediction` member block; `CUserMessages` handler sets; 4 stack-frame loops; achievement manager; server visibility (`push 1`) |

### 1.2 Inventory of per-player storage still built for 2

Abbreviations: SI = slot-indexed site; TBD = to be determined.

| # | Structure | Where | Evidence | Needs | Fix mechanism |
|---|---|---|---|---|---|
| 1 | Entity fade per viewer (C_BaseAnimating level, so all animated entities) | `+0x764..0x78b` | 19 SI in `0x1006dbc0`/`0x1006dd20` (observed-target fade, called from TerrorClientMode) | side table keyed by entity handle, or guard | M4 / M7 |
| 2 | Flashlight per viewer (C_BasePlayer) | `+0x14d8` b[2] | 7 SI in 3 functions | tail storage | M6 + M4 |
| 3 | C_CSPlayer per-viewer flags | `+0x1948..0x194d` | 5 SI | tail | M6 + M4 |
| 4 | C_CSPlayer frame stamp | `+0x1574` i[2] | 1 SI | tail | M6 + M4 |
| 5 | C_CSPlayer per-viewer nodes/handles | `+0x19dc..0x1a17` (stride 0xc) | 5 SI (`0x10226130`), unlink loops `0x102270e0` | tail + list-node init | M6 + M4 |
| 6 | C_TerrorPlayer frame stamps | `+0x1ba8..0x1bb3` | 2 SI; exact layout TBD (§8 S7) | tail | M6 + M4 |
| 7 | C_TerrorPlayer name label | `+0x2810..0x283f` (stride 0x18) | 6 SI, 40 in-function hits | tail | M6 + M4 |
| 8 | C_TerrorPlayer per-viewer handles/nodes | `+0x28c8..0x2917` (stride 0xc) | `0x1025dce0(slot)`, unlink loops `0x1025f5d0` | tail + node init/unlink | M6 + M4 |
| 9 | Witch / player stamps | `+0x1300..0x1307`; `+0xccc` (C_BaseFlex level) | 2 + 1 SI; owner class per site TBD | tail (Witch, players) or side table | M6 / M4 |
| 10 | `CViewRender` (`g_ViewRender` 0x107c64e0) | `+0x4` `m_UserView[2]` (0xd0), `+0x41c/0x420` (8), `+0x444` (0x18) | 85 SI; 409 derived accesses in 4 functions | side storage for players 3–4 | M4 |
| 11 | `C_SoundscapeSystem` (0x10733778) | `+0x30` [2]×0xa8, mid-object | 13 SI in 10 functions | guard in P1; M4 later | M7 → M4 |
| 12 | Object at `0x10730218` (owner H: called from CHLClient) | `+0xc` [2]×0x3c and `+0x2d44` f[2] | 6 SI, plus absolute sites in `0x10094dc0` | side storage | M4 |
| 13 | `CPrediction` member block | `this+0x18` stride 0x14 (vf15 `0x1017a8d0`) | 1–2 SI; object TBD (§8 S4) | side storage or enlarge | M4 / M5 |
| 14 | `CUserMessages` handler set | heap object 0x30; `CUtlVector m_Handlers[2]` at `+0x8` (stride 0x14) to the object's end | `HookMessage 0x101ac240` indexes by active slot; dtor `0x101ac000` | enlarge allocation to 0x58, ctor/dtor counts 2→4; allocation site TBD (§8 S5) | M5 |
| 15 | Local CUtlVector filled by `0x10230890` | read at index i in `0x101b37cd` | SPLIT_GATED_OBJECT | filler must yield 4 | TBD (§8 S6) |
| 16 | 4 stack-frame loops | `0x100dae8a`, `0x102c7472`, `0x102f730e`, `0x10325a16` | loop-indexed only (no SI) | leave at 2: players 3–4 skipped, documented | M7 (disabled) |
| 17 | Achievement manager | member arrays (`+0x2b6`, `+0x40` stride 0x1c) | loop-indexed only; no SI found | guard players ≥3 out of achievement registration, or expand | M7 / M5 |
| 18 | 23 MEMBER_PAIR_UNPROVEN loops | various | no SI found | leave at 2; runtime watch | — |
| 19 | Server visibility / transmit | `server.dll 0x100f24a0` (`CServerGameClients::ClientSetupVisibility`, vf8), `0x1016b380` (`CBaseMultiplayerPlayer` vf345) | `push 1` = second split player only | add players 3–4 (detour) | M8 |
| 20 | Server cap | `server.dll 0xeec40` `mov eax,2` | `GetMaxSplitscreenPlayers` | 2→3 (P1), 4 later | immediate |

Withdrawn this phase:
- **Earlier clamping/aliasing (type (d)):** withdrawn. Nothing in this plan maps player 3 or 4 onto player 1 or 2.
- **Four "unresolved" loops (`0x1017de30` family):** these are prediction-copy types ("Sorted %s for copy type…"), not players.

### 1.3 Accesses that could still corrupt memory unnoticed

- **Scanner recall.** Per-player storage indexed by a value the slot scanner can't track would be missed.
  - The completeness sweep (`research/phase2f/field_sweep.json`) lists every instruction touching each in-object block.
  - Most untracked hits are fixed-offset accesses to players 1–2, which stay valid under split storage, or unrelated classes reusing the same offset.
  - The ones that matter are untracked hits inside functions that also do slot-indexed access. Those must be read before P1.2 (§8 S7/S8). Counts: about 409 in 4 `CViewRender` functions, 40 in 2 label functions, about 30 elsewhere.
- **Pointer-stepping loops over 2-element member arrays** (MEMBER_PAIR, stack frames). These are safe: they never reach players 3–4. Their effect is missing functionality for players 3–4, which is listed.
- **Allocations outside factories.** A player-class object created without a patched factory would lack the tail. A static check (S7) and a runtime size check (§4.4) are both required.

## 2. Fix mechanisms

| ID | Mechanism | Used for | Why safe |
|---|---|---|---|
| M1 | Move a global array (every absolute reference + end pointer redirected to new 4-entry storage) | 65 global ranges (plus rebuilt kbuttons) | All references found from the `.reloc` table; old storage becomes dead and gets a canary |
| M2 | Move a whole object (`g_Input`, 0x370 bytes) | `g_Input` | 4 refs; tail unused (verify at runtime) |
| M3 | Loop-bound immediate 2→4 | 72 SPLIT_SAFE loops | Each loop's storage is covered by M1/M2/M4/M5 |
| M4 | **Split storage:** a branch at the point where each slot index or pointer is created. Slot < 2 runs the original instruction; slot ≥ 2 uses new storage | in-object blocks (entities, singletons) | Players 1–2 run original code; fixed-offset accesses stay valid. Each derived `[ptr+off]` access must trace back to a branched site (asserted by the generator from the scanner's taint chain) |
| M5 | Enlarge a heap object whose per-player array is at its end, plus ctor/dtor counts | `CUserMessages` handler sets | Layout before the array is unchanged |
| M6 | **Entity tail:** enlarge every player-class allocation; player 3–4 copies live at a fixed tail offset T ≥ 0x2950 | rows 2–9 | Allocator `0x10042ac0` zero-fills (`memset`), so the tail starts at 0 |
| M7 | **Guard:** a function returns early when the slot it actually uses is ≥ 2. Only for functions whose results callers don't read | soundscape (P1), possibly fade | Disables, never aliases; every guard has a hit counter |
| M8 | Server detour adding split players 3–4 to visibility/transmit | rows 19 | New code in the runtime DLL |

**Why not move in-object blocks whole:**
- The sweep found 1,251 instructions touching `CViewRender`'s per-view displacement range in 80 functions, and 283 touching the fade offsets in 69 functions. Most are fixed-offset or unrelated.
- Moving whole blocks would require classifying all of them correctly. Split storage only requires the slot-indexed ones.

**Entity tail detail:**
- **Allocation sites** (`push SIZE; call 0x10042ac0`, from `research/phase2f/entity_factories.json` and manual reading):

  | Class(es) | Size | Site |
  |---|---|---|
  | C_TerrorPlayer | 0x2940 | `0x1025f589` |
  | C_SurvivorBot | 0x2948 | `0x102d5889` |
  | Tank, Boomer, Smoker, Hunter, Charger, Spitter, Jockey | 0x2940 | `0x103189d9`, `0x10318a79`, `0x10318b19`, `0x10318bb9`, `0x10318c59`, `0x10318cf9`, `0x10318d99` |
  | C_CSPlayer | 0x1a80 | `0x102262b9` |
  | C_BasePlayer | 0x1850 | `0x1006a259`, `0x1006a2a5` (second site to confirm) |
  | C_Witch | 0x1310 | `0x10317c09` |
  | C_Infected | 0x12e8 | `0x10316ac9` |

- **Tail placement:** T = 0x2950 for all player classes, so every player object grows to T + tail.
- **Witch:** gets its own tail if its rows are confirmed.
- **C_BaseAnimating-level blocks** (rows 1 and 9 `+0xccc`): no tail. Use a side table in the runtime DLL, or guard them in P1.

## 3. Architecture

- **`l4d2_4p.dll`** (32-bit C++, new):
  - Loaded into the game before `client.dll`/`server.dll`.
  - Registers a DLL load notification (`LdrRegisterDllNotification`) and patches each module when it is mapped and relocated, before its `DllMain`.
  - Checks every expected byte before writing (as in the dry run). On any mismatch it patches nothing and logs.
  - Owns the new storage, the side tables, the guards and the server detours.
  - Runs instrumentation:
    - per-site hit counters by slot;
    - canaries;
    - no-access pages;
    - a 1 s integrity thread;
    - a log file in the testbed.
  - Refuses to patch unless the command line contains `-insecure`.
- **Patch spec generator** (Python, extends `build_patchlist.py`): produces `patchspec_p1.json`.
  - Each entry: site, expected bytes, replacement or trampoline machine code, fixups, dependencies, validation probe.
  - Trampolines are generated offline from the known instruction forms. Each one is checked by disassembling it with capstone and comparing it to the original instruction (same operation, only the address changed). This avoids third-party hooking libraries.
- **Launcher** (extends `tools/dryrun_launcher.py`):
  - starts the testbed copy suspended with `-insecure`;
  - injects the DLL;
  - at each entry stop, verifies the patched image equals file + relocations + spec;
  - keeps the tripwire debugger attached during tests;
  - terminates the process on any trigger (§4.6).
- **Timing is unverified.** The DLL-load-notification timing (patch before `DllMain`) is the expected behaviour, not yet observed. P1.0 confirms it with the existing entry stop.

## 4. Prototype 1

### 4.1 Objective

Show that a **third player context is independent**, while the storage is built for 4:
- own controller;
- own survivor;
- own camera view;
- own input, prediction and view state.

The server cap goes to **3**, not 4: smaller blast radius, and layout case 3 already exists. Player 4's storage exists but is kept no-access. Any touch is a defect and stops the test.

### 4.2 Stages and exact patch groups

| Stage | Patch groups applied | Server cap |
|---|---|---|
| **P1.0 Verify-only** | DLL injected, verifies expected bytes, applies nothing | 2 |
| **P1.1 Storage, no 3rd player** | M1 (65 ranges, plus the rebuilt kbutton objects from S1/S2), M2 `g_Input`, M3 (72 immediates), M4 (all slot-indexed sites of rows 2–10, 12, 13), M5 (row 14), M6 (allocation sizes for the player factories and Witch), M7 guards (row 11 soundscape; row 1 fade unless implemented; row 17 achievements), M8 detours (inactive at cap 2). Player 3 and 4 storage pages **no-access** | 2 |
| **P1.2 Third player** | Same as P1.1; player-3 storage pages read/write, player 4 stays no-access; server cap immediate `b802000000c3 → b803000000c3` | 3 |

The exact per-site list is generated as `patchspec_p1.json`. Before any runtime use it is reviewed and approved, with counts matching this table.

Dependencies:
- M3 immediates require their loop's storage group.
- M6 sizes must be in place before any player entity exists. That holds, because patching happens at module load.
- M4 entity sites require M6.
- The server cap requires everything else.

### 4.3 Supported in P1 vs intentionally not

| Supported for player 3 | Not supported (documented, never aliased) |
|---|---|
| Split user creation (`connect_splitscreen localhost 3`), own server player entity | Player 4 |
| Own controller input (`g_Input` per-user, kbuttons, per-player ConVars) | Soundscape DSP for player 3 (guarded) |
| Own client mode (TerrorClientMode #3), prediction, view setup, 3-way layout | Observed-target fade for player 3 (guarded, unless side table done) |
| Per-viewer entity state (flashlight, labels, flags, stamps) | Achievements for player 3 (guarded) |
| HUD message hooks | Functions with 2-entry stack arrays (`0x100da4f0`, `0x102c7410`, `0x102f7220`, `0x10325670`) skip player 3; purpose to be named in S14 |
| Server visibility for player 3 (detour) | HUD quadrant conditions (`0x101e1680`): player 3 HUD may be mis-positioned |
| | 23 MEMBER_PAIR objects process players 1–2 only |

### 4.4 Validation per modification

| Group | Static (generator) | Load time (DLL) | Runtime |
|---|---|---|---|
| M1 | Every reference from `.reloc`; no range used as `this` (`range_this_check.py`); no `this+off` path reaches a range (S1 recheck) | Each slot holds target+delta before rewrite | Canary in old storage, checked every second; any change stops the test |
| M2 | 4 refs | Same | Write-watch (debug register) on the old `g_Input` tail |
| M3 | Same-function, last-write, no duplicate address (builder asserts) | Expected bytes | — |
| M4 | Trampoline disassembles to the same operation; every derived access traces to a branched site | Expected bytes | Per-site hit counter by slot. Players 3–4 pages no-access in P1.1 (any hit stops the test); in P1.2 hits must come only from player 3 |
| M5 | Allocation size and counts | Expected bytes | Object size check on first `HookMessage` per message |
| M6 | All player factories patched; no other allocator of player vtables | Expected bytes | On player entity creation, read the heap block size (`g_pMemAlloc` `GetSize`) ≥ T + tail |
| M7 | Guarded function's callers don't use its result | — | Guard counter. Hits allowed only from player ≥ 3 in the listed functions |
| M8 | Detour prologue bytes | Expected bytes | Player 3 sees entities near player 3 when far from player 1 |

### 4.5 What counts as success

A clean launch is not success. P1.1 and P1.2 succeed only if every check below holds.

**P1.1:**
1. 1-player and 2-player sessions behave as the unpatched baseline: same menus, map load, controls and views.
2. Zero player-3/4 storage hits, zero guard hits, all canaries intact.
3. Integrity checks clean for 15 minutes.

**P1.2:**
1. The engine reports 3 split users.
2. The server has 3 distinct human `CTerrorPlayer` (distinct entity index and userid).
3. **Input matrix:** for each pad k = 1..3, moving only pad k moves only survivor k, measured from entity origins sampled by the DLL.
4. **View matrix:** viewport k's view origin equals survivor k's eye position, and the three differ.
5. **State isolation:** player 3's storage addresses are distinct from players 1–2 for every row of §1.2; the player-3 copies change while the player-1/2 copies keep their own values; player-4 pages untouched.
6. A 15-minute scripted session: move, shoot, use item, incap/revive, one map change. No exception, no heap validation failure (periodic `HeapValidate` on the process heaps plus allocator checks), no tripwire.
7. All guard and counter logs are explained.

### 4.6 Immediate termination triggers

The launcher calls `TerminateProcess`, which also avoids a clean-quit config write, and keeps the logs. Triggers:
- any access violation, heap corruption, or stack-buffer-overrun exception in a game module (first chance included, unless on a known-benign list from the baseline run);
- a canary modified, a no-access page touched, or a guard page hit;
- integrity thread finds a patched or verified byte changed;
- a slot value ≥ the cap, or outside 0..3, at any trampoline or guard;
- a guard hit outside the guard list, or from player < 3;
- the session is secure / not `-insecure`, or a non-local server appears in `status`;
- a write to the original installation detected by the manifest check.

## 5. Installation and test isolation

**Files the game writes** (observed in Phases 2/2e):
- In the install:
  - `left4dead2/cfg/config.cfg`, `serverconfig.vdf`, `stats.txt`, `voice_ban.dt`, `demoheader.tmp`;
  - `console.log` (with `-condebug`);
  - crash `*.mdmp`, `debug.log`, `steam_appid.txt`.
- **Outside the install (Steam Cloud):** `Steam/userdata/<id>/550/remote/cfg/config.cfg`, spray files, `remotecache.vdf`.
  - The dry run's config change is already synced to the cloud: `syncstate 1`, uploaded at the run time.
  - The change is two cosmetic lines (bind name `START`→`JOY8`, player name).

**Measures:**
1. **Testbed copy.** Copy the whole install (14.0 GB; D: has 734 GB free) to a separate folder. All tests run from the copy. The original install is never launched by the tools again. The copy holds Valve binaries, so it must stay outside anything versioned or shared.
2. **Steam Cloud.** You switch Steam Cloud off for L4D2 during tests (Steam → Left 4 Dead 2 → Properties → General). This is your own setting; the tools won't change it. In addition, `userdata/<id>/550` is backed up before and restored after each run.
3. **Isolated test config.** The testbed uses its own `cfg`. Runs end with `TerminateProcess` after the checks, so the game doesn't write config on quit.
4. **Rollback tool** (`tools/install_guard.py`, built in P1.0):
   - snapshot: file list with sizes and mtimes for the original install; SHA-256 of every `.exe`/`.dll` and every file under 1 MB; tar of `cfg/`, root text files and `userdata/.../550`;
   - verify: before and after every run;
   - restore: from the tar on any difference.

   The existing backups stay: `backup/cfg_backup_2026-11-20.tar` and `backup/cfg_backup_2026-11-20_dryrun.tar`.
5. **Binaries unchanged.** Testbed binaries are hash-checked against the fingerprint at every launch. All changes are in process memory only.
6. **Offline / VAC.** The launcher and the DLL both refuse to run without `-insecure`. Runs use `+sv_lan 1` and local split-screen only. Never run against VAC-secured servers.

## 6. Architecture check beyond client.dll

| Component | Finding |
|---|---|
| engine.dll | Split max = clamp(server value, 1, 4) (`0x10122140`). 43 loops bounded by 4 (`CSplitScreen` etc.). The 20 bounded by 2 are network channel / spatial / other, with no split context |
| server.dll | 2-player cap (`0xeec40`) and the only two calls to `GetSplitScreenPlayerForEdict` (engine vf117), both with constant slot 1 (`0x100f264b`, `0x1016b3e3`). No split-screen netprops |
| matchmaking.dll | Two loops bounded by 2, neither split: a string pair and a 2-value profile entry. Offline split sessions still need runtime confirmation |
| gameui / vgui2 / vguimatsurface / inputsystem | No split-related loops bounded by 2 |
| client.dll | Tier1 SS ConVars ×4; screen bounds and layout ×4; everything else in §1.2 |

## 7. Unresolved technical risks

1. **Scanner recall.** Per-player storage reached only through untracked values. Mitigation: S7/S8 reading, no-access pages, canaries.
2. **DLL-notification timing.** Must be confirmed in P1.0.
3. **Player objects created outside factories.** Mitigation: the M6 runtime size check.
4. **Witch/player ambiguity at `+0x1300`, `+0x1ba8` layout, and `+0xccc` ownership.**
5. **Matchmaking and session code for 3+ local users** (offline lobby, slot→controller assignment): untested.
6. **HUD:** quadrant conditions, plus HUD elements assuming 2 players in layout files (`scripts/hudlayout*.res` conditions; Phase 1 raw).
7. **Performance:** 3 views.
8. **Server:** maxplayers / survivor-bot replacement for 3 humans; to be checked at P1.2.
9. **Build lock-in.** Everything is tied to build 10097; a Steam update stops the DLL by design (expected-byte checks).

## 8. Static work left before building `patchspec_p1` (no runtime)

> **Done in Phase 2g** (`docs/phase2g-static-resolution.md`). Changes to this plan:
> - the rumble manager (`0x10730218`) is M4;
> - the four stack-frame loops are not per-player;
> - the guards are G1–G4 (soundscape `0x1009e2d0`/`0x1009c6f0`, fade `0x1006dbc0`/`0x1006dd20`), and achievements need no guard;
> - the `0x1300`/`0xccc` and `0x1574`/`0x1ba8` rows are two draw-stamp arrays (Witch `+0x1304`, TerrorPlayer `+0x1bac`) seen through secondary vtables.

| # | Item |
|---|---|
| S1 | Rebuild the kbutton table as whole 0x18-byte objects from the `push offset` arguments of KeyDown/KeyUp (`0x10131160`/`0x101311f0`) |
| S2 | Resolve the `0x10759f00`/`0x10759f10` conflict |
| S3 | List the split-storage sites for the `0x10730218` object |
| S4 | Identify the `CPrediction` vf15 block owner and its sites |
| S5 | Find the `CUserMessages` handler allocation site and constructor |
| S6 | Read the `0x10230890` filler |
| S7 | Classify entity sites: 50 slot-indexed plus about 70 in-function untracked; settle the row 6/9 layouts; scan for player-class constructors called outside factories |
| S8 | Pick the `CViewRender` trampoline points (index-creation sites) and run the taint-chain assertion over the 409 derived accesses |
| S9 | Check that achievements have no slot-indexed access |
| S10 | Design the server detours from the `0x100f2654` block |
| S11 | HUD conditions function `0x101e1680` |
| S12 | Find the controller-to-player-3 assignment path |
| S13 | Confirm the guarded functions' return values are unused by callers |
| S14 | Name the 4 stack-frame functions |

## 9. Decisions and approvals needed before P1.0

1. **C/C++ toolchain.** Recommended: LLVM-MinGW portable (i686 target, GitHub `mstorsjo/llvm-mingw` release zip, a few hundred MB, no system installer). Alternative: Visual Studio Build Tools from Microsoft (multi-GB installer). The exact file and size will be confirmed before download.
2. **Third-party code.** Recommended: none. Trampolines are generated in Python and verified with capstone, which is already installed.
3. **Testbed location** for the 14 GB copy, e.g. `D:\L4D2-4P-testbed\`, kept out of the workspace because it holds Valve binaries.
4. **Steam Cloud off for L4D2** during tests. This is your action.
5. **Restoring `config.cfg`** (local and cloud) to the pre-dry-run version: your decision. The change is cosmetic.
