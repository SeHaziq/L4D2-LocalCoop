# Phase 2b — Static Analysis of Two-Player Assumptions (client.dll and other modules)

Date: 2026-11-20
Build: L4D2 PatchVersion 2.2.4.3, exe build 10097. Hashes are in [research/build_fingerprint.txt](../research/build_fingerprint.txt). Image base is `0x10000000` for every DLL, so RVA = VA − `0x10000000`. **Every address in this document is valid only for this build.**

Scope: static analysis only. In this pass, nothing ran against the game process and no game file was touched.

Raw data is in [research/phase2b/](../research/phase2b/). Tools are in [tools/](../tools/): `slotscan.py`, `slotscan_extra.py`, `relocrefs.py`, `pe32.py` and `label_arrays.py`.

---

## 0. Summary

- **Where the limits are.** The two-player limit is spread across `client.dll` in five forms:
  1. fixed 2-entry global arrays;
  2. 2-element static object arrays;
  3. 2-entry arrays embedded inside larger objects, including game entities;
  4. loops compiled with a bound of 2;
  5. code where the compiler unrolled those loops.

  `server.dll` has one important assumption: split-screen visibility (PVS) merging only for slot 1. The engine, input system, matchmaking, gameui and vgui show no two-player assumptions on the split-screen paths.
- **The 2×2 layout is already shipped.** `client.dll` contains the full 1/2/3/4-player screen layout switch, `VGUI_UpdateScreenSpaceBounds` at `0x101b3450`. Its 4-player case is exactly the requested top-left / top-right / bottom-left / bottom-right grid. Its bounds array is already sized 4. The function is unreachable for 3–4 players only because the client's slot iterator is capped at 2.
- **Most fixes are mechanical, a minority are not.** Most of the work is mechanical: redirecting arrays to larger storage and changing immediate loop bounds. A smaller set of items needs new code, chiefly arrays embedded in `g_Input`, `CViewRender` and entity classes, plus the server visibility merge. That set decides feasibility.
- **Verdict: still conditionally feasible.** No hard blocker was found: every two-player site identified so far has a credible fix. The scope is large: roughly 50 array ranges, 70–110 loop bounds, 15–25 structures needing code changes, and 2 server sites. These counts are lower bounds. The work is locked to this exact build.
- **Implementation-freedom question.** VPK/config changes and SourceMod/Metamod cannot reach this problem. The fix must be in-process native patching of `client.dll`, applied *before* its static constructors and `CHLClient::Init` run. `server.dll` needs a small additional patch. Details are in section 4.

---

## 1. Inventory of discovered two-player limitations

Confidence labels:
- **C** — confirmed by disassembly.
- **C-ASW** — confirmed in L4D2's binary and matched to a named ASW SDK source construct.
- **P** — probable: the scanner hit is plausible but has not been checked by hand.
- **H** — hypothesis.

### 1.1 Crash path (Phase 2), traced in full

| Item | Address | Layout / evidence | Conf. |
|---|---|---|---|
| `CInput::ExtraMouseSample` (IInput vf4) | `0x10133f60` | The function that crashed in Phase 2. | C-ASW |
| `static CUserCmd dummy[2]` | `0x1075afe8`, stride `0x58` | Initialised by `ecx=1 … dec; jns`. Slot 2 writes past its end. | C |
| `g_Input` (`CCSInput` static object) | `0x107b23d0` | vtable `0x105a3b74`, installed by static init at `0x1050d53f`. Object size is at most `0x1d8`; the next object, at `0x107b25a8`, is the **`sv_showimpacts` ConVar**. | C |
| `CInput::m_PerUser[2]` (`PerUserInput_t`) | `g_Input+0x34`, stride `0xcc`, ends at `+0x1cc` | Accessed by vf2/3/4/7/8/9/11/28/45 and helpers. Slot 2 lands in `g_Input`'s tail and then the `sv_showimpacts` ConVar. | C |
| Per-user command buffers | `m_PerUser[i]+0xb8` (`m_pCommands`) and `+0xbc` (`m_pVerifiedCommands`) | Heap-allocated in `CInput::Init_All` (`0x10134a20`), in a loop with `[ebp-8]=2 … dec; jne`. Allocation sizes are `0x3394` = 4 + 150×`0x58` and `0x35ec` = 4 + 150×`0x5c`. **These are never allocated for slots 2–3.** | C |
| User-command network path | `CInput::vf5..vf8` (Write/Encode/DecodeUserCmd, GetUserCmd) | Takes `nSlot` from the engine and indexes `m_PerUser[nSlot]`, so it would dereference a null `m_pCommands` for slot 2. **This is the guaranteed next fault after the Phase-2 crash.** | C (vf8 access seen) / P (vf5–7) |
| `g_pClientMode[2]` | `0x107b1b8c`, stride 4 | Read by `GetClientMode()` at `0x10228210`. Filled by `CCSModeManager::Init` (`0x10228500`) in a loop with `cmp esi, 2`. The fullscreen client mode is at `0x107b1b88`. | C |
| Client-mode objects | `0x107c3240`, 2 × `0x148` (`TerrorClientMode`) | Constructed by static init at `0x10512d20` (`mov edi,1 … dec; jns`, ctor `0x10273dd0`). The destructor is registered with `atexit` (`0x105254f0`). `GetClientModeNormal` is at `0x1026edc0`. | C |
| `C_BasePlayer::s_pLocalPlayer[2]` | `0x10726bd8`, stride 4 | `GetLocalPlayer(slot)` at `0x100634e0` has no bounds check. Loop end pointer is `0x10726be0`. | C |

### 1.2 Global per-slot arrays (scanner inventory, client.dll)

- **97** distinct global array keys, merging into **53** contiguous ranges.
- **490** relocated references point into those ranges.
- **235** further references point exactly at a range end. Each of those is either a loop end-pointer or simply the next variable, and must be classified one by one.
- Size bound (distance to the next referenced address):
  - **80** arrays: at most 2 entries;
  - 12: at most 3;
  - 5: at most 4.

  The full table is in [client_arrays_labeled.md](../research/phase2b/client_arrays_labeled.md) and [client_slotscan2_extra.json](../research/phase2b/client_slotscan2_extra.json).

Identified groups:

| Subsystem | Arrays (base, stride) | Owner / evidence | Conf. |
|---|---|---|---|
| Input: key buttons | About 24 `kbutton_t` globals in `0x10759d78`–`0x1075a0b8`. Each is 2 × `0xc` (`{down[2], state}`), so the whole object *is* the per-slot array. | Accessed by `CInput::GetButtonBits` (vf2), `KeyDown` (`0x101311f0`) and `KeyUp` (`0x10131160`). | C-ASW |
| Input: `in_impulse[2]` | `0x1075a0b0`, stride 4 | Written by the `impulse` ConCommand handler at `0x10132f74` as `[slot*4 + 0x1075a0b0]`. This matches ASW `in_impulse[MAX_SPLITSCREEN_PLAYERS]`. | C-ASW |
| Input: misc | `0x1075a090` (stride `0xc`), `0x1075afc8` (stride 8, `cl_mouselook`), `0x10759d54` (stride 8, `joy_*`), `0x10759cd0` (stride 8) | in_main / in_joystick / in_mouse | P |
| View | `g_vecRenderOrigin`/`Angles`/`Forward`/`Right`/`Up` and the previous-frame copies at `0x107a25d8`–`0x107a267f` (each 2 × `0xc`) | Accessors at `0x101b9c00`–`0x101b9cc0`, which match `MainViewOrigin(nSlot)` and its siblings. | C-ASW |
| View render | `0x107a51e0` (`0x4c`) | `CViewRender::RenderView` (`0x101c81a0`) | P |
| View effects | `0x107a2ce0` / `0x107a2cec`, 2 × `0x50` | `CViewEffects` (static object array, see 1.3) | C |
| Post-processing | `0x107a349c`–`0x107a34d4` (8 small arrays) | `CEnginePostMaterialProxy` | P |
| Screen layout | `g_ScreenSpaceBounds` at `0x107a2020`, `vrect_t` = `0x14`, **4 entries**; `g_TrueScreenSize` at `0x107a2070` | `VGUI_UpdateScreenSpaceBounds` (`0x101b3450`) and `VGui_GetPanelBounds` (`0x101b2c60`). **Already 4-sized: not a limitation.** | C |
| VGUI | Viewport pointers `0x107a6b60` (stride 4, 2 entries); root panels `0x107b46a0` (stride 4, 2 entries: "CounterStrike Root Panel" / "Fullscreen Root Panel"); `CIconPanel` `0x107a6d38`; locator `0x107c9308`; scheme/stats `0x107ca548`; radial menu `0x107c97ac` / `0x107c97b0` | Found through the strings and RTTI classes of the accessing functions. | P |
| HUD | `0x10757740`, 2 × `0xa8` (static object array, ctor `0x10111190`) | Accessed by `CHud*` element code; probably `gHUD[]`. | P |
| Game instructor | `0x1072cec0`, 2 × `0x114` | `c_gameinstructor.cpp` | P |
| Prediction | `0x10724b4c` / `0x10724b54`, 2 × `0x1c` (static array); accessor `0x100418a0`, which has 30 callers | `CPrediction` / `ReinitPredictables` | P |
| Weather | `0x107a7a78` (stride 4, 2 entries) | `CClient_Precipitation` (`c_effects.cpp`) | P |
| Soundscape | `0x107337a8`… (`0xa8`; the object holds per-slot data at `+0x30`) | `C_SoundscapeSystem` (`c_soundscape.cpp`) | P |
| Misc | `0x10732f5c` (`CViewEffects` / `CHLClient` / `ClientModeShared`), `0x107a5f20` (2 × `0x140`, static), `0x10781520`–`0x10781538` (four 2-element static arrays, ctor `0x1015d4f0`) | Unidentified | H |

### 1.3 Static 2-element object arrays (built before `CHLClient::Init`)

The CRT static initializers build these with a `mov r,1 … dec r; jns` loop, which constructs 2 objects. **11 were found**:
- prediction `0x10724b54` (`0x1c`);
- HUD `0x10757740` (`0xa8`) and its pair `0x10757890`;
- `CViewEffects` `0x107a2cec` (`0x50`);
- `0x107a5f20` (`0x140`);
- `TerrorClientMode` `0x107c3240` (`0x148`);
- `0x10724b84`;
- four arrays at `0x10781520`–`0x10781538`.

Only some of these are shown to be slot-indexed:
- client modes (C);
- view effects, HUD and prediction (P).

`0x107a5f20`, `0x10724b84` and `0x10781520`–`38` are 2-element static arrays with **no slot evidence yet (H)**. They are not counted as per-slot in the totals.

None use the CRT `eh vector constructor iterator`. All are hand-rolled loops, so their count is an immediate value (type b), but their storage needs relocation (type a). Results are in [client_static_pairs.json](../research/phase2b/client_static_pairs.json).

**Cleanup paths have the same two-entry bound and must be patched together with construction:**
- `CInput::Shutdown_All` (`0x10134970`) frees `m_pCommands` / `m_pVerifiedCommands` in a 2-iteration loop (`add esi, 0xcc`).
- The `atexit` destructors for the static arrays also iterate 2 times (e.g. `0x105254f0` for the client modes). The 54 `dec/jns` loops in 1.5 include these destructor loops.
- If only the constructors are widened, objects 3–4 are never destroyed or freed, and their registrations dangle at shutdown or map change.

### 1.4 Arrays embedded in objects (type-c candidates)

There are 172 scanner groups (owner, offset, stride) with 477 access sites. The key ones are below. The full list is in [client_member_arrays.md](../research/phase2b/client_member_arrays.md).

| Owner | Offset, stride | Notes | Conf. |
|---|---|---|---|
| `CInput` (`g_Input`) | `+0x34`, `0xcc` | `PerUserInput_t`, followed by `0xc` bytes of tail and then the next global object. | C |
| `CViewRender` | `+0x4`, `0xd0` (probably per-slot view setup; `view.cpp` `0x101ba840` / `0x101bb230`); `+0x41c` / `+0x420`, `8`; `+0x444`, `0x18` (`RenderView`) | The singleton is `CTerrorViewRender`. | P |
| `CPrediction` | `+0x18`, `0x14` | | P |
| `C_BasePlayer` | `+0x764`…`+0x784` (several 1- and 4-byte per-slot fields, from `TerrorClientMode` code at `0x1006dbc0` / `0x1006dd20`); `+0x14d8`, stride 1 | **Entity instances.** These are heap objects with a fixed class size. | P |
| `C_TerrorPlayer` (`C_Boomer`, `C_Hunter`, …) | `+0x1948` / `+0x194c` (1), `+0x1574`, `+0x1ba8` / `+0x1bac` (4), `+0x2810` / `+0x2814` (`0x18`) | Entity instances | P |
| `C_Infected` / `C_Witch` | `+0xa28`, `+0xccc`, `+0x1300` (stride 4); wound data `0x4c` stride (`infectedWoundData`, `0x102635f0` / `0x10317360`) | Entity instances. The `0x4c` stride may be a wound index rather than a slot, so it may be a false positive. | H |

**Entity class sizes vs per-slot field offsets (C).** Allocation sizes come from the `push <size>` before `operator new` at each constructor's callers:
- `C_BasePlayer`: `0x1850` (ctor `0x10069eb0`);
- `C_TerrorPlayer`: `0x2940` / `0x2948` (ctor `0x1025be90`);
- `C_Infected`: `0x12e8` (ctor `0x103167e0`).

**None of the per-slot fields sits at the class tail.** They are all mid-object: `+0x764`…, `+0x14d8`, `+0x1574`, `+0x1948`, `+0x1ba8`, `+0x2810`–`+0x2844`. Enlarging the allocation, a type (b) change to the `push` size, can provide room for slots 2–3 at the tail. Every access site of those fields still needs a trampoline that redirects slot ≥ 2 to the tail.
| `CAchievementMgr` | `+0x2b6` (1) and per-slot loops | | P |
| Stack-local arrays | e.g. `0x100da4f0` `[ebp-0x18c]`, `0x102c7410` | Local `[2]` arrays inside functions | P |

### 1.5 Iteration bounds (type b) and unrolled code

- **Bottom-tested loops `cmp r,2; jl/jb` (112 found).** 47 are confirmed split-screen loops: they construct the slot guard or index a known per-slot array. They are listed in [client_loops2.json](../research/phase2b/client_loops2.json) and include:
  - `CCSModeManager` Init/LevelInit/LevelShutdown;
  - `CInput` mouse/joystick (`in_mouse.cpp`, `in_joystick.cpp`);
  - `vgui_int.cpp` panel creation;
  - `CViewportClientSystem`;
  - `C_SoundscapeSystem`, `clientmusic.cpp`, `CVoiceStatus`;
  - `C_GameInstructor`, `CAchievementMgr`;
  - `colorcorrectionmgr`, `c_effects`, `saverestore`.
- **Other loop forms:**
  - 54 `mov r,1 … dec r; jns` loops (11 of them are the static arrays above);
  - 8 `mov [ebp-x],2 … dec [ebp-x]; jne` loops (`Init_All`);
  - 4 `cmp r,1; jle` loops.
- **Valid-slot iterator.** `FOR_EACH_VALID_SPLITSCREEN_PLAYER` is inlined in `vgui_int.cpp` as a scan of the cached bitmask `0x107a2184`, capped by `cmp eax, 2`. There are 11 such `cmp ,2` sites. The bitmask and `g_nNumSplits` (`0x106deb30`) are filled from the engine's First/NextValid at `0x101b3710`, which is engine-bounded. So `g_nNumSplits` becomes 3–4 while the iterator returns only 2 slots. `VGUI_UpdateScreenSpaceBounds` cases 3 and 4 would then read `validSlots[2..3]` past the end of a 2-element vector.
- **Unrolled code.** Of 156 slot-guard constructor sites (`CSetActiveSplitScreenPlayerGuard` at `0x100a97d0`), 141 take a variable slot, 7 take the constant 0, and none show a slot-0/slot-1 pair. So no unrolled guard loops were detected in the client. **The server does have unrolled loops (1.7).**

### 1.6 UI and layout logic with two-player semantics

| Item | Address | Issue | Conf. |
|---|---|---|---|
| HUD conditions | `0x101e1680` | Adds `if_split_screen_active`, then `…_vertical` or `…_horizontal`, then left/right or top/bottom by testing `slot == 0` only. In a 2×2 grid, slots 1–3 all get "right" or all get "bottom". | C |
| Letterbox / FOV settings | `CSplitScreenLetterBox` (strings at client `0x586568`…) and `splitscreen_config.txt` | Only the two-player modes exist, so quadrants would get the wrong aspect and FOV. | C (strings), C-ASW (logic) |
| Layout switch | `0x101b3450` | Cases 2, 3 and 4 exist. Case 4 is the requested 2×2 order. | C |
| `ss_teleport` / `ss_mimic` | `0x10130f5b` (`% 2`) | Debug commands only; can be aliased. | C |

### 1.7 Other modules

| Module | Finding | Conf. |
|---|---|---|
| `engine.dll` | `CSplitScreen` (vtable `0x103673bc`, object `0x104268e8`): `Init` loops `cmp esi,4`, and another method checks `cmp edi,3`. The max count is clamped to 1–4. No `<2` loops in any of the 148 split-screen-related functions. **No two-player assumption found.** | C |
| `server.dll` | `GetMaxSplitscreenPlayers()` returns 2 (`0x100eec40`, Phase 1). **`GetSplitScreenPlayerForEdict(host, 1)` is hard-coded (`push 1`) at two sites, an unrolled `for (i=1; i<2; ++i)`:** `CServerGameClients::vf8` at `0x100f264b` (this matches ASW `ClientSetupVisibility`, which merges split players' PVS into the shared connection) and `CBaseMultiplayerPlayer::vf345` at `0x1016b3e3`. The engine-server vtable offsets were identified from usage: `0x1c8` IsSplitScreenPlayer, `0x1cc` AttachToEdict, `0x1d4` GetSplitScreenPlayerForEdict.

Argument check:
- In engine `CVEngineServer` (vtable `0x1037d9bc`), entries 114 and 115 end in `ret 4` (one argument) and entry 117 ends in `ret 8` (two arguments).
- The intervening `call 0x100253a0` is a no-argument thiscall getter that ends in a plain `ret`.
- So `push 1` is the slot argument. | C (sites and argument), C-ASW (meaning) |
| `inputsystem.dll` | Polls 4 XInput pads (Phase 1). | C |
| `matchmaking.dll`, `gameui.dll`, `vgui2.dll`, `vguimatsurface.dll` | No split-screen slot arrays or slot loops found. gameui only has the 2-player direction drop-down. | C (absence within the method's recall) |

---

## 2. Dependency map

```
 controllers (XInput x4) ──► inputsystem.dll [4 pads ✔]
                                   │ button events per joystick
                                   ▼
 engine.dll  CSplitScreen [4 slots ✔] ── cmd1..cmd4 routing [✔] ── max_splitscreen_players (clamp 1..4) ◄── server.dll GetMax… [=2 ✘ 1 fn]
     │  active-slot API (IVEngineClient +0x1f8 GetActive, +0x1fc SetActive, +0x20c IsSplitScreenActive, +0x214/0x218 First/NextValid)
     │  user-cmd network path (IBaseClientDLL → IInput vf5..8 with nSlot)
     ▼
 client.dll [compiled for 2 ✘]
   ├─ Input: g_Input.m_PerUser[2] + cmd buffers (Init_All) + kbutton_t[2]×~24 + dummy[2] ──► user commands → engine → server
   ├─ Client mode: TerrorClientMode[2] objects + g_pClientMode[2] (ModeManager loops) ──► CreateMove / HUD / viewport
   ├─ Local player: s_pLocalPlayer[2] ──► nearly everything (GetLocalPlayer)
   ├─ View: g_vecRender*[2], CViewRender per-slot members, view effects[2], post-process arrays, letterbox (2-mode)
   │        └─ layout: VGUI_UpdateScreenSpaceBounds [cases 1–4 ✔, array[4] ✔] ◄── valid-slot iterator [cap 2 ✘]
   ├─ VGUI/HUD: root panels[2], viewport[2], gHUD[2]?, HUD conditions (slot==0), locator/icon/radial panels
   ├─ Prediction: static [2] + CPrediction member array
   ├─ Audio: C_SoundscapeSystem per-slot data, clientmusic loops, CVoiceStatus (ASW: 4-sized)
   └─ Entities: C_BasePlayer / C_TerrorPlayer / C_Infected / C_Witch per-slot fields
 server.dll: PVS merge for split users only slot 1 (unrolled) ✘ ──► what entities are networked to players 3–4
```

Initialisation order matters. Static constructors run first, from client `DllMain`/CRT: client modes, HUD, view effects, prediction. Then `CHLClient::Init` runs, followed by `IInput::Init_All` and `IVModeManager::Init`. Then VGUI panel creation (`vgui_int.cpp` loops). All of these construct exactly 2 of everything.

---

## 3. Confirmed findings versus unverified hypotheses

**Confirmed by disassembly of this build:**
- Everything in 1.1.
- The layout switch and its 4-entry array (1.6).
- The capped valid-slot iterator and the `g_nNumSplits` mismatch.
- The HUD-condition logic.
- The engine's 4-slot `CSplitScreen`.
- The server's unrolled slot-1 calls.
- The static-array construction pattern.
- The `sv_showimpacts` ConVar sitting directly after `g_Input`.

**Hypotheses that still need work:**
1. The subsystem names in 1.2 and 1.4 marked **P** or **H** come from caller strings and RTTI, not from per-site reading.
2. That the `C_BasePlayer`, `C_TerrorPlayer`, `C_Infected` and `C_Witch` member arrays are split-screen state rather than unrelated 2-element arrays. **This decides whether entity layouts are a blocker.**
3. That `IInput` vf5–7 index `m_PerUser[nSlot]` the same way vf8 does.
4. That `CServerGameClients::vf8` is `ClientSetupVisibility`. The vtable index is off by one versus ASW, the same shift seen elsewhere, and the body pattern matches.
5. How the engine routes joystick *n* to slot *n* on PC.
6. Audio listener behaviour for more than 2 local players.

**Recall and precision of the scanner (estimated, not exhaustive):**
- Accessor-function probe: 11 functions of the form `return &G[arg]`. This probe *found* a blind spot: pointers returned via `lea` were not recorded. After fixing it, 7 of the 8 genuine per-slot accessors are found. The miss is the prediction accessor `0x100418a0`, whose index arithmetic is ×7 via `sub`. **This is not an independent recall estimate,** because the scanner was tuned against this same set.
- Independent data points:
  - `in_impulse[]`: located from its ConCommand handler, not from the scanner. **Present in the scan.**
  - The Phase-2 crash-path arrays (`dummy[]`, `g_pClientMode[]`, `s_pLocalPlayer[]`, `m_PerUser`): **all present.**

  That is 5 of 5. It is a small sample, not a recall figure.
- Precision has not been measured. Stack-offset and entity-member entries in particular need manual review.
- **Treat every count in this document as a lower bound with an unmeasured false-positive rate.**

---

## 4. Modification approaches and risks

### 4.1 What cannot work (implementation-freedom question)

- **VPK add-ons and config changes.** These can fix data such as `hudlayout.res` and `splitscreen_config.txt` entries, but they cannot change array sizes, loop bounds or object counts in compiled code. Still useful later for HUD resources.
- **SourceMod / Metamod.** These are server-side plugin frameworks that load into `server.dll`'s process space after client init. They cannot alter `client.dll` storage or its init-time object creation. They could in principle patch the two server sites, but a native patch is simpler.
- **Post-load copying of objects into larger storage.** Unsafe. Client modes, HUD, view effects and game systems register `this` with listener lists, game-system tables and save/restore handlers at construction, so moving them leaves dangling registrations.

### 4.2 Fix types (every inventory item gets exactly one)

| Type | Mechanism | Needs new logic? | Applies to |
|---|---|---|---|
| **(a) Redirect** | Allocate 4-entry storage and rewrite every relocated absolute reference into the old 2-entry range. The PE `.reloc` table lists every such reference exhaustively. End-pointer references (cmp against `base + 2*stride`) are rescaled; next-variable references are left alone. | No: a data-driven patch list | Global arrays (53 ranges), static object arrays (storage part), kbuttons |
| **(b) Immediate** | Change loop bounds, counters and element counts from 2 to 4 (`cmp r,2` → 4; `mov r,1` → 3 for `dec/jns`; `[ebp-x]=2` → 4). | No | 112 + 66 loop candidates (only verified ones get patched), the 11 static-init loops, `Init_All` |
| **(c) New code** | Trampolines or side tables at access sites, or relocating an object with a tail shift. | **Yes** | `g_Input` (a fixed tail follows `m_PerUser`); `CViewRender` members; `CPrediction` member; entity per-slot fields; the 2 server sites (call `GetSplitScreenPlayerForEdict` for slots 1–3); the HUD-condition function; letterbox settings for 3/4 players |
| **(d) Clamp/alias** | Map slots 2–3 onto existing storage for non-gameplay state. | Small | Candidates: `CAchievementMgr`, debug `ss_teleport`/`ss_mimic`, the FPS panel. **Each needs evidence before use.** |

### 4.3 Patch timing and delivery (evaluated, not built)

Patches must land after `client.dll` is mapped and relocated, but before its CRT/static constructors run.

| Option | How | Pros | Cons |
|---|---|---|---|
| **Python debugger launcher** (extends `dbgwatch.py`) | `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` on `left4dead2.exe -insecure …`. On client.dll's `LOAD_DLL_DEBUG_EVENT`, set a breakpoint at its **entry point**. Patch at that breakpoint, which comes after the loader applies relocations and before `DllMain`/CRT init. **Do not patch at the load event itself:** relocation may not have run yet. | No compiler needed. No files touched. Exceptions are already captured. | Debugger overhead. Types (a)/(b) are easy; type (c) needs code bytes assembled in Python (e.g. `keystone-engine`) or by hand. |
| **Native loader DLL** with `LdrRegisterDllNotification` | Injected at process start; patches in the load notification. | Fast, self-contained, no debugger. | **Needs a C/C++ toolchain, and none is installed.** The notification also fires before relocation in some paths, so it must defer to the entry point. |
| Proxy/replacement DLL in the game folder | — | — | **Modifies the install. Not proposed.** |

Direct launch of `left4dead2.exe`, outside `steam -applaunch`, relies on `steam_appid.txt` (present) and a running Steam client. Untested.

### 4.4 Risks

- **Build lock.** Every RVA, immediate and layout is build-10097 specific. Mitigation: every patch verifies its original bytes and the module hash, and refuses on mismatch, as `l4d2proc.py` already does. The analyzers are scripted, so a new build can be re-scanned. Steam auto-updates would still break play until the patch set is regenerated.
- **Incomplete inventory.** Missed per-slot state causes cross-player contamination or delayed corruption rather than immediate crashes. Mitigation: guard pages or canaries after relocated old storage in debug builds of the patch, plus the exception logger.
- **Entity layouts (type c).** If the per-slot entity fields are real and gameplay-relevant, every access site needs a trampoline to a side table. That is the largest unknown in the effort.
- **Threading.** `mat_queue_mode` runs rendering on a second thread, so patches must be in place before threads start. Patching before CRT init ensures that.
- **VAC.** All of this is incompatible with VAC by nature. It must only ever run with `-insecure` and offline; the launcher should refuse otherwise.

---

## 5. Approximate implementation scope

These are counts of fixes by type, from this build. All are lower bounds with recall as estimated in section 3.

| Type | Count | Effort character |
|---|---|---|
| (a) redirects | ~53 global ranges (490 references) + 11 static arrays + ~24 kbuttons, plus manual classification of 235 range-end references | Mechanical. Generated from data, verified automatically. |
| (b) immediates | ~47 confirmed + up to ~130 candidate loops to triage; 11 static-init loops; `Init_All`; 11 `cmp ,2` sites in the vgui iterator | Mechanical once triaged. Triage is manual. |
| (c) new code | `g_Input` tail; `CViewRender` (3–4 member arrays); `CPrediction`; entity fields (~15 offsets across `C_BasePlayer`, `C_TerrorPlayer`, `C_Infected`/`C_Witch`); 2 server sites; HUD conditions; letterbox | **This is the real cost.** About 15–25 distinct structures, each needing analysis plus a trampoline or side table. |
| (d) clamp | A few candidates | Small; evidence required. |
| Engine, input system | none | — |

Compared with alternatives: this is far smaller than rewriting `client.dll`, which is excluded anyway. It is about one to two orders of magnitude larger than "change the constant".

---

## 6. Prioritized plan for the first safe runtime prototype (proposal; nothing done yet)

**Goal of prototype 1:** three local players connected for several minutes with no access violation, and player 3 independently controllable. No rendering or HUD work. The success test needs no controllers: over netcon, `cmd3 +forward` / `cmd3 -forward` and `cmd3 setang` should change only player 3's position and angles. `cmd3 getpos` vs `cmd1 getpos` checks this.

1. **Launcher (no patches).** Extend `dbgwatch.py` into a launcher that:
   - starts the game under the debugger, enforcing `-insecure`;
   - stops at client.dll's entry point;
   - verifies module hashes;
   - continues.

   Acceptance: the game runs normally under the launcher and the exception log stays clean.
2. **Patch engine with dry-run.** A data-driven patch list in JSON with `{module, rva, expected_bytes, new_bytes | redirect_range}`, plus a dry-run mode that only validates. Generate the type-(a)/(b) lists from the scanner outputs, with **human triage of every loop and range-end reference**.
3. **Work package A (input + client mode + local player + server cap):**
   - redirect `dummy[]`, kbuttons, `s_pLocalPlayer`, `g_pClientMode`, the client-mode objects and the input misc arrays;
   - bounds for `Init_All`, ModeManager and the input loops;
   - `g_Input` relocation with tail-shift (type c): the trailing `+0x1cc..+0x1d8` field accesses must be enumerated first;
   - the existing `GetMaxSplitscreenPlayers`=3 patch.
4. **Work package B (server visibility):** replace the two `push 1` call sites with a small loop over slots 1..3. Verify with `cmd3` movement away from players 1–2 that entities near player 3 stay networked.
5. **Work package C (VGUI / view / HUD, for Phase 3):**
   - the vgui iterator bound;
   - root panels, viewport and HUD arrays;
   - view arrays and the `CViewRender` members;
   - letterbox settings for 3/4 players;
   - HUD conditions.

   Then test the existing 2×2 layout path.
6. **Entity per-slot fields:** first a focused static study of what each field means (section 3 hypothesis 2), then a decision: side table, or clamp.

Every runtime step stays offline with `-insecure`, in memory only, with byte verification, and requires your approval first.

---

## 7. Remaining blockers to three- and four-player support

| # | Blocker | Severity | Why |
|---|---|---|---|
| 1 | Per-slot fields inside entity classes (`C_BasePlayer`, `C_TerrorPlayer`, `C_Infected`, `C_Witch`) | **High / unknown** | Fixed class sizes (`0x1850` / `0x2940` / `0x12e8`). The fields are mid-object, not at the tail, so each access site needs a trampoline to tail storage or a side table. Their meaning isn't verified yet. |
| 2 | `g_Input` and `CViewRender` embedded arrays | Medium | Needs object relocation with field-offset patching, or trampolines. The layouts are known. |
| 3 | Server PVS merge limited to slot 1 | Medium | Unrolled code, so needs a small code patch. Without it, the world around players 3–4 would not be networked. |
| 4 | Completeness of the inventory | Medium | Recall is estimated, not proven. Misses show up as subtle cross-player bugs. |
| 5 | Build lock / Steam updates | Medium (operational) | Patch sets must be regenerated per build. Play requires the matching build. |
| 6 | Controller routing on PC | Unknown | Inputsystem polls 4 pads. Engine mapping of pad *n* to slot *n* is unverified. The current pads are not XInput, so Steam Input or XInput pads are needed for testing. |
| 7 | HUD/letterbox for quadrants | Low–medium | Small code hooks plus data. The layout code itself already exists. |
| 8 | Audio | Unknown | Per-slot soundscape and music state found; engine listener behaviour for more than 2 players is unverified. |
| 9 | Performance of 4 views | Unknown | Not measurable until 4 views render. |
| 10 | Toolchain | Low | None needed for (a)/(b) via the Python launcher. Type (c) code needs an assembler (Python `keystone-engine`) or a C++ toolchain. |

**No item above is a proven hard blocker.** Item 1 is the one that could turn "large" into "impractical", and it should be resolved statically before writing patch code.

---

## 8. Recommended next milestone

**Phase 2c — resolve the type-(c) unknowns statically, then build the dry-run patch pipeline.** In order:
1. Identify the meaning, and all access sites, of every entity per-slot field (blocker 1). Classify each as needs-side-table or can-clamp.
2. Enumerate `g_Input` and `CViewRender` field accesses beyond the per-slot arrays, to size the relocation-with-tail-shift fix.
3. Triage the loop and range-end references into a reviewed (a)/(b) patch list.
4. Build the debugger launcher with hash verification and dry-run validation only. This is the first runtime step, and only with your approval.

After that, the prototype-1 goal in section 6 becomes a bounded task rather than a crash-walk.

## Appendix — reproducing the analysis

```
venv\Scripts\python tools\slotscan_extra.py <client.dll> 0x10735e3c research\phase2b\client_slotscan2
venv\Scripts\python tools\label_arrays.py <client.dll> research\phase2b\client_slotscan2.json research\phase2b\client_arrays_labeled.md
```

The venv needs [tools/requirements.txt](../tools/requirements.txt) (`python -m venv venv && venv\Scripts\pip install -r tools\requirements.txt`). `0x10735e3c` is client.dll's `IVEngineClient*` global for this build.
