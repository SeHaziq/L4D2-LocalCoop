# Phase 2m: P1.2 (third player) — work plan and status

> **Status 2026-11-29:** P1.2 works in play (runs 9–11). There are 3 independent players with correct cameras, world, zombies, viewmodel, HUD and hints, the T layout, and a clean map change. Criteria 5 and 7 of plan §4.5 are still open, together with a rare lighting glitch. The summary table is in `docs/README.md`. The runs below are kept as the history.

Started 2026-11-26, after P1.1 run 7 worked (`docs/phase2k-p11-test-procedure.md`). The user approved starting P1.2. That approval covers static and offline work only. **Each live run needs its own approval.**

Success is the 7 criteria of `docs/phase2f-prototype1-plan.md` §4.5 (P1.2). Three players connecting without a crash is **not** success.

The lesson from P1.1 runs 1 and 6: both failures were count disagreements (a loop or bound at one count, the storage or the engine at another), and both passed every byte check. Each prerequisite below is stated as an invariant that the generator or the runtime asserts.

## Split of the work

### Patch-spec generator session (static; requested 2026-11-26)

1. **Slot-loop body proof.** In the 64 slot loops at `cmp r,3` and their direct callees, every slot-2 access must land in M1/M2-moved storage, M4-biased storage or a proven per-object field.
2. **The unread items:**
   - the 18 unreached slot sources (6 functions, `docs/phase2i-patchspec.md` §9.3);
   - the §9.2 items;
   - the 16 hand cases marked (H).
3. **Slot-2 init gaps:** the CViewRender init `0x101b9e80` and the `0x1072cec0` ctor still build only 2 elements.
4. **Trampoline bound = cap** (plan §4.6). Slot 3 sent to an entity tail is plain heap memory and does not trap.
5. **Side-arena overlap.** VR_41C and VR_444 have 4 slot-3 bytes on the slot-2 page, which becomes read/write in P1.2.
6. **Init ordering.** Client slot loops that set slot 2 must run after the engine max `[0x1042ffc4]` becomes 3 (it is written at engine `0x10122400`).
7. **P1.2 export** `research/phase2k/patch_spec_p12.txt` containing:
   - M9 (server cap 2→3);
   - slot loops at `cmp r,3`;
   - end pointers at 3×stride;
   - per-stage counter expectations;
   - `SIDEPAGE` records;
   - the tripwire write.

### This session (runtime, launcher, checker)

| Item | Status |
|---|---|
| DLL accepts stage P1.2 (cap 3). `SIDEPAGE <page> <rw>` records open the slot-2 side pages; every other page stays no-access. A P1.1 spec with `SIDEPAGE` records, or a P1.2 spec without them, is refused | Done (built). P1.1 regression self-test PASS |
| Symbol `CAP` (= stage cap) for spec fixups, available for the trampoline bound check | Done; waiting for the generator to use it |
| Tripwire records the first-call tick and every change of the engine max, with its tick (init-ordering evidence) | Done |
| `HeapValidate` on every process heap every 10 s; a failure terminates the game (`0xDEAD4006`) | Done (production build only; not exercised offline) |
| Status block v4 (928 bytes); launcher offsets updated | Done |
| M8 helper signatures checked against the original server code | Done, see below |
| M6 allocation probe | DLL helper `helper_m6_alloc` (symbol `H_M6`) built: it traps (`0xDEAD4007`) on any size other than `0x29f0`/`0x1318` and counts players/Witch. The generator found that all 13 M6 allocations go through `0x10042ac0` (g_pMemAlloc vf1 + memset); it was asked to redirect the 13 `call`s to the helper (P1.2/FINAL only), and to prove statically that every enlarged class is allocated only at those 13 sites (a missed factory is the real heap-corruption risk, which no probe at the sites can see) |
| Launcher `p12` mode: 1p → 2p (a quarter of `--hold-2p`) → `connect_splitscreen <target> 3` → 3 humans → hold → `changelevel` → 3 humans → hold. `three_local_players` criterion. Per-slot `getpos` / `cmd2 getpos` / `cmd3 getpos` replies recorded raw at 3 points | Written and compiles; not run. Whether `cmdN getpos` gives per-player positions over netcon is unverified |
| P1.2 spec `patch_spec_p12.txt` (`SPEC 0952c935…`, 773 writes; M10 stack-frame fix for `0x101540f0`, G15 guard for CFPSPanel `0x101b0e40`) | Received. Not self-tested: it has no `SIDEPAGE` records yet (requested) |

## M8 helper signatures (static check, 2026-11-26)

Both helpers copy the original slot-1 block call for call. In both functions, the original block at `0x100f2643` / `0x1016b3d9` does this:

1. `push 1`;
2. `CBaseEntity::entindex` `0x100253a0` (`mov eax,[ecx+0x28]`, `ret`, so no arguments);
3. engine vf `0x1d4` with `(idx, slot)`;
4. `+0xc` → IServerUnknown vf `0x14`;
5. entity vf `0x168` (bool) and vf `0x230` (EyePosition, a pointer to the result buffer).

The calls that add the eye position to the PVS:
- **ClientSetupVisibility:** `0x100c7ea0` is thiscall on `pPVSInfo = ebp−0x1044` with arguments `([ebp−0x1038] = pPVSInfo+0xc, &eye)` and ends in `ret 8`. The helper calls it as `(pPVSInfo, *(pPVSInfo+0xc), &v)`.
- **vf345:** engine vf `0xf0` with one argument, `&eye`.

The trampoline pushes `esi` (the player) and then `pPVSInfo`, so cdecl gives `(pPVSInfo, pPlayer)`. The helper uses that order.

eax, ecx and edx are dead at both sites: the next instructions reload them.

## Controllers

The user can connect 3 or more pads (confirmed again 2026-11-26). Whether Steam Input works with Steam offline is not known yet; it will be checked on the first P1.2 run.

## Offline self-test of the P1.2 spec (2026-11-26)

The spec is `SPEC acc60f2e…5f16`; P1.1 and P1.2 are exported from one JSON.

**P1.2** (`research/phase2k/selftest_p12_acc/`):
- 786 writes (client, server 3, engine 1), 89 trampolines, 84 stores, 86 counters, 5 `SIDEPAGE` records, 13 `H_M6` call redirects.
- The DLL accepted it: `stage=12`, cap 3, side pages read/write mask `0x155` (pages 0, 2, 4, 6, 8). `patched_mask=7`, `slot_hooked=1`.
- Checker **PASS, 0 problems**: 786 writes, 89 trampolines, 84 stores, 277 JSON-direct entries.
- Trap test exit `0xDEAD4005`.

**P1.1 regression** (`selftest_p11_acc/`): 693 writes, 86 trampolines, checker **PASS, 0 problems**. The patch-spec session reports its write and trampoline records are byte-identical to run 7.

**Not covered offline:**
- any game code, including the M8 helpers at cap 3, the `H_M6` probe and `HeapValidate`;
- whether `connect_splitscreen … 3` and per-slot `getpos` work over netcon;
- Steam Input with Steam offline.

## P1.2 live runs

**Run 1 (2026-11-26):** the launcher stopped 0.2 s after launch, before the game window appeared.
- Cause: a checker bug. It looked up the stores (`STORE:<lo>` symbols, added for P1.2) during the engine entry check, before `client.dll` is placed.
- Fixed in `tools/check_p11_selftest.py`: a store symbol is only used once it is placed. Re-checked offline module by module: 0 problems for each.
- Before the run, the original install had changed at 19:17 (4 config files from the user opening the real game; no binary changed). With the user's approval it was re-snapshotted as `original_slim_2026-11-26b`.

**Run 2 (2026-11-26, `SPEC acc60f2e`): FAIL at 4.2 s, before the main menu.**
- Entry checks were OK for all 3 modules.
- The tripwire log confirms the **init ordering**: engine max 1 at the first SetActive call (2234 ms), 3 at 2563 ms. 97 calls, no trap.
- The run stopped on an access violation, a read of address 0, at `client.dll+0x1b28d6`.

Cause (static, confirmed):
- The slot loop `0x101b28e4` (in `0x101b2860`, now `cmp esi,3`) calls a virtual method on the per-slot object at `0x107a1ec0 + slot*8`.
- Its static constructor `0x10506520` is **unrolled for 2 elements**: it writes the vtable `0x10586934` into elements 0 and 1 only.
- Element 2 of the new store stays zero, so the call reads a NULL vtable.

This is the same count-disagreement class as P1.1 runs 1 and 6: initialised elements (2) < iterated elements (3). It was sent to the patch-spec generator as an invariant: every element up to cap−1 must get the same init as elements 0–1, or zero must be proven valid.

**Fix for run 2:** the patch-spec generator added an init-completeness invariant. It also found and fixed 2 more start-state gaps of the same kind, with P1.2-only INIT trampolines. New spec `SPEC 691e689a…aa2c`.

Offline re-check:

| Spec | Writes | Trampolines | Checker | Other |
|---|---|---|---|---|
| P1.2 | 789 | 92 | **PASS, 0 problems** | Trap test exit `0xDEAD4005` |
| P1.1 | 693 | 86 | **PASS, 0 problems** | |

The `0x107a1ec0` fix is trampoline 89, at the static ctor entry `0x10506520`. It writes the relocated vtable `CB+0x586934` into store 48 + 0x10 (element 2), then runs the displaced `mov ecx,vtable` and jumps back to `0x10506525`.

INIT code only runs in the game, so element-2 contents after startup are not verified offline.

**Run 3 (2026-11-26, `SPEC 691e689a`): 3 local players reached for the first time, then crash after 1 s.**

The startup, 1-player and 2-player phases were clean.

At the crash:
- `status` reported 3 humans at 210.6 s.
- `HeapValidate` had passed 21 times.
- M6 had made 9 player allocations, all `0x29f0`.
- No tripwire had fired, and SetActive had been called 4.5M times, never with slot ≥ max.
- Counters: 8/64/65/70/74 = 71, 40/50 = 9, 73 = 2. All of these may count at cap 3.

The user saw the crash on the loading screen that adds the 3rd player.

The crash was a write to `0x1978` at `client.dll+0x1342a3`, 211.7 s into the run.

Cause (static, confirmed):
- The function `0x101341f0` (CInput, `this` = `g_Input`) uses the per-user command buffer `m_pCommands` = `[g_Input+0x34+slot*0xcc+0xb8]`, which is NULL for slot 2.
- That buffer is allocated by CInput::Init_All `0x10134a20`. Its per-user loop counts down a **memory counter**: `mov dword ptr [ebp-8],2` … `dec dword ptr [ebp-8]; jne`.
- The M3 scanner recognises neither shape (`cmp r,2` or `mov r,1/dec/jns`), so this loop is still at 2.

This is the same count-disagreement class again. Sent to the generator: scan every loop-counter shape, assert that no 2-iteration per-slot loop stays unclassified, stage `0x10134a34`, and check that Shutdown_All matches.

The input and view matrices were not reached.

**Fix for run 3:** the patch-spec generator extended the loop scan to every counter shape. It staged the per-user countdowns of Init_All and Shutdown_All (new group M3L), and found one more missed bound, the inlined NextValid compare `0x101b3aff` (M3S). New spec `SPEC 896d37d3…da8b`.

Offline re-check:

| Spec | Writes | Trampolines | Checker | Other |
|---|---|---|---|---|
| P1.2 | 792 | 92 | **PASS, 0 problems** | Trap test exit `0xDEAD4005` |
| P1.1 | 693 | 86 | **PASS, 0 problems** | |

The P1.2 spec has `W client.dll 134a34 c745f802000000 → c745f803000000` (Init_All countdown 2→3) and `1b3aff 83f802 → 83f803`.

**Run 4 (2026-11-26, `SPEC 896d37d3`): 3 players ran for about 14 s, then crashed.**
- `status` reported 3 humans at 210.2 s, and the user saw the 3 views.
- No tripwire; `HeapValidate` passed 22 times; M6 made 13 player allocations.
- SetActive was called 6.9M times, never with slot ≥ max.
- Slot-2 M4 traffic was live (counter 8 = 32061, 45 = 20254, 50 = 11585, …).
- The crash was a read of `0x4` at `client.dll+0x2581a6`, 223.9 s into the run.

Cause (static, confirmed):
- In `0x10257ce0` (player per-slot fade logic), the element at `player + slot*0x18` (base `+0x2810`) is biased to the entity tail for slot 2 (M4).
- The element holds embedded objects with vtables (at `+0x2818` and `+0x2820`). The constructor builds them for elements 0–1 only.
- The M6 tail is zero, so the virtual call at `0x102581a6` reads a NULL vtable.

This is the init-completeness invariant again, now for M4 entity tails. Sent to the generator: prove or initialise every tail element as the constructors do for elements 0–1.

**Fix for run 4:** an INIT trampoline at the end of the C_TerrorPlayer constructor writes the two timer vtables and −1.0f into the slot-2 TP_LABEL tail element. The generator proves that every other M4 entity-tail group starts at zero validly. New spec `SPEC eb474690…5027`.

Offline re-check:

| Spec | Writes | Trampolines | Checker | Other |
|---|---|---|---|---|
| P1.2 | 793 | 93 | **PASS, 0 problems** | Trap test exit `0xDEAD4005` |
| P1.1 | 693 | 86 | **PASS, 0 problems** | |

**Run 5 (2026-11-26, `SPEC eb474690`, `--hold-2p 560`, about 12 min): first run with 3 players and no crash while playing.**

The run reached 3 humans at 266 s and ran with 3 players until the map change. Then it crashed at 562.7 s: an access violation with **eip = 0** (a call through NULL) during `changelevel c1m2_streets`. The launcher did not yet record a stack.

Up to the crash:
- no tripwire;
- `HeapValidate` passed 56 times;
- M6 made 17 player allocations;
- SetActive was called 19.9M times, never with slot ≥ max;
- slot-2 M4 traffic was heavy (counter 45 = 307590, 46 = 173600, …).

`sv_cheats 1` was set mid-run so that `in_forceuser` could be used.

**What the user saw:**
- Player 3's view: part of the world is not drawn (some buildings missing), and there are no hands, gun or HUD.
- From players 1–2, player 3 moves as if floating.
- While controlling "player 3", the user was teleported out of bounds.
- Not all controllers were detected (deferred).

The user typed `in_forceuser 3`. A static read shows that value is **slot 3 = player 4**, which does not exist:
- the engine's `in_forceuser` (`0x10699c78`, no bounds) routes key events to slot N only if `CSplitScreen` vf `0x1c` says N is valid, and otherwise falls back to slot 0;
- the client's `in_forceuser` (`0x1075a4a8`, no bounds) sends mouse input to the per-user block whose index equals N.

So with 3, the keyboard went to player 1 and the mouse to no player. This alone may explain the floating and the teleport. **Player 3 is `in_forceuser 2`.**

The netcon `cmd3 getpos` reply matched player 1's position exactly. That is **not** evidence of aliasing: all players went idle during the run, and idle players spectate. It is not used.

**Against plan §4.5:**

| # | Criterion | Run 5 |
|---|---|---|
| 1 | Engine reports 3 split users | Met |
| 2 | 3 distinct human players on the server | Met: `status` 3 humans, userids 14/15/16 |
| 3 | Input matrix | **Failed** (wrong `in_forceuser` value; controllers not all detected) |
| 4 | View matrix | **Failed** (player 3's world, viewmodel and HUD missing) |
| 5 | State isolation | **Unknown** |
| 6 | Session with a map change | **Failed** (crash at the map change) |
| 7 | Guard and counter logs explained | Not yet |

**Instrumentation added for the next run** (built; offline self-tests PASS for both specs; trap test `0xDEAD4005`):
- **M8 activity counters:** calls; split player found for slot 2; eye added for slot 2. They show whether player 3's eye ever enters the server PVS, a candidate cause of the missing world parts.
- **`POS` log lines, about 1 Hz,** from the server visibility hook: eye position of slot 0 (with its entindex) and of the split players in slots 1–2. This gives the input matrix and the 3-distinct-players check, and separates server movement from client rendering.
- **`SLOTCALL` log lines:** each distinct (caller, slot) pair for slots 1–2 the first time it is seen (through the guard: the guard's own caller). Callers seen with slot 1 but never with slot 2 are per-player paths that skip player 3.
- **Launcher:** on a fault outside every module, it records eip/esp/ebp and the 16 dwords at esp, resolved to module+RVA (for the eip-0 map-change crash). It keeps full copies of the console and runtime logs next to the report.

**Run 6 (2026-11-26, `SPEC eb474690`, instrumented, about 12 min): 3 players for about 5 min, crash at the map change.**

The user used `in_forceuser 0/1/2`.

| Data | Result |
|---|---|
| M8 helpers | Work: `sv_calls` 12609, slot 2 found and eye added 6720 times (vf345 the same). Player 3's eye enters the server PVS |
| Server `POS` (1 Hz) | 3 distinct, independently moving eyes. Slot 2 moved between 260 and 390 s, then stood still. **Server side, the 3 players are independent (criterion 2; server half of criterion 3)** |
| Health | No tripwire; `HeapValidate` passed 55 times; M6 made 17 player allocations; 19.3M SetActive calls |
| `SLOTCALL` pairs | 184 distinct (caller, slot) pairs: 88 with both slots 1 and 2, 12 with slot 1 only, 0 with slot 2 only |

The 12 callers seen with slot 1 only:
- soundscape and precipitation, which the M7 guards disable for slot 2 by design;
- the healing, buildable and bind HUD panels, which are event-driven;
- the `cdll_client_int` `in_forceuser` paths.

None of them is a render path.

**Map-change crash (confirmed):** a call through NULL; `[esp]` = `client+0x2bed4e`.
- It is `GetLocalPlayer(-1)` → `[vtable+0x3c0]` on a dead object.
- Cause: the C_BasePlayer destructor `0x100695a0` clears `s_pLocalPlayer[slot]` (`0x10726bd8`, store S1) in a slot loop `cmp ebx,2` at `0x1006969d`. P1.2 does not stage it, so slot 2's pointer dangles after the map unloads.
- The loop body also uses a per-slot byte member `[this+slot+0x14d8]` and calls `0x100ee520(slot)`. That is probably why it was excluded.
- Sent to the generator, with a request to list every slot loop excluded because of this-relative members.

**User observations:**
- Player 3's HUD now shows, but some world models and buildings are still not drawn.
- After player 3 joins, all views are slightly glitchy: walking animations float, and some models (a gun) are missing on some views.
- When player 1 or 2 walks into player 3, player 3's camera jumps elsewhere. The model stays where it was and still moves with player 3's input.

The server data is correct, so these are **client-side**. The leading hypothesis (H) is slot-2 prediction and per-viewer client state. Sent to the generator for static ranking, and for addresses so that client-side per-slot sampling can be added.

**Fix for run 6 (`SPEC 01ff18ad…b91a`; P1.2 800 writes / 98 trampolines; P1.1 693 / 86, unchanged):**
- **C_BasePlayer dtor `0x100695a0`:** the loop `0x1006969d` is staged to the cap, and the flashlight byte member is redirected to the tail element. Slot 2's local-player pointer is now cleared.
- **C_TerrorPlayer vf52 `0x10260fa0`:** loop `0x1026103c` is staged, with the label reset redirected.
- **New C_CSPlayer dtor trampoline `0x10227297`:** it unlinks slot 2's list nodes.
- **Every excluded `cmp r,2` slot loop is now listed with a reason** and asserted: soundscape and precipitation are disabled by M7 for players 3–4; the TerrorPlayer dtor loops are already covered by `0x1025dce0`.
- **INIT `0x101cb7e9`:** slot 2's CViewRender per-user block now gets the same non-zero defaults as elements 0–1. They look like depth-of-field / motion-blur settings; whether this explains the missing world parts is unknown.
- **Remaining (H):** slot-2 prediction acknowledgements never advance, so errors are never corrected. This is the best candidate for the camera detaching.

**Client sampling added** (`CPOS` lines, 1 Hz, from the heap thread, plain reads), per slot:
- `MainViewOrigin`;
- `s_pLocalPlayer`;
- the 5 prediction Split_t dwords (slot 2 from `SIDE_ARENA+0x6fec`).

Compared with the server `POS` lines, these show whether player 3's camera leaves its entity, and whether slot 2's prediction counters advance.

Offline: both specs **PASS, 0 problems**; trap test exit `0xDEAD4005`.

**Run 7 (2026-11-26, `SPEC 01ff18ad`, about 14 min): first AUTOMATED PASS for P1.2.**

The run reached 3 humans at 260.8 s, went through `changelevel c1m2_streets` with 3 players, and finished at 858 s.
- 0 exceptions, no tripwire.
- `HeapValidate` passed 84 times.
- M8 added slot 2's eye 13741 times.
- The map-change fix works.

**P1.2 is still not passed.** Player 3 is broken on the client. The user reports:
- missing buildings and hand model;
- player 3 desynced ("as if playing another game"; his look direction differs from what the others see);
- zombies and entities glitching on all views.

The HUD, gun and health of player 3 work.

**CPOS evidence (confirmed live):**

| | Slots 0–1 | Slot 2 |
|---|---|---|
| Prediction Split_t dwords 0..4 | `1 0 0 0 x` | `0 0 N 1 0` |
| dword2 | 0 | Rises monotonically, `0x241` (261 s) → `0x6422` (850 s), about 43/s, never reset, also not at the map change |
| Client view origin vs server eye | Tracks it when moving | Drifts up to about 1300 units away and never comes back. It matched once right after the map change, then diverged again |

Reading (H, strong): slot 2's prediction is never acknowledged. The command count grows and the error flag stays set, so errors are never corrected. That explains:
- the camera drift;
- the missing world: the camera is outside the server PVS around player 3's real position;
- the glitching, from the client re-predicting an ever-growing command list.

Sent to the generator to find the missing per-slot acknowledgement path.

**Against plan §4.5:**

| # | Criterion | Run 7 |
|---|---|---|
| 1 | Engine reports 3 split users | Met |
| 2 | 3 distinct human players on the server | Met |
| 3 | Input matrix | Server side met; client side **failed** |
| 4 | View matrix | **Failed** |
| 5 | State isolation | Not shown |
| 6 | Session with a map change, no exception | Met |
| 7 | Guard and counter logs explained | Not yet |

**Fix for run 7 (`SPEC 97ac30ef…aab8`; P1.2 802 writes / 100 trampolines; P1.1 693 / 86, unchanged):**

Two prediction functions computed the Split_t pointer for the slot without the M4 bias. So slot 2's reset and first-time writes went to `g_Prediction+0x40`, past the 2-element array, into whatever member follows. Meanwhile slot 2 read its own side copy, which was never acknowledged.

Both are now biased. This was also a **state-isolation failure** (criterion 5): slot-2 writes landed in non-slot memory. It was invisible to the tripwires because the address is ordinary module data.

The generator notes that the wider class, slot passed as a parameter to virtual calls, is **not swept yet**.

Offline: both specs **PASS, 0 problems**; trap test exit `0xDEAD4005`.

**Run 8 (2026-11-28, `SPEC 97ac30ef`, `--direct-3p`): prediction fix confirmed. Rendering is the remaining gap.**

Before the run, the scratchpad Python environment had been damaged by a temp cleanup (`pefile.py` missing, `capstone` broken). The first attempt stopped before launching anything. With the user's approval, the environment was rebuilt in the project at `toolchain\py-venv` (pefile 2024.8.26, capstone 5.0.9; `tools/requirements.txt` pinned), and the docs now point there. The checker passed again on the existing dumps.

The run:
- `connect_splitscreen localhost 3` straight after the 1-player phase; 3 humans at 114.7 s.
- The user stopped it at about 400 s after testing, so the automated result is FAIL only on session length.
- 0 exceptions, no tripwire; `HeapValidate` passed 39 times; M8 added slot 2's eye 7263 times.
- **Prediction:** slot 2's Split_t is now `1 0 0 0 0`, the same as slots 0–1. The median gap between client view and server eye is 2.6 / 0.0 / **1.4** for slots 0 / 1 / 2.

User report:
- Players 1–2 are fine.
- Player 3's camera, sync and collision now work: no flying out of bounds.
- **Still broken:** in player 3's view, parts of the map and the zombies are not drawn, even though they exist. Player 3 can open an undrawn door.

So the client has the entities, and they are not rendered in view 3. Sent to the generator: find the per-view or per-slot draw decision that covers only views 0–1.

| # | Criterion | Run 8 |
|---|---|---|
| 3 | Input matrix | Met by observation: each player controlled separately; server eyes independent |
| 4 | View matrix | Camera position met; **drawing failed** (entities missing in view 3) |

**Fix for run 8 (`SPEC 21035fb3…db15`; P1.2 808 writes / 104 trampolines / 85 stores; P1.1 693 / 86 / 84, unchanged):**

The client leaf system keeps a 2-bit per-renderable split-screen draw mask, and slot 2's bit was dropped. So view 3 drew no entities, props or viewmodel. The patch-spec generator widened that handling (details: `docs/phase2i-patchspec.md`).

Offline: both specs **PASS, 0 problems**; trap test exit `0xDEAD4005`. Not live-tested.

**Run 9 (2026-11-28, `SPEC 21035fb3`, `--direct-3p`): the full 3-player session works.**

The first attempt stopped 2.5 s after launch because of a launcher bug.
- Store 84 (new in P1.2) is referenced only from trampolines, and the launcher derived store addresses from site writes only.
- Fixed: `place()` now also reads abs32 `S<n>` fixups from the placed trampolines, and reports any store it can't find.
- Checked offline against the self-test manifest: store 84 derived at `0xd03c90`, equal to the manifest; 0 mismatches.

The rerun:
- 3 humans at 108 s, 3 players on `c1m2_streets` at 414.5 s, `session complete` at 705 s.
- 0 exceptions, no tripwire; `HeapValidate` passed 69 times; M8 added slot 2's eye 16227 times.
- Every scenario criterion passed. **The automated verdict is FAIL on `original_unchanged` alone** (below).

User report:
- **Player 3 now sees the full map, zombies, doors, props, and its own hands and gun.**
- Remaining items, none game-breaking:
  - an occasional visual / lighting glitch, seen on the first map only;
  - some UI pop-ups (hints, probably the game instructor) not shown for player 3;
  - each player's screen looks "boxed", not 16:9.

The layout is the game's own 3-player layout in `VGUI_UpdateScreenSpaceBounds` `0x101b3450`: player 1 top centre, players 2 and 3 bottom left and right. Each view is half width × half height (640×360 at 1280×720), so the top row has empty areas on both sides.

**`original_unchanged` = false.** The testbed game wrote the **shared Steam Cloud config** `userdata/<steamid>/550/remote/cfg/config.cfg`, together with `remotecache.vdf`. That folder belongs to the user's Steam account, so the testbed and the real install share it. The diff against snapshot `original_slim_2026-11-26b`:
- player-3 settings added (`cl_autoaim3`, `joy_*3`, `m_*3`, `name3`, `sc_*3`, …);
- `bind "START"` → `bind "JOY8"`;
- `cl_viewmodelfovsurvivor` 51 → 58;
- `sv_skyname`.

No install file and no binary changed. Steam is offline, so the change has not synced to the cloud yet. Restoring it needs the user's decision.

| # | Criterion | Run 9 |
|---|---|---|
| 1 | Engine reports 3 split users | Met |
| 2 | 3 distinct human players on the server | Met |
| 3 | Input matrix | Met by observation (each player controlled separately; server eyes independent). Per-pad test not done (controllers deferred) |
| 4 | View matrix | Met by observation (camera and drawing correct). Minor lighting glitch open |
| 5 | State isolation | Not shown. Prediction run 7 showed a real slot-2 write into non-slot memory, now fixed. The virtual-call slot-parameter class is still not swept |
| 6 | Session with a map change, no exception | Met |
| 7 | Guard and counter logs explained | Not yet |

**Steam Cloud config restored (2026-11-28, user approved).**
- Before restoring, the changed files were copied to `backup/steamcloud_after_p12_run9_2026-11-28/`.
- `install_guard.py restore original_slim_2026-11-26b` then wrote back exactly 2 files: `userdata550:<steamid>/remote/cfg/config.cfg` and `remotecache.vdf`.
- Verify afterwards: added 0, removed 0, changed 0. `bind "START" "gameui_activate"` and `cl_viewmodelfovsurvivor "51"` are back, and none of the player-3 cvars remain.
- Steam was offline throughout, so nothing was uploaded to the cloud.

**Open risk:** every testbed run can write this shared file again, because the game writes `config.cfg` itself (for example on a settings change or a map change). Until runs are isolated from the account's userdata, restore it after each run, and keep Steam offline until then.

**Launcher auto-restore of the Steam Cloud config (user approved 2026-11-28).** `Session.restore_cloud` in `tools/p11_launcher.py` runs after the after-run guard check.
- **It restores only when every difference from the original snapshot is a CHANGED file under `userdata550:`,** and the verify summary is exactly `added 0 removed 0 changed <that many>`.
- When it restores:
  1. it copies the changed files to `backup/steamcloud_after_<report>_<time>/`;
  2. it runs `install_guard.py restore <snapshot>`;
  3. it re-verifies.
- The report gets a `cloud_restore` section. `original_unchanged` is true only if that re-verify is clean.
- Any other difference (an install file, or an added or removed file) is **not** restored and fails the run.

Unit-checked offline:
- an install-file change, an added file and a count mismatch are each refused, with no restore call;
- the userdata-only path makes the backup copies and calls `restore` with `y`. In that check, the restore and verify themselves were mocked.

**Player-3 hints and 3-player layout (`SPEC 68dd1cbc…0f1f`; P1.2 813 writes / 105 trampolines / 85 stores; P1.1 693 / 86 / 84, unchanged):**
- **Hints.** The patch-spec generator found that four locator-panel (instructor hint) checks rejected slot 2. They are fixed for P1.2 (details: `docs/phase2i-patchspec.md`).
- **Layout.** The runtime-owned LAYOUT block (T layout for 3 players) is included. See `docs/phase2n-splitscreen-layout.md`.

Offline:
- both specs **PASS, 0 problems**;
- trap test exit `0xDEAD4005`;
- `--layout-test` **PASS** at 5 window sizes.

Neither change is live-tested yet.

**Run 10 (2026-11-28, `SPEC 68dd1cbc` + LAYOUT T, 1 → 2 → 3 players).**
- The user stopped it at about 400 s after checking the screen.
- 0 exceptions; `HeapValidate` passed 39 times; original install unchanged.
- `RECTS`: 1 player `1280x720`; 2 players `640x720` side by side (`ss_splitmode 0` = automatic picks vertical on widescreen); 3 players T layout `640x360 / 640x360 / 1280x360`.
- The user's screenshot showed every 3D view as a narrow box (about 318×360), while the HUDs filled the T rects. Root cause: the 2-player-only letterbox profile, fixed in the LAYOUT block (`docs/phase2n-splitscreen-layout.md`).

**Run 11 (2026-11-28/29, the same spec + letterbox fix, `ss_splitmode 1` from the launcher, 1 → 2 → 3 players).**
- 3 humans at 268.8 s, 3 players on `c1m2_streets` at 574.8 s.
- `RECTS`: 1 player `1280x720`; **2 players `1280x360` top/bottom**; 3 players T layout.
- **User: "it works okay."** The views fill their areas.
- Remaining: a rare visual / lighting glitch, seen on the first map. Investigated read-only in `docs/phase2o-visual-glitch.md`; no fix until the user says so.
- The user stopped the run after checking.

Run 11 report:
- 0 exceptions, no tripwire; `HeapValidate` passed 69 times; M8 added slot 2's eye 9742 times; 700 s.
- The automated verdict is FAIL only on `session_completed` and `exit_by_launcher`, because the user stopped the run.
- **First real Steam Cloud auto-restore:** `remotecache.vdf` was the only difference. It was copied to `backup/steamcloud_after_p12_run11_20261129_001242/`, restored, and the re-verify was clean.
