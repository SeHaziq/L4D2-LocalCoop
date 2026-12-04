# Phase 2k: P1.1 patching runtime (built and self-tested offline; not run in the game)

> **Status 2026-11-29:** this document started as the P1.1 build record. P1.1 has since been run and works (run 7), and the same runtime now also runs P1.2. The current runtime is described in the last section, **Runtime as of P1.2**. Project overview: `docs/README.md`.

Date: 2026-11-26. Game build 2.2.4.3 / exe 10097. Toolchain `toolchain/llvm-mingw-20261104-ucrt-x86_64`.

The game has **not** been launched with this build. No install or testbed file was written. Running it needs separate approval.

## Components

| File | What |
|---|---|
| `tools/export_patch_spec.py` → `research/phase2k/patch_spec_p11.txt` | Flattens `research/phase2i/patchspec_p1.json` (stage P1.1) into a text spec the DLL parses. It copies the **p12** verify gate verbatim, then writes `STORE`/`TRAMP`/`W`/`CTR` records. Header `SPEC e5476437…7c13 P1.1` is the SHA-256 of the JSON, logged by the DLL. The spec that run 1 used (v3, `SPEC 3226f919…79f1`) is kept as `patch_spec_p11_run1.txt` |
| `src/l4d2_4p/l4d2_4p.cpp` → `build/l4d2_4p.dll` | Runtime. Exports only `g_l4d2_4p_status` (status v2) |
| same source, `-DL4D2_4P_SELFTEST_BUILD` → `build/l4d2_4p_selftest.dll` | Offline test build. Skips the `left4dead2.exe` / `-insecure` check and exports `l4d2_4p_scan_loaded` / `l4d2_4p_manifest`. It sets `status.selftest_build = 1`; the launcher must refuse such a DLL |
| `src/l4d2_4p/selftest.cpp` → `build/selftest.exe` | Maps the testbed DLLs with `DONT_RESOLVE_DLL_REFERENCES` (no game code runs), patches them, and dumps the images and a placement manifest |
| `tools/check_p11_selftest.py` | Independent check of the dump (below) |

The P1.0 environment bypass `L4D2_4P_SELFTEST=1` is **removed**. The production DLL has no way to skip the process check.

## What the runtime does

For each of engine, server and client, in the DLL load notification (relocated, before its `DllMain`):

1. **Verify gate.** The P1.0 checks against the p12 spec: identity, `.text` hash, IMM 78, REF 559, END 9. (p11 = IMM 75, REF 559, END 8 was the v3 gate used by run 1.)
2. **Precheck.** The expected bytes of every write for that module, with the load delta added at the relocated dwords.
3. **Only if 1 and 2 pass**, in this order:
   1. new storage (M1/M2);
   2. trampolines, written RW, fixed up, then made `PAGE_EXECUTE_READ`;
   3. every site write resolved in a buffer;
   4. the site writes.

**Fail closed:**
- A failure in a module means nothing is written to it, and no later module is patched.
- If a module was already patched and another fails, the process is terminated (`0xDEAD4004`). There is never a half-patched game.
- A module already loaded when the DLL attaches is verified but **not** patched, because its `DllMain` has already run. This applies to the production build only.
- The DLL refuses a spec whose stage is not `P1.1`.

## Every modification (P1.1 = cap 2)

| Group | Module | Writes | What changes | Effect at cap 2 |
|---|---|---|---|---|
| M1 | client | 82 ranges: 552 refs + 9 end pointers + 4 field-offset bias sites | Global per-player arrays (**v4**: v3 without the 6 SplitScreenConVarRef ranges, plus the run 1 fix, `docs/phase2i-patchspec.md` §11) move to new 4-slot storage. Each store copies the in-memory `[lo,hi)` (file data + relocations, before static constructors) into elements 0–1 and zeroes elements 2–3. A bias site gets store + (v − lo) [+ growth on the end side] | Players 1–2 use the new storage; contents identical at start |
| M2 | client | 2 objects, 7 refs | `g_Input` (0x1d8 → 0x370) and the per-slot frustum set `0x107a5f10` (0x290 → 0x510, 16-byte aligned) moved whole | As M1 |
| M3 | client | **13** immediates (object counts; phase2l) | Frustum ctor, static/lazy ctor and dtor counters 1→3, so the 4 storage elements are built and destroyed whole. The 64 slot-loop bounds are **not applied in P1.1**: they follow the stage cap (P1.2 = 3), because the engine clamps the active slot (`docs/phase2i-patchspec.md` §12) | No slot loop runs past slot 1 |
| M3S | client | 4 | NextValid entry compares 2→4 | Slots 2–3 never valid at cap 2 |
| M4 | client | 67 bias trampolines, 2 per-access, 1 loop bound | Slot ≥ 2 goes to the entity tail or the side arena; players 1–2 run the original instruction | Only the `0x1025dce0` destructor-unlink counters are expected non-zero (tail is zero, so the unlink is a no-op) |
| M5 | client | 4 | CUserMessages: allocation 0x30→0x58, ctor/dtor counts 1→3 | Handlers for slots 2–3 allocated, unused |
| M6 | client | 13 | Player allocations → 0x29f0, Witch → 0x1318 | Entities are 0xa0 / 0x8 bytes larger, zero tail |
| M7 | client | 15 guards | G1–G4 soundscape and fade, G5–G8 rumble, G9–G14 loop caps (precipitation, soundscape) | **Disable** the feature for slots ≥ 2 only; G5 may count at cap 2 (rumble stop loop) |
| M8 | server | 2 hooks | `ClientSetupVisibility` and CBasePlayer vf345 call DLL helpers before the original slot-1 block | Helpers loop over slots `2 .. GetMaxSplitscreenPlayers()-1`: no iterations at cap 2 |
| TRIP | engine | 1 | **Active-slot tripwire (2026-11-26, `docs/phase2l-p11-hud-regression.md`).** The CSplitScreen vtable dword at `0x103673d4` (vtable `0x103673bc` + 0x18, `SetActiveSplitScreenPlayerSlot` = `0x10082ff0`, its only reference) now points to the DLL export `helper_set_active_slot` (`@helper_set_active_slot@12`, fastcall = thiscall for the caller). Not from the JSON: the exporter adds it. | slot < max (`[0x1042ffc4]`): forwards to the original and counts (`status.slot_calls`, negatives in `slot_neg_calls`). **slot ≥ max: logs `TRIPWIRE SetActiveSplitScreenPlayerSlot`, records slot/max/caller, terminates `0xDEAD4005`** instead of the engine's silent clamp to max−1 |
| — | process | — | Side arena 0xa000 bytes, **all pages `PAGE_NOACCESS`** in P1.1. Trampoline and store pools are `VirtualAlloc` blocks | — |

**Not applied in P1.1:** M9 (server cap 2→3, P1.2 only), HUD (optional), and the merged v2 server `2→4` (stage NONE).

**Tripwires:**
- **Vectored exception handler.** On `ud2` inside a trampoline (slot outside 0..3, or a singleton method called with another `this`), or on any access to the side arena, it logs the registers to the status block and the log, then terminates (`0xDEAD4001` / `0xDEAD4002`).
- **84 counters** in `status.ctr[]`, with `ctr_expect[]` = 1 for exactly the four allowed at cap 2 (G5 and the three `0x1025dce0` sites). The P1.1 pass rule is that every other counter stays 0.

## Offline self-test (no game code runs)

| Test | Result |
|---|---|
| Positive: map testbed DLLs at `0x5e690000` / `0x5dd00000` / `0x5d390000`, patch, dump | client 747 writes, 84 trampolines, 84 stores; server 2 writes, 2 trampolines; engine none. `patched_mask=6` |
| `check_p11_selftest.py` on the dump | **PASS, 0 problems** (details below) |
| **v4 rerun (2026-11-26)**, same mapping, spec SHA `e5476437…7c13`, output `research/phase2k/selftest_pos_v4/` | Verify gate client IMM 77/77, REF 559/559, END 9/9; server IMM 1/1. Client **755** writes, 84 trampolines, 84 stores; server 2 writes, 2 trampolines. `patched_mask=6`, 0 spec errors |
| `check_p11_selftest.py` on the v4 dump | **PASS, 0 problems**. 757 writes, 86 trampolines and 84 stores checked. JSON-direct: 185 entries/immediates, 86 own trampolines, **4 M1 bias sites** (each = store + addend, formula re-derived) |
| **Tripwire build (2026-11-26)**, spec v4 + TRIP, output `research/phase2k/selftest_trip/` | Client 755, server 2, **engine 1** writes; 86 trampolines, 84 stores; `patched_mask=7`, `slot_hooked=1`. Checker **PASS, 0 problems** (758 writes; engine: 4 changed bytes = the vtable dword, equal to `H_SLOT`) |
| Tripwire trap test: `selftest.exe … research\phase2k\selftest_trip_trap --trap-test` calls the helper with slot = max (the unrun engine image holds its file value 1) | Log `TRIPWIRE SetActiveSplitScreenPlayerSlot(1) with max 1`, exit code **`0xDEAD4005`** (captured in PowerShell). The forward path (slot < max) can only run in the game: offline, the engine's imports are unresolved |
| Negative tests with v4 | **Not rerun.** The DLL binary is unchanged (src/ not touched); the negative specs are v3-based |
| Negative: one wrong expected byte in a server write | Server and client both untouched (images re-checked: 0 changed bytes); exit 0 |
| Negative: one wrong expected byte in a client write (server patched first) | Process terminated, exit code `0xDEAD4004` (captured), log: "refusing a half-patched game" |
| Production `l4d2_4p.dll` in the selftest host | Has no selftest exports ("not a selftest build") |

**What `check_p11_selftest.py` checked:**
- Every changed byte of each image against the clean file relocated to the same base. The only changes outside the write windows were the loader's own two writes (header ImageBase and the /GS cookie), which it allows explicitly.
- Every window equals the replacement with fixups resolved by the checker's own Python code.
- Every trampoline, byte for byte. Capstone decodes each trampoline completely, and every direct branch stays inside the trampoline or its module, or is a call to a helper.
- Every site `jmp` lands on a trampoline or helper.
- From the JSON directly: every M1/M2 reference equals store + (target − lo), every end pointer equals store + new size, every v4 bias site equals store + (v − lo) [+ new size − old size on the end side], and every store equals the clean `[lo,hi)` followed by zeros.
- **From the JSON directly, keyed by entry id (no exporter in the path):** all 108 P1.1 entries and 74 M3 immediates. Each site equals its own `replacement`. Each `E9` site reaches a trampoline byte-equal to **its own** code with its fixups resolved (86/86).

## Known gaps (stated, not hidden)

- **The M8 helpers are untested.** At cap 2 their loop runs zero times. Their calls follow `docs/phase2i-patchspec.md` §7 and have never executed.
  - **Argument order:** §7 lists `(pPlayer, pPVSInfo)`, but the trampoline pushes `esi` then `pPVSInfo`, so the first cdecl argument is `pPVSInfo`. The helper follows the trampoline bytes.
- **The M5/M6 heap-size probes are not implemented.** At cap 2 the entity tails are touched only by the destructor unlink (a no-op on a zero tail). They are a **P1.2 prerequisite** (`docs/phase2i-patchspec.md` §9.2).
- **There is no canary on the old M1 storage** (plan M1 wording). A missed reference to old storage would read stale start-up data rather than trap.
  - The B3 SplitScreenConVarRef check and the v3 this-relative check reduce this risk, but the risk is not zero.
  - P1.1 runtime evidence (a normal 2-player game) is the test.
- **Side-storage initial values (H):** elements 2–3 of CViewRender and Split_t storage start zeroed. Not reached at cap 2.
- **Still open before P1.2:**
  - 18 unreached slot sources in 6 functions (`docs/phase2i-patchspec.md` §9.3);
  - the non-linear review items (§9.2).
- **The production patch path was not exercised offline.** The self-test patched through the attach scan (`via=2`, selftest build).
  - Production patches only from the loader notification, under the loader lock.
  - Its refusal branches (not `left4dead2.exe`, no `-insecure`, wrong stage) were not run.
  - The launcher must require `via_notify == 1` for engine, client and server, `patched_mask == 7` (engine carries the tripwire), `slot_hooked == 1` and `selftest_build == 0`.
- **The spec with the tripwire must not be run live until the M3 slot loops are reclassified** (patch-spec generator). With the current 77 M3 immediates, a widened slot loop calls `SetActiveSplitScreenPlayerSlot(2)` and the tripwire terminates the game, by design. The pre-tripwire spec is kept as `research/phase2k/patch_spec_p11_v4_no_tripwire.txt`.
- **P1.1 launcher:** written (`tools/p11_launcher.py`); see `docs/phase2k-p11-test-procedure.md`. Not run yet.

## Reproduce

Inputs first (v4, `docs/phase2i-patchspec.md` §1): `build_patchlist.py --v4`, `export_verify_spec.py … verify_spec_p12.txt`, `gen_patchspec.py`. Then:

```powershell
toolchain\py-venv\Scripts\python.exe tools\export_patch_spec.py P1.1 research\phase2k\patch_spec_p11.txt
```

Build (Git Bash, from the project root):

```
TC=toolchain/llvm-mingw-20261104-ucrt-x86_64/bin
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -shared -o build/l4d2_4p.dll src/l4d2_4p/l4d2_4p.cpp
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -shared -DL4D2_4P_SELFTEST_BUILD -o build/l4d2_4p_selftest.dll src/l4d2_4p/l4d2_4p.cpp
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -municode -o build/selftest.exe src/l4d2_4p/selftest.cpp
```

Self-test (env `L4D2_4P_SPEC`, `L4D2_4P_LOG`): `build/selftest.exe <abs path>\build\l4d2_4p_selftest.dll "D:\L4D2-4P-testbed\Left 4 Dead 2" <outdir>`, then `python tools/check_p11_selftest.py research/phase2k/patch_spec_p11.txt <outdir>`. Outputs: `research/phase2k/selftest_pos/`, `selftest_neg_server/`, `selftest_neg_client/` (v3 spec), `selftest_pos_v4/` (v4 spec).

## Update 2026-11-26 (phase2l M3 split)

- `patch_spec_p11.txt` was re-exported (header `SPEC 31706212…1c46`).
- Writes are client 691, server 2 and engine 1 (the tripwire). The P1.1 M3 set is the 13 object counts.
- Expected non-zero counters: the three `0x1025dce0` sites only. G5 is no longer expected.
- **Self-test.** Output is in `research/phase2k/selftest_pos_m3cap/`.
  - `patched_mask=7`, 694 writes, `slot_hooked=1`.
  - `check_p11_selftest.py` passes with 0 problems.
  - It also checks that the 64 slot-loop sites keep their `cmp r,2` bytes.

## Update 2026-11-26 (after run 6)

- **Re-exported spec.** `patch_spec_p11.txt` now has header `SPEC c3f7b615…d63a`.
- **Writes.** Client 690, server 2, engine 1, for 693 in total.
- **What changed.** The per-slot M1 end pointers (`0x1006387b`, `0x101ef836`, `0x102308f9`, `0x10230823`) now end at store + 2×stride in P1.1. The M4 unlink loop `0x1025f671` is not applied in P1.1. Details are in `docs/phase2i-patchspec.md` §13.
- **Counters.** No counter is expected to be non-zero in P1.1.
- **Self-test.** The output is in `research/phase2k/selftest_pos_run6fix/`. `patched_mask=7`, 693 writes. `check_p11_selftest.py` reports PASS with 0 problems.

## Update 2026-11-26 (P1.2 static export)

- **Re-exported P1.1 spec.** `patch_spec_p11.txt` now has SPEC `0952c935…cdaa`.
  - Its W and TRAMP records are byte-identical to run 7.
  - It adds 2 unused counters, 86 in total.
- **Self-test.** `research/phase2k/selftest_pos_p12prep/` passes, 0 problems.
- **New P1.2 spec.** It is `patch_spec_p12.txt`, with 773 writes, and is described in `docs/phase2i-patchspec.md` §14. It is **not self-tested**, because this DLL build implements stage P1.1 only.
- **Checker.** `check_p11_selftest.py` now takes the stage from the SPEC line.

## Runtime as of P1.2 (2026-11-29)

Same source (`src/l4d2_4p/l4d2_4p.cpp`) and same build commands as above. The runtime now accepts two stages, chosen by the spec:

| Stage | Cap | Side arena | Accepted when |
|---|---|---|---|
| P1.1 | 2 | all pages no-access | the spec says `P1.1` and has no `SIDEPAGE` record |
| P1.2 | 3 | the `SIDEPAGE` pages (slot 2: 0, 2, 4, 6, 8) read/write; slot-3 pages no-access | the spec says `P1.2` and has `SIDEPAGE` records |

Any other combination is refused (`refused_reason 5`).

**Spec records added since P1.1:**
- `SIDEPAGE <page> <rw>`.
- Fixup symbols:
  - `CAP` (the stage cap);
  - `H_SLOT` (the SetActive tripwire);
  - `H_M6` (the M6 allocation probe);
  - `H_LAYOUT3` (the 3-player layout);
  - `S<n>` may now also be referenced only from trampolines (P1.2 INIT copies).

**Exports** (the launcher resolves them by name):

| Export | Role |
|---|---|
| `g_l4d2_4p_status` | Status block **v4**, 968 bytes. Fields: v2; v3 tripwire (`slot_hooked`, `slot_calls`, `slot_neg_calls`, `slot_trap_*`); v4 (`cap`, `slot_first_ms`, `slot_max_*` history, `heap_checks`, `heap_bad`, `heap_bad_handle`, `side_rw_pages`, `m6_players`, `m6_witch`, `m6_bad_size`, M8 counters `sv_calls` / `sv_found2` / `sv_added2` / `v345_*`, `slot_pairs`). Offsets are fixed by `static_assert` and mirrored in the launcher's `OFF` |
| `@helper_set_active_slot@12` | **Tripwire** on CSplitScreen vtable `0x103673d4` (engine). Slot ≥ engine max `[0x1042ffc4]` terminates the game with `0xDEAD4005`. It also records the max history and the distinct (caller, slot) pairs for slots 1–2 (`SLOTCALL` log lines) |
| `helper_sv_setupvis`, `helper_vf345` | M8 server visibility for split slots 2.. cap−1. They also count their activity, and log server eye positions per slot about once a second (`POS` log lines) |
| `helper_m6_alloc` | M6 probe on the 13 player / Witch allocations. A size other than `0x29f0` / `0x1318` terminates with `0xDEAD4007` |
| `helper_layout3` | 3-player layout (T by default, 2×2 with `L4D2_4P_LAYOUT3=2x2`). See `docs/phase2n-splitscreen-layout.md` |

**Background thread** (production build only):
- `HeapValidate` on every process heap every 10 s; a failure terminates with `0xDEAD4006`.
- In P1.2, once a second:
  - `CPOS` log lines: per-slot client view origin, `s_pLocalPlayer`, and the prediction Split_t;
  - `RECTS` log lines: the viewport rect table `0x107a2020`, whenever it changes.

**Termination codes:**

| Code | Meaning |
|---|---|
| `0xDEAD4001` | `ud2` in a trampoline |
| `0xDEAD4002` | Side-arena access to a no-access page |
| `0xDEAD4003` | VirtualProtect failed in the middle of patching |
| `0xDEAD4004` | Half-patched game refused |
| `0xDEAD4005` | SetActive slot ≥ max |
| `0xDEAD4006` | Heap corruption |
| `0xDEAD4007` | Bad M6 allocation size |

**Current specs:**
- P1.2 `patch_spec_p12.txt`: JSON `SPEC 68dd1cbc…`, plus the runtime-owned TRIPWIRE and LAYOUT blocks. 814 writes, 105 trampolines, 85 stores.
- P1.1 `patch_spec_p11.txt`: 693 writes, 86 trampolines, 84 stores, unchanged since run 7.

**Offline checks** (all passing on the current build):
- `selftest.exe` plus `check_p11_selftest.py` for both specs;
- `--trap-test` (exit `0xDEAD4005`);
- `--layout-test` (T layout tiles 5 window sizes exactly).

## Runtime as of phase 3 (2026-12-02)

Exports:
- `@helper_set_active_slot@12`
- `g_l4d2_4p_status`
- `helper_layout3`, `helper_m6_alloc`, `helper_sv_setupvis`, `helper_vf345`
- `helper_pad_slot` (H_PAD), `helper_hudcond` (H_HUDCOND)
- `g_pad_joined`, `g_pad_avatar` (read by selftest)
- `g_test_lobby_up` (selftest build only)

Spec fixup symbols added: `EB` (engine.dll base), `H_PAD`, `H_HUDCOND`. `check_p11_selftest.py` and `p11_launcher.py` know all three.

Stage FINAL only:
- **Console command `l4d2_4p_lobby`.** Flags 0xa0000. It is created through engine's ConCommand constructor (0x10282ab0) on the first active-slot call once the cvar accessor exists. It:
  - creates an offline matchmaking session for mode `localcoop`;
  - opens gameui window 9 (GameLobby) on it;
  - sets `Members/numSlots` to 4.
  Every gameui and matchmaking function it calls is byte-checked first; on any mismatch it logs `LOBBY refused`.
- **Lobby sync.** Members/machine0 is rebuilt in pad order. Guests get made-up xuids `0x14c344400+pad`. numPlayers stays at least 2; with no guest, player1 has xuid 0 so the stock handler does not switch to the settings screen. The rows redraw through the lobby's own add, remove and redraw functions. The joined count goes into the `ss_map` carrier.
- **Session vtable copy.** Only for that session object, and data only:
  - Command +0xc handles Game::Avatar (one survivor per player: the host's pick moves a guest to random) and Game::Ready (the host's "yes" forwards "Start");
  - destroy +0x14 logs its callers.
- **GameSettings guard.** While the lobby is up, every GameSettings window (vtable gameui 0x10174604) gets its session-owner flag (+0x2f4) cleared. It runs on host pad events, at session Commands and syncs, and on about every 64th active-slot call.
- **H_PAD.** The trampoline at engine 0x101a308a calls it for every pad button event. While the lobby is up, events from pads 1–3 return -1, so the event is dropped. In that case:
  - any press joins;
  - B (button 1) leaves;
  - d-pad right/left, or left-stick X (with a 300 ms guard), cycles the survivor, skipping taken ones.
  Pad 0 is never swallowed.

All stages:
- `helper_hudcond`. HudLayout.res conditions per view; see `docs/phase2n-splitscreen-layout.md`.
- The client.dll unload notification clears `g_cli` under an SRW lock that the 1 s sampler thread holds while it runs.

Offline self-test additions: `--pad-test` (join, leave, swallow, release, double-click, lobby closed, host never swallowed, unique survivors).

Live verification is the lobby runs; their results are in `docs/phase3-local-coop-lobby.md`.
