# Phase 2k: P1.1 test procedure (2 players, cap 2)

Date: 2026-11-26. Tool: `tools/p11_launcher.py`. Each run below needs your approval.

> **Status 2026-11-29:** the runs recorded below have been carried out; P1.1 works (run 7). The launcher has since gained a `p12` mode and other options. See the last section, **Launcher as of P1.2**, and `docs/README.md`.

P1.1 proves that the full storage move (M1–M8, cap 2) leaves 1- and 2-player play unchanged. **No third player exists in P1.1.** Success here is the precondition for P1.2, which adds the third player.

## Prerequisites

- **Offline and local only.** The testbed `left4dead2.exe` is started directly with `-insecure`, which disables VAC. The session is a local listen server (`map`, `connect_splitscreen localhost 2`); no server is joined.
- **Steam Cloud for L4D2 should be off** (Steam → Left 4 Dead 2 → Properties → General). This is your setting; the tools don't change it.
  - The runs end with `TerminateProcess`, so the game does not write `config.cfg` on quit.
- **Original install untouched.** `install_guard` verifies the original install and `userdata/<id>/550` before and after each run, and the run aborts if the original differs.
- **The testbed may change.** The game rewrites `cfg/video.txt` from `-w/-h` at every start. The launcher reports testbed changes; only the testbed binaries are required to be unchanged (SHA-256 against the fingerprint).
- **Controllers (optional, for the manual checks):** two XInput pads. XInput saw 0 pads in Phase 2; Pro Controller, DualSense and DS4 need Steam Input or another XInput layer. Without pads the automated part still runs, because local users are added from the console.

## Run 1: baseline (no DLL)

```powershell
toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py baseline research\phase2k\p11_baseline.json
```

- **Same session as run 2, unpatched.** Each entry stop checks that the image equals the file.
- **Records every exception** with module + RVA. Run 2 uses this as the known-benign list (plan §4.6).
- **Shows how the unpatched game behaves.** You compare menus, map load, controls and views against this run.

## Run 2: P1.1

```powershell
toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py p11 research\phase2k\p11_run1.json --benign research\phase2k\p11_baseline.json
```

### What happens

1. **Guard and refusal checks.** The original install must be unchanged. The launcher also refuses:
   - a game that is already running;
   - testbed binaries that differ from the fingerprint;
   - a runtime DLL that is a selftest build (it has selftest exports).
2. **Start under the debugger.** Testbed `left4dead2.exe` starts with `-insecure -novid -console -windowed -w 1280 -h 720 -netconport 27999 -netconpassword <random>`.
3. **Inject.** The DLL is injected after the WOW64 loader breakpoint. The only write is its path string.
4. **Entry stops** for engine, client and server, before each `DllMain`. The launcher requires:
   - the DLL is active, in stage 11, and not a selftest build;
   - the module was verified through the **load notification** (`via == 1`);
   - client and server are **patched**;
   - the full independent byte check passes from live memory. That is the same check as the offline self-test:
     - every write window;
     - every trampoline equals its own JSON code with fixups;
     - M1/M2 references and end pointers;
     - store contents equal the original block plus zeros.

   The launcher then snapshots every patched window and trampoline, and the old M1/M2 storage blocks.
5. **Scripted session over netcon.** The debugger stays attached throughout.

   | Step | Command | Wait for | Hold |
   |---|---|---|---|
   | 1 player | `map c1m1_hotel` | `status` shows c1m1_hotel and ≥ 1 human | 60 s (`--hold-1p`) |
   | 2 players | `connect_splitscreen localhost 2` | ≥ 2 humans | 7.5 min |
   | Map change | `changelevel c1m2_streets` | c1m2_streets and ≥ 2 humans | 7.5 min |

   `--hold-2p` sets the 2-player time; the default is 900 s, the plan's 15 minutes.
6. **Monitor, every 2 s.** Any of these **stops the test immediately** with `TerminateProcess`:
   - the runtime tripwire fields are set (a `ud2` in a trampoline, or an access to the no-access side arena);
   - any counter other than the four cap-2-expected ones is non-zero (G5 rumble and the three `0x1025dce0` unlink sites);
   - a patched window or trampoline changed;
   - **old M1/M2 storage changed**, which would mean a reference was missed;
   - a first-chance fatal exception (access violation, heap corruption, stack overrun, illegal or privileged instruction, stack overflow) in a game module or in non-module code, unless it is in the baseline list;
   - any second-chance exception.
7. **End.** `TerminateProcess` (no clean quit), then `install_guard` verifies again and the report is written.

### Automated pass criteria (`criteria` in the report)

| Criterion | Meaning |
|---|---|
| `entry_checks` | All three entry stops passed, as described above |
| `inject` | The DLL was loaded |
| `session_completed` | Every scripted step reached, every hold completed |
| `two_local_players` | ≥ 2 humans after `connect_splitscreen` and after the map change |
| `no_stop` | No monitor stop |
| `no_tripwire` | Runtime trap fields are still zero |
| `no_unlisted_fatal_exception` | No fatal exception outside the baseline list |
| `original_unchanged` | install_guard is clean for the original install and Steam Cloud 550 |
| `testbed_binaries_unchanged` | The exe and DLLs match the fingerprint |
| `exit_by_launcher` | The process ended by the launcher's own `TerminateProcess`. A `0xDEAD400x` exit is the runtime's tripwire; its TRIPWIRE/FATAL log lines are copied into `tripwire` in the report |

### Manual checks (plan §4.5 P1.1, item 1: "behave as the unpatched baseline")

The launcher cannot see the screen. During the holds, watch the game window and compare with run 1:

1. The menus look the same, and the map loads.
2. With 1 player: the view, HUD and movement work (keyboard and mouse, or pad 1).
3. After `connect_splitscreen`: two views split the same way as the baseline, and each HUD sits in its own half.
4. With pads: pad 1 moves only player 1, and pad 2 moves only player 2. Weapon switch, shooting, flashlight and use work per player.
5. Sound and rumble behave as in the baseline. Rumble for players 3–4 is guarded, which does not affect players 1–2.
6. After the map change, both players are back with working views.

Write down any difference. **P1.1 passes only if the automated criteria pass and the manual checks show no difference.** A clean launch alone is not a pass.

## What P1.1 does not cover

- A third player: that is P1.2, which has separate prerequisites (`docs/phase2k-p11-build.md`, Known gaps).
- The M8 visibility helpers, which do nothing at cap 2.
- Missed **readers** of old storage. The monitor detects missed **writers** only. A missed reader would show as a visible difference from the baseline.

## Offline rehearsal done (no game)

The launcher's entry-stop logic was run against the self-test dump, with a stubbed status block and memory reader.
- **Normal dump:** engine, client and server all pass. 86 trampolines and 84 stores were found from their sites, and 835 integrity windows and 84 old-storage blocks were snapshotted.
- **Tampered dumps:** one changed trampoline byte fails the client check (the trampoline differs, and it is not its own JSON code). `selftest_build = 1` fails the status check.
- **Baseline-mode check on the patched dump:** client and server correctly fail, and engine passes.
- **Timing:** each entry check takes about 0.1 s after a 4 s pre-parse done before launch. The launch timeout also excludes check time.
- **Not rehearsed:**
  - The debugger loop, injection timing, netcon, the monitor and the scenario need the game.
  - The IAT exclusion. A real load fills the import address table, but the offline dumps leave it unfilled. The checker ignores the IAT, the /GS cookie, the header ImageBase field and the TLS index slot, as the P1.0 dry-run comparison did.
- **Read the baseline report before run 2** for two things:
  - fatal first-chance exceptions **outside any module** (for example overlay or driver thunks). These are never benign-listed, so they would stop every p11 run.
  - whether the game tolerates a debugger attached for 15 minutes, for example breakpoint exceptions it raises only under a debugger.

## Run 1 result: baseline PASS (2026-11-26)

Report `research/phase2k/p11_baseline.json`, console `research/phase2k/p11_baseline_console.txt`. Steam was in **offline mode**; the launcher confirmed steam.exe had no external TCP connections.

| Step | Time (s) |
|---|---|
| Entry stops engine / client / server: image == file | 0.1 / 1.7 / 1.9 |
| netcon reachable (on `172.19.192.1`) | 10.9 |
| 1 player on c1m1_hotel | 34.6 |
| 2 local players (`connect_splitscreen localhost 2`, first target) | 107.0 |
| 2 players on c1m2_streets after `changelevel` | 568.2 |
| Session complete, then `TerminateProcess` | 1021.2 |

- **Every automated criterion passed.** There were **0 exceptions** in 17 minutes under the debugger, so the benign list for run 2 is empty, and the game tolerates a debugger attached for the whole session.
- **Original install and Steam Cloud unchanged.** The testbed changes are game-written files (`demoheader.tmp`, `modelsounds.cache`, `game_instructor_counts.txt`). The listed userdata changes and the 81 added files predate this run: they come from the 2026-11-22 play and the earlier online run.

**Two launcher fixes came out of the earlier failed attempts:**
1. **Player count.** A split-screen user's `uniqueid` column reads `BOT` in `status`, so the human count now comes from the server's `players : N humans` line.
2. **Steam offline.** It makes the listen server drop all clients after about 90 s (`STEAMAUTH ... failure code 1`, `No Steam logon`). `sv_lan 1` before `map` prevents that: confirmed in this run, where a STEAMAUTH failure line still appears but no one is dropped.

**Online-run side effect:** with Steam online (the first attempt), the testbed downloaded the user's subscribed Workshop add-ons (77 files in `addons/workshop`). Both later runs had the same add-ons installed.

## Run 2 result: P1.1 run 1 FAILED, stopped at 2.1 s (2026-11-26)

Report `research/phase2k/p11_run1.json`, DLL log `research/phase2k/p11_runtime.log`.

- **The runtime worked as designed up to the crash.**
  - The DLL was injected at 0.0 s.
  - The engine and client entry stops passed: status OK, plus the full live byte check of all 747 client writes, 84 trampolines and 84 stores.
- **Then the crash.** Client's static initialisation (its CRT init, right after the entry stop) raised a first-chance access violation at `client.dll+0x507afe`, writing to `0x1dd54000`. The launcher stopped the game. Server had not loaded yet.
  - Original install and Steam Cloud unchanged; testbed binaries unchanged.
- **Cause: a v3 M1 gap, the "field-offset end pointer".**
  - The static initialiser `0x10507ac7` runs this loop:

    ```
    mov eax, 0x107a3d70             ; M1 ref, target = lo + 8   (range [0x107a3d68, 0x107a3d88), stride 0x10)
    loop: movss [eax-8..eax+4], xmm0
          add eax, 0x10
          cmp eax, 0x107a3d90       ; loop end = hi + 8  <- NOT redirected
          jl loop
    ```

  - The start pointer was redirected to new storage, but the loop bound `hi + 8` was not:
    - it is outside `[lo, hi)`, so it is not a reference;
    - it is not equal to `hi`, so it is not an end pointer.
  - So the loop ran from the store pool up towards the old address and overwrote the stores after this one until it hit the end of the pool's last page.
  - The same class (a bound `hi + k` for a pointer to field `k`, and by symmetry a start `lo − k`) is not covered by v3's end-pointer rule (dword == hi) or by any assert.
- **What this shows.** Static verification proved that every listed patch is what the spec says. It did not prove that the list is complete. The first live run found an incompleteness in the first function that runs.
- **Fix (static, before any rerun):**
  - for every M1/M2 block, classify every relocated dword in `[lo − stride, lo)` and `(hi, hi + stride)` inside functions that reference the block, using CFG and dataflow (not a linear scan, which misses this loop because it sits after a `jmp`);
  - redirect biased bounds as `new + (v − lo) + (new_size − old_size)`;
  - assert that no such dword is left unclassified.

## Run 3 result: P1.1 run 2 (spec v4) AUTOMATED PASS (2026-11-26)

Report `research/phase2k/p11_run2.json`, console `research/phase2k/p11_run2_console.txt`. Spec `patch_spec_p11.txt`, SHA `e5476437…`, 757 writes. Steam offline.

| Step | Time (s) |
|---|---|
| DLL injected | 0.0 |
| Entry stops engine / client / server, all checks OK | 0.2 / 2.1 / 2.3 |
| client PATCHED (755 writes, 84 trampolines, 84 stores), server PATCHED (2 writes, 2 trampolines) | 1.95 / 2.16 |
| 1 player on c1m1_hotel | 35.2 |
| 2 local players | 107.5 |
| 2 players on c1m2_streets | 568.6 |
| Session complete | 1021.6 |

- **Every automated criterion passed.**
- **0 exceptions** in 17 minutes.
- **No tripwire, no integrity change, and the old M1/M2 storage was unchanged** throughout. No missed writer was detected.
- **Counters:** only cap-2-expected ones were non-zero.

  | Counter | Name | Value | Matches the analysis (§3.3) |
  |---|---|---|---|
  | 0x32 | M4 `0x1025dce0#1` TP_NODES, destructor unlink of slots 2–3 | 22 | Yes: entity destructions |
  | 0x49 | M7 G5 rumble stop for slots 2–3 | 4 | Yes: at map load and change |

  Every other counter is 0. That includes all player-3/4 M4 sites outside the destructor, the soundscape, fade, precipitation and rumble guards, and RAGDOLL_VIEW.
- **Original install and Steam Cloud unchanged; testbed binaries unchanged.**

**Not yet shown:** the manual checks (views, HUD, controls compared with the baseline), and the 15-minute integrity period at both cap 2 and 1 player. The automated part covered 60 s of 1-player play and about 15 min of 2-player play. P1.1 counts as passed only once the manual checks show no difference from the baseline.

**Manual check, user report after run 2:** the HUD looked the same as the baseline. Player 2 was not controlled yet, so the controls check is still open.

**Controlling player 2 without XInput pads.** Steam Input does not apply here: the testbed exe is started directly, not through Steam. Use the engine's `in_forceuser` instead (phase1: it forces keyboard and mouse to a slot). In the game console (`~`) during the 2-player hold:
1. `in_forceuser 1`: keyboard and mouse now drive player 2. Check that move, look, shoot, weapon switch, flashlight and use act on player 2's survivor and view only.
2. `in_forceuser 0`: back to player 1. Repeat the check for player 1.

Do this in both the baseline and P1.1, so the two can be compared.

## Run 4 (P1.1 run 3): manual observations, user report, 2026-11-26

**Player 2 HUD (patched game):**
- The weapon/loadout and utilities panel is missing or not rendered properly.
- The health panel is not shown.
- The healing progress UI appears on the right, not in the middle of player 2's view. It looks like the full-screen layout cut in half.
- Other HUD parts looked correct.

**Idle and map change:**
- While the user played player 2, player 1 went idle and a bot took that survivor.
- After the map change, only player 2 was playable. Player 1 could only spectate, even with `in_forceuser 0`.

**Not yet known: are these P1.1 regressions or native PC split-screen behaviour?**
- The baseline (unpatched) run was not checked for player 2's HUD or for idle.
- (H) The idle → bot → spectator behaviour matches normal L4D2 idle handling. An idle human usually takes the survivor back by pressing a button while input goes to that slot.
- (H) The HUD layout code (`HudLayout.res` conditions, `0x101e1680`; HUD row in docs/phase2i-patchspec.md section 7) is unchanged in P1.1. The HUD hook is OPTIONAL and was not applied. But M1 moved per-slot HUD-related statics, so a regression is possible.
- **Deciding test:** a baseline run with the same checks on player 2's HUD and on idle.

**Idle detail (user, same run):**
- On the first map, an idle player 1 could take the survivor back normally.
- If player 1 is idle **when the map changes**, then after the change player 1 is a pure spectator. Clicking only cycles the spectated player, and the bot cannot be taken over even with `in_forceuser 0`.
- (H) After a level change, an idle player stays on the spectator team rather than returning as an idle survivor. The usual way back is `jointeam 2` with input on that slot.
- Baseline comparison needed, as for the HUD.

**Run 3 automated result: PASS.** Report `research/phase2k/p11_run3.json`: 17 min, 0 exceptions, no tripwire, integrity and old storage unchanged. Counters only 0x32 = 34 and 0x49 = 4, both cap-2 expected. More entity destructions than run 2, consistent with more play. The HUD and idle issues above are visual and gameplay observations. The automated checks do not see them.

## Run 5: short baseline (unpatched), user comparison, 2026-11-26

| Observation | Baseline (unpatched) | P1.1 (patched) | Verdict |
|---|---|---|---|
| Player 2 weapon/loadout and utilities panel | Shown, works | Missing / not rendered properly | **P1.1 regression** |
| Player 2 health panel | Shown | Not shown | **P1.1 regression** |
| Player 2 healing progress UI | (not reported as wrong) | On the right side, as if the full-screen layout were cut in half | **P1.1 regression (likely)** |
| Player 1 idle across a map change → stuck spectator, bots only | Same | Same | **Native L4D2 behaviour**, not caused by P1.1 |

**So P1.1 has not passed.** The automated checks were clean, but 1- and 2-player play is not identical to the baseline (plan §4.5 P1.1, item 1). Player 1's HUD is fine; only the slot-1 (player 2) HUD is affected.

Leading hypothesis (H), not yet checked:
- M3 widened loops that run `ACTIVE_SPLITSCREEN_PLAYER_GUARD(i)` for i = 0..3 to visit slots 2–3.
- If the engine does not switch to an invalid slot (2 or 3 at cap 2), those iterations run with the previous active slot, slot 1. A "no local player" iteration could then hide or re-lay-out player 2's HUD panels. The counters cannot see this: guards and M4 sites test the active slot or the loop index, not this case.

## Run 6 (2026-11-26): spec `SPEC 31706212…1c46` (M3 reclassified, 64 slot loops not applied) + active-slot tripwire

Command: `p11_launcher.py p11 research\phase2k\p11_run6_m3c.json --benign research\phase2k\p11_baseline.json`. Steam offline.

**FAIL at 3.4 s, before the main menu.** Entry checks passed for engine, client and server (`patched_mask=7`). The launcher stopped on a first-chance access violation at `client.dll+0x3e8a56` (read of address 0). The tripwire did not fire, and `SetActiveSplitScreenPlayerSlot` had not been called yet (`slot_calls=0`). The original install and the testbed binaries are unchanged.

Root cause (static, confirmed from code): **an un-widened slot loop and a widened end pointer disagree about how many elements exist.**
- `0x10230760` creates one object per slot into the array `0x107b46a0` (M1 range `[0x107b46a0, 0x107b46a8)`, now 4 slots). Its loop bound `0x102307a0 cmp esi,2` is a `slot_loop`, so in P1.1 it still creates only elements 0–1. Elements 2–3 stay zero.
- `0x10230890` copies the whole array into a vector, from `lo` to the **M1 end pointer** `0x102308f9`, which now points at store + 16. So it returns 4 elements, and 2 of them are NULL.
- `0x101b3b50` (`0x101b3c43` loop) calls `0x103e8a40` with each element as `this`. Element 2 is NULL, so `mov edx,[ebx]` at `0x103e8a56` faults.

At cap 2 the M1 end pointers (and v4 end-side bias sites) must agree with the stage-capped slot loops that fill the block. They must not iterate elements that were never created.

**Fix for run 6 (2026-11-26):** the patch-spec generator made each M1 end pointer and end-side bias site stop at the elements that exist at the stage (store + cap·stride), and the M4 unlink loop now follows the cap. New spec `SPEC c3f7b615…d63a`, 693 writes. Offline re-check (`research/phase2k/selftest_r7/`): `patched_mask=7`, `slot_hooked=1`, checker **PASS, 0 problems**, trap test exit `0xDEAD4005`. In the patched image both end pointers of `0x107b46a0` (`0x102308f9`, `0x10230823`) are store + 8 = 2 elements. Not yet run live.

## Run 7 (2026-11-26): spec `SPEC c3f7b615…d63a` + active-slot tripwire

Command: `p11_launcher.py p11 research\phase2k\p11_run7.json --benign research\phase2k\p11_baseline.json`. Steam offline.

- Entry checks OK for engine, client and server. 1 player on `c1m1_hotel` at 34.7 s, 2 local players at 106.9 s, 2 players on `c1m2_streets` after `changelevel` at 568 s.
- No tripwire. **`SetActiveSplitScreenPlayerSlot` was called 24,118,267 times, never with slot ≥ max**; 0 negative slots. All counters were 0. 0 exceptions. No integrity or old-storage change. The original install and the testbed binaries are unchanged.
- **Manual check (user): it works.** Player 2's HUD was correct and both players were controllable. This is the visual comparison that failed in runs 4–5.
- The automated verdict says FAIL only because the user asked to end early: at 658 s I killed the game (`exit_code 0xffffffff`), so `session_completed` and `exit_by_launcher` are false. Every other criterion passed.
- `--hold-2p` now defaults to 360 s (about 8 minutes in total).

## Faster install checks (2026-11-28, user approved)

`tools/install_guard.py verify <name> <install> --fast` treats a file whose size **and** mtime equal the snapshot's as unchanged, without re-hashing it. `.exe` and `.dll` files are always re-hashed. Both launchers now pass `--fast` (`p1_launcher.guard`); `restore` and plain `verify` are unchanged.

Synthetic test (temporary install folder, snapshot deleted afterwards):
- clean → 0 changes;
- same size with a new mtime → CHANGED;
- a `.dll` with the same size and mtime → CHANGED;
- a `.txt` with the same size and mtime but new content → **missed by `--fast`**, caught by plain `verify`.

The last case is the stated shortcut. Run plain `verify` when deliberate tampering is a concern. Snapshots are unchanged.

## Launcher as of P1.2 (2026-11-29)

```powershell
toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py {baseline|p11|p12} <report.json> [--benign research\phase2k\p11_baseline.json] [--hold-1p S] [--hold-2p S] [--direct-3p] [--splitmode 0|1|2]
```

| Option | Default | Effect |
|---|---|---|
| mode `p12` | — | Uses `patch_spec_p12.txt` and requires stage 12. Scenario: 1 player → 2 players (a quarter of `--hold-2p`) → `connect_splitscreen <target> 3` → 3 players (half of `--hold-2p`) → `changelevel c1m2_streets` → half of `--hold-2p` |
| `--direct-3p` | off | p12: go straight from 1 player to 3 (one reconnect instead of two) |
| `--splitmode` | 1 | Sends `ss_splitmode` before the map. 0 = automatic (side by side on widescreen), 1 = top/bottom, 2 = side by side |
| `--hold-2p` | 360 s | Multiplayer phase length. 360 gives about 8 min in total; 560 about 12 min |

**Pre-launch checks** take seconds now, not about 10 minutes, because `install_guard verify --fast` is used (the section above).

**Report additions:**
- `set_active_slot` (calls, max history), `heap`, `m6_alloc`, `m8`, `slot_pairs`;
- `stack` of the faulting thread when a fault happens outside every module;
- `cloud_restore`;
- `three_local_players` (p12).

Full copies of the game console and the runtime log are written next to the report as `<report>_console.log` and `<report>_runtime.log`.

**Steam Cloud auto-restore** (user approved 2026-11-28). Sometimes the only difference from the original snapshot after a run is CHANGED files under `userdata550:`. Then the launcher:
1. copies those files to `backup/steamcloud_after_<report>_<time>/`;
2. restores them from the snapshot;
3. re-verifies.

Any other difference is not restored and fails `original_unchanged`.

**In the game:** `sv_cheats 1`, then `in_forceuser 0|1|2` gives the keyboard and mouse to player 1|2|3. The value is **0-based**: `in_forceuser 3` is player 4's slot.
