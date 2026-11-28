# L4D2 native 4-player split-screen — project status and index

Last updated: **2026-11-29**. Game build **2.2.4.3 / exe 10097**. All runtime tests run on the **testbed copy** `D:\L4D2-4P-testbed\Left 4 Dead 2`, offline (Steam in offline mode, `-insecure`, local listen server, `sv_lan 1`). The original install is never written: it is verified before and after each run.

## Where things stand

| Stage | Players | Status |
|---|---|---|
| P1.0 | — | Verify-only runtime. Passed (`docs/phase2j-p10-build.md`) |
| P1.1 | 2 (cap 2) | **Works** (run 7, 2026-11-26). The full storage move leaves 2-player play unchanged; HUD regression fixed (`docs/phase2l-p11-hud-regression.md`) |
| P1.2 | 3 (cap 3) | **Works in play** (runs 9–11, 2026-11-28). The engine and server have 3 independent players. Each player is controlled separately (`in_forceuser 0/1/2`) and sees the full world, zombies, viewmodel and HUD. The 3-player T layout fills the window. Map changes work. The automated session passes (0 exceptions, no tripwire, `HeapValidate` clean). Open items: see below |
| P4 / FINAL | 4 (cap 4) | Not started. The spec carries `FINAL` bytes for most staged items, but they are not exported or tested |

**P1.2 against plan §4.5** (`docs/phase2f-prototype1-plan.md`):

| # | Criterion | State |
|---|---|---|
| 1 | Engine reports 3 split users | Met |
| 2 | 3 distinct human players on the server | Met (server `POS` samples: 3 independent eyes) |
| 3 | Input matrix | Met by observation with `in_forceuser`. The per-pad test is not done: not all controllers were detected (deferred by the user) |
| 4 | View matrix | Met (client view origin matches the server eye: median gap 1.4 units, run 8). Rare lighting glitch open |
| 5 | State isolation | **Not proven.** A real slot-2 write into non-slot memory was found and fixed (prediction, run 7). The "slot passed to a virtual call" class is not swept |
| 6 | Session with a map change, no exception | Met |
| 7 | Guard and counter logs explained | Not done |

## Open items before P4

1. **Rare lighting / visual glitch**, seen on the first map (`c1m1_hotel`) only. Investigation is read-only until the user says to fix it (`docs/phase2o-visual-glitch.md`).
2. **State isolation proof** (criterion 5): sweep slot parameters passed to virtual calls.
3. **Counters and guards explained** (criterion 7).
4. **Controllers:** not all pads were detected; Steam Input with Steam offline is unconfirmed.
5. Player 3's wide bottom view: its field of view has not been reviewed in detail.
6. An unpatched 2-iteration loop `0x101b37cd` (per-slot panel visibility at layout time). No visible effect so far.
7. Window size is fixed at 1280×720 in the launcher; 1920×1080 has not been run live.

## Components

| Path | What |
|---|---|
| `tools/gen_patchspec.py` → `research/phase2i/patchspec_p1.json` | Static patch-spec generator (owned by the "P1 patch-spec generator" session). Groups M1–M10, M3L/M3P/M3S/M3V, M4L/M4P/M4U, M6P, INIT, M9 |
| `tools/export_patch_spec.py` | Flattens the JSON into `research/phase2k/patch_spec_p11.txt` / `patch_spec_p12.txt`. It also adds the runtime-owned blocks **TRIPWIRE** (engine SetActive hook) and **LAYOUT** (3-player layout + letterbox rule, P1.2+) |
| `src/l4d2_4p/l4d2_4p.cpp` → `build/l4d2_4p.dll` | Runtime, stages P1.1 and P1.2 (details: `docs/phase2k-p11-build.md`, "Runtime as of P1.2") |
| `src/l4d2_4p/selftest.cpp` → `build/selftest.exe` | Offline self-test host: `--trap-test`, `--layout-test` |
| `tools/check_p11_selftest.py` | Independent byte checker (offline dumps and live entry stops) |
| `tools/p11_launcher.py` | Live test launcher: modes `baseline` / `p11` / `p12`, debugger attached, netcon scenario, monitor, report (`docs/phase2k-p11-test-procedure.md`, "Launcher as of P1.2") |
| `tools/install_guard.py` | Snapshot / verify (`--fast`) / restore of the original install, the testbed and Steam Cloud `userdata/<id>/550` |
| `toolchain/py-venv` | Python 3.14 venv (pefile 2024.8.26, capstone 5.0.9; `tools/requirements.txt`) |
| `toolchain/llvm-mingw-20261104-ucrt-x86_64` | i686 clang toolchain |

## How to run (P1.2)

```powershell
toolchain\py-venv\Scripts\python.exe tools\p11_launcher.py p12 research\phase2k\p12_runN.json --benign research\phase2k\p11_baseline.json --hold-2p 560
```

- Steam must be in **offline mode** first; the user does this.
- The launcher prints nothing until the pre-launch checks finish.
- Options:
  - `--direct-3p` skips the 2-player phase;
  - `--splitmode 0|1|2` sets the 2-player split (default 1, top/bottom);
  - `--hold-1p` / `--hold-2p` set the phase lengths.
- In the game: `sv_cheats 1`, then `in_forceuser 0|1|2` to give the keyboard and mouse to player 1|2|3 (**0-based**).

## Safety and rollback

- **Original install:** verified before and after every run against snapshot `original_slim_2026-11-26b`. A run aborts if it differs.
- **Steam Cloud config:** the testbed shares `userdata/<steamid>/550` with the real install. After each run the launcher restores those files from the snapshot, but only when they are the only difference. It first copies the changed files to `backup/steamcloud_after_<run>_<time>/`.
- **Testbed:** its game binaries must match the fingerprint; other testbed files may change.
- **Manual rollback** of the real install's files kept in the snapshot archive: `toolchain\py-venv\Scripts\python.exe tools\install_guard.py restore original_slim_2026-11-26b "D:\SteamLibrary\steamapps\common\Left 4 Dead 2"` (asks y/N).
- No game binary is ever modified on disk; all patches are in memory, in the testbed process only.

## Document index

| Doc | Content |
|---|---|
| `phase1-feasibility.md` | Feasibility, blockers |
| `phase2-entry-experiments.md` | 2-player baseline, third-slot probe |
| `phase2b…2d` | Static analysis of per-slot client state |
| `phase2e-dryrun.md` | Debugger dry run |
| `phase2f-prototype1-plan.md` | Prototype 1 plan, success criteria (§4.5), tripwires (§4.6) |
| `phase2g-static-resolution.md`, `phase2i-patchspec.md` | Static resolution; patch-spec design and every generator fix (§9–§14+) |
| `phase2h-testbed.md` | Testbed, install guard, toolchain |
| `phase2j-p10-build.md` | P1.0 verify-only runtime |
| `phase2k-p11-build.md` | Runtime build and offline self-tests (P1.1, updated for P1.2) |
| `phase2k-p11-test-procedure.md` | Launcher, P1.1 runs, fast checks, launcher as of P1.2 |
| `phase2l-p11-hud-regression.md` | Engine slot clamp; tripwire |
| `phase2m-p12-plan.md` | P1.2 plan and runs 1–11 |
| `phase2n-splitscreen-layout.md` | Viewport layout, letterbox root cause |
| `phase2o-visual-glitch.md` | Lighting / visual glitch investigation (read-only) |
