# Phase 2e: dry-run debugger launcher (verify only)

Date: 2026-11-20. Approved by the user ("Approve dry-run"). Tool: `tools/dryrun_launcher.py`. Raw report: `research/phase2e/dryrun_1.json`.

## What ran

- **Offline:** the Steam client was running, but the game was started directly (`left4dead2.exe`, not through Steam) as a debuggee, with:
  `-insecure -novid -console -windowed -w 1280 -h 720 -netconport 27999 -netconpassword <random>`.
  No server was joined and no map was loaded. VAC was disabled by `-insecure`.
- **No game memory was written.** The entry stops used hardware execution breakpoints (debug registers in the thread contexts, one per module). They were cleared on every thread before the debugger detached.
- **Run sequence:**
  1. The game kept running after detach.
  2. 25 s later it was asked to quit over netcon.
  3. It exited with code 0.
- **Backup first:** `left4dead2/cfg/` → `backup/cfg_backup_2026-11-20_dryrun.tar` (62 entries).

## Results

| Module | Load base (preferred 0x10000000) | Stop at entry | Image vs file + relocations | Patch list v1 in memory |
|---|---|---|---|---|
| engine.dll | 0x5e4d0000 | 0.1 s, thread 8880 | identical (all sections, IAT excluded) | — |
| client.dll | 0x59cb0000 | 1.9 s, thread 8880 | identical | 72/72 immediates; 443/443 absolute refs (439 range + 4 `g_Input`); 8/8 end pointers |
| server.dll | 0x59320000 | 2.2 s, thread 8880 | 4 bytes differ in `.data` at RVA 0x7cdbd8 | 1/1 immediate (`GetMaxSplitscreenPlayers` = `mov eax,2; ret`) |

Notes on the results:
- **The 4 server bytes are explained.** RVA 0x7cdbd8 is server.dll's `/GS` security cookie: the load-config `SecurityCookie` is VA 0x107cdbd8, and the Windows loader randomises it. It is not a foreign change.
- **No unexpected breakpoints and no errors.** All three DLL files matched `research/build_fingerprint.txt` before launch.

## What this establishes (runtime-confirmed)

1. **The patch timing works.** Stopping at a DLL's entry point gives relocated code before any of its static constructors run, using only debug registers.
2. **All three game DLLs load at non-preferred bases.** Every patch must therefore be applied with the relocation delta. The tooling handles this: every reference and immediate matched after the delta was added.
3. **Patch list v1's assumptions about the shipped bytes hold in the live process.** Nothing else modified the three modules before their entry points.

## Side effects in the install (game-written, not by the tools)

- **`cfg/config.cfg` was rewritten on quit:**
  - `bind "START" "gameui_activate"` became `bind "JOY8" "gameui_activate"`;
  - `name "unnamed"` became the Steam profile name.

  The backup holds the previous version.
- **New or updated files:** `left4dead2/serverconfig.vdf`, `left4dead2/stats.txt`, `left4dead2/voice_ban.dt`.

## Not covered

- No patch was applied, so nothing here says the 4-slot patches work.
- The single-thread observation (all three entries on thread 8880) is for this run only. The launcher arms all threads regardless.

## Reproduce

```
python tools/dryrun_launcher.py research/phase2e/dryrun_1.json
```
