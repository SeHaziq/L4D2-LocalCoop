# Phase 2 — Entry Experiments: Baseline and Third-Slot Probe

Date: 2026-11-20
Build: PatchVersion 2.2.4.3, exe build 10097 (see [research/build_fingerprint.txt](../research/build_fingerprint.txt))
Approved by the user: game launch with a `cfg/` backup first, and runtime memory patching (offline, `-insecure`).

## Setup

- **Backup.** `left4dead2/cfg/` was archived to [backup/cfg_backup_2026-11-20.tar](../backup/cfg_backup_2026-11-20.tar) (62 entries) before the first launch. After the session, `cfg/` was compared against the backup and was **unchanged**. The game crashed before it wrote `config.cfg`.
- **Launch.** The game was started with `steam.exe -applaunch 550 -insecure -novid -console -condebug -windowed -w 1280 -h 720 -netconport 27999 -netconpassword <random>`.
  - The status output and the in-game warning both confirmed VAC was off ("insecure").
  - The engine bound the network console to the Hyper-V adapter IP (`172.19.192.1`), not to loopback. It is protected by a password.
- **Tools** (all in [tools/](../tools); runtime-only, no game files modified):
  - `netcon.py` sends console commands over the engine's own `-netconport` console. Set `NETCON_HOST` to the engine's bind IP.
  - `l4d2proc.py <n>` sets the split-screen cap in process memory. Before writing, it checks that the original bytes match what this build should contain, and refuses otherwise.
  - `dbgwatch.py <log>` attaches as a minimal debugger and logs access violations as `module+RVA`. It does not modify the process.
- **Controllers.** None were used. XInput reported 0 pads, because only a Bluetooth Pro Controller, a DualSense and a DS4 were attached. These experiments don't need input: local users are added from the console.

## Experiment 1 — Baseline two-player split-screen: works

1. At startup, the console printed `Game supporting (2) split screen players`. This is the engine reading `server.dll`'s value, as predicted by the Phase 1 static analysis.
2. `ss_map c1m1_hotel` loaded the map with **1** human. `ss_map` does not add the second user on PC.
3. `ss_connect` returned `Unknown command "ss_connect"`. It is hidden in release builds, even though its code and strings exist in `engine.dll`.
4. `connect_splitscreen localhost 2`, the method the community uses, reconnected with **2 local humans**.
   - The log showed `Processing Split Screen connection packet.` once.
   - `status` listed `#7 "<player>"` (loopback) and `#8 2 "unnamed"`, plus 2 survivor bots.
   - Screenshot: [research/phase2/baseline_2p.png](../research/phase2/baseline_2p.png). It shows the vertical split.
5. **Conclusion.** Native two-player split-screen still works on this build, including after the Vulkan/DXVK update. The supported way to add local users from the console is `connect_splitscreen <host> <N>`.

## Experiment 2 — Third slot (cap raised to 3 in memory): engine and server accept, client crashes

Procedure:

1. Started from the main menu: `map c1m1_hotel`, with 1 human.
2. Attached `dbgwatch.py`.
3. Ran `l4d2proc.py 3`. It wrote these values, with the build matching on every check:
   - `engine.dll+0x42ffc0` (max_splitscreen_players): 2 → 3
   - `engine.dll+0x42ffc4` (copy of the max): 2 → 3
   - `server.dll+0xeec40` (`GetMaxSplitscreenPlayers` body): `mov eax,2` → `mov eax,3`
4. Ran `connect_splitscreen localhost 3`.

Result:

- The console log showed `Processing Split Screen connection packet.` **twice**, which means two extra users. **The engine and the server accepted a 3-user split-screen connection.**
- About 7 seconds later, the client crashed: `1st-chance ACCESS_VIOLATION at client.dll+0x13418b read of 0x0`. The process exited, and the game wrote its own minidump, copied to [research/phase2/](../research/phase2/).

Crash analysis (static disassembly of `client.dll`). The crashing function is `CInput::ExtraMouseSample(float frametime, bool active)`, which is `IInput` vtable index 4 (`CCSInput::vf4`). It matches the ASW SDK's `in_main.cpp` line for line.

*Correction (Phase 2b):* the first version of this document called it `CInput::CreateMove`. `CreateMove` is vtable index 3 and takes `(int sequence_number, float, bool)`. The function at `0x10133f60` takes `(float, bool)`, uses `static CUserCmd dummy[]`, and calls `GetClientMode()->CreateMove(frametime, cmd)`. That is the ASW `ExtraMouseSample` body.

| VA | What happens for slot 2 |
|---|---|
| `0x10133f6b` | `slot = engine->GetActiveSplitScreenPlayerSlot()` returns 2 |
| `0x10133f90`–`0x10134009` | A static 2-entry `CUserCmd` array is initialised (`ecx=1 … dec; jns`, stride `0x58`, base `0x1075afe8`). This is ASW's `static CUserCmd dummy[MAX_SPLITSCREEN_PLAYERS]`. |
| `0x1013401e` | `dummy[slot]` is written. For slot 2, this is an **out-of-bounds write**: 0x58 bytes past the end of the array. |
| `0x10134159` | `this + 0xd8 + slot*0xcc` is written. That is `CInput::m_PerUser[slot]` (stride `0xcc`), so this is an **out-of-bounds write**. `g_Input` is a static object at `0x107b23d0`. `m_PerUser[0..1]` occupies `+0x34`..`+0x1cc`. The very next static object, at `0x107b25a8` (`+0x1d8`), is the `sv_showimpacts` ConVar. Slot 2's entry therefore overwrites that ConVar object, including its vtable pointer. |
| `0x10228210` | `GetClientMode()` returns `[0x107b1b8c + slot*4]`, from a 2-entry per-slot client-mode table. Slot 2 reads past the end and gets 0. |
| `0x1013418b` | `clientmode->vtable` is read from a null pointer, causing the **crash**. |

This shows both failure modes predicted in Phase 1, on the first code path that runs for the new slot:

1. **Out-of-bounds writes** into neighbouring memory (the `dummy` and `m_PerUser` arrays).
2. **Per-slot objects that were never created** (no client mode for slot 2).

## What this settles

- **Confirmed live:** engine slot management, network split-screen connection handling and the server game DLL all support a third local user once the reported cap is raised. A third player entity is created server-side. This was inferred from the connection being accepted. The game crashed before `status` could be checked, so it was not directly listed.
- **Confirmed live:** `client.dll` is the blocking layer. The first fault is in input processing (`CInput::ExtraMouseSample`), and the code before it had already corrupted memory.
- **Still unknown:**
  - How many further per-slot sites fail after this one. Every fix would expose the next fault.
  - Whether any of them hide in code that only runs during rendering or HUD work.

## Options at the decision point

1. **Route A, incremental "crash-walk".** A runtime hook DLL that:
   - (a) allocates 4-entry replacements for each 2-entry per-slot global and redirects the code that references it;
   - (b) creates the missing per-slot objects (client mode, HUD, viewport) for slots 2–3;
   - (c) handles the arrays embedded in `CInput` and other objects by redirecting the per-slot accessors.

   Each crash-walk iteration finds the next fault. The cost is open-ended, likely dozens to hundreds of sites, and tied to build 10097. Steam updates would break it, so the game would have to be pinned to this build for play.
2. **Stop at 2 players natively,** and document the result.
3. **Measure before deciding.** Statically enumerate every 2-entry per-slot global in `client.dll` by finding slot-indexed accesses through the `+0x1f8` call pattern. That gives a concrete size for route A before writing any hook code. This costs about a day of analysis and has no runtime risk.

## Files written to the install by the game during this session

These are normal game-run artefacts. None of the original game files were modified.

- `left4dead2/console.log`, from `-condebug`
- `left4dead2_crash_20261120012934_1.mdmp`, the game's own crash dump
- `left4dead2/demoheader.tmp`, `left4dead2/serverconfig.vdf`, `debug.log` and `steam_appid.txt`, which were written or touched by the game

Copies of the log and the dump are in [research/phase2/](../research/phase2/). The user decides whether to delete the copies left in the install.
