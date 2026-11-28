# Phase 2j: P1.0 verify-only add-on (built; run 1 PASS)

Date: 2026-11-20. Built with `toolchain/llvm-mingw-20261104-ucrt-x86_64`. The game has not been run with it.

## Components

| File | What |
|---|---|
| `src/l4d2_4p/l4d2_4p.cpp` → `build/l4d2_4p.dll` | 32-bit runtime, **verify-only**. Registers `LdrRegisterDllNotification`; when engine/server/client are mapped, it checks PE identity, the `.text` FNV-1a-64 hash with relocations undone, 74 expected immediates, 546 redirected references and 8 end pointers. Logs to `L4D2_4P_LOG` and to the exported `g_l4d2_4p_status`. **Writes nothing into game memory.** Refuses unless the process is `left4dead2.exe` and `-insecure` is on the command line |
| `src/l4d2_4p/selftest.cpp` → `build/selftest.exe` | Offline test. Maps the testbed game DLLs with `DONT_RESOLVE_DLL_REFERENCES` (no game code runs) and checks the result |
| `tools/export_verify_spec.py` → `research/phase2j/verify_spec_p10.txt` | Spec from `research/phase2g/patchlist_v2_globals.json`: 3 modules, 628 records |
| `tools/p1_launcher.py` | The P1.0 run (below) |

## Offline results

- **Positive test passes.** All three DLLs were mapped at non-preferred bases (`0x69160000`, `0x5e280000`, `0x5d910000`).
  - Identity and `.text` hash pass for all three.
  - client: 73/73 immediates, 546/546 references, 8/8 end pointers. server: 1/1 immediate.
- **Negative test catches tampering.** A spec with a wrong client `.text` hash, one altered immediate and one shifted reference makes client FAIL: text BAD, IMM mismatch `client.dll+2974`, REF mismatch `client.dll+418b2`.
- **No load notification for those mappings.** Windows does not notify for `DONT_RESOLVE_DLL_REFERENCES` images, so the self-test uses the exported `l4d2_4p_scan_loaded()` instead. Normal loads (`msvcrt.dll`, `kernel.appcore.dll`) were notified.
  - The live P1.0 run is what confirms the notification fires before each game DLL's `DllMain`.
- **The self-test bypass must go before any patching stage.** `L4D2_4P_SELFTEST=1` skips the process and `-insecure` checks. It exists only because this build writes nothing.

## P1.0 run (`python tools/p1_launcher.py research/phase2j/p10_run1.json`), needs approval

1. `install_guard verify` of the original (+ Steam Cloud 550) and the testbed. Abort if the original differs. Testbed binaries are hash-checked against the fingerprint.
2. Start **testbed** `left4dead2.exe` directly as a debuggee: `-insecure -novid -console -windowed -w 1280 -h 720 -netconport 27999 -netconpassword <random>`.
3. After the WOW64 loader breakpoint, once `SysWOW64\kernel32.dll` is mapped:
   - write the DLL path into a new page (`VirtualAllocEx`);
   - `CreateRemoteThread(LoadLibraryW)`.

   That path string is the only write into the process.
4. Hardware-breakpoint stops at engine/server/client entry points:
   - an independent Python image + patch-list check (as in the dry run);
   - a read of `g_l4d2_4p_status` to see whether the DLL already verified the module, i.e. before its `DllMain`.
5. Clear all debug registers, detach, let the game run 25 s, then `TerminateProcess`. With no clean quit, no `config.cfg` write and so nothing new for Steam Cloud.
6. `install_guard verify` again and write the report.

Pass criteria:
- the DLL loads and is active;
- server and client are verified **before** their `DllMain`;
- all checks pass in both the DLL and the Python check;
- no unexpected exception;
- the original install is unchanged.

`engine.dll` may load before the DLL is injected. If so, it is checked from the "already loaded" path, which is fine for verify-only. For patching stages, engine needs no patches anyway.

## Run 1 result (2026-11-20): PASS

Report `research/phase2j/p10_run1.json`, console `research/phase2j/p10_run1_console.txt`, DLL log `research/phase2j/p10_runtime.log`.

| Module | Base | Load (s) | Verified before DllMain | DLL checks | Python image check |
|---|---|---|---|---|---|
| engine.dll | 0x5e4d0000 | 0.48 | yes (via notification) | ident, text OK | all sections identical |
| client.dll | 0x59b70000 | 4.14 | yes (via notification) | ident, text OK; IMM 73/73, REF 546/546, END 8/8 | identical; 73/546/8 OK |
| server.dll | 0x591e0000 | 4.42 | yes (via notification) | ident, text OK; IMM 1/1 | only diff: GS cookie at RVA 0x7cdbd8 (as in the dry run) |

- The DLL was injected 0.02 s after the WOW64 loader breakpoint. That was before engine.dll loaded, so all three modules went through the load-notification path, engine included.
- **Confirmed:** `LdrRegisterDllNotification` fires before each game DLL's `DllMain`. That is the point where the P1.1 patches will be applied.
- No unexpected exceptions or breakpoints. The process was alive at 25 s and was then terminated.
- Guard: the original install and Steam Cloud 550 are unchanged.
- The testbed's `left4dead2/cfg/video.txt` changed. The game writes it at startup from `-windowed -w 1280 -h 720`. This is the testbed only and is expected. Restore it with `install_guard restore testbed_2026-11-20 <testbed>` or re-snapshot.
- Not shown by this run: anything about patching. It proves only the timing and the integrity of the verification.
