# Phase 2h: testbed and install guard

Date: 2026-11-20. Approved by the user ("Approve both": toolchain download and testbed copy). No game was launched.

## Testbed

- **Copy:**
  - `D:\SteamLibrary\steamapps\common\Left 4 Dead 2` was copied to `D:\L4D2-4P-testbed\Left 4 Dead 2` with `robocopy /E /COPY:DAT /DCOPY:T`.
  - 755 directories, 59,212 files, 13.97 GB, 0 failed (log: `research/phase2h_testbed_copy.log`).
  - The original was only read.
  - The testbed sits outside the workspace because it holds Valve binaries. It is not for redistribution.
- **Verification:**
  - Every file is present, none extra, and no size or SHA-256 mismatch (SHA-256 covers every `.exe`/`.dll` and every file under 1 MB).
  - All 9 fingerprinted binaries match `research/build_fingerprint.txt`.
- **From now on,** all runtime tests use the testbed only. The tools no longer launch the original install.

## Install guard (`tools/install_guard.py`)

| Command | Effect |
|---|---|
| `snapshot <name> <install>` | Manifest of every file (size, mtime, SHA-256 for binaries and small files), plus a tar of the game's writable files (`cfg/`, `*.cfg`, `*.vdf`, `*.txt`, `*.dt`, logs, dumps, …) and the Steam Cloud folder `userdata/<id>/550` |
| `verify <name> <install>` | Lists added, removed and changed files; exit 1 on any difference |
| `restore <name> <install>` | Puts back archived files that differ or are missing; asks `y/N` first and lists anything it cannot restore |

Snapshots taken (in `backup/`):

| Snapshot | What | Size |
|---|---|---|
| `guard_original_slim_2026-11-20` | original install + Steam Cloud 550 (840 writable files + 4 cloud files archived) | 57 MB |
| `guard_testbed_2026-11-20` | testbed baseline | 57 MB |
| `guard_original_2026-11-20` | first, untrimmed snapshot (archived every file under 1 MB) | 4.2 GB, redundant |

Notes:
- **These snapshots reflect the state after the dry run.** `config.cfg` and its cloud copy already carry the two cosmetic changes from Phase 2e. The pre-dry-run `cfg/` is still in `backup/cfg_backup_2026-11-20.tar`.
- **Steam Cloud is shared** between the original and the testbed, because both run as app 550. Until Steam Cloud is turned off for L4D2, a testbed run can still sync `config.cfg` to the cloud. The guard detects that and can restore it.

## Per-run procedure

1. `install_guard.py verify original_slim_2026-11-20 <original>`. This must be clean.
2. `install_guard.py verify testbed_2026-11-20 <testbed>` (or a newer testbed baseline).
3. Run the test from the testbed (launcher enforces `-insecure`).
4. Verify both again.
   - **Original changed** (only the cloud folder can change): stop and restore.
   - **Testbed changed:** expected config/state writes are logged in the run report.

## Toolchain

- **Selected:** `llvm-mingw-20261104-ucrt-x86_64.zip`, 191,037,046 bytes, from `https://github.com/mstorsjo/llvm-mingw/releases/download/20261104/`.
  - Published 2026-11-04. The newest release (20261117, 2 days old) was passed over.
  - GitHub-listed SHA-256: `552191b5754c49a5a20723276a6fc56541ea1922c4c50b7b669022333fc1b40f`.
  - It runs on 64-bit Windows and includes the `i686-w64-mingw32` target used for the 32-bit add-on.
- **Downloaded 2026-11-20** after the user confirmed this exact file.
  - Saved to `toolchain/dl/`. SHA-256 verified equal to GitHub's.
  - Extracted with path checks (9,316 entries, none unsafe) to `toolchain/llvm-mingw-20261104-ucrt-x86_64/` (739 MB).
- **Smoke test** (in the scratchpad; the game was not touched):
  - `i686-w64-mingw32-clang++` (clang 23.1.5) built a 32-bit DLL and EXE (machine `0x14c`); the EXE loaded the DLL and called it correctly.
  - With `-O2 -static`, the binaries import only `KERNEL32.dll` and the Windows-built-in UCRT `api-ms-win-crt-*` sets, so no extra runtime DLLs.
  - Build flags for the add-on: `i686-w64-mingw32-clang++ -O2 -static -shared`.
