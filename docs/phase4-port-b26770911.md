# Port to Steam build 26770911 (2026-12-04)

Steam updated Left 4 Dead 2 on 2026-11-29 (buildid 26770911). The testbed keeps the old build (2026-11-15) as the A/B
baseline. The player package now targets the new build.

## What changed in the game

A full tree compare of the testbed and the real install found these differences:

- Changed: `bin/engine.dll`, `left4dead2/bin/client.dll`, `server.dll`, `matchmaking.dll`, `matchmaking_ds.dll`, `bin/studiorender.dll`.
- Unchanged: all VPKs, `gameui.dll`, `vstdlib.dll`, `inputsystem.dll`.

What moved:

- **.data is identical** in engine, client and server once relocated dwords are masked, so data RVAs did not move. That covers STORE ranges, REF/END targets and the DLL's data constants.
- **.text** was recompiled and functions moved a little: engine by up to about 0x1c0, client by 0xc0, server by 0x190.
- **.rdata** shifted in engine and server.
- No logic changed next to any patched site. The only differences within 384 bytes of a W/IMM site are call rel32 operands and alignment padding.

## Method

The spec was translated, not regenerated: `tools/port_spec.py`, with `tools/port_map.py` doing the address mapping.

**How sites are found.**
- Each code RVA is mapped by its surrounding bytes. Relocated dwords and E8/E9 operands are masked in both images, and the match must be unique in the new .text.
- Template copies with up to 125 identical copies are mapped by ordinal. The result must agree with the nearest uniquely mapped neighbour.
- .rdata pointer tables are mapped through their mapped entries.

**What is checked for each record.**
- **REF / END:** the new dword equals pref + the new target, and is relocated.
- **IMM:** the bytes are equal.
- **W:**
  - The reloc offsets are the same, and each relocated dword is the mapped old one.
  - Every other changed byte is a rel32 operand whose old target maps to the new target.
  - No literal branch in a replacement leaves its window.
- **TRAMP and W fixups:** module-base addends are remapped.

**Coverage.** Every relocated reference from the new .text into a STORE range is either a ported site or the counterpart of an old reference that the spec also leaves out. There are 226 such references in both builds. Two of them sit in changed static-init code and are matched by target.

Result: `research/phase2k/patch_spec_p4_b26770911.txt`, SPEC `616f2418…44af` FINAL. It has the same record counts as the testbed spec: 1113 W, 122 TRAMP, 90 STORE, 559 REF, 9 END, 78 IMM. 918 writes moved and 14 expected-byte strings changed (rel32 operands).

## DLL constants

Code RVAs that `l4d2_4p.cpp` calls directly are now in a `BUILDS` table, selected by engine.dll's PE timestamp. The testbed and the new build both work.

| Constant | Testbed | 26770911 |
|---|---|---|
| server GetMaxSplitscreenPlayers | 0xeec40 | 0xeecf0 |
| server AddPVS | 0xc7ea0 | 0xc7f20 |
| engine pad -> slot | 0x1a2470 | 0x1a24c0 |
| engine ConCommand ctor | 0x282ab0 | 0x282c30 |
| client HUD AddCondition | 0x1e0e90 | 0x1e0f10 |
| matchmaking offline session vtable | 0x54e60 | 0x54ec0 |
| matchmaking KeyValues GetName | 0x301e0 | 0x30220 |
| matchmaking offline Command | 0x25840 | 0x258c0 |

The other RVAs did not move: the data RVAs, engine SetActiveSlot and its vtable slot, the client guard and operator new, and server entindex. gameui is unchanged.

## Offline verification

| Run | Result |
|---|---|
| New build: `selftest.exe` on the real install (read-only mapping), ported spec, `research/phase2k/selftest_p4_b26770911/` | stage 14, patched_mask 7, 1113 W / 122 T / 90 S, 0 errors |
| `check_p11_selftest.py` with `L4D2_4P_GAME=<real install>` `L4D2_4P_PORT_FROM=<testbed>` (JSON addresses translated) | **CHECK PASS (0 problems)**: JSON-direct 541 entries, 116 own trampolines, 4 bias sites; connect mask, ss_map, tripwire |
| Testbed regression: new DLL, old spec, `research/phase2k/selftest_p4_buildtable_old/` | **CHECK PASS (0 problems)** |

The package (`tools/build_installer.sh`) ships the ported spec, and `supported.txt` carries the new build's hashes.

## Live runs (real Steam install, 2026-12-04)

All three runs went through the installed launcher. Each one ended with the mod loaded (`refused 0`), the patches applied (engine 5 W, client 1105 W, server 3 W), the game exiting with code 0, and a clean uninstall.

| Run | Logs | Result |
|---|---|---|
| 1 | `research/phase2k/port_run1_{launcher,runtime}.log` | Menu and a 1-player campaign worked. In single view the teammate panels clipped names at r53, so they moved to r65. |
| 2 | `port_run2_*` | Same as run 1. No second pad was pressed. |
| 3 | `port_run3_*` | Pad 2 joined the lobby (`PADJOIN pad 1 JOIN`) and cycled survivors. |

**Known issue.** Pad 2's d-pad events also fired slot-0 codes in the same millisecond. Windows' XInput and Steam Input both passed the same press through. Workaround: connect every pad the same way.

**Not verified:**
- A full 2-player campaign on this build.
- 3 or 4 players on this build.

## Next Steam update

1. Run `port_spec.py <testbed> <new install> research/phase2k/patch_spec_p4.txt <out>`.
2. Map the `BUILDS` constants with `port_map.Mapper(...).any(...)` and add a row.
3. Point `build_installer.sh` at the new spec and game.
4. Run the self-test and the checker as above.
