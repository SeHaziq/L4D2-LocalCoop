# Phase 2i: Prototype 1 patch spec (`patchspec_p1.json`)

Date: 2026-11-20. Build 2.2.4.3 / exe 10097 (`research/build_fingerprint.txt`).

**Static and read-only.** Nothing was applied. The game was not launched. No install file was written. The spec is a proposal for review. The runtime DLL may use it only after each stage is approved: P1.0 verify-only, P1.1 cap 2, P1.2 cap 3.

Outputs (all in `research/phase2i/`):

| File | Content |
|---|---|
| `patchspec_p1.json` | Every P1 patch, plus the merged v2 M1–M3 set |
| `specgen_report.json` | Analysis record: every slot-derived access found and its classification, bias-site proofs, rejected candidates, coverage review, blockers |
| `gen_patchspec.log` | Console output of the generating run |

New tools:

| Tool | Role |
|---|---|
| `tools/gen_patchspec.py` | The generator |
| `tools/specgen_flow.py` | CFG and abstract interpreter |
| `tools/specgen_x86.py` | Encoder, instruction relocation, capstone round trip |
| `tools/specgen_model.py` | Module model, storage groups, classifier |
| `tools/specgen_selftest.py` | Assembler self-check |

## 0. Summary

- **110 new entries** (after the B1–B8 closure on 2026-11-25; there were 100 before). All expected bytes are asserted against the DLLs on disk.
  - The 86 trampolines (69 M4, 15 M7, 2 M8) each round-trip through capstone at two different module/arena/trampoline bases, 0 problems (`verification.trampolines_round_tripped = 172` = 86 × 2 passes). Every site jump is checked to reach its trampoline or helper.
  - No two patches overlap, including the v2 M1 ref dwords, end pointers and M3 immediates.
- **M4 is fully placed for the groups phase2g named.** 64 index-bias trampolines, 2 per-access trampolines and 1 dependent loop bound, covering 30 functions.
  - Every bias site has a recorded dataflow proof: 267 derived accesses and 69 element-pointer escapes, all inside the site's own block.
- **The M1–M3 set is now v4** (`research/phase2g/patchlist_v4_globals.json`, `build_patchlist.py --v4`, 2026-11-26). v2 and v3 are frozen. v4 = v3 plus the field-offset bounds that crashed P1.1 run 1 (§11): 4 bias sites, 1 missed end pointer and 3 static destructor counters. Every merged v4 entry was re-checked on disk: 650 items (M3 immediate bytes; M1/M2 reference, end-pointer and bias dwords equal to their value and relocated). 0 problems. The verify spec for the runtime is `research/phase2j/verify_spec_p12.txt`: IMM 78, REF 559, END 9.
- **The analysis found problems the earlier phases missed.** They change the plan:
  1. **v2 M3 has four gaps.** These are the entry compares of NextValidSplitScreenSlot: the wrapper `0x101b2bf7` plus three inlined copies (§6). Without them, no First/NextValid loop ever reaches slot 2. They are added as group **M3S**.
  2. **The C_TerrorPlayer list-node link site was missing from S7.** `0x1025dd80` is a First/NextValid loop that links per-viewer nodes, and it is now M4. So is the C_CSPlayer twin `0x1025ed60`. The destructor loop `0x1025f671` (`2→4`) is added so player-3/4 nodes are unlinked before the object is freed.
  3. **The rumble manager cannot be proven for M4.** Channel pointers derived from the slot are returned from `0x100948e0`/`0x100948a0` to `0x10094eb0`. A per-access patch cannot redirect a returned pointer. **Fallback:** M7 guards G5–G8, which turn rumble off for players 3–4.
  4. **Some slot-indexed storage is covered by nothing:**
     - globals missing from the v2 M1 set;
     - member arrays of three objects;
     - one member array of a static object (`0x107c5d20`).

     - four soundscape slot loops outside the M7 guards.

     These were **P1.2 blockers B1–B8. All are closed** (§9.1): M1/M2 additions (B1, B2, B6), M4 split storage (B5), M7 loop caps (B4, B7), and two false positives (B3, B8). B3 also revealed that v2 contained 6 M1 ranges that would have crashed P1.1; v3 drops them.
  5. **Corrections to phase2g:**
     - `g_Prediction` `Split_t[2]` starts at `+0x18`, not `+0x8`;
     - the rumble channel block starts at `+0x0`, not `+0xc`.

## 1. Reproduce

Venv with capstone 5.0.7 and pefile (`tools/requirements.txt`). Recreate it if missing:

```powershell
python -m venv toolchain\py-venv
```
```powershell
toolchain\py-venv\Scripts\pip.exe install -r tools\requirements.txt
```

The M1–M3 set (about 30 s; writes `research/phase2g/patchlist_v4_globals.json`, leaves v2/v3 alone), then the verify spec:

```powershell
toolchain\py-venv\Scripts\python.exe tools\build_patchlist.py --v4
```
```powershell
toolchain\py-venv\Scripts\python.exe tools\export_verify_spec.py research\phase2g\patchlist_v4_globals.json research\phase2j\verify_spec_p12.txt
```

Self-check, then the generator. It reads the DLLs only, and takes about 20 s:

```powershell
toolchain\py-venv\Scripts\python.exe tools\specgen_selftest.py
```
```powershell
toolchain\py-venv\Scripts\python.exe tools\gen_patchspec.py
```

- `--game "D:/L4D2-4P-testbed/Left 4 Dead 2"` reads the testbed copy instead. The DLLs are byte-identical, and the generator asserts their SHA-256 against the v2 build record.
- Exit code 0 means no verification problem.
- The output is deterministic except for the `generated` timestamp.

## 2. Spec format

Each entry in `entries[]` has these fields:

| Field | Meaning |
|---|---|
| `id`, `group` | Identifier and patch group |
| `module`, `rva`, `va`, `len` | Where the patch goes |
| `expected` | File bytes at the preferred base `0x10000000` |
| `expected_reloc_offsets` | Dwords inside `expected` that the loader relocated. The runtime adds the load delta before it compares |
| `replacement` + `replacement_fixups` | Site bytes. Trampoline sites hold `E9 rel32` and `CC` fill |
| `trampoline` | `code` (hex), `fixups`, `labels`, and `disasm_sample` (at sample base 0) |
| `depends`, `stage` | `P1.1`, `P1.2`, `OPTIONAL` or `NONE` |
| `probe` | Validation probe |
| `proof` | M4 and M7 only: the bias point, slot form, threshold, scale, unit, and every derived access and escape |

**Fixups.** The value of a field is `(Σ sign·SYMBOL + addend) / div`. The division is exact, and the runtime must assert that. A `rel32` field holds `value − (field address + 4)`.

**Symbols:**

| Symbol | Meaning |
|---|---|
| `CLIENT_BASE`, `SERVER_BASE` | Module load addresses |
| `SIDE_ARENA` | Page-aligned split storage for singletons (§3.4) |
| `CTR_BASE` | `uint32` counters. The 84 indices and names are in `counters[]` |
| `TRAMP:<id>` | Where the runtime placed that entry's trampoline |
| `DLL_HELPER_*` | Runtime DLL helpers (§7) |

**Trap.** Every trampoline holds a local `ud2`. It is reached when the slot is outside 0..3, or when a singleton method runs with a different `this`.

**Merged v2 set.** `merged_v2[]` holds the v2 entries with `p1_group` and `stage` added. The `code_site` rows are informational and are dropped. Two v2 entries are stage `NONE`:
- the artefact range `0x0–0x10`, which has no references;
- the v2 server cap `2→4`, which P1 does not use. P1.2 uses `M9.cap3` (`2→3`) instead.

## 3. Counts per group

| Group | Entries | Content | Stage |
|---|---|---|---|
| M1 (merged **v4**) | 82 ranges | Global per-player arrays and the 40 kbutton objects (552 ref sites, 9 end pointers, 4 field-offset bias sites, §11) | P1.1, P1.2 |
| M2 (merged v4) | 2 | `g_Input` moved whole (4 refs); per-slot frustum set `0x107a5f10` moved whole (3 refs, B6) | P1.1, P1.2 |
| M3 (merged v4) | 77 | Loop-bound immediates `2→4`, the frustum ctor counter `1→3` (B6), and 3 static destructor counters `1→3` (§11) | P1.1, P1.2 |
| **M3S** | 4 | NextValid entry compares `2→4` (§6) | P1.1, P1.2 |
| **M4** | 70 | 67 index-bias trampolines (3 new for B5), 2 per-access trampolines, 1 dependent loop bound | P1.1, P1.2 |
| **M5** | 4 | CUserMessages immediates | P1.1, P1.2 |
| **M6** | 13 | 12 player-class allocations → `0x29f0`, Witch → `0x1318` | P1.1, P1.2 |
| **M7** | 15 | G1–G4 (soundscape, fade), G5–G8 (rumble), G9–G14 loop caps (7 patches: precipitation B4, soundscape B7) | P1.1, P1.2 |
| **M8** | 2 | Server visibility hooks (inactive at cap 2: the helper finds no slot-2/3 edicts) | P1.1, P1.2 |
| **M9** | 1 | Server cap `2→3` | P1.2 only |
| **HUD** | 1 | `0x101e1680` hook point | OPTIONAL |

### 3.1 M4 sites per storage group

| Group | Storage | Bias | Per-access |
|---|---|---|---|
| VR_USERVIEW | CViewRender `m_UserView[2]` (+4, 0xd0) | 23 | 0 |
| VR_41C | CViewRender `+0x41c` {byte, float}[2] | 3 | 2 |
| VR_444 | CViewRender `+0x444` [2]×0x18 | 2 | 0 |
| PRED_SPLIT | `g_Prediction` `Split_t[2]` (+0x18, 0x14) | 3 | 0 |
| TP_NODES | C_TerrorPlayer nodes A/B `+0x28c8` | 9 | 0 |
| TP_LABEL | C_TerrorPlayer label `+0x2810` (0x18) | 7 | 0 |
| BP_FLASH | C_BasePlayer flashlight `+0x14d8` b[2] | 5 | 0 |
| CS_NODES | C_CSPlayer nodes A/B `+0x19dc` | 4 | 0 |
| TP_STAMP | C_TerrorPlayer draw stamp `+0x1bac` i[2] | 3 | 0 |
| WITCH_STAMP | C_Witch draw stamp `+0x1304` i[2] | 3 | 0 |
| CS_FLAG | C_CSPlayer flag `+0x194c` b[2] | 2 | 0 |

- **The 35 CViewRender sites of S8 are all covered.**
  - The 21 `imul …,0xd0` sites become bias sites, at the `imul` or right after it.
  - The 14 `[r*8+0x41c/0x420/0x444]` accesses are covered by 6 bias sites plus the 2 per-access fallbacks.
  - The analysis also found the CViewRender vf12 return (`0x101ba210`, which returns `&m_UserView[slot]`) and the vf4/vf23 element-pointer uses, and covered them.
- **Bias modes.**
  - 63 sites apply the bias on entry to the instruction after the slot is created.
  - 1 site (`0x101bb9fa`) applies it after a copied `imul`, because the entry point `0x101bba00` has a branch target inside its window.
- **Flags.** 3 trampolines save the flags: `0x101ca093` (followed by `lahf`), `0x101bb5de` and `0x1017bf80`. Everywhere else the flags are provably dead.
- **`this` traps.** 33 trampolines compare the singleton's `this` against `CLIENT_BASE+rva` and trap on a mismatch.

### 3.2 M4 functions

| Function | Class (RTTI) | Singleton `this` | Bias | Per-access | Groups |
|---|---|---|---|---|---|
| `0x10067b00` | – | – | 1 | 0 | BP_FLASH |
| `0x10068e10` | – | – | 4 | 0 | BP_FLASH |
| `0x1017a8d0` | CCSPrediction vf15 | `0x107b2e18` | 1 | 0 | PRED_SPLIT |
| `0x1017bb40` | CCSPrediction | `0x107b2e18` | 1 | 0 | PRED_SPLIT |
| `0x1017bda0` | CCSPrediction | `0x107b2e18` | 1 | 0 | PRED_SPLIT |
| `0x101ba210` | CCSViewRender vf12 | `0x107c64e0` | 1 | 0 | VR_USERVIEW |
| `0x101ba840` | – | `0x107c64e0` | 2 | 0 | VR_USERVIEW |
| `0x101baff0` | CCSViewRender vf4 | `0x107c64e0` | 1 | 0 | VR_USERVIEW |
| `0x101bb230` | – | `0x107c64e0` | 15 | 0 | VR_USERVIEW |
| `0x101bb520` | CCSViewRender vf23 | `0x107c64e0` | 2 | 0 | VR_USERVIEW |
| `0x101bb820` | CCSViewRender vf5 | `0x107c64e0` | 2 | 0 | VR_USERVIEW |
| `0x101ca070` | CCSViewRender vf31 | `0x107c64e0` | 1 | 0 | VR_41C |
| `0x101d6d80` | CCSViewRender vf6 | `0x107c64e0` | 4 | 2 | VR_41C, VR_444 |
| `0x10222f10` | – | – | 1 | 0 | CS_FLAG |
| `0x10223e50` | 10 player vtables (+4) | – | 1 | 0 | CS_FLAG |
| `0x10226130` | – | – | 1 | 0 | CS_NODES |
| `0x102523f0`, `0x102525c0`, `0x10257830`, `0x102c5dd0` | (9 player vtables for `0x102525c0`/`0x10257830`) | – | 1 each | 0 | TP_LABEL |
| `0x10257ce0` | – | – | 3 | 0 | TP_LABEL |
| `0x10252690`, `0x102526c0` (+0x638), `0x10258570` (+4) | | – | 1 each | 0 | TP_STAMP |
| `0x1025dce0` | – | – | 3 | 0 | TP_NODES |
| `0x1025dd80` (**new**: link loop) | – | – | 6 | 0 | TP_NODES |
| `0x1025ed60` (**new**: C_CSPlayer twin) | – | – | 3 | 0 | CS_NODES |
| `0x1026ed20`, `0x10317af0` (+4), `0x10317bb0` (+0x638) | C_Witch (last two) | – | 1 each | 0 | WITCH_STAMP |

Plus `M4.loop.0x1025f671`: in the C_TerrorPlayer destructor `0x1025f5d0`, `cmp esi,2 → 4`, so the biased `0x1025dce0(i)` unlinks the slot-2/3 nodes. It depends on M4 and M6.

The owner check is in `specgen_report.json` under `m4_functions[].owner_check`:
- The vfuncs are in RTTI vtables of enlarged classes only.
- The non-virtual functions are not proven by RTTI, and rely on the M6 runtime block-size probe.
- `0x1026ed20` is the Witch stamp reader. phase2g labelled it "Inf", but C_Infected is only `0x12e8` bytes and the reader is not virtual. It needs that probe too.

### 3.3 Slot ≥ 2 at cap 2 (P1.1 expectations)

Loops that M3, M3S or `M4.loop` extend to 4 iterate slots 0..3 whatever the server cap is. The generator re-analyses each such loop with its index treated as a slot (`specgen_report.json → cap2_slot_ge2`), and follows it into the callees that take it as a slot parameter.

| Result | Loops |
|---|---|
| No M4, guard or blocker use | 61 |
| Counter loops (`mov r,1 → 3; dec/jns`) over M1 storage, no slot index | 8 |
| Not reached by any CFG (`0x1007f861`, `0x10506f30`) | 2, to read manually |
| **Reach slot-2/3 patches at cap 2** | 3 |

The three loops that reach patches:
- **`0x100b15cf`** calls `0x10094dc0(i)` (rumble stop) for i = 2, 3. **The G5 counter is non-zero in P1.1.**
- **`0x1025f671`** (the destructor loop) calls the biased `0x1025dce0(i)` for i = 2, 3. **The three `0x1025dce0` M4 counters are non-zero in P1.1.** They touch the entity tail only (zero, so the unlink is a no-op), not the side arena.
- **`0x101b37cd`** reads the local vector filled by `0x10230890` from the root-panel array `0x107b46a0`. That array is M1-moved, so the vector has 4 entries (phase2g S6). This is not a hit.

Those four entries carry `cap2_hits_expected: true` and say so in their probe text. **No loop reaches a singleton M4 site, so all side-arena pages can stay no-access in P1.1.** The P1.1 success rule "zero guard and player-3/4 hits" must exclude exactly these four counters.

## 4. M4 method and proof

### 4.1 Slot sources and dataflow

- **Slot sources:**
  - the engine call chain `[0x10735e3c] → vtable → +0x1f8` GetActive, `+0x214` FirstValid, `+0x218` NextValid;
  - the wrappers `0x101b2ac0`/`0x101b2bf0`;
  - the phase2g slot parameters (rumble, `0x1025dce0`, `0x1017bda0`, vf12);
  - parameters found by call-site propagation (57 functions with slot parameters).
- **Analysis scope.** The scan covered 792 functions. Every function was given a control-flow graph by recursive descent, with jump tables taken from relocations.
  - `func_starts` only knows call targets and vtable entries. When a slot source lies outside the CFG of `func_of()`, the start is taken from the int3 padding before it, on a 16-byte boundary. This recovered 132 of the 150 sources that the first pass missed (§9.3).
- **Abstract values.** Values are linear forms `a·slot + t·this + o·opaque + Σ bias + c`. They are tracked through:
  - registers;
  - ebp, esp and re-aligned (`and esp`) stack frames;
  - spills and reloads (a reloaded pointer keeps the origin that formed it);
  - callee `ret n` and register-argument use.
- **Singleton `this`.** It comes from RTTI classes, and is propagated to non-virtual callees when every analysed call site passes the same `this`.

### 4.2 Proof rules for one bias site

The analysis is re-run with the bias symbol `B[site]` added to the register at the bias point. All paths are followed until the value dies.

1. **At the bias point,** the register must hold an unbiased index `a·slot + c` (single `c`) on every incoming path.
2. **Every memory access** whose address carries `B[site]` must fall in the same storage group at the same scale `k`:
   - the slot coefficient equals the group stride;
   - the constant is a slot-0 position of one of the group's arrays.

   The unit is then `B_bytes / k`, an exact integer by the layout in §4.4.
3. **Every escape of a biased value must be a pointer into the group** (an element-pointer escape):
   - passed as an argument, in `ecx`/`edx` to a callee that reads it, stored to memory, or returned;
   - a block copy (`rep movs`) must stay inside the element.

   A biased plain index escaping, a comparison, or a non-linear use fails the site.
4. **Coverage:**
   - every group access whose slot term is unbiased must be covered by another site, or by a per-access patch;
   - an unbiased element pointer that escapes must be covered by a bias site. It cannot be patched per-access.
5. **No mixing.** A value that is biased on some paths and not on others is non-linear and fails.

### 4.3 Where the proof failed, and the fallback chosen

| Where | Why the proof failed | Fallback |
|---|---|---|
| `0x101d6d80` VR_41C at `0x101d6fe8`, `0x101d7005` | The same slot register also indexes the **uncovered global `0x107a5290`** (`0x101d7103`), and it is passed to `0x101d2090` as argument 0 | **Per-access** trampolines: selector `ecx`/`esi`, displacement `+ (SIDE_ARENA − base(this) − 0x42c)`, plus a `this` trap |
| `0x101bb820` entry at `0x101bba00` | Window rejected: `0x101bba04` is a branch target | Bias after the copied `imul ebx,ebx,0xd0` at `0x101bb9fa`. Both paths share one bias symbol, so the join stays linear |
| Rumble manager `0x10094eb0` / `0x100948e0` / `0x100948a0` / `0x10094ac0` | Slot-derived channel pointers are **returned in eax** to the caller, and are non-linear (loop over 3 channels). The slot parameter is also pushed to `Msg`, inputsystem vf `0x60` and GetLocalPlayer | **M7 guards G5–G8** on every slot-parameter entry point. All internals are dominated by these guards (§5.3). Players 3–4 get no rumble |
| `0x10067b00`, `0x10068e10` (first runs) | eax returned at `ret`, which looked like an escape | Not a failure: these functions' results are unused at every direct call site (`regs_dead` after the call, and no vtable or data reference), so the value left in eax is ignored |

The full rejected-candidate list per function is `specgen_report.json → m4_functions[].rejected`.

### 4.4 Storage layout

**Entity tail** (`layout.entity_tail`). Players use T = 0x2950, and the allocation becomes **0x29f0**. The Witch uses T = 0x1310, and the allocation becomes **0x1318**.

| Group | Entity range | Tail offset | Size | Bias bytes B | Scales used |
|---|---|---|---|---|---|
| TP_LABEL | 0x2810–0x2840 | 0x00 | 0x30 | 0x110 | lcm 8 |
| CS_NODES | 0x19dc–0x1a0c | 0x30 | 0x30 | 0xf8c | 4 |
| TP_NODES | 0x28c8–0x28f8 | 0x60 | 0x30 | 0xd0 | 4 |
| TP_STAMP | 0x1bac–0x1bb4 | 0x90 | 0x08 | 0xe2c | 4 |
| BP_FLASH | 0x14d8–0x14da | 0x98 | 0x02 | 0x150e | 1 |
| CS_FLAG | 0x194c–0x194e | 0x9a | 0x02 | 0x109c | 1 |
| WITCH_STAMP | 0x1304–0x130c | T_w + 0 | 0x08 | 0x4 | 4 |

- **Mirrored runs.** Each group is a mirror of its run, laid out as [A2, A3, B2, B3]. That keeps the relative offsets that one register reaches: `0x19dc`/`0x19f4`, `0x28c8`/`0x28e0` and `0x2810`/`0x2814`. One bias then serves every array in the run.
- **Alignment.** B is a multiple of 4 for every group with a 4-aligned stride.
- **Zero start.** The tail starts zeroed, because `0x10042ac0` calls `memset`.

**Side arena** (`layout.side_arena`). It is 0xa000 bytes: 2 pages per group, with RAGDOLL_VIEW (B5) at offset 0x8fec on pages 8/9. The slot-2 copy ends on a page boundary, so the slot-3 (player 4) page can be made no-access in P1.1/P1.2.

| Group | Object | Arena offset | Size | Player-4 bytes on the player-3 page |
|---|---|---|---|---|
| VR_USERVIEW | `0x107c64e0` +0x4 | 0xf30 | 0x1a0 | 0 |
| VR_41C | +0x41c | 0x2ff4 | 0x10 | 4 (scale-8 divisibility) |
| VR_444 | +0x444 | 0x4fe4 | 0x30 | 4 (scale-8 divisibility) |
| PRED_SPLIT | `0x107b2e18` +0x18 | 0x6fec | 0x28 | 0 |

**Not page-protectable:** the entity tails, which sit inside heap objects, and the M5 heap object.

## 5. M5, M6, M7

### 5.1 M5: CUserMessages

| Site | Bytes | Change |
|---|---|---|
| `0x101ac534` | `6a30 → 6a58` | `push 0x30 → 0x58` |
| `0x101ac545` | `ba01000000 → ba03000000` | `mov edx,1 → 3` |
| `0x101ac003` | `8d7130 → 8d7158` | `lea esi,[ecx+0x30] → +0x58` |
| `0x101ac006` | `bb01000000 → bb03000000` | `mov ebx,1 → 3` |

All bytes match. The handler accesses in HookMessage `0x101ac240` are classified as COVERED by M5.

### 5.2 M6: allocations

Twelve player allocation sites change `push` to `0x29f0`, and the Witch site changes to `0x1318`. The patch is on the `push imm32`, not on the call.

**Correction to "10 player factories": it is 12 sites for 11 classes.**
- C_TerrorPlayer, C_SurvivorBot, 7 special infected, C_CSPlayer: one site each.
- C_BasePlayer: two sites.

**`0x1006a2a0` is confirmed as a second C_BasePlayer factory.** It runs `push 0x1850; call 0x10042ac0; mov ecx,eax; jmp 0x10069eb0`. It is the same constructor without the vf `0xa4` network init that `0x1006a250` performs.

**Constructor check** (`specgen_report.json → ctor_refs`). Every reference to a player or Witch constructor that follows an allocation is in M6. The other references are constructor chaining: `0x1025be90 → 0x10224ed0 → 0x10069eb0`.

### 5.3 M7: guards

| Guard | Site | Kind | Test | Return |
|---|---|---|---|---|
| G1 | `0x1009e2d0` | Entry (soundscape per-player update) | Active slot ≥ 2 | `ret` |
| G2 | `0x1009c749` | **Per-iteration skip** inside the First/NextValid loop of C_SoundscapeSystem::vf14 | `esi` ≥ 2 → jump to `0x1009caa8` (guard dtor + NextValid) | – |
| G3 | `0x1006dbc0` | Entry (fade set) | Active slot ≥ 2 | `ret 8` |
| G4 | `0x1006dd20` | Entry (fade list; aligned prologue `push ebx; mov ebx,esp; sub esp,8` relocated) | Active slot ≥ 2 | `ret` |
| G5–G8 | `0x10094dc0`, `0x10094e20`, `0x10094a70`, `0x10094eb0` | Entry, rumble | Slot argument `[esp+4]` ≥ 2 | `ret` / `ret` / `ret` / `ret 0x10` |

- **G2 cannot be an active-slot test.** Once M3S is applied, its loop reaches slot 2 whatever the active slot is.
- **Entry guards** save `ecx`/`edx`, call GetActive through the engine pointer, and return before the relocated prologue.
- **Coverage** (`guarded_functions`). This is the greatest fixpoint of "not address-taken, and every direct caller guarded". It contains 38 functions, including the nested soundscape recursion `0x1009d730` ↔ `0x1009d960`.
  - Every fade and rumble access the scan found lies in one of them.
  - **Four soundscape functions do not:** `0x1009b5b0`, `0x1009dfa0`, `0x1009e2f0` and `0x1009e3f0`, with 28 accesses (`specgen_report.json → open`). Each is reached only through a code pointer stored at `0x104fcc0d…0x104fcc9a` (a registration in static init), and each runs its own First/NextValid loop over the soundscape per-player block. They need per-iteration skips like G2. This is blocker **B7**. At cap 2, slots 2–3 are not valid, so these loops do not reach them in P1.1.

## 6. M3S: v2 loop-bound gap

The v2 M3 set patched only the loop compare of NextValidSplitScreenSlot. The entry check (`inc/lea eax,[slot+1]; cmp eax,2; jge −1`) still stops at slot 1. It occurs at:
- `0x101b2bf7` (the wrapper `0x101b2bf0`, used by every First/NextValid loop, for example the CViewRender vf4 view loop);
- `0x101b3382`;
- `0x101b34f7` (VGUI_UpdateScreenSpaceBounds);
- `0x101b39d0`.

All four are `83f802 → 83f804`. They were found by scanning every M3 function for another `cmp r,2`. After M3S, that scan finds no other compare.

## 7. M8 and HUD: helper signatures for the runtime DLL

**Common rules.** All helpers are `__cdecl` unless stated. They must preserve `ebx`, `esi`, `edi` and `ebp`. The generator asserts that `eax`, `ecx`, `edx` and the flags are dead at each hook point. Addresses are given as preferred-base VAs: the runtime adds `SERVER_BASE`/`CLIENT_BASE − 0x10000000`.

### `void __cdecl DLL_HELPER_SvSetupVisExtraSplit(CBasePlayer *pPlayer, void *pPVSInfo)`

- **Hook point.** It is called from server `0x100f2643`, the start of the original slot-1 block of `ClientSetupVisibility 0x100f24a0`. The stolen instruction is `mov edi,[0x107f7698]`, which contains a relocated dword.
- **Arguments:**
  - `pPlayer` = `esi`, the client's CBasePlayer, non-null on this path;
  - `pPVSInfo` = `ebp−0x1044`.
- **The original slot-1 code still runs afterwards.** Only the block entry is overwritten. `0x100f26de`, `0x100f26e5`, `0x100f26ed` and `0x100f2709` are entered from outside the block, so the rest of the block stays intact.
- **What the helper does** for slot = 2, 3:
  1. `idx = server!0x100253a0(pPlayer)`. This is CBaseEntity::entindex: `(edict − edict base) >> 4`, thiscall, plain `ret`, no stack arguments. The generator asserts that, so the `push 1` before it really is vf117's second argument.
  2. `e = *(void**)(SERVER_BASE+0x7f7698)` is the engine interface. `pSplit = e->vtbl[0x1d4/4](e, idx, slot)` (vf117, GetSplitScreenPlayerForEdict, thiscall, callee pops). It returns an `edict_t*`.
  3. If `pSplit` is null, skip the slot.
  4. `unk = *(void**)((char*)pSplit + 0xc)`; `ent = unk->vtbl[0x14/4](unk)` (GetBaseEntity). Skip if null.
  5. If `ent->vtbl[0x168/4](ent)` returns 0 (al), skip.
  6. `Vector *eye = ent->vtbl[0x230/4](ent, &tmp)` (EyePosition). Copy it to a local `Vector v`.
  7. `server!0x100c7ea0(this = pPVSInfo, *(int*)((char*)pPVSInfo + 0xc), &v)` (thiscall). The original reads `[ebp−0x1038]`, which is `pPVSInfo+0xc`, again for every call.
- **At cap 2,** step 3 always skips, so the helper does nothing.

### `void __cdecl DLL_HELPER_Vf345ExtraSplit(CBasePlayer *pThis)`

- **Hook point.** It is called from server `0x1016b3d9`, the start of the slot-1 block of CBasePlayer vf345 `0x1016b380` (`ret 0xc`). The stolen bytes are `push ebx; push edi; mov edi,[0x107f7698]`.
- **Argument:** `pThis` = `esi` = this.
- **What the helper does** for slot = 2, 3: steps 1 to 6 as above, then `e->vtbl[0xf0/4](e, &v)` (AddOriginToPVS, thiscall).
- **vf345 is not rewritten whole.** The original slot-0 and slot-1 code is kept.

### `void __thiscall DLL_HELPER_HudSplitConditions(vgui::Panel *this)`

This is the optional hook point. Client `0x101e1680` becomes `jmp helper`. The helper replaces the function completely and returns with `ret` (no stack arguments).

The original builds the KeyValues `"conditions"` and calls `this->vtbl[0x34c/4](this, "scripts/HudLayout.res", 0, 0, conditions)`. These are the pieces the helper needs to reproduce it:

| Piece | Address |
|---|---|
| ACTIVE_SPLITSCREEN guard (ctor / dtor) | `0x100a86c0` / `0x100a8760` |
| KeyValues alloc | `0x103d5080(0x2c)` |
| KeyValues ctor | `0x103d5100(name,0,0)` |
| KeyValues AddSubKey | `0x103d5b30` |
| KeyValues deleteThis | `0x103d62c0` |
| Add condition | `0x101e0e90(kv, name)` |
| ConVarRef `ss_verticalsplit` | `0x103d4770` / `0x103d40e0` |
| "split screen active" test | engine vf `0x20c` |

The condition strings are: `if_split_screen_active`, `_vertical`, `_horizontal`, `_left`, `_right`, `_top`, `_bottom`.

**P1 policy.** It is cosmetic and has no memory risk:
- slot 0 → left + top;
- slot 1 → right + top;
- slot 2 → left + bottom.

**Runtime DLL also provides:**
- the trampoline memory (any address; all branches are `rel32`);
- `CTR_BASE` (84 dwords);
- `SIDE_ARENA` (0xa000 bytes, page-aligned, zero-filled; pages 1, 3, 5, 7, 9 are player-4 pages);
- the expected-byte check with relocation delta;
- `ud2` handling: log the registers, then terminate.

## 8. Verification done by the generator

1. **Build check.** The SHA-256 of `client.dll` and `server.dll` equals the v2 build record.
   - **Merged v4 entries** are re-checked too: every M3 immediate's bytes, every M1/M2 reference dword equal to its target and present in `.reloc`, every end-pointer site relocated, and every v4 bias dword equal to its value with the addend matching its formula. That is 650 items.
   - **build_patchlist `--v4`** runs the field-offset bound scan and its asserts (§11).
   - **build_patchlist `--v3`** additionally asserts:
     - the SplitScreenConVarRef Init loop bound (`83fe04`);
     - the frustum counter bytes and loop shape;
     - that the address after every new range or object is not an end pointer;
     - that no object containing an M1 range reaches it this-relatively (depth 2).
2. **Expected bytes.** Every new entry's `expected` equals the file bytes. M5, M6, M3S, M9 and the loop bound are also asserted with their decoded meaning (for example `push imm32` followed by `call 0x10042ac0`).
3. **No overlap** among all new windows, M1 ref and end-pointer dwords, M2 refs and M3 immediates.
4. **Stolen windows:**
   - whole instructions only, at least 5 bytes;
   - no branch target inside: function CFG predecessors, every `E8`/`E9`/`0F8x` rel32 target in `.text`, every relocation target;
   - no stolen `call`;
   - short branches widened to `rel32`;
   - relocated dwords become `CLIENT_BASE`/`SERVER_BASE` fixups.
5. **Capstone round trip** at two symbol sets, for example `CLIENT_BASE` `0x10000000` and `0x5c2a0000`, with different arena, counter and trampoline addresses:
   - each copied instruction must decode to the original instruction relocated to that base, operand by operand, with branch targets equal;
   - for per-access copies, the memory displacement must equal the original plus the group delta;
   - each of our own instructions must decode to its expected text;
   - each site `E9` must reach its trampoline or helper.

   Result: 0 problems.
6. **Flags.** Liveness is checked per bias point with capstone eflags. Instructions that read eflags implicitly with no modelled test bits (`lahf`, `pushfd`) count as reading every flag. That rule caught `0x101ca093`.
7. **`tools/specgen_selftest.py`** checks displacement widening (disp32, disp8, no displacement), label and `rel32` resolution, and the relocation of an absolute operand.

## 9. Open issues

### 9.1 P1.2 blockers B1–B8: closed (2026-11-25, static)

All eight are closed. None remains open. "Confirmed" means read from the code; **(H)** marks a hypothesis.

| # | Was | Finding | Mechanism | Evidence |
|---|---|---|---|---|
| B1 | Globals `0x107a2608`/`0x107a2620`/`0x107a2680` not in M1 | Confirmed. Seven Vector[2] arrays sit back to back at `0x107a25d8…0x107a2680` (stride 0xc), followed by one [2]×0x40 array at `0x107a2680…0x107a2700`. The variable after it is `0x107a2700`, a static object whose ctor/dtor take `mov ecx,0x107a2700`. v2 covered five of the Vector arrays; `0x2608` and `0x2620` were missing | **M1 v3:** `[0x107a2608,+0x18)`, `[0x107a2620,+0x18)`, `[0x107a2680,+0x80)`. 19 new ref sites, no end pointers | Accessors `0x101b9ca0`/`0x101b9cc0` (`lea eax,[slot*3*4 + base]`); CViewRender init `0x101b9e80` (`mov ebx,0x107a2680`, `add ebx,0x40` per slot); `0x101ba840` |
| B2 | Global `0x107a5290` | Confirmed: float[2], `[0x107a5290,+8)`. `0x107a5298` and `0x107a5299` are **separate** bool globals. All 13 references to them are absolute byte accesses with no index register, so they are not part of the array | **M1 v3:** `[0x107a5290,+8)`, 3 ref sites (reads at `0x101ce90d`/`0x101ce944` with index `[esi+0xe0]`, write at `0x101d7103`) | build_patchlist v3 asserts that no reference to the next address uses an index or a compare |
| B3 | Globals `0x10759cf4`/`d14`/`d34` | **False positive, and it exposed a v2 bug.** These are static `SplitScreenConVarRef` objects (0x20 bytes each). Their Init `0x103d4660` fills `m_Info[4]` this-relatively (`cmp esi,4` at `0x103d4710`), so they are **already 4 wide**. v2 had put **6 M1 ranges inside such objects** (`0x10759cd0`, `0x10759d54`, `0x1075afc8`, `0x1075b0a0`, `0x1075b0c4`, `0x1075b0e4`). Their absolute readers would have been redirected to new storage that the constructor never writes, which means a null `ConVar*` dereference for **every** slot in P1.1 | **v3 drops those 6 ranges** (9 ref sites). Accesses to all 16 SplitScreenConVarRef statics are classified OK | build_patchlist v3 detects the objects (`mov ecx,X; call 0x103d4810/0x103d4660`) and runs a new generic check on every M1 range: no object containing the range may reach it this-relatively (depth 2). It passes after the drop |
| B4 | Object `0x101ef7e0` | Confirmed **CClient_Precipitation** (RTTI vtables `0x10593da4`, +4, +8, +0xc). Constructor `0x101f0270`, destructor `0x101ef7e0`. Allocated **0x760** bytes through `0x10042ac0` at `0x101f0d1f` and `0x101f0f94`. Per-viewer members run from `+0x6a4` to the end of the object. The accesses come from **First/NextValid loops**, not from the active slot: `0x101ed780` and `0x101f2430` (under ClientThink `0x101f3020 → 0x101f2db0`), with GetActive used only inside the loop's ACTIVE_SPLITSCREEN guard. phase2g's "no slot-indexed access" for this object was wrong: its scan did not seed the First/NextValid wrappers. **98 accesses** | **M7 loop caps G9, G10** (3 patches): after every `call 0x101b2bf0` (NextValid), a result ≥ 2 becomes −1 (the loop end). **Disables:** precipitation (rain/snow) simulation and particles for players 3–4 only. Split storage was not chosen, because the constructor gives elements 0–1 non-zero floats and list heads, and a zeroed tail would not match that (H) | Coverage: `0x101ed780`, `0x101f05e0`, `0x101f2430` and `0x101f0840` are all dominated by the capped functions |
| B5 | Static `0x107c5d20` | Confirmed **g_RagdollLRU** (`CRagdollLRURetirement`, vf0 `0x10285cd0`). Per-viewer [2]×0x14 at `+0xc8`, filled in First/NextValid loops in `0x10284600` (only caller does `mov ecx,0x107c5d20`) and `0x10285cd0` | **M4 split storage**, new singleton group `RAGDOLL_VIEW` (side arena pages 8/9). 3 bias trampolines (`0x102846cb`, `0x10285d04`, `0x10285d47`), proofs recorded, with a `this` trap | Proof: every derived access stays in the group, plus one element-pointer escape (`push ebx` to `0x1035f8b0`) |
| B6 | Opaque `+slot*0x140+0x10` | Confirmed: the base is `0x101c9a20()`, i.e. `mov eax,0x107a5f10; ret`. That is a static per-slot frustum set: `int` at +0, `CFrustum[2]` (0x140 each, SSE) at +0x10. The static ctor `0x10508960` builds 2 (`mov edi,1 / dec / jns`). Callers add `0x10 + slot*0x140` to the returned base, so the array alone cannot be moved | **M2 v3: move the whole object** `0x107a5f10` (0x290 → **0x510**, 16-byte aligned; 3 refs). **M3 v3:** counter `0x10508967` `bf01000000 → bf03000000` (build 4). The analyser now knows `0x101c9a20` returns a constant, so these accesses classify as M1/M2 | Asserted: refs only `0x107a5f10`/`0x107a5f20`; next variable `0x107a61a0` (ctor this) |
| B7 | Soundscape loops outside G1–G4 | Confirmed: `0x1009b5b0`, `0x1009dfa0`, `0x1009e2f0`, `0x1009e3f0`. Each is a First/NextValid loop with an ACTIVE_SPLITSCREEN guard. The GetActive uses that index `0x10733778+0x30` sit inside the guarded loop body, including the out-of-line block `0x1009e56e` that jumps back in | **M7 loop caps G11–G14** (4 patches). **Disables:** these soundscape updates for players 3–4 (as G1/G2 already do) | All 28 accesses are now dominated by guarded functions (`open = []`) |
| B8 | Opaque `+slot*0xc+0x284c` | **False positive.** The index is `FirstValidSplitScreenSlot()`, which is the wrapper `0x101b2ac0 = xor eax,eax; ret`, so it is the constant 0. The function `0x10106230` has no NextValid and no GetActive | None needed | Asserted by gen_patchspec (`FIRSTVALID_ONLY`) |

**Loop cap (new M7 kind).**
- **Where:** each cap patches the instructions right after a `call 0x101b2bf0`. Flags are asserted dead there.
- **Trampoline:** `cmp eax,2; jl cont; cmp eax,4; jge ud2; inc CTR; or eax,-1; cont: <stolen>; jmp back`.
- **Why it is safe:** slots are visited in ascending order, so this skips exactly slots ≥ 2. FirstValid is the constant 0. The functions use no direct engine First/NextValid (asserted).
- **At cap 2** NextValid never returns 2 or 3, so the cap counters stay 0 in P1.1.

**Initialisation note (H).** The CViewRender init `0x101b9e80` loops `cmp esi,0x18` over 2 slots only. So entries 2–3 of the B1 arrays, and the VR_444 side copies, start at zero, not at the values the init writes (−1/−1 for VR_444, matrices from `0x10366060`). This is not a memory-safety issue. Read the live values in P1.1 before P1.2.

### 9.2 Review items (not blockers at cap 3)

**Non-linear slot-derived addresses: 48 accesses in 26 functions.** Most are bit arrays, `test [x + (slot>>5)*4], 1<<slot`, which are safe for slots below 32. The ones that need reading are:
- the stack arrays in `0x1001ebd0` (`[ebp+esi*8−0x84]`) and `0x101540f0` (`[ebp+esi*4−0x168]`);
- `0x101b0e40` (12 accesses).

**Other review items:**
- **CInput helpers** `0x10131470` and `0x10133a00`: stride 0xcc. `g_Input` is moved whole by M2, but `this` is not proven.
- **Command-prefix table** `0x106e6f4c` = {`"cmd2 "`,`"cmd3 "`,`"cmd4 "`,NULL}: slot 3 reads NULL. Review before 4 players.
- **Entity-tail owners** for the non-virtual M4 functions are not proven by RTTI. The runtime check of the M6 heap block size on creation must stay.

### 9.3 Analysis limits (stated, not hidden)

- **Direct callers only.** Interprocedural slot propagation follows stack arguments of direct calls. Slots passed through memory, or to indirect callees, are not followed. The M4 coverage claim is therefore limited to the 792 analysed functions (slot sources plus 57 functions with slot parameters).
- **Sources not reached.** 18 slot sources (engine-pointer xrefs) in 6 functions are still outside every analysed CFG: `0x1007f520`, `0x101214a0`, `0x1012b570`, `0x101ac000`, `0x101e7970`, `0x101e9440` (`recall_missed_sources`). They need a manual read before P1.2.
- **Slot sources never seeded:** a slot stored in an object or a global and read back later (for example a panel's or a message context's slot member); `IsValidSplitScreenSlot`-style bit tests used as indices; and slots arriving in a register from an indirect call. This is the plan's "scanner recall" risk, stated concretely. The P1.2 runtime tripwires (§4.6 of the plan) are still needed.
- **Calls with stack arguments.** esp after an indirect call with stack arguments is estimated: the callee pops the pushes since the prologue unless `add esp` follows. A biased value pushed while esp is untracked is treated as an escape, which is conservative.
- **Partial-register writes** end a value. The upper bits of `eax` after `mov al,…` are garbage in the original code too.
- **The loop-bound clamp** `0x10094cb0` (3 rumble channels) is a manual annotation. It is listed in the report and no longer used by an emitted patch, because rumble is guarded.
- **Side-storage initialisation.** The CViewRender, Split_t and VR side copies start zeroed. Elements 0–1 are initialised by the constructors, and whether zero is a valid start for a CViewSetup or Split_t is **unverified**. Check this at P1.0 (read the live elements) before P1.2.
- **Runtime-only checks** remain from phase2g: analog axes for pad 3, matchmaking with 3 local users, the performance of 3 views, and HUD positions.

### 9.4 Changes to earlier documents (recorded here; those files are not edited)

| Document | Statement | Correction |
|---|---|---|
| phase2g S4 | "Split_t at this+0x8" | `+0x18`. The vf15 bool sits at element offset 0, and the `0x1017bda0` float at offset 0x10 |
| phase2g S3 | "rumble +0xc" | Channels start at `+0x0`: 3 × 0x14 per player, with the flag at channel `+0xc` |
| phase2g S3 | "rumble manager is M4" | It is M7 (G5–G8), see §4.3 |
| phase2g S7 | Entity sites | Also includes `0x1025dd80`, `0x1025ed60` and the `0x1025f671` destructor bound |
| phase2g "10 player factories" | | 12 sites / 11 classes |
| v2 M3 | | Missing the 4 NextValid entry compares (M3S) |

## 10. Changes on 2026-11-25 (B1–B8 closure): before → after

| Item | Before | After |
|---|---|---|
| M1–M3 source | `patchlist_v2_globals.json` (frozen) | `patchlist_v3_globals.json` |
| M1 ranges / ref sites / end pointers | 85 (incl. artefact `0x0`) / 542 / 8 | 82 / 552 / 8: −6 SplitScreenConVarRef ranges (−9 refs), −artefact, +4 ranges (+19 refs) |
| M2 objects / refs | 1 / 4 | 2 / 7 (+ frustum set `0x107a5f10`) |
| M3 immediates (client) | 73 | 74 (+ `0x10508967`) |
| Verify spec | p10: IMM 74, REF 546, END 8 | **p11**: IMM 75, REF 559, END 8 |
| New spec entries | 100 | 110 (M4 +3, M7 +7) |
| Trampolines | 76 | 86 |
| Counters | 74 | 84 |
| Side arena | 0x8000 | 0xa000 (+ RAGDOLL_VIEW) |
| Blockers | 8 (B1–B8) + 28 open soundscape accesses | 0 |

**Changes to the P1.1 (cap 2) set.**
- **Removed (fix):** the 6 SplitScreenConVarRef M1 ranges. P1.1 with v2 would have dereferenced uninitialised `ConVar*` for every slot.
- **Added:** the 4 M1 ranges, the frustum M2 object and its counter, 3 M4 sites (RAGDOLL_VIEW), and 7 loop caps.
- **Expected counters at cap 2:** the loop caps and RAGDOLL_VIEW sites are reached only with slot ≥ 2, so 0 in P1.1. The cap-2 loop review is unchanged: G5 and the three `0x1025dce0` sites are the only expected non-zero counters, and no side-arena page is reached.
- **The runtime must apply v3, not v2.** It must also give the new M2 object 16-byte alignment (CFrustum is SSE).

## 11. v4 (2026-11-26): field-offset bounds after P1.1 run 1

**Cause of the run 1 crash (confirmed).** The static initializer `0x10507a60` runs `mov eax,0x107a3d70` (lo+8 of the M1 range `[0x107a3d68,0x107a3d88)`, stride 0x10, redirected as a ref), then `movss [eax-8..eax+4]; add eax,0x10; cmp eax,0x107a3d90; jl`. The bound `0x107a3d90` = hi+8 is outside `[lo,hi)` and not equal to hi, so v3 left it alone. The loop ran from the store pool up towards the old address (AV at client+0x507afe). The class: a pointer to field k of a block gives an end bound hi+k; a walk that starts past the end gives a start pointer hi+k with negative displacements; by symmetry a backward walk gives lo−k.

**Method.** New module `tools/specgen_bounds.py`, called by `build_patchlist.py --v4`:
- **Seeds.** Every relocated dword whose value lies in a block window `[lo − W, hi + W]`. W is the largest stride of an M1 range, or the old size of an M2 object. 2155 code seeds, plus 6 data dwords.
- **Dataflow, not a linear scan.**
  - Each seed's function CFG is built by recursive descent. Entries are E8 targets, vtable entries and every relocated pointer into `.text`; the latter adds the CRT initializer table, which holds `0x10507a60`.
  - A forward pass tracks (seed, offset) through registers, esp/ebp stack slots and pending pushes.
  - It records compares, dereferences (with the exact first-iteration offset), this-calls and arguments (followed into the callee, depth 2), returns (each caller re-analysed), stores and untracked uses.
  - `memset` (`0x1047ebb0`) is treated as a region.
- **Classes.**
  - REF: inside a block, every use stays in it.
  - BIAS: outside every block; the uses that reach a block (an exact dereference, or a compare against an in-range ref of the block) all reach one block.
  - OTHER: every use followed, and none reaches a block.
  - UNUSED.
  - UNKNOWN: some use could not be followed.
- **Asserted by build_patchlist `--v4`:**
  - 0 CROSS and 0 CONFLICT.
  - Every UNKNOWN or out-of-CFG seed is in the hand table `V4_MANUAL`, which pins each site's instruction text.
  - Every code ref site of every block is a REF seed inside an analysed CFG.
  - Every data dword in a window is in `V4_DATA`.
  - Every compare of a block-derived pointer has, on its other side:
    - a constant;
    - a ref of the same block;
    - an end pointer or bias site that is redirected;
    - or an entry in `V4_MANUAL_CMP` (one entry: `0x100825e4`, a `je` identity test).
  - Every redirect matches its loop shape (below).
  - `0x10507b07` is a bias site with addend 0x48.

**Result.** 732 functions, 2155 seeds:

| Class | Seeds |
|---|---|
| OTHER | 1525 |
| REF | 558 |
| BIAS | 12 |
| UNUSED | 6 |
| UNKNOWN, resolved by hand | 50 |
| Outside any CFG, resolved by hand | 4 |

The 54 hand cases resolve to 53 `V4_MANUAL` entries (37 C, 16 H) plus the v3 end pointer `0x1051f843`; their groups are listed below. No interior bounds were found, and no `memset` with a block pointer.

The facts "accessed as a scalar elsewhere", "constructor stores a vtable at [X]" and "inside a SplitScreenConVarRef" only clear **escapes**: argument, this-call, store, return or indirect call. A lost compare partner, an untracked use or a spill to a stack slot whose esp offset was lost always stays UNKNOWN and needs a hand entry. A value can start the next variable and also be a block's end bound (`0x10724b84`, `0x107b46a8`). This rule added one hand case:
- `0x1004dbe1 cmp edi,0x10724b38` is the end bound of a **separate**, already 4-wide array `[0x10724ac8,0x10724b38)`. Its bytes are asserted.

**Constructor counts are checked from the ctor loop itself,** not taken from the M3 list. For each ctor in `V4_CTOR`, build_patchlist asserts:
- the counter init, then `dec` of the same operand, then `jns` back;
- a ref of the block loaded into the walking pointer next to the counter;
- `add <pointer>, <stride>` in the loop;
- the iteration count after M3: 4, or 2 for `0x1072cec0`.

**Every redirected loop and its shape.** "Elements" lists what the loop visits in the new 4-slot storage.

| Site | Value | Block (stride) | Loop | Redirect | Elements | Status |
|---|---|---|---|---|---|---|
| `0x10507b07` | `0x107a3d90` = hi+8 | `0x107a3d68` (0x10) | static init `0x10507a60`: `cmp eax,X; jl`, start lo+8, step 0x10 | **bias** S+0x48 (new + v−lo + growth) | 0–3 | **new; the run 1 crash** |
| `0x10230823` | `0x107b46a8` = hi | `0x107b46a0` (4) | `0x10230800`: `mov esi,lo … add esi,4; cmp esi,hi; jl` | **end pointer** (S + new size) | 0–3 | **new: v3's linear end list missed it** (its twin `0x102308f9` was listed) |
| `0x1051e38f` | `0x1072d11c` = hi+0x34 | `0x1072cec0` (0x114) | atexit dtor `0x1051e380`: `mov esi,X; [ebp-4]=1; sub esi,0x114 …; dec [ebp-4]; jns` | **bias** S+0x25c (new + v−lo, **no growth**) | 1, 0 | new. Its ctor `0x104fb8f0` builds only 2 (counter `0x104fb8f9` is not in M3), so the dtor destroys 2 |
| `0x10521f9f` | `0x107a2da0` = hi+0x20 | `0x107a2ce0` (0x50) | atexit dtor `0x10521f90`, counter `[ebp-4]` | **bias** S+0x160 + **counter `0x10521f97` 1→3** | 3–0 | new. Ctor `0x10506f30` builds 4 (M3) |
| `0x105254ff` | `0x107c360c` = hi+0x13c | `0x107c3240` (0x148) | atexit dtor `0x105254f0`, counter `[ebp-4]` | **bias** S+0x65c + **counter `0x105254f7` 1→3** | 3–0 | new. Ctor `0x10512d27` builds 4 (M3) |
| `0x10520631` | `0x1075b098` = hi | `0x1075afe8` (0x58) | atexit dtor of `static CUserCmd dummy[2]`: `mov eax,hi; mov ecx,1; sub eax,0x58; dec; jns` | v3 end pointer + **counter `0x10520635` 1→3** | 3–0 | v3 destroyed only 3, 2. The lazy init `0x10133f90` builds 4 (M3) |
| `0x1051dd04` | `0x10724b84` = hi | `0x10724b4c` (0x1c) | atexit dtor, counter `0x1051dd08` (M3) | v3 end pointer | 3–0 | checked, unchanged |
| `0x1051f843` | `0x10757890` = hi | `0x10757740` (0xa8) | atexit dtor, counter `0x1051f847` (M3) | v3 end pointer | 3–0 | checked, unchanged |
| `0x1004b9d7`, `0x1004c197` | `0x10724b84` = hi | `0x10724b4c` (0x1c) | `add esi,0x1c; cmp esi,hi; jl` | v3 end pointer | 0–3 | checked |
| `0x1006387b` | `0x10726be0` = hi | `0x10726bd8` (4) | search loop `add eax,4; cmp eax,hi` | v3 end pointer | 0–3 | checked |
| `0x101ef836` | `0x107a7a80` = hi | `0x107a7a78` (4) | `cmp esi,hi; jl` | v3 end pointer | 0–3 | checked |
| `0x102308f9` | `0x107b46a8` = hi | `0x107b46a0` (4) | `add ebx,4; cmp ebx,hi; jl` | v3 end pointer | 0–3 | checked |

Without v4, P1.1 would have hit the three new dtor bias sites and the two short v3 dtor loops at game exit. Those destructors would have run on old storage, or on elements 3 and 2 only.

**Re-check of B1, B2, B6 and the kbutton ranges under the same rule:** no BIAS, end or unknown seed in their windows. The B6 frustum object (M2) and `g_Input` (M2) have none either, so the per-inner-array M2 formula was not needed.

**Other site classes found (none is redirected):**
- **Separate static objects** right below or above a block. These are proven by their constructor this-call, their registration node (`0x101214a0` links a 0x10-byte node), their init function writing only `[X+0..+0x34]`, or a data table pointing at their start.
  - `0x10724b84` and `0x107b46a8` are both an end bound of one block and the start of the next object.
- **Profiler zone handles:** 17 sites, each a 4-byte static per call site, matching `push X; push <line>; push <file>` (pattern asserted). Some sit at lo−8 or hi+4..+0x18 of a block.
- **Accessor-returned statics** (`mov eax,X; ret`). The Vectors `0x107a52a0`–`0x107a52d0` and `0x107a5e88` are passed to virtual calls. **(H)**
- **The container object `0x107576c8`**, 0x78 below `0x10757740`. **(H)**
- **SplitScreenConVarRef statics** next to blocks (B3).
- **Stored element pointers:** 5 REF seeds store a redirected element address into memory, for example kbutton pointers in a table. They are consistent, because the stored value is already the new address.
- **Count computations** such as `(end − begin)/stride`: none found by the dataflow.
- **Fixed-size copies:** one, `rep movsd` at `0x101c89b1`, which copies 0x30 bytes into `[element+0x18]`. It stays inside one element and needs no change.

**The runtime gate.** `export_verify_spec.py` is unchanged, so its REF/END records cover refs and end pointers only. The 4 bias sites reach the runtime through the W precheck: the expected dword plus the relocation delta, checked before anything is written. That check is the same strength as a REF record.

**Before → after (v3 → v4):**

| Item | v3 | v4 |
|---|---|---|
| M1 ranges / refs / end pointers / bias sites | 82 / 552 / 8 / 0 | 82 / 552 / **9** / **4** |
| M2 objects / refs | 2 / 7 | 2 / 7 |
| M3 immediates (client) | 74 | **77** (+ `0x10520635`, `0x10521f97`, `0x105254f7`) |
| Verify spec | p11: IMM 75, REF 559, END 8 | **p12**: IMM 78, REF 559, END 9 |
| Merged items re-checked | 642 | 650 |
| P1.1 exported writes (client + server) | 747 + 2 | **755** + 2 |
| New spec entries / trampolines / counters | 110 / 86 / 84 | unchanged |
| Cap-2 expected non-zero counters | G5 + three `0x1025dce0` sites | unchanged |

**Limits.**
- "0 unknowns" means every seed the dataflow saw is classified. It is not a soundness proof.
- After an indirect call the esp offset is unknown, so values spilled esp-relative afterwards lose their tags. A loop whose pointer **and** bound both come from such slots is not seen. Only 8 compares of block-derived pointers were seen image-wide, all redirected or explained.
- A relocated bound in a window that is compared against an untracked pointer **is** caught, as `0x1004dbe1` shows.
- P1.1 runtime evidence remains the test.

**Open (H):**
- The ctor of `0x1072cec0` builds only elements 0–1. Its elements 2–3 stay zero, which is a P1.2 item.
- The 16 H entries in `V4_MANUAL` are pointers that escape into virtual calls or containers. No access to them that the dataflow can see reaches a block.

## 12. M3 split by the stage cap (2026-11-26, after the P1.1 HUD regression)

**Cause.** `docs/phase2l-p11-hud-regression.md` found it: the engine clamps `SetActiveSplitScreenPlayerSlot` to `cap − 1`. So a slot loop widened to 4 runs its slot-2 and slot-3 iterations **as player 2**. That is aliasing. The §3.3 review missed it, because it assumed the engine would reject slot 2 or 3.

**New rule (gen_patchspec).** Every merged client M3 immediate now carries `m3_class`. The generator asserts the byte patterns.

| Class | Pattern | Count | Bound | Stage |
|---|---|---|---|---|
| `object_count` | `mov r,1` / `mov dword ptr [ebp-4],1` dec/jns counter that builds or destroys the storage elements | 13 | 4 | `P1.1`, `P1.2` |
| `slot_loop` | `cmp r,2` slot-loop bound | 64 | **= stage cap**: not applied in P1.1, `cmp r,3` in P1.2, `cmp r,4` final | `P1.2`, `FINAL`; per-stage bytes in `new_by_stage` |

- **Object counts (13):**
  - frustum ctor `0x10508967`;
  - static ctors `0x104fa050`, `0x104ffb77`, `0x10506f30`, `0x10512d27`;
  - lazy inits `0x100ee533`, `0x101c5c87`, `0x10133f90`;
  - static dtors `0x1051dd08`, `0x1051f847`, `0x10520635`, `0x10521f97`, `0x105254f7`.
- **M5** CUserMessages counts and **M3S** (NextValid entry compares) are unchanged and stay in P1.1. NextValid returns only valid slots.
- **Of the 64 slot loops:**
  - 48 have a body that sets the active slot (vf 0x1fc through `[0x10735e3c]`, or the guard ctor `0x100a97d0`/`0x100a86c0`, followed into direct callees to depth 4);
  - 2 have that only elsewhere in the function;
  - 14 only index per-slot state.

  This matches the phase2l survey (48). Every slot loop is staged whether or not its body sets the active slot. The list is in `specgen_report.json` → `m3_classes`.

**Cap-2 review redone with the clamp modelled** (`specgen_report.json` → `cap2_active_slot`). Inside iteration i the active slot is `min(i, cap − 1)`, so any loop that P1.1 widens and whose body sets the active slot aliases. Such a loop is a generator **problem**, which fails the run. The loops widened in P1.1 were checked:
- 13 object counts;
- the 2 M5 counters;
- `M4.loop.0x1025f671`;
- the 13 M1 end/bias pointer walks of §11.

Result: **0 set the active slot.**
- Indirect calls the check does not follow (H) are listed per loop:
  - `0x100ee533`: the two virtual calls go to vtable `0x1053d23c` +4 = `0x1000ffd0`, which is `ret 4` (confirmed);
  - `0x10230823` and `0x101ef836`: the deleting-dtor call of a stored element pointer. At cap 2 the creator loops (`0x102307a0`, `0x101eff86`) are slot loops, so elements 2–3 stay null (H: the null check precedes the call);
  - `0x1051e38f`: an interface call through `[0x10735e88]` at exit (H).
- **Expected non-zero P1.1 counters:** only the three `M4.bias.0x1025dce0` sites (`0x1025dced`, `0x1025dd11`, `0x1025dd50`), reached through `M4.loop.0x1025f671`. **G5 is no longer expected**: its caller, the rumble-stop loop `0x100b15cf`, is a slot loop now.

**Items 2–3 that are never initialised at cap 2 are never used (P1.1).** In P1.1, slot ≥ 2 code can only come from:
1. **The active slot.** It cannot be ≥ 2: the engine clamps, and the runtime tripwire on engine vtable `0x103673bc+0x18` now traps.
2. **First/NextValid.** These return valid slots only.
3. **The loops widened in P1.1.** None sets the active slot (asserted above). They touch items 2–3 only to construct, destroy, zero, or unlink the zeroed list nodes (`0x1025f671`).

So no code reads the per-slot state of slots 2–3 that only the staged slot loops (Init_All/Shutdown_All, HUD, input, prediction, …) would set up. The M1/M2 stores and M6 tails hold zeros there.

**Before P1.2 (cap 3):**
- The 64 slot loops go to `cmp r,3` and initialise slot 2 themselves.
- **Ordering (H):** each Init_All-type loop must run after the engine max `[0x1042ffc4]` (written at `engine 0x10122400`) is 3. Otherwise SetActive(2) clamps to 1. The tripwire turns that into a trap, not aliasing.
- **Not staged, so they need their own init:**
  - CViewRender init `0x101b9e80` (`cmp esi,0x18`, 2 slots, not in M3; §9.1 note);
  - ctor of `0x1072cec0` (`0x104fb8f9`, 2 elements; §11).
- Slot 3 stays uninitialised until the final stage (`new_by_stage.FINAL`).

**Counts.**

| Item | Before | After |
|---|---|---|
| Merged M3 in P1.1 | 77 | **13** (object counts) |
| Merged M3 in P1.2 | 77 at 4 | 77: 13 at 4 + 64 at 3 |
| P1.1 export writes (client / server / engine) | 755 / 2 / 1 | **691** / 2 / 1 = 694 |
| P1.1 counters expected non-zero | 4 | **3** |

Spec entries, trampolines, stores, counters and the p12 verify gate are unchanged. The gate still checks the expected bytes of all 77 M3 sites.

## 13. Iterated elements ≤ initialised elements (2026-11-26, after P1.1 run 6)

**Cause of run 6 (confirmed).**
1. `0x10230760` creates one object per slot into `0x107b46a0[]`, in slot loop `0x102307a0`. That loop is not widened in P1.1, so elements 2–3 stay NULL.
2. The M1 end pointer `0x102308f9` had been widened to store + 4×stride. So `0x10230890` collected 4 elements.
3. `0x101b3b50` then called a method on each one. This is the NULL `this` at `0x103e8a56`.

The §12 split staged the loop bounds, but not the M1 end pointers that walk the same data.

**Rule (gen_patchspec).**
- **Initialised count.** Each range that an end pointer or an end-side bias site walks gets an *initialised element count per stage*:
  - **4 at every stage** when an M3 `object_count` ctor/init loop builds the range, that is, its walking pointer is loaded with an in-range relocated ref next to the counter. It is also 4 when the walking loop is itself the initializer (`SELF_INIT`: `0x10507b07`).
  - **2 at every stage** when the ctor builds 2 (bias `0x1051e38f`, ctor `0x104fb8f9`; §11).
  - **cap** otherwise (filled per slot): P1.1 = 2, P1.2 = 3, final = 4.
- **Iterated count.** Each such site's iterated count equals the initialised count. The site carries `elements_by_stage` and `addend_by_stage`:
  - an end pointer = store + n×stride;
  - an end bias = store + (v − lo) + (n − 2)×stride.
- **Exporter and checker.** The exporter writes the stage's addend. It asserts that the end addend is either new_size (ctor-built range) or elements×stride. The checker re-derives the P1.1 value.
- **Storage.** It stays 4 elements.
- **Report.** The result is in `specgen_report.json` → `m1_iterated_elements`.

| Range | Sites | Initialiser | Elements P1.1 / P1.2 / final |
|---|---|---|---|
| `0x10724b4c` | `0x1051dd04`, `0x1004b9d7`, `0x1004c197` | object_count `0x104fa050` | 4 / 4 / 4 |
| `0x10757740` | `0x1051f843` | object_count `0x104ffb77` | 4 / 4 / 4 |
| `0x1075afe8` | `0x10520631` | object_count `0x10133f90` | 4 / 4 / 4 |
| `0x107a2ce0` | `0x10521f9f` | object_count `0x10506f30` | 4 / 4 / 4 |
| `0x107c3240` | `0x105254ff` | object_count `0x10512d27` | 4 / 4 / 4 |
| `0x107a3d68` | `0x10507b07` | the loop itself (static initializer `0x10507a60`) | 4 / 4 / 4 |
| `0x1072cec0` | `0x1051e38f` | ctor builds 2 | 2 / 2 / 2 |
| `0x10726bd8` | `0x1006387b` | per slot | **2 / 3 / 4** |
| `0x107a7a78` | `0x101ef836` | per slot | **2 / 3 / 4** |
| `0x107b46a0` | `0x102308f9`, `0x10230823` | per slot (`0x102307a0`) | **2 / 3 / 4** |

**The other loops checked the same way.**
- **The 13 `object_count` loops.** 8 are builders and iterate their own range. 5 are destructors; they run only over ctor-built ranges, and the generator asserts that a destructor walk has a fixed count.
- **M3 slot loops** follow the cap (§12).
- **`M4.loop.0x1025f671`** now also follows the cap.
  - It unlinks per-viewer nodes that the First/NextValid loop `0x1025dd80` links for valid slots only, so with bound 4 it walked nodes that were never linked.
  - **Stage** is `P1.2` (`cmp esi,3`) and `FINAL` (`cmp esi,4`), with `replacement_by_stage`.
  - **Consequence:** in P1.1 **no counter is expected to move**, including the three `0x1025dce0` sites. The exporter now asserts 0.
- **M3S** (NextValid) returns valid slots only.

**Counts.**

| Item | Before | After |
|---|---|---|
| P1.1 writes (client / server / engine) | 691 / 2 / 1 | **690** / 2 / 1 = 693 |
| P1.1 expected non-zero counters | 3 | **0** |

- END records (9) and bias records (4) are still written. Only their addends change.
- The verify gate p12 is unchanged.
- The P1.2 export probe has 759 writes. It writes `cmp r,3` for the slot loops and the M4 loop, and 3×stride for the per-slot end pointers.

**Limit.** The "ctor-built" test is local: it looks for a ref loaded within 0x10 bytes before to 0x20 bytes after an object-count counter. A range built some other way counts as per-slot, so it follows the cap. That choice is the conservative one.

## 14. P1.2 static prerequisites and export (2026-11-26)

**Exports.** Both come from one JSON, SHA `0952c935…cdaa`.

| Spec | Writes | Notes |
|---|---|---|
| `research/phase2k/patch_spec_p11.txt` (P1.1) | 693 | Its W/TRAMP records are byte-identical to the run-7 spec. The only changes are the SPEC line and 2 new, unused CTR lines |
| `research/phase2k/patch_spec_p12.txt` (P1.2) | **773**: client 769, server 3 (M8 ×2 + M9), engine 1 (tripwire) | 84 stores, 89 trampolines, 86 counters |

**Every item below is a generator assert.** A failure makes the run exit 1.

1. **Slot-2 access proof** (`specgen_report.json` → `p12_slot2_proof`, 219 rows).
   - **Rows covered:**
     - every slot-derived access of the main scan;
     - every access in the 64 slot-loop bodies, with the loop index seeded as the slot;
     - their direct callees (depth 2) that receive the slot;
     - the 18 unplaced engine-pointer sources, after placing them via code-pointer entries.
   - **Each row must be one of these, or it is a problem:**
     - M1/M2 storage;
     - COVERED;
     - a param guard;
     - already 4 wide (KNOWN_OK);
     - under an M7 guard (slot ≥ 2 disabled);
     - FirstValid-only;
     - a bit set (`shr r,5` word index) proven from the code;
     - a hand entry in `P12_REVIEWED`/`P12_SOURCES`. These have the instruction text asserted, and the facts they rely on are asserted separately.
   - **Result:** 200 auto-proven, 19 reviewed (all **C**), **0 unproven**. Facts asserted:
     - the only CInput/CCSInput object is `g_Input` (all 3 vtable code references and their callers checked);
     - `0x100687d7` uses an M1 ref;
     - the CUserCmd ring index is `mod 0x96`;
     - the bounded stack read at `0x1001ec48`;
     - the command table `0x106e6f4c` is `{"","cmd2 ","cmd3 ","cmd4 ",NULL}`. That corrects §9.2: slot 3 reads `"cmd4 "`, not NULL.
2. **Two real slot-2 overflows found and fixed** (stage P1.2/FINAL only):
   - **M10: stack re-layout of `0x101540f0`** (per-slot view matrices through render vf `0xd4`). It held `float[2]` at `[ebp-0x170]`, `int[2]` at `[ebp-0x168]` and `VMatrix[2]` at `[ebp-0x84]`, indexed by the First/NextValid slot. At slot 2 it would have overwritten a local, `-0x160`, the /GS cookie and the return address.
     - The frame grows from 0x170 to 0x290. The arrays move to `-0x190` / `-0x180` / `-0x290` (4 elements each), and the epilogue `lea esp` moves to `-0x29c`.
     - That is 9 disp/imm patches. Each one's bytes are asserted, along with "no other reference to those bytes" and a single `ret`.
   - **G15: loop cap in CFPSPanel `0x101b0e40`** (2 patches). Its `Vector[2]` stack arrays are at `[ebp+slot*0xc-0x1b8]` and `-0x50`. **Disables:** the per-player position/angle lines of the `cl_showpos`/`cl_showfps` debug overlay for players 3–4.
3. **Init gaps for slot 2:**
   - **CViewRender init `0x101b9e80`** (2 slots). Its body writes:
     - 7 Vector M1 arrays with 0.0, which the zeroed M1 store already provides;
     - the M1 matrices `0x107a2680[i]`, via `0x10366060(ptr)`;
     - VR_444 `[this+0x444+i*0x18] = {−1,−1,0,0.0,0.0,0}`, with the raw loop index.

     Widening the loop would write `this+0x474`, outside the VR_444 group. **INIT trampoline** (P1.2) at the loop exit (`0x101ba05f`, `cmp esi,0x18; jl` relocated): it copies element 1 to element 2 for the matrix store (`STORE:0x107a2680`+0x40 → +0x80) and for VR_444 (element 1 → `SIDE_ARENA+0x4fe4`). The init values do not depend on the index. FINAL needs a slot-3 copy as well (not emitted).
   - **ctor `0x104fb8f0` / atexit dtor `0x1051e380` of `0x1072cec0[]`:** objects with vtables, so zero is not a valid start. **M3P** stages both `[ebp-4]` counters by cap (P1.2 = 3 elements, FINAL = 4). The dtor bias `0x1051e38f` follows (`elements_by_stage` 2/3/4).
   - **New fixup symbol `STORE:<lo>`.** The exporter writes it as `S<n>`. The runtime already resolves `S<n>` in TRAMP fixups.
4. **Trampoline bound = cap.** The generator now builds twice: `TRAP_N = 3` and `TRAP_N = 4`.
   - All 86 M4/M7 trampolines get `trampoline_by_stage['P1.2']`, which traps any slot ≥ 3. Its own build round-trips 178/178, 0 problems.
   - P1.1 keeps its run-7 bytes (trap ≥ 4), and FINAL uses the same bytes.
   - No CAP symbol is needed.
5. **Side-arena residue (VR_41C, VR_444: 4 bytes).** This is structural, and the generator asserts it (`layout.side_arena.groups.*.residual_why`).
   - The bias is added to an index that the instruction scales by 8. So `side_off − (object+lo+2S)` must be ≡ 0 (mod 8), while `object+lo+2S` ≡ 4 (mod 8). No page boundary can then fall on the slot-3 start.
   - The 4 bytes are the first bytes of element 3. Only slot 3 can form them, and every P1.2 trampoline traps slot 3 before it biases.
6. **Init ordering (H, supported by run 7).**
   - The engine max `[0x1042ffc4]` is **1 in the file**. It is written once, at `engine 0x10122400`, from server `GetMaxSplitscreenPlayers` (vf 0x44 of `[0x106bb8c4]`), clamped to 1..4.
   - In run 7 (max 2), the tripwire saw 24.1M SetActive calls and none ≥ max, so no slot loop set slot 1 while max was still 1.
   - The P1.2 slot loops are the same loops with bound 3. They therefore also run only after the max is written, and with M9 it is 3. The tripwire traps any exception.
   - The static result: no slot loop runs in the client CRT init (all 64 are in runtime functions; §12 list). The max-change log will confirm it live.
7. **Counters for P1.2.**
   - All 86 counters may count at cap 3 (`CTR … 1`): M4 counters count slot-2 split-storage traffic, and M7 counters count player 3's disabled features.
   - Slot 3 traps (ud2).
   - In P1.1, none may count; the exporter asserts sum 0 over the 84 P1.1 counters.

**M6 heap-size probe.** No new trampoline from the generator. All 13 M6 allocations call one allocator, `0x10042ac0(size)` (cdecl). The block pointer is in `eax` at the return addresses below:

| Return address | Class | Size |
|---|---|---|
| `0x1025f58e` | C_TerrorPlayer | 0x29f0 |
| `0x102d588e` | C_SurvivorBot | 0x29f0 |
| `0x103189de`, `0x10318a7e`, `0x10318b1e`, `0x10318bbe`, `0x10318c5e`, `0x10318cfe`, `0x10318d9e` | special infected | 0x29f0 |
| `0x102262be` | C_CSPlayer | 0x29f0 |
| `0x1006a25e`, `0x1006a2aa` | C_BasePlayer | 0x29f0 |
| `0x10317c0e` | C_Witch | 0x1318 |

**Not verified offline:** the P1.2 spec was not self-tested, because the selftest DLL implements stage P1.1 only. `check_p11_selftest.py` now takes its stage from the SPEC line, so it can check a P1.2 dump once the DLL supports P1.2.

**Remaining (H):** the 16 v4 hand cases (§11) are unchanged. They are pointers that escape into virtual calls or containers, and none is slot-indexed.

### 14.1 Addendum: SIDEPAGE, M6 probe and factory proof (2026-11-26)

**Exports.** Both come from one JSON, SHA `acc60f2e…5f16`.

| Spec | Writes | Notes |
|---|---|---|
| P1.1 | 693 | W/TRAMP records byte-identical to run 7. Self-test passes |
| P1.2 | **786**: client 782, server 3, engine 1 | 84 stores, 89 trampolines, 86 counters |

- **SIDEPAGE.**
  - P1.2 emits `SIDEPAGE 0/2/4/6/8 1`: the slot-2 page of each side-arena group.
  - P1.1 emits none.
  - The exporter asserts that no slot-3 page is ever opened.
- **M6P** (P1.2/FINAL, 13 writes). Each `call 0x10042ac0` right after an M6 push becomes `call H_M6` (`helper_m6_alloc(size)`, cdecl).
  - The fixup is rel32 at offset 1.
  - The windows `[push+5, push+10)` are adjacent to the M6 push windows. The generator asserts that they overlap no other window.
- **Factory proof** (`tools/specgen_factory.py`, asserted; report → `factory_proof`).
  - **Classes:** every class whose RTTI bases include `C_BasePlayer` or `C_Witch`. There are 12: C_BasePlayer, C_CSPlayer, C_TerrorPlayer, C_SurvivorBot, C_Tank, C_Boomer, C_Smoker, C_Hunter, C_Charger, C_Spitter, C_Jockey and C_Witch. They come from 13 factories, because C_BasePlayer has two.
  - **Rule:** every code site that installs one of their vtables (60 vtables) is one of these:
    - in a factory that contains an M6 allocation of the right size;
    - in a destructor that is a vtable entry;
    - in a constructor or destructor whose every direct caller is itself allowed (fixpoint).
  - **Also asserted:** no data reference to any of these vtables, and exactly one allocator call in each factory.
  - **Assumptions:**
    - RTTI exists for the derived classes (MSVC /GR);
    - an indirect call to a constructor would appear as a reference and fail, so the check errs toward failing;
    - **(H)** the object constructed is the block allocated in that factory. Only "one allocation per factory" is checked.

### 14.2 Start state of elements 2..cap−1 (2026-11-26, after P1.2 run 2)

**Cause of run 2 (confirmed).** The static initializer `0x10506520` is unrolled for two elements. It stores the vtable `0x10586934` and 0 into elements 0 and 1 of `[0x107a1ec0,0x107a1ed0)` (stride 8). Element 2 of the store keeps zero, so the widened slot loop `0x101b28e4` calls through a null vtable.

**Invariant (asserted; `tools/specgen_init.py`, report → `p12_init_state`).** The DLL patches each module before its `DllMain`, so every initializer runs on the store. Elements 0–1 start as the file bytes of `[lo,hi)`; elements 2..cap−1 start at zero and get only slot-indexed writes. Element k ≥ 2 therefore starts like element 1 if all of these hold:
- **(a) file data:** no block holds a non-zero file byte. Found: none. The check is pinned against a real .data dword (`[0x106e2f04] = 0x107b23d0`).
- **(b) fixed writes:** no write at a slot-independent address puts a non-zero value into element ≥ 1. The dataflow covers:
  - absolute destinations;
  - `[r+d]` with a single exact base on every path;
  - spans (a write that straddles elements counts for each);
  - register values traced over all CFG paths;
  - memset fills.
- **(c) loop bounds, per loop:** a loop-carried pointer write or call needs a redirected bound, or it must store 0. Loops are natural loops (back edges). For each exit test, take its flag setter:
  - **compare:** it holds a redirected END/bias/M3 site, or it compares a value derived from such a seed;
  - **dec/sub counter:** the counter's last write before the loop head holds such a site (an M3 counter).
  Indexed and unknown-offset writes inside a loop get the same rule; outside every loop they are slot accesses.
- **(d) calls:**
  - No fixed element ≥ 1 pointer is passed to a callee.
  - A callee given an array base makes no non-zero write at a known offset in element 1 (`reach`, depth 2; value traced in the callee's CFG).
  - Indirect calls are resolved only when the receiver is loaded from `[0x106e2f04]` (the single CCSInput).
- **(e) data:** no data dword points at element ≥ 1.
- **M2 layouts:**
  - `g_Input`: `m_PerUser[2]` at +0x34, stride 0xcc.
  - Frustum set: CFrustum[2] at +0x10, stride 0x140.
  - The other bytes are single state. Their only fixed writes are the g_Input vtable (ctor `0x1050d53f`, dtor `0x10131070`) and the frustum header 0 (`0x10508981`); this set is asserted.
  - The g_Input constructor `0x10131e90` writes element 1 only with 0 (`+0x1b8/0x1bc/0x1c4`, ebx = 0).
- **Selects:** writes through a select between fixed elements must not exist. Found: none.

**Counts.**
- 60 fixed writes. All store 0 except the unrolled stores below.
- 152 walk writes and 10 walk calls, accepted per loop:
  - 92 writes and 7 calls by an M3 counter;
  - 3 writes and 2 calls by a redirected compare;
  - 57 writes because they store 0;
  - 1 call by the INIT fix below.
- 97 unknown-offset writes and 23 indexed writes. 4 of them are inside loops with non-zero values; 3 have redirected bounds, and 1 is open (below).
- 213 calls with a block pointer: 174 proven, 39 **(H)**. The (H) calls are indirect `[[obj]+0x28]`-style calls whose receiver is not loaded locally. They all pass an element-0 (array-base) pointer to kbutton handlers; none passes element ≥ 1, and none is init code.

**Found and fixed** (stage P1.2 only, group INIT; each fix writes element 2):

| Site | Initializer | Gap | Fix |
|---|---|---|---|
| `0x10506520` | static ctor, unrolled ×2 | `[0x107a1ec0]` vtable `0x10586934` (relocated). **The run 2 crash** | entry trampoline: `mov eax,vt; mov [S+0x10],eax`, replay `mov ecx,vt`, `jmp 0x10506525` |
| `0x10507a60` | static ctor, unrolled ×2 | floats `0x107a349c`=1.0, `0x107a34a4`=1.0, `0x107a34bc`=1.1, `0x107a34c4`=0.8 (stride 4). New finding | entry trampoline writes element 2 of each, replays `xorps xmm0,xmm0; xor ecx,ecx` |
| `0x101c826e` | lazy static init in `0x101c81a0` (guard bit `0x107a5278`) | walk counter `[ebp-0x3c]` = ecx = 1 (the guard bit) is not an immediate, so M3 missed it; each element is memset plus diagonal 1.0 by `0x103605d0`. New finding | `or [guard],ecx; mov dword [ebp-0x3c],2; jmp 0x101c8277`. Asserted: with that counter init as the bound, the walk is accepted |

**Validity of the constant writes (asserted).**
- Element 0 gets the same constant in the same field.
- The constant is not inside any block window, so it is not a self- or index-dependent pointer.
- eax is written before it is read after each entry window.
- The store element starts at zero.

**Open (not init state, not changed):** `0x100695a0`, flashlight per viewer. The v2 code_site `0x1006969d` (`cmp ebx,2`, SPLIT_GATED_ENTITY) writes `0x10726bd8[slot]` for slots 0–1 only, so at P1.2 slot 2 is not visited. Report → `p12_open`.

**Exports.** SPEC `691e689a…aa2c` for both stages, from one JSON.

| Spec | Writes | Trampolines | Notes |
|---|---|---|---|
| P1.1 | 693 | 86 | W/TRAMP/CTR records byte-identical to the `acc60f2e` export |
| P1.2 | 789 | 92 | adds 3 W and 3 TRAMP |

- **P1.1 and run 7:** no copy of the run-7 spec (`c3f7b615`) exists here. The comparison is a chain: the `acc60f2e` export had W/TRAMP identical to run 7, and its CTR lines differed only by the 2 unused G15 counters (§14).
- **Self-tests (offline):**
  - P1.1 (`selftest_pos_p12run2`): checker PASS, 0 problems.
  - P1.2 (`selftest_p12_run2fix`): checker PASS, 0 problems, writes 789, trampolines 92.
  - The offline self-test does not run `DllMain` or the initializers. It checks the INIT trampoline bytes, not their effect. The element-2 contents are verified only by the live probes.
- **Not covered:** FINAL (cap 4) would also need element 3. The INIT entries are P1.2-only, like `INIT.0x101b9e80`.

### 14.3 Loop bounds of every counter shape (2026-11-26, after P1.2 run 3)

**Cause of run 3 (confirmed).** `CInput::Init_All` (`0x10134a20`) allocates `m_pCommands` (`new CUserCmd[150]`, 0x3394 bytes) and a second buffer (0x35ec bytes) for each user. Its loop counter is a memory countdown: `mov dword ptr [ebp-8],2` … `dec dword ptr [ebp-8]; jne`. M3 matches neither `cmp r,2` nor `mov r,1 / dec / jns`, so at cap 3 user 2's `m_pCommands` stays NULL, and `0x101341f0` faults when it writes through it.

**Scan (`tools/specgen_loops.py`).** It covers all 17202 natural loops of client.dll, taken from the back edges of every function (39090 entries). The trip count comes from the loop's exit test.

| Shape | Exit test | Counter | Trip count |
|---|---|---|---|
| countdown | `dec X` / `sub X,1` / `add X,-1`, or `test X,X` after the decrement | register or memory | from the immediate init: `jne`/`jg` → n, `jns`/`jge` → n+1 |
| count-up | `cmp X, imm` or `cmp X, R` (R set to a constant before the loop and not written in it) | stepped once by `inc`, `add imm`, or `add R` with R a constant | `jl`/`jb`/`jne` → (m−a)/k, `jle`/`jbe` → (m−a)/k + 1 |
| pointer-end | as count-up, with a relocated end = base + 2·stride | pointer | same rule |

- **Inits and limits:** a register init or limit counts when it holds one constant on every CFG path (`specgen_init.value_of`).
- **Top-tested loops:** the exit test is the first jcc that leaves the loop.

**Per-slot storage (any one of these marks a loop):**
- a reference into an M1/M2 window;
- a slot-derived access (the M4 solver);
- a CInput method stepping 0xcc;
- an active-slot query (`+0x1f8`);
- a First/NextValid call;
- for 2-iteration loops, a step equal to a per-slot stride (M1 strides ≥ 0x10, plus 0xcc, 0xa8, 0x140 and 0x4c).

**Result (asserted).**
- **198 loops iterate exactly twice.**
  - 73 have a redirected bound: M3, M3S, M3P, M3L, INIT, END or bias.
  - 112 touch no per-slot storage.
  - 13 touch per-slot storage and are classified (asserted list):
    - 4 v2 code_site loops kept at 2 by design: soundscape (B7/M7, ×3) and flashlight (open, §14.2);
    - 9 reviewed in `REVIEWED_2`: the soundscape ctor (C), three 0x4c wound-data loops (H), four container pairs (one C, three H), and one bit-mask walk (H).
- **Before the fixes**, the only unclassified per-slot 2-iteration loops were `Init_All` and `Shutdown_All`.
- **A third finding:** a fifth inlined NextValid in `0x101b3a50`. Its entry compare is `0x101b3aff`, and its loop compare `0x101b3b1f` is already in M3. v2 attributed that loop compare to `0x101b3710`, so the M3S second-compare check missed it. It was found while reviewing loops with unknown trip counts.
- **Loops with unknown trip counts that touch per-slot storage:**
  - 166 are bounded: 20 hold a redirected bound in an exit test or the counter init, and 146 are gated (First/NextValid iterators bounded by M3S, v2 code_sites, M7-guarded functions).
  - 159 are not gated. 28 of these have an immediate 1 or 2 in an exit test or near the head; they are reported **(H)** in `loop_scan.unknown_trip_suspects`. The ones inspected are enum or state compares (`cmp eax,2` after a virtual call, `cmp [obj+0x660],2`), not loop bounds.

**Fixes (stage P1.2/FINAL; P1.1 unchanged):**

| Site | Old | P1.2 | FINAL | What |
|---|---|---|---|---|
| `0x10134a34` | `c745f802000000` | `…03` | `…04` | M3L: `Init_All` per-user allocation countdown |
| `0x101349a9` | `bb02000000` | `bb03000000` | `bb04000000` | M3L: `Shutdown_All` per-user free countdown (the same two buffers, NULL-checked), so allocation and free follow the same cap |
| `0x101b3aff` | `83f802` | `83f803` | `83f804` | M3S: entry compare of the inlined NextValid in `0x101b3a50` |

`g_Input` is moved whole to 0x370 bytes (4 users, M2), so users 2–3 fit.

**Exports.** SPEC `896d37d3…da8b` for both stages.

| Spec | Writes | Notes |
|---|---|---|
| P1.1 | 693 | All non-SPEC lines identical to the `691e689a` export (§14.2 gives the chain back to run 7) |
| P1.2 | 792 | `691e689a` plus 3 W records |

- **Self-tests (offline):** P1.1 and P1.2 (`selftest_p12_run3fix`) both pass the checker with 0 problems.

### 14.4 Constructor initialisation of the M4 entity-tail groups (2026-11-26, after P1.2 run 4)

**Cause of run 4 (confirmed).** TP_LABEL is C_TerrorPlayer +0x2810: 2 elements of 0x18. The C_TerrorPlayer constructor `0x1025be90` builds both in a 2-iteration loop at `0x1025c560`: `mov [ebp-8],1 … add [ebp-4],0x18; dec [ebp-8]; jns`.
- Each element holds two embedded timers, at +8 and +0x10. Each timer has vtable `0x1059e9e4` and a −1.0f field.
- The slot-2 element lives in the M6 tail at player+0x2950, which is zeroed. So `0x10258199` calls through a NULL vtable.
- The loop scan of §14.3 listed this loop as "no per-slot storage", because M4 entity offsets were not one of its features. Constructor walks over M4 groups now count as per-slot.

**Proof (`tools/specgen_tails.py`, asserted; report → `p12_tail_init`).**
- **Constructors followed** (`this` = ecx): C_BasePlayer `0x10069eb0`, C_CSPlayer `0x10224ed0`, C_TerrorPlayer `0x1025be90` and C_Witch `0x10317a10`. The walk recurses into this-calls on `this+o` (base and embedded-object constructors), depth 4.
- **Recorded per group element range:** every write (value traced over the CFG), every walk, every this-call or argument on `this+o`, and every write with an unknown offset.
- **Syntactic sweep:** every analysed function and all 13 factories are swept for `[r+d]` writes with d in a group range that the dataflow missed. The sweep finds none, and there are no unknown-offset writes.

| Group | Class | Initialisation |
|---|---|---|
| TP_STAMP | ZERO | all stores are 0 |
| BP_FLASH | ZERO | all stores are 0 |
| CS_FLAG | ZERO | all stores are 0 |
| TP_NODES | ZERO | all stores are 0 |
| WITCH_STAMP | ZERO | all stores are 0 |
| CS_NODES | ZERO in effect (C) | every store is 0; the one call (`0x102252ac`, list unlink of element 1) is guarded by `[elem+8] != 0`, and the same constructor just stored 0 there (`0x102250d6`) |
| TP_LABEL | NONZERO | only the timer constants above, written inside the 2-trip loop; `[vt+4]` = `0x10223da0` is `ret 4` |

So for every group except TP_LABEL, the zeroed tail element starts in the same state as element 1. No other group is read before its first write any differently from element 1.

**Fix** (P1.2 only, INIT group, now 5 entries): `INIT.0x1025cb3c` at the C_TerrorPlayer constructor epilogue.
- At that point eax = esi = `this`, the complete object (C_BasePlayer is at offset 0 for every player class).
- It writes `[eax+0x2958]` = vtable (relocated), `[eax+0x295c]` = −1.0f, `[eax+0x2960]` = vtable and `[eax+0x2964]` = −1.0f.
- It then replays `pop edi; pop esi; pop ebx; mov esp,ebp` and jumps to `0x1025cb41`.
- The subclass factories write nothing into any group (the sweep covers them).

**Analysis change.** `specgen_init.value_of` now:
- keeps ebx/esi/edi/ebp across calls;
- reads dword constants from .rdata;
- searches without the 400-node cap.
All earlier asserts still hold, and the P1.1 records are unchanged.

**Exports.** SPEC `eb474690…5027` for both stages.

| Spec | Writes | Trampolines | Notes |
|---|---|---|---|
| P1.1 | 693 | 86 | identical to the `896d37d3` export |
| P1.2 | 793 | 93 | adds 1 W and 1 TRAMP |

- **Self-tests (offline):** P1.1 and P1.2 (`selftest_p12_run4fix`) both pass the checker with 0 problems.
- **No runtime check added.** No ud2 fires on a NULL tail vtable: the static proof covers every group.

### 14.5 Slot loops over this-relative per-slot members, and side-arena start state (2026-11-26, after P1.2 run 6)

**(A) Cause of the changelevel crash (confirmed).** The C_BasePlayer destructor `0x100695a0` loops `for slot < 2` (`cmp ebx,2` at `0x1006969d`, a v2 code_site). In that loop it:
- clears `s_pLocalPlayer[slot]` (M1 `0x10726bd8`) when it equals `this`;
- turns off the slot's flashlight: the BP_FLASH byte `[esi+ebx+0x14d8]`, and `0x100ee520(slot)`, which returns `0x10754720 + slot·0x38`. That is an M1 range of 4 elements; its lazy init `0x100ee533` is an M3 object_count.

Slot 2's local-player pointer was therefore never cleared.

**Excluded v2 `cmp r,2` slot loops with this-relative members:**

| Loop | Function | Body | Decision |
|---|---|---|---|
| `0x1006969d` | C_BasePlayer dtor | local-player clear and flashlight off | **fixed**: M3L bound → cap; BP_FLASH accesses biased to the tail by M4P `0x1006962e` / `0x10069692` (ud2 at ≥ cap) |
| `0x1026103c` | C_TerrorPlayer vf52 `0x10260fa0` | TP_LABEL reset, then `0x1025dce0(slot)` unlink | **fixed**: M3L bound → cap; M4P `0x1026102b` writes the slot ≥ 2 label element to the tail (`imul eax,edi,0x18`; eax is dead before the call) |
| (new, found by the loop scan) `0x10227202`, `0x10227252` | C_CSPlayer dtor `0x102270e0` | unlinks the CS_NODES list nodes of slots 0–1 | **fixed**: M4U `0x10227297` unlinks the slot-2 tail nodes (+0x2980 A, +0x2998 B) with the constructor's routine `0x100325e0`, then clears the owner. Without it, slot-2 nodes linked during play stay in another entity's list after the player is freed: the same crash class |
| `0x1025f671` | C_TerrorPlayer dtor | `0x1025dce0(slot)` unlink | already staged (M4.loop) |
| `0x1025f7bd`, `0x1025f812` | C_TerrorPlayer dtor | TP_NODES unlink of slots 1, 0 | **safe (C)**: redundant, since M4.loop's `0x1025dce0(slot)` has already unlinked the same nodes for every slot < cap and cleared their owners |
| `0x1009b953`, `0x1009ba4e`, `0x1009bc9b` | soundscape | per-slot blocks | **guard-disabled (C)**: the object has 2 per-slot blocks by design (not redirected); M7 G1–G4 and G11–G14 disable soundscape updates for players 3–4. Nothing per-slot is ever created for slot 2, so there is nothing to free |
| `0x101ef889`, `0x101ef8d9`, `0x101ef929`, `0x101ef946` | CClient_Precipitation | per-slot list nodes | **guard-disabled (C)**: the B4 caps after NextValid disable precipitation for players 3–4, so slot-2 nodes are never linked |

The loop scan now treats an M4-group member walk or index in any 2-iteration loop as per-slot storage (any function; displacements lo..hi+4), and asserts the classified list.

**(B) Side-arena start state (new finding, fixed).**
- **Proof:** `specgen_tails` was run on the constructors of the side-arena singletons: CPrediction `0x1017c9d0`, CViewRender `0x1022e580` and `0x107c5d20` `0x10285330`.
- **ZERO:** PRED_SPLIT, VR_41C, VR_444 and RAGDOLL_VIEW.
- **NONZERO: VR_USERVIEW** (CViewRender `m_UserView[2]`, a CViewSetup, at +0x4 with stride 0xd0). `0x101cb470` writes identical constants into both elements:
  - floats: +0x68 = 20, +0x6c = 100, +0x70 = 250, +0x74 = 1000, +0x78 = 10, +0x7c = 5;
  - +0x84 = 2;
  - byte +0xcc = 4.
  Slot 2's element in the side arena stayed zero.
- **Fix:** `INIT.0x101cb7e9` (P1.2), at the epilogue of `0x101cb470`. It writes the constants to SIDE_ARENA + 0xf30 + field. The field names are **(H)**: they look like depth-of-field and motion-blur defaults.

**Exports.** SPEC `01ff18ad…b91a` for both stages.

| Spec | Writes | Trampolines | Notes |
|---|---|---|---|
| P1.1 | 693 | 86 | identical to the `eb474690` export |
| P1.2 | 800 | 98 | the `eb474690` P1.2 export plus 12 lines |

- **Self-tests (offline):** P1.1 and P1.2 (`selftest_p12_run6fix`) both pass the checker with 0 problems.

### 14.6 CPrediction Split_t of slot 2 (2026-11-26, after P1.2 run 7)

**Cause (confirmed): two Split_t pointers were never biased.** `CPrediction::Update` (vf3 `0x1017b780`) loops over the valid slots with First/NextValid and calls vf23 `0x1017c800(slot, …)` through the vtable. vf23 calls:
- `0x1017c490`, ComputeFirstCommandToExecute: `edi = &m_Split[slot]` (`lea edi,[ebx+eax*4+0x18]`, `0x1017c4aa`). It reads +4/+8/+0xc and at the end **resets +4, +8 and +0xc to 0**.
- `0x1017c5f0`, _Update: `ecx = &m_Split[slot]` (`0x1017c6a7`). It writes the +0 first-time-predicted byte (`0x1017c707`) and the +4 commands-predicted count (`0x1017c7b8`).

The slot reaches both functions as a parameter through a vtable call, so the M4 solver never saw it as a slot (it knew only vf21 `0x1017bda0`). For slot 2, both pointers were `g_Prediction+0x40`: the CGlobalVars copy that Update saves with `rep movsd` at `+0x40`. Meanwhile PostNetworkDataReceived (vf6 `0x1017bb40`, M4-biased) adds the acknowledgement to, and sets the error flag in, the **side** copy, which nothing ever resets.

**Split_t layout (C from code, 0x14 bytes):**

| Offset | Field | Written by | Run 7 slot-2 value |
|---|---|---|---|
| +0 | byte, first-time predicted | `0x1017c707` | 0: never written in the side copy |
| +4 | commands predicted | `0x1017c7b8`; reset by `0x1017c490` | — |
| +8 | server commands acknowledged | `+=` in vf6; reset by `0x1017c490` | grows without bound |
| +0xc | previous ack had errors | set to 1 in vf6 `0x1017bc05`; reset by `0x1017c490` | stuck at 1 |
| +0x10 | float | vf21 | — |

This matches the run 7 CPOS data exactly.

**Fix (P1.2 only, group M4P, now 5 entries):**

| Trampoline | Function | Slot / this | What it does |
|---|---|---|---|
| `0x1017c4a3` | `0x1017c490` | esi / ebx | for slot ≥ 2, `edi` = SIDE_ARENA + 0x6fec + (slot−2)·0x14; replays `mov [ebp-4],0`; saves and restores the flags of `cmp [ebp+0xc],0` around the test for the following `je` |
| `0x1017c6a4` | `0x1017c5f0` | edi / eax | for slot ≥ 2, `ecx` = the same side element |

Both trampolines trap (ud2) for slot ≥ cap, or when `this` is not `g_Prediction`.

- **Coverage:** a scan of the CPrediction call tree (depth 3) for Split_t pointer forms found no others. vf22 `0x1017cac0` indexes `[slot*4 + 0x10782a38]`, but only on the cl_showerror debug path; **(H)**, debug only, not changed.
- **Generalisation risk:** a slot that reaches a function only as a parameter of a virtual call is invisible to the M4 solver. This is the first such case found, and the full class has not been swept.

**Exports.** SPEC `97ac30ef…aab8` for both stages.

| Spec | Writes | Trampolines | Notes |
|---|---|---|---|
| P1.1 | 693 | 86 | identical to the `01ff18ad` export |
| P1.2 | 802 | 100 | adds 2 W and 2 TRAMP |

- **Self-tests (offline):** P1.1 and P1.2 (`selftest_p12_run7fix`) both pass the checker with 0 problems.

### 14.7 Split-screen draw mask of slot 2 (2026-11-28, after P1.2 run 8)

**Symptom (run 8).** In view 3, entities, props, zombies, some buildings and the view model (hands) were not drawn. They existed: player 3 could use an undrawn door. Views 1 and 2 drew everything.

**Cause (confirmed statically).** The draw path has three steps.

1. **Per-entity bit vector.** `C_BaseEntity` UpdateVisibility `0x100488f0` clears the CBitVec at entity `+0x160`. For every First/NextValid slot that may see the entity, it sets bit `slot`. In P1.2 this reaches slot 2.
   - `ShouldDrawForSplitScreenUser` is IClientRenderable vf `0xa4`. `0x10045d80` reads that bit through renderable `+0x15c`.
   - The other implementations: `0x1015b2d0` (particles: owner slot or −1), and `0x10155b30` / `0x100e0ed0`, which always return true.
2. **Mask builders.** Five builders compute `m |= 1 << i` for each slot where vf `0xa4(i)` is true:

   | Builder | Passes the mask to |
   |---|---|
   | `0x10044370` | leaf system vf `0x74` (EnableSplitscreenRendering) |
   | `0x1015bab0` | leaf system vf `0x74` |
   | `0x10044a80` | AddRenderable vf `0x10` |
   | `0x10156910` | AddRenderable vf `0` |
   | `0x10159810` | AddRenderable vf `0` |

   Their bounds are already v4 M3 slot loops, 3 in P1.2, so bit 2 is built and passed on.
3. **CClientLeafSystem storage.** The leaf system has one instance, `0x107527b8`. Its ctor is called only at `0x104fdb45`, and `0x106c5110` is never written.
   - The mask is stored in RenderableInfo_t (stride `0x4c`, memory `[this+0x24]`), word `+0x16`, bits 10–11. Writers:
     - Enable `0x100bd3f0`: `shl 0xa; and 0xc00`;
     - AddRenderable `0x100c27f0`: `and 3 … shl 0xa`.
   - **Bit 2 is dropped here.**
   - The word has no free bits: bits 0–9 are flags, 12–13 are the translucency type (`0x3000`) and 14–15 the model type (`0xc000`).

**Readers.** Both test the stored mask against `1 << active slot` (vf `0x1f8`). For slot 2 the test is `4 & 3 = 0`.

| Reader | Called from | Effect for slot 2 |
|---|---|---|
| `0x100bc700` (BuildRenderablesList filter) | `0x100c214b` in `0x100c1fe0` | drops every leaf-system renderable from view 3's list |
| vf13 `0x100c1ed0` (list at `+0x190`) | — | drops the view models from view 3 |

**Second loss.** `0x10034280` (`0x1003429e`) and `0x10046480` (`0x100464d6`) run `and dword [ent+0x160],3`. That is a CBitVec<2> end mask applied before an all-clear test, and it erases bit 2 itself.

**Fix (P1.2 only; slot 2 never reads slot 0/1 state).**

- **M3V `0x1003429e` and `0x100464d6`:** the end mask 3 becomes 7 in P1.2 and `0xf` in FINAL.
- **New store `LEAF_SPLIT_HI`.** STORE 84 (P1.2): copy 0, 0x10000 bytes, align 16, one byte per `ClientRenderHandle_t` (u16). It is a merged_v2 `relocate_object` entry (`p1_group` M2Z) placed last, so P1.1 store indices do not move. Each byte holds `mask >> 2 & 3`, the bits for slots 2–3.
- **M4L trampolines.** Each one traps (ud2) on the cases listed.

  | Trampoline | What it does | Traps when |
  |---|---|---|
  | `0x100bd401` (Enable) | `LEAF_SPLIT_HI[handle] = flags >> 2 & 3` | `this` ≠ `0x107527b8` |
  | `0x100c28c7` (AddRenderable) | the same for the new handle in `bx` | `[ebp-4]` ≠ `0x107527b8` |
  | `0x100bc74e` (filter) | for slot ≥ 2, ORs `LEAF_SPLIT_HI[(ptr − [0x107527dc]) / 0x4c] << 2` into the tested mask; the division is exact (`>> 2`, then `× 19⁻¹ mod 2³²`, offline check: every handle round-trips, and no non-element offset under 64 MB decodes) | the pointer is not 4-aligned or decodes to a handle > 0xffff, or `1 << slot ≥ 1 << cap` |
  | `0x100c1f1c` (vf13) | takes the handle from the list entry before the `imul` and ORs `LEAF_SPLIT_HI[h] << 2` | `this` ≠ `0x107527b8`, or the slot is ≥ cap |

  The readers keep the flags of the final `test` for the original `jne`/`je`.
- **Every caller passes bits 2–3 correctly.** The five builders produce them. The flags `-1` from `0x101bef30`, `0x103193b0` and engine `0x101f6113` (the static props, engine.dll's only `CreateRenderableHandle` call) give 3.

**Asserted invariants (gen_patchspec, loop-scan section).**

1. Every 2-trip loop that calls vf `0xa4` is one of the five builders, and each is M3-bounded.
2. Every 2-trip loop that steps a bit (`rol r,1` / `shl r,cl`) has one of these dispositions:

   | Loops | Disposition |
   |---|---|
   | the five builders | M3 |
   | `0x101b3710` | M3 slot loop: per-slot vf `0x84` with the active-slot bit of `0x107a2184` |
   | `0x1017de30`, `0x1017ff20`, `0x1017ff60` | prediction datamap flattening over 2 field categories ("FIELD_EMBEDDED in flat list"), mask `[this+4]+1`; not slots |
   | `0x102b88e0` | **(H)** bit packing on non-slot counts |

3. In every decoded function, only `0x100bd40d`, `0x100c28c4`, `0x100bc752` and `0x100c1f2a` shift a RenderableInfo_t `+0x16` value by `0xa`.

A byte scan finds no other `and [..+0x160/0x15c],3` end mask in `.text`. Report key: `p12_split_draw`.

**The filter's traps cannot fire on a valid entry (asserted).**
- The list in `0x100c1fe0` (vector `[ebp-0x1a064]`) has exactly three producers, all `InsertBefore 0x100c0350` calls:
  - `0x100c20de` and `0x100c2397`: tagged leaf markers (`or r,1`);
  - `0x100c2110`: the m_Renderables chain (head `[esi+0x30]`, link `+0x4a`), giving `[esi+0x24] + h*0x4c`.
- The filters that run before it, `0x100bbcf0` and `0x100bbc90`, only compact: every list store writes the `ecx` loaded from the list.
- The only caller of `0x100bc700` is `0x100c214b`.

**FINAL gap.** M3V has a FINAL value (`0xf`). M4L and STORE 84 are P1.2-only, like M4P. A FINAL export must give them a FINAL stage: the table already stores bits 2–3, so cap 4 needs no new layout.

**Exports.** SPEC `21035fb3…db15` for both stages.

| Spec | Stores | Trampolines | Writes | Notes |
|---|---|---|---|---|
| P1.1 | 84 | 86 | 693 | records identical to the `97ac30ef` export (only the SPEC line differs) |
| P1.2 | 85 | 104 | 808 | +1 STORE, +4 TRAMP, +6 W |

- **Self-tests (offline):** `selftest_p11_run8fix` and `selftest_p12_run8fix` both pass with 0 problems. `specgen_selftest` OK.

**Live sampling (if view 3 still misses something).** For an undrawn entity `e`:

| Read | What it shows |
|---|---|
| `[e+0x160]` bit 2 | the entity says slot 2 may see it |
| `h = word [e+0x15e]`; then `word [[0x107527dc] + h*0x4c + 0x16] >> 10 & 3` | the slot 0/1 bits |
| `S84[h]` | the slot 2/3 bits; should be 1 or 3 |

Finding `S84` in a live run (the live runtime logs no store addresses):
1. Read the `E9 rel32` at `client+0xbd401`. Its target is T100.
2. Read the dword at T100 + `0x1a` (fixup `F:1a:a:1:0:S84`). That is the S84 base.

This separates "bit vector wiped" from "mask not stored" from "reader not patched".

**Not covered.** Code that tests the per-entity bit vector inline instead of through vf `0xa4` reads bit `slot` directly: `0x10032fc0`, `0x100415d1`, `0x10068160`, `0x1019d39c`, `0x1019f177`, `0x10223e85`, `0x102d53d1`. Bit 2 is now kept, so these are correct. They were not traced further. The general class "slot reaches a function only as a call argument or shift count" is still open beyond the 106 "2: no per-slot storage" loops.

### 14.8 Game instructor hints of slot 2 (2026-11-28, after P1.2 run 9)

**Symptom (run 9).** Instructor hints (lessons) never show for player 3. Players 1 and 2 get them.

**Per-slot state in the instructor path.**

| State | Where slot 2 stands |
|---|---|
| `g_GameInstructor[2]` at `0x1072cec0` (stride `0x114`) | M1 range (store of 4). The static ctor `0x104fb8f0` and atexit dtor `0x1051e380` counters are staged by M3P (`0x104fb8f9` / `0x1051e387`), so slot 2's instructor is built and registered as a game system. Each instructor finds its slot through the M3 loop `0x100825ef` and stores it at `this+0xd8`. Update `0x10081910` runs under `ACTIVE_SPLITSCREEN_PLAYER_GUARD(this+0xd8)`. The accessor loops `0x1007f215`, `0x1007f788`, `0x1007f861`, `0x1007ff12`, `0x1007ffa2` and `0x10080032` are M3 slot loops (3 in P1.2). **Not dropped.** |
| Lessons (`CBaseLesson` / `CTextLesson` / `CIconLesson` / `CScriptedIconLesson`) | Owned by their instructor; slot at `lesson+0x64`, used for the same guard (`0x1005cca0`). **Not dropped.** |
| `gameinstructor_enable` (`0x1072d1c0`) | One global ConVar (flags `0x88`), not per slot. **Not dropped.** |
| `CLocatorPanel*` per slot at `0x107c9308[2]` | M1 range (store of 4). Four accessors run `cmp eax,2; jae fail` on the active slot before indexing: `0x102b3160` (Locator_AddTarget: creates the slot's panel lazily, then allocates the target), `0x102afc60` (handle → target), `0x102b1c60` and `0x102b2a60`. **Dropped here.** For slot 2, `CIconLesson::Start` `0x10054cd0` gets no target, logs "Could not get a handle for new locator target", and the lesson never shows. The panel ctor `0x102b2ab0` and dtor `0x102b1d10` store and clear `[slot*4 + 0x107c9308]` without a guard. |

No M7 guard touches the instructor or locator code.

**Fix (P1.2/FINAL only).** M3G, 4 entries: `0x102b317f`, `0x102afc8b`, `0x102b1c8f`, `0x102b2a8b`. `cmp eax,2` becomes 3 in P1.2 and 4 in FINAL.

**Asserted invariant (generator, loop-scan section).** For every M1/M2 ref site in client.dll, every `cmp r|mem, 1|2` followed by a jcc in the 10 instructions before it must be an M3 immediate or a patched entry. The sweep finds exactly these four. Report key: `p12_slot_guards`.

**Exports.** SPEC `68dd1cbc…0f1f`.

| Spec | Writes | Trampolines | Notes |
|---|---|---|---|
| P1.1 | 693 | 86 | records identical to the `21035fb3` export (only the SPEC line differs) |
| P1.2 | 813 | 105 | +4 W (M3G) +1 W/TRAMP, which is the runtime-owned LAYOUT block from export_patch_spec.py |

- **Self-tests (offline):** `selftest_p11_run9fix` and `selftest_p12_run9fix` pass with 0 problems.

**Not examined (H).**
- `CHudHintDisplay` / `CHudHintKeyDisplay`: server `HintText` messages, not the instructor.
- Per-slot keys in `game_instructor_counts.txt`.

### 14.9 Pre-P4 closeout: slot-as-argument sweep and C_ColorCorrection per-slot storage (2026-12-01)

**Sweep method (analysis only, then asserted).** The M4 solver follows a slot only into direct callees. It drops a plain slot index in two cases: when the slot is passed to an indirect call, and when it is passed to a direct call through a push it can no longer track (aligned frames with untracked `esp`).
- `specgen_flow.Analysis` now records every push of a plain slot value (`spush`, record only, no behaviour change).
- The generator matches each push to the next call. Every slot argument that the solver does not propagate must appear in `SLOT_CALLS`, a table of `(caller, call site, argument)` to a disposition. Report key: `p12_slot_call_sweep`. There are **69** such sites.
- Receivers were resolved by vtable slot and receiver object:
  - `0x106e2f04` = `&g_Input`;
  - `0x107a2580` = `view` (CViewRender);
  - `0x10736268` = the message dispatcher;
  - `0x10735e3c` = the engine.
- Each resolved callee was re-analysed with the slot as a parameter, which is the analysis pass done for this sweep.
- Slot values stored as members (CHud `+0xa0`, CBase3dView `+0xe0`, HUD panels `+0x458`, scoreboard `+0x240`) were re-run with their loads treated as slot values, across each class family. No new slot-indexed access was found.

| Disposition | Sites |
|---|---|
| Proven: callee has no slot-indexed access, or only bit tests / owner compares / M1 / M2 / COVERED / SplitScreenConVarRef `m_Info[4]` / CONST_RETURN / import format args / vgui | 49 |
| Proven by design, partly (H): engine API (engine is 4-slot native; CSplitScreen checks the bound `0x1042ffc0`; vf `0x18` = TRIPWIRE; vf `0x26c` key path not traced) | 11 |
| Proven by design, partly (H): renderable vf `0x84` `0x10022d30` (receiver inferred) | 2 |
| Guarded (M7): rumble G-series, precipitation G9/G10 | 5 |
| Fixed earlier (run 7): CPrediction vf23 | 1 |
| **Fixed (run 10):** CPrediction vf22 `0x1017cac0` | 1 |

**Transitive fixpoint (analysis only).** A second solver pass ran with the resolved callees as slot-parameter functions and the push recording on. Argument indices counted `sub esp,N` stack copies as well as pushes; the only index difference is the external rumble call. That pass found 6 more sites; all are proven:

| Site | Callee | Result |
|---|---|---|
| `0x1004da70` | entity vf `0x20c` (`0x10043420`, `0x102275d0`: no access; `0x10068130`: CBitVec bit test) | proven |
| `0x10135940` ×2 | `g_Input` vf `0x50` / vf `0xcc` `0x10135200` | no access |
| `0x1017c5f0` | `g_Input` vf `0x20` `0x10131510` | per-user M1/M2 |
| `0x1017c800` | CPrediction vf21 `0x1017bda0` | already in `SLOT_PARAMS` |
| `0x1017cac0` | engine vf `0x7c` | debug text; the slot is a format argument |

A third pass, with those callees added, found nothing new, so the fixpoint is reached. Only the base-level `SLOT_CALLS` set (69) is asserted in the generator. The transitive sites need slot parameters that the generator does not carry: adding them to `SLOT_PARAMS` would re-solve the CPrediction functions that the hand-made M4P trampolines already cover. They are documented here instead.

**Also asserted:** the classifier's GUARD_FADE function set is exactly {`0x1006dbc0`, `0x1006dd20`}.

**Counters.** In P1.2, CTR[71] and CTR[72] (G3/G4) now stay 0 by design; a ud2 there means slot ≥ cap. Their generic probe text ("hits only with slot 2") is stale for P1.2.

**The vf22 fix.** `0x1017cac0` keeps the `cl_showerror` overlay line counter as `int[2]` at `0x10782a38` (read `0x1017ce64`, write `0x1017ceb1`). For slot 2 it wrote `0x10782a40`, the first dword of the static object built at `0x10504b5b`. The fix is STORE 85 `PRED_SHOWERROR_LINE` (P1.2 only): copy 8 bytes into a 16-byte store, with both references rewritten (merged_v2 `relocate_object`, `p1_group` M2S).

**Message context.** `weapon_pickup` sends `context = slot` (`0x1030bec0`). Its two readers, `0x10299dd0` and `0x102ce410`, only compare it with their own panel slot.

**C_ColorCorrection (replaces the M7.G3/G4 skip in P1.2).**
- **Members.** The object is `0x790` bytes, built only by the factory `0x1006db70` and not subclassed. Its per-slot arrays are:
  - `+0x764` b[2]
  - `+0x768` f[2]
  - `+0x770` b[2]
  - `+0x774` f[2]
  - `+0x77c` f[2]
  - `+0x784` f[2]
- **Users of those arrays:**
  - the ctor `0x1006da50` zeroes them in a 2-trip loop;
  - `0x1006dbc0` sets the fade; it is called from TerrorClientMode;
  - `0x1006dd20` computes the active slot's weight for every CC entity.
- **CC manager per view.** CViewRender::RenderView vf6 `0x101d6d80` calls `CColorCorrectionMgr::UpdateColorCorrection` `0x100db4f0` once per view, under that view's slot. It runs: reset `0x100db490` → entities `0x1006dd20` (local player = `0x100634e0(-1)`) → volumes `0x1006e290` → commit `0x100db3c0`. The shared weight list at `0x106d2a74` is therefore rebuilt for each view.
- **Run-11 symptom.** With G4 skipping slot 2, view 3 got reset weights plus volumes only, with no CC entities.
- **Fix (P1.2/FINAL bytes; P1.1 unchanged).** The six arrays move to a 4-element block appended at `+0x790`. The object becomes `0x7d8` bytes.

  | Field | New offset |
  |---|---|
  | b0 | `+0x790` |
  | f0 | `+0x794` |
  | b1 | `+0x7a4` |
  | f1 | `+0x7a8` |
  | f2 | `+0x7b8` |
  | f3 | `+0x7c8` |

  - **M4C (26):** in-place displacement rewrites, same instruction lengths, no trampolines: 12 in `0x1006dbc0`, 7 in `0x1006dd20`, and 7 in the ctor (two `lea`, loop count 2 → 4, four disp8 relative offsets).
  - **M6C (1):** factory `push 0x790` → `0x7d8`.
  - **M7.G3 / G4 (P1.2 build):** `cmp eax,2` → `cmp eax,3`. Slots below the cap now run, and slot ≥ cap traps (ud2). P1.1 keeps the skip.
- **Asserted:**
  - one ctor call;
  - the C_ColorCorrection vtable methods touch only the non-slot members `+0x760/+0x762/+0x763/+0x78c` in this window, with the `this` adjustment applied (`0x1006d9a0` is the `+8` sub-object, so its `+0x784` is entity `+0x78c`);
  - per-function rewrite counts of 12 and 7;
  - the ctor loop bytes.
- **C_ColorCorrectionVolume** (`0x1006e290`, `0x1006e1d0`, vf137/139 touch). Each volume keeps a single shared fade state (`+0x644` enter time, `+0x64c` exit time, `+0x65c` weight, `+0x650` enabled). That state is updated from the active slot's player on every view. This is the shipped 2-player design, not a 2-element array, so it is **(a)** for storage. With players in different volumes, the shared fade can flip between views. Native 2-player has the same behaviour; it is not fixed here. Its `+0x764` is the volume's own CC handle, a different class, and it is not touched.
- **FINAL gaps** (none of these is exported yet):
  - STORE 85, like STORE 84 / M4L / M4P, is P1.2-only;
  - G3/G4 FINAL bytes still skip slots ≥ 2, so a FINAL build must use bound 4;
  - M4C / M6C already carry FINAL bytes.

**Exports.** SPEC `b9a77382…0ae5`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical to `68dd1cbc` |
| P1.2 | 843 | 105 | 86 | includes the runtime-owned LAYOUT block (T104, `1b35f6`, `1b2d83`) and TRIPWIRE, both unchanged |

**Self-tests (offline):** `selftest_p11_run10fix` and `selftest_p12_run10fix` both pass with 0 problems. `specgen_selftest` OK.

### 14.10 Player 3 FOV on the 1280×360 strip (report only, 2026-12-01)

- **Profiles.** `CSplitScreenLetterBox::Init` `0x101b23e0` reads `scripts/splitscreen_config.txt` (pak01). It has three profiles:

  | Profile | `aspect` | `fov` | Viewmodel FOVs (survivor / hunter / tank / boomer / smoker) |
  |---|---|---|---|
  | nonwidescreen | 8:3 | 80 | 46 / 38 / 40 / 46 / 46 |
  | `widescreen_horizontal_split` | 32:9 | 75 | 35 / 30 / 35 / 45 / 50 |
  | `widescreen_vertical_split` | 8:9 | 110 | 58 / 75 / 75 / 50 / 62 |

- **Global ConVars.** `0x101b3710` writes the chosen profile's `fov` and viewmodel FOVs into the global ConVars `cl_fov` and `cl_viewmodelfov{survivor,hunter,tank,boomer,smoker}`. These are shared by every player.
- **Profile choice.** `GetSettings` `0x101b2d70` picks the profile. After the LAYOUT letterbox patch (`1b2d83`), 3 players take the default path: no pillarbox, `cl_fov` 90, viewmodel FOVs 50.
- **Per-view FOV.** `SetUpView` `0x101bb820` computes each view's aspect as engine vf `0x188(w, h)` from the full view rect, before the pillarbox `0x101b2ed0`. It then applies Hor+: `fov' = 2·atan(tan(fov/2) · aspect · 0.75)`.

| View | Rect | `cl_fov` | Horizontal / vertical FOV |
|---|---|---|---|
| Native 2P top/bottom | 1280×360 | 75 | 127.9° / 59.8° |
| **3P, P3 strip** | 1280×360 | 90 | **138.9° / 73.7°** |
| 3P, P1 / P2 | 640×360 | 90 | 106.3° / 73.7° (same as 1P 16:9) |
| Native 2P side by side | 640×720 | 110 | 87.2° / 94.0° |

- **Finding.** Slot 2 gets Hor+ from its own rect. Because the 3P path uses `cl_fov` 90 instead of the horizontal profile's 75, P3 is about 11° wider horizontally and 14° taller than a native 2P strip. The viewmodel FOV is 50 instead of 35.
- **Minimal change (not applied).** In `SetUpView`, after the aspect is computed (`0x101bba22`), apply an offset only when **3 players are active** (`[0x106deb38+0x64] == 3`, the field the LAYOUT `1b2d83` patch tests) **and** the view's rect aspect is at least about 3.0 (the P3 strip). The offset is `(75 − 90)` on `view.fov` and the per-class viewmodel delta (survivor `35 − 50`) on `fovViewmodel`, before Hor+. Gating on aspect alone would also hit native 2P top/bottom (`cl_fov` already 75, which would become 60) and a 1P 32:9 ultrawide. P1/P2 keep 90. `cl_fov` is shared, so the choice cannot be made per view in `GetSettings`.

### 14.11 M7 guard gaps of player 3: rumble fixed; soundscape and precipitation still guarded (2026-12-01)

**Rumble (G5–G8): fixed, P1.2.**

- **Layout.** The rumble manager is the static object `0x10730218`, `0x2d50` bytes, with no vtable. The static initializer `0x104fc9b0` calls its ctor `0x10095090`. Its per-player state:
  - 3 channels × `0x14` at `this + slot*0x3c` (`+0..+0x78`);
  - the scale `float` at `this + 0x2d44 + slot*4` (`0x10732f5c`).
- **Why it can't grow in place.** In between sits an effect table (`+0x78/+0xf0/+0x168`, indexed by effect, not slot, `0x10094b30`), plus other members (`+0x2d40`, `+0x2d4c`).
- **Start state.**
  - The ctor writes only zeros to the channel blocks (2-trip loop `0x100950b0`).
  - It never writes the scale.
  - The object is `.bss`, so zeroed store elements 2–3 match elements 0–1 at start (asserted).
- **Fix.**
  - **STORE 86 `RUMBLE_CHANNELS`:** `0x78` → `0xf0`, with 6 absolute references rewritten (`[eax+0x10730224/38/4c]`).
  - **STORE 87 `RUMBLE_SCALE`:** 8 → `0x10`, with 4 references rewritten (`[esi*4+0x10732f5c]`).
  - **M4R (11 trampolines):** every this-relative channel-block or scale address form in `0x100948a0`, `0x100948e0`, `0x10094ac0`, `0x10094c80` and `0x10094eb0`. Each replaces `this` with the store base, and runs ud2 unless `this == 0x10730218`. Flags are preserved with `pushfd/popfd` where they are live.
  - **G5–G8 (the only slot entry points):** in P1.2 they run slot < cap and trap slot ≥ cap. P1.1 keeps the skip.
  - The `mov ecx, 0x10730218` sites (`0x10094e4b`, `0x10095084`, `0x104fc9b1`) keep the original object for the non-slot members.
- **Asserted.**
  - The reference sets of both ranges.
  - The callers of every method, so `this` is always the manager.
  - Completeness: in the five methods, every based, scaled-index address form is a listed site.
  - The ctor loop bytes.
  - No ctor write to the scale.
- **Engine side.** The client calls inputsystem `SetRumble(left, right, userId = slot, …)` (vf `0x5c`, `0x10094daf`). inputsystem `0x10004c80` bounds `userId ≤ 15`, then vibrates `connected_controllers[userId]` through Steam Input (vf `0x78`). Slot 2 is therefore the third connected controller. That ordering matching player 3's pad is **(H)**.

**Soundscape (G1, G2, G11–G14): kept guarded.**
- **Layout.** C_SoundscapeSystem is the static `0x10733778`, with per-slot blocks of `0xa8` at `+0x30` (2 of them; members follow). It has 101 slot-derived accesses in 9 functions, many through loop-carried pointers (5 of them NONLINEAR in `0x1009c6f0`).
- **Fix needed.** A relocated copy of the whole object (all object references rewritten) with a 4-element block, every per-slot access rewritten, and per-element construction for slots 2–3: the blocks hold CUtlVectors and sound GUIDs.
- **Why not now.** The NONLINEAR accesses cannot be mapped by the per-access method used for CC and rumble without a dataflow proof for each, which is not done.
- **Disabled for player 3:** ambient soundscapes (DSP and looping ambients). Players 1–2 are unaffected.

**Precipitation (G9, G10): kept guarded.**
- **Layout.** CClient_Precipitation (`0x760` bytes, 2 allocation sites `0x101f0d1f` / `0x101f0f94`) has per-viewer members from `+0x6a4` to the end:
  - `0x28`-byte particle state ×2 at `+0x6a4`;
  - three list-node pairs (`0xc`) at `+0x704/+0x71c/+0x734`, linked into other objects' lists (`0x100325e0`, owner `+0x3a0`);
  - floats at `+0x74c..+0x758`;
  - `byte[2]` at `+0x75c`.
- **Extent.** About 110 accesses, most through a pointer `this + slot*0x28 / *0xc` held across large functions (`0x101ed780`, `0x101f2430`).
- **Start state.** The ctor `0x101f0270` gives element 1 unrolled non-zero constants (`xmm0`/`xmm1`) and list heads. The dtor `0x101ef7e0` unlinks each element's nodes.
- **Fix needed.** A CC-style block at `+0x760` (allocation `0x760` → `0x760 + 4·0x60`) with every access rewritten. The ctor values and node setup must be replicated for elements 2–3, and the dtor must unlink 4 elements. A missed pointer form would leave a node of a freed entity linked into another list.
- **Why not now.** It needs the solver-guided rewrite list (each access's address value) and an INIT trampoline for elements 2–3. It is not proven this pass.
- **Disabled for player 3:** rain and snow particles (the `func_precipitation` render and simulation loops). Players 1–2 are unaffected.

**Exports.** SPEC `3bd7de01…ed80`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical |
| P1.2 | 864 | 116 | 88 | adds 2 STORE, 10 reference W, 11 M4R W/TRAMP; G5–G8 P1.2 bytes |

- **LAYOUT.** Its trampoline index is now T115 (written by the exporter); the block itself is unchanged.
- **Self-tests (offline):** `selftest_p11_run11fix` and `selftest_p12_run11fix` both pass with 0 problems.
- **FINAL gaps.** STORE 86/87 and M4R are P1.2-only, and the FINAL bytes of G5–G8 still skip. A FINAL export must stage them.

### 14.12 Precipitation per-viewer storage for player 3; soundscape still guarded (2026-12-01)

**Precipitation (G9, G10): fixed, P1.2.**

- **Layout.** CClient_Precipitation is `0x760` bytes. It is allocated only at `0x101f0d1f` and `0x101f0f94` (`push 0x760; call 0x10042ac0`), and `0x10042ac0` zero-fills the allocation. Its ctor is `0x101f0270`, its dtor `0x101ef7e0`, and it is not subclassed: the vtables are written only by the ctor and dtor. The per-viewer `[2]` arrays move to 4-element arrays appended at `+0x760`. The object becomes `0x8b8` bytes.

  | Array | Old | Stride | New (4 elements) |
  |---|---|---|---|
  | particle state | `+0x6a4` | `0x28` | `+0x764` |
  | list node A {prev, next, owner} | `+0x704` | `0xc` | `+0x804` |
  | list node B | `+0x71c` | `0xc` | `+0x834` |
  | list node C | `+0x734` | `0xc` | `+0x864` |
  | float pair | `+0x74c` | `8` | `+0x894` |
  | byte | `+0x75c` | `1` | `+0x8b4` |

  `+0x6f4..+0x703` and `+0x75e` are per-object members and stay where they are. The particle array starts at `0x764`, not `0x760`, for one reason: the particle byte `+0x14` is reached as `lea r,[s+s*4+0xd7]; [this+r*8]`. The new byte offset `0x778` is divisible by 8, so `0xd7` becomes `0xef` exactly.
- **Users.** The users are found by a closure: every CClient_Precipitation vtable method (this-adjusted), plus every direct call made with `ecx = this`, 345 functions in all. Of those, only these 7 use an array displacement (asserted):
  - `0x101ed780` (simulate, G9);
  - `0x101f2430` (render, G10);
  - `0x101f05e0`, `0x101f0670` and `0x101f0840`;
  - the ctor and the dtor.

  The users of the object list `0x107a7e28` (`0x101eec20`, `0x101ee9c0`, `0x101f1e00`) touch no array member (asserted). The list nodes are linked into the owner entity's `+0x3a0` list. They are plain `{prev, next, owner}` records, the same kind CS_NODES already moves.
- **Rewrite list (M4X, 187 in-place writes, same lengths, no trampolines).**
  - **161 found from solver values.** These sites come from the M4 solver's address value of every memory operand, `lea` and `add imm` in the users. `0x101f0670` and `0x101f0840` get the slot as parameter 0: their only callers push the slot, at `0x101f2cf9` and `0x101f2d4f`. Each of the 161 has the value `this + k·slot + T`, where the instruction itself adds the constant T. The displacement becomes `new(T)`.
  - **45 pointer-relative accesses and node escapes keep their displacement.** Each is asserted to have its base formed (by value origin) by a rewritten instruction or by an index `lea`.
  - **4 index `lea`s** (`0xd7` → `0xef`). Each is asserted to have a single use and a dead register after it.
  - **Ctor loop.** 12 cross-array disp8 offsets change: `+0x10/14/18` → `+0x28/2c/30` and `+0x28/2c/30` → `+0x58/5c/60`. The byte store moves to `+0x8b4`, and the trip count goes from 2 to 4. The extra unlinks act on zero-filled nodes, so they are no-ops.
  - **Dtor.** The 4 countdown loops get end pointers at the new array ends and counts 1 → 3.
  - The operands that the analysis cannot resolve (loop-carried pointers) are exactly the ctor and dtor loop bodies (asserted).
- **M6X (2 writes).** Both allocations change `push 0x760` → `0x8b8`.
- **INIT.0x101f0536 (1 trampoline).** It runs after the ctor loop. Elements 2–3 get the ctor constant `[0x1053d150]` at particle `+4/+0xc` and float pair `+0`. These are exactly the element-0/1 `xmm1` stores (asserted: `xmm1` is written once; every other array store is 0).
- **G9 / G10 in P1.2.** `guard_cap` with `cap_run` uses `cmp eax,3`: a slot below the cap runs, and a slot at or above the cap traps. The compare is signed, so NextValid's −1 still ends the loop. P1.1 bytes are unchanged.
- **Slot-argument sweep of the newly live helpers.** Once G10 runs, slot 2 reaches `0x101f0670` and `0x101f0840` (slot = arg 0). These are their only slot pushes (asserted):
  - `0x101f084f` goes to `0x101f05e0`, an M4X user;
  - `0x101f0823`, `0x101f0ce2`, `0x101f0cee` and `0x101f0cfa` go to `0x1015bab0`.

  `0x1015bab0` stores the slot as the particle's split owner `+0x4e4`. That member is compared at `0x1015bab9` and written only there and at `0x1015c195`. The function then rebuilds the draw mask with the builder loop `0x1015bae0`, which is M3-bounded (run 8). Analysed with the slot as a parameter, it has no slot-indexed access and no further slot argument.
- **Guard labels.** `reach_skip` is the guarded-call tree seeded only from guards that still skip.
  - Only functions in `reach_skip` keep the label "under an M7 guard (slot >= 2 disabled)".
  - A function reached only through a `cap_run` guard (G3–G10) must be in `CAP_RUN_STORAGE` (CC M4C, rumble M4R) or `PR_FUNCS`, or the generator fails.
  - The newly live G9/G10 callees (`0x101ebc00`, `0x101ebc50`, `0x101ec730`, `0x101f0e90`, `0x101f1e00`, `0x103cfc30..0x103d1690`) have no slot-derived access row.
- **container_of.** The whole `.text` was scanned for `sub r,base` / `lea r,[r−base]` with any old element base. Every hit is an `ebp`/`esp` frame (asserted), so no code recovers the object from an element or node pointer.
- **Counters.** In P1.2, the G9/G10 counters (`M7 loop cap G9/G10`) now stay 0; a ud2 there means slot ≥ cap. Their probe text "one hit per loop pass with player 3 present" is stale for P1.2. The run-9 / run-11 G10 counts in `docs/phase2p-pre-p4-closeout.md` are historical.
- **Report.** `report['p12_precipitation']`. The 98 slot-2 proof rows of these functions now read "CClient_Precipitation per-viewer block (M4X, run 12)". The generator asserts that each of them is in the proof set.
- **(H) / not checked.**
  - No datadesc, RecvTable or save/restore table offset was searched for this window. The window holds client-only render and simulation state.
  - The particle handle at `+0x0` of each element is released by `0x1015d4f0` in the dtor, which now covers 4 elements.

**Soundscape (G1, G2, G11–G14): kept guarded.** No partial implementation. These are the concrete blockers for the next pass:
- **Layout.** C_SoundscapeSystem `0x10733778` is `0x180` bytes, and its two `0xa8` blocks (`+0x30`, `+0xd8`) are the **end** of the object. The next static object, a ConVar at `0x107338f8` (ctor `0x103d3790` at `0x104fcc15`), follows directly. So the object cannot grow in place: it needs a relocated store of `0x30 + 4·0xa8 = 0x2d0`.
- **Construction.** The static initializer `0x104fcbe0` runs the ctor `0x1009c1b0` (`mov ecx, 0x10733778`). The ctor writes a vtable `0x10548150` into each block and zeroes the CUtlVector fields `+0x70..+0x94` in a 2-trip loop (`lea edi,[esi+1]`, `dec/jns`). The atexit dtor `0x1051e940` → `0x1009c310` frees each block's CUtlVector memory through g_pMemAlloc in a 2-trip loop (`[ebp-4] = 1`, from `+0x20c` down).
- **Open question: when does `relocate_object` copy?** The runtime copies `old_size` bytes into the store and zeroes the rest. If that happens after the client's static init:
  - elements 0–1 are copies whose CUtlVector heap pointers are shared with the old object;
  - elements 2–3 have no vtable, so the first virtual call through a slot-2 block crashes.

  If it happens before static init, the ctor reference (`0x104fcbe1`) and the loop counts must also be redirected. STORE 85–87 hold PODs only (no vtable, no heap ownership), so they do not answer this.
- **References.** There are 47 absolute references in 8 places: the static init and atexit stubs, plus `0x1009ac00`, `0x1009b340`, `0x1009b4b0`, `0x1009b970`, `0x1009dbb0` and `0x1009e2d0`. Their targets are `+0`, `+0x1c`, `+0x28`, `+0x30`, `+0xd0` and `+0xd4`. The ones at `+0x180..+0x1ec` (`0x107338f8`, `0x1073391c`, `0x10733940`, `0x10733964`) are the separate ConVar statics, not the object.
- **NONLINEAR.** `0x1009c6f0` (vf14, G2) has 4 loop-carried block-pointer accesses: `mov ebx,[edx+eax]` at `0x1009c800`, `0x1009c8b0`, `0x1009c970`, and `mov edx,[ecx+eax]` at `0x1009ca23`. Their solver value is `T` with no linear form, so each one needs a hand dataflow proof that `edx`/`ecx` is the block base before it can be redirected. Other functions holding UNKNOWN soundscape accesses: `0x1009cf80` (9), `0x1009cae0` (4), `0x1009bf10` (3), `0x1009d240` (1).
- **Disabled for player 3:** ambient soundscapes (DSP and looping ambients), as before.

**Exports.** SPEC `da26f1d9…3c29`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical; only the SPEC line changes |
| P1.2 | 1054 | 117 | 88 | adds M4X 187, M6X 2, INIT 1; G9/G10 P1.2 bytes; LAYOUT and TRIPWIRE kept |

- **Self-tests (offline):** `selftest_p11_run12fix` and `selftest_p12_run12fix` both pass with 0 problems (P1.2: client 1050 + server 3 + engine 1 writes, 117 trampolines, 88 stores). `specgen_selftest` OK. Not live-tested.
- **FINAL gaps.** M4X, M6X and INIT.0x101f0536 carry FINAL bytes, but the G9/G10 FINAL build still uses bound 2 (as G3/G4 do).

### 14.13 Slot passed in a register: joystick crash (runs 14/16) and sweep (2026-12-02)

**Cause (live capture in run 16, confirmed statically).**
- **Symptom.** `CCvar::FindVar("joy_variable_frametime")` faulted in vstdlib: the static ConVar at `0x10758e98` had its vtable and `m_pNext` zeroed.
- **Writers.** CInput joystick helpers `0x1012f900` and `0x1012fb10` compute a pointer into `0x10758e80[2]` (2 × `0xc`), indexed by `max(slot,0)`:

  ```
  xor eax,eax; test edi,edi; setle al; dec eax; and eax,edi; lea r,[eax+eax*2]; lea r,[r*4+0x10758e80]
  ```

  At `0x1012f925` and `0x1012fb3e`, `edi` is the slot.
- **Overflow.** For slot 2 the element is `0x10758e98`, the ConVar.
- **How the slot arrives.** `0x1012fd00` receives the slot as a stack parameter. It is called from `0x101300d0` and from CInput vf `0xd4` (`0x10135f50`, a virtual callee), and passes the slot on **in `edi`**.
- **Why the sweeps missed it.** The run-10 sweep covered virtual callees and lost stack pushes. It did not follow register arguments, and the solver only seeds stack parameters.
- **Why it is intermittent.** The path runs only while a joystick drives that slot.

**Fix (P1.2/FINAL).**
- **STORE 88 `JOY_SLOT_STATE`:** `0x18` → `0x30`, with both `lea` sites rewritten (`0x1012f928`, `0x1012fb41`). M1 semantics; merged_v2 `p1_group` M2J.
- **Start state (asserted).** The array is `.bss` (zero) and has no static initializer. Its only writers are the two pointer forms.

**Sweep: slot in a register.**
- **Method (analysis only).**
  - For every direct call, each of `eax/ecx/edx/ebx/esi/edi` holding a plain slot value seeds that register as the callee's live-in.
  - The seeds were combined with the run-10 virtual and untracked-push parameters and re-solved for 6 iterations.
  - The last iterations only added CRT/library callee-saved pass-throughs (`0x1047…`/`0x1048…`).
- **Scale.** 437 functions were seeded, giving 286 slot-derived accesses. Classification:

  | Result | Accesses |
  |---|---|
  | M1/M2/COVERED | yes |
  | ENTITY groups, in M4-solved functions (BP_FLASH `0x10067b00`, CS_NODES `0x10226130`, TP_LABEL `0x10257ce0`, TP_NODES `0x1025dce0`) | covered |
  | Rumble | M4R / guard-dominated |
  | PRED_SPLIT | M4P |
  | Precipitation | M4X, plus G9/G10 caps |
  | Soundscape (`0x1009c0d0`, `0x1009c420`, `0x1009e220`) | dominated by its guards |
  | `[slot*8 + …]` SplitScreenConVarRef `m_Info[4]` (including `0x10759c60` / `0x10759c84` read by the joystick helpers) | proven |
  | `g_ScreenSpaceBounds[4]`, the CBitVec bit tests, and the reviewed stack array `0x1001ebd0` | proven |
  | **The reported array `0x10758e80`** | **fixed (only new defect)** |

- **Invariant.** The solver records register slot arguments of direct calls (`sregs`, record only). The generator asserts that the base-level `(callee, register)` set is unchanged, `REG_SEED_SNAPSHOT = (371, bbce1122bb1bfdf9)`. Report key: `p12_register_slot_seeds`. A changed set means the sweep must be redone.
- **Limits.** The transitive closure (virtual-callee parameters combined with register seeds) was done in the analysis pass and is documented here. Like `SLOT_CALLS`, it is not re-run by the generator.

**Exports.** SPEC `ff951f2d…d209`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical |
| P1.2 | 1056 | 117 | 89 | adds 1 STORE, 2 W; LAYOUT kept |

- **Self-tests (offline):** `selftest_p11_run17fix` and `selftest_p12_run17fix` both pass with 0 problems.

## 15. P4: FINAL stage (cap 4), `research/phase2k/patch_spec_p4.txt` (2026-12-02)

**Mechanism.**
- **Third build.** `gen_patchspec.main()` now builds three times. TRAP_N 3 builds P1.2. TRAP_N 4 builds the default bytes shared by P1.1 and FINAL. TRAP_N 4 with `FINAL_BUILD` builds the FINAL cap-run guards.
- **Cap-dependent sites** read the build's cap (`TRAP_N`) instead of `STAGE_CAP['P1.2']`, so the 4-build is the FINAL form and the 3-build stays the P1.2 form (P1.2 records unchanged):
  - the unrolled-initializer INIT, the lazy-init counter (cap−1), TP_LABEL INIT, VR_USERVIEW INIT;
  - CViewRender INIT `0x101b9e80`, which now copies element 1 to every element 2..cap−1 (matrix store and VR_444 side copies);
  - the M4P bias trampolines (`cmp slot, cap`);
  - M4U, which now unlinks the CS_NODES tail nodes of every slot 2..cap−1.
- **FINAL stage lists.** A post-pass adds FINAL to every entry and merged item that has P1.2. Cap-dependent bytes come from `replacement_by_stage` / `new_by_stage` / `addend_by_stage['FINAL']`, from the 4-build default trampoline, or from `trampoline_by_stage['FINAL']`:
  - the 9 cap-run guard trampolines G3–G10: run slot < 4, trap slot ≥ 4;
  - the soundscape guards G1/G2/G11–G14: unchanged, still skip slots ≥ 2 and trap ≥ 4;
  - M9 server `GetMaxSplitscreenPlayers` returns 4.
- **Exporter.** Stage `FINAL`:
  - object and reference counts as in P1.2;
  - SIDEPAGE for all 10 side-arena pages (slot-2 and slot-3 pages read/write);
  - the M3 slot-loop bound is `04`;
  - LAYOUT and TRIPWIRE are emitted unchanged.

**What FINAL contains** (bound 4 throughout):
- M1/M2 (end pointers and bias at `4×stride`);
- M3 object counts and slot loops (`cmp r,4`); M3L/M3P/M3S at 4; M3V `0xf`; M3G `04`;
- M4 (trap ≥ 4); M4P/M4U/M4L/M4R/M4C/M4X; M6/M6P/M6C/M6X; M7; M8; M10; INIT (elements 2–3);
- the stores LEAF_SPLIT_HI, showerror, rumble 86/87 and joystick 88;
- LAYOUT (3-player branch only; the native 4-player 2×2 branch `0x101b3567` and the letterbox write `1b2d83` cover 4 players) and TRIPWIRE.

**Invariants re-run at cap 4** (every build runs the full generator):
- init completeness: `cap_i = 4`, elements 0..3;
- iterated ≤ initialised: M1 `elements_by_stage` FINAL = 4;
- the loop scan;
- the slot-call and register-seed snapshots, which are cap-independent and unchanged.

The `cmd` prefix table `0x106e6f4c` is `{"", "cmd2 ", "cmd3 ", "cmd4 ", NULL}`, so slot 3 reads `"cmd4 "`. The earlier REVIEW note was off by one; cap 4 is fine.

**M8 / server.**
- The DLL helpers `helper_sv_setupvis` / `helper_vf345` loop `slot = 2 .. split_cap()−1`, so they cover slot 3 at cap 4.
- `maxplayers` / bot replacement for 4 humans was not re-checked statically. Run 9 status showed "(4 max)" **(H)**.

**Side arena.** In FINAL, slot-3 elements live on the slot-3 pages (now read/write). Only the no-access pages of the P1.2 stage relied on slot-3 trapping; in FINAL the trampolines trap only slot ≥ 4.

**Still not done in FINAL:**
- soundscape for slots 2–3 (guarded, §14.11–§14.12);
- the shadow-map limit (one flashlight depth texture per view; vanilla);
- the P3 FOV proposal (§14.10).

**Exports.**

| Spec | SPEC | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|---|
| P1.1 | `fca88fa6…64e8` | 693 | 86 | 84 | records identical |
| P1.2 | `fca88fa6…64e8` | 1056 | 117 | 89 | records identical |
| FINAL | `fca88fa6…64e8` | 1056 | 117 | 89 | 10 SIDEPAGE |

- **Self-tests (offline):** `selftest_p11_p4`, `selftest_p12_p4` and `selftest_p4_p4` all pass with 0 problems.

## 16. FINAL: connect packet userinfo mask (P4 run 1 rejection) (2026-12-02)

**Symptom (P4 run 1).** The 4-user reconnect was rejected with `STEAM certificate length error! 0/2048`. The 1-user connect and every 3-user reconnect in the P1.2 runs succeeded.

**Cause.**
- **Confirmed statically:**
  - `SendConnectPacket` (engine `0x100563a0`) serialises each split slot's ConVar list into a 1200-byte (`0x4b0`) `bf_write`, followed by the SteamID and the Steam certificate.
  - The writer's overflow flag is sticky. Once a write does not fit, every later write is dropped.
  - The server's inline `ReadShort` (`0x1013b575`) returns 0 when it reads past the end of the packet.
  - `0x10133f80` rejects a length of 0.
- **(H):** that 4 users overflow and 3 do not. This is an estimate from the size budget.

**Per-slot payload.**
- `0x101920f0` selects the ConVars of slot k>0 with `IsFlagSet(0x40200)`. `IsFlagSet` is an OR test (`0x10282980`).
- So every `FCVAR_SS_ADDED` clone is sent for that slot: about 16–18 clones, roughly 300 bytes per slot.

**Fix (FINAL only, exporter CONNECT block).**
- `W engine.dll 192136 00020400 → 00020000`: `mov [ebp-0x210],0x40200` becomes `0x200`.
- Slot k>0 then sends only the USERINFO clones, the same rule slot 0 uses.
- Clones keep `FCVAR_USERINFO` (vstdlib `0x10001f50`: `flags & ~0x8000 | 0x40000`).
- The change only disables sending. Non-USERINFO split clones are no longer sent by any of the 4 callers:
  - connect `0x1005654f`;
  - the userinfo updates `0x10093257`, `0x101856b0`, `0x101959dd`.
- **(H):** the server never needs those clones, because slot 0 never sends non-USERINFO ConVars either.

**Exports.** The SPEC hash is unchanged: the JSON is untouched.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical |
| P1.2 | 1056 | 117 | 89 | records identical |
| FINAL | 1057 | 117 | 89 | +1 engine W |

- **Self-test (offline):** `selftest_p4_connect` passes with 0 problems.
- **Checker.** `check_p11_selftest.py` now accepts and verifies the CONNECT engine write next to the tripwire.

**Not verified:** a live 4-user connect.

## 17. P4 run 2 follow-ups: shadows and HUD layout (2026-12-02)

P4 run 2 (`--players 4`, CONNECT fix) passed: 4 humans, session complete, no exception, no tripwire. The user reported two visual faults.

### 17.1 Shadows frozen / showing several small shadows (fixed, P1.2 + FINAL)

**Cause (confirmed statically).**
- `C_BaseEntity::CreateShadow` (`0x1004bf80`) builds `m_ShadowBits` (`ent+0x1e4`, `CBitVec<2>`) over the valid slots, then masks it with 3 at `0x1004c053` and `0x1004c0a9`. `CBitVec::Compare` (`0x100452b0`) masks both operands with 3 as well (`0x100452cb`, `0x100452e5`). Bits 2–3 were erased.
- The bits go to `CClientShadowMgr::CreateShadow` (`0x100d44b0`, `ClientShadow_t +0xa4/+0xa8`).
- `CVisibleShadowList::EnumShadow` (`0x100cc360`) lists a shadow once per frame, in the first view that sees it (`m_nRenderFrame`, `+0x9c`).
- `DrawRenderToTextureShadow` (`0x100d0b70`) returns without rendering when the view's slot bit is clear.
- So a shadow first seen by view 3 or 4 was never re-rendered. Its texture went stale, and its fragment of the 1024×1024 `_rt_Shadows` atlas (LRU) was taken by other shadows: one entity showed several small shadows.

**Fix 1: M3V ×4** (generator). End mask 3 → 7 (P1.2) / `0xf` (FINAL) at the four sites. Invariant: the generator asserts that these, the two run-8 sites and one known false positive are every `and dword [mem],3` in client `.text`.

**Fix 2: SHADOWRELIST** (exporter trampoline at `0x100d0bb5`). This is a vanilla fault that 3–4 views make common: when the first view to list a shadow is one whose slot bit is clear (a player's own shadow in the own view), no later view lists it again. On that early return the trampoline sets `m_nRenderFrame = -1` (its init value), so the next view lists it again. `+0x9c` has one reader (`EnumShadow`).

**Not changed:** the over-budget path `0x100caed0` has the same early return. The flashlight limit (one depth texture per view) is unchanged.

### 17.2 Teammate / bot health bars in the middle (fixed, P1.2 + FINAL)

**Cause (confirmed statically).** Three functions build the HUD `.res` "conditions" (`0x101e1680` for `scripts/HudLayout.res`, `0x102cc8xx`, `0x102e1dxx`). They know only the 2-player shapes: `ss_verticalsplit` → vertical + left/right; otherwise horizontal + (slot 0 ? top : bottom). `HudLayout.res` then places `CHudTeamDisplay` at `ypos c-59` (vertical centre) for horizontal. A 2×2 quadrant has the whole screen's aspect, so the strip layout is wrong there, and slot 0 differed from the others.

**Fix: HUDCOND ×3** (exporter trampolines at `0x101e1724`, `0x102cc8e1`, `0x102e1da5`).
- Fewer than 3 valid rects (`CBitVec 0x107a2184`) → original code.
- Otherwise, from the rect table `0x107a2020`: another rect with the same y and w means a quadrant → only `if_split_screen_active`, so the single-player positions apply inside the quadrant (teammate bars at the bottom).
- Otherwise (the wide strip of the 3-player T) → the horizontal branch.
- Reads only.

**(H):** `0x107a2184` holds exactly the valid rect bits at layout time; the layout is re-applied when the player count changes.

### 17.3 Exports

SPEC `03444312…1932`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical |
| P1.2 | 1064 | 121 | 89 | +4 M3V, +3 HUDCOND, +1 SHADOWRELIST |
| FINAL | 1065 | 121 | 89 | same, plus CONNECT |

- **Self-tests (offline):** `selftest_p11_r3`, `selftest_p12_r3`, `selftest_p4_r3` pass with 0 problems.
- **Not verified:** a live run with these fixes.

**Still open:** soundscape for slots 2–3 (guarded), the FOV proposal (§14.10), bot take-over when one of 4 humans leaves (not checked).

## 18. P4 run 3 and soundscape for slots 2–3 (2026-12-02)

**P4 run 3** (SPEC `03444312…1932`, `--players 4`): AUTOMATED PASS. The user confirmed that shadows are fixed and the teammate bars sit at the bottom of each quadrant.

### 18.1 Soundscape: guards lifted, whole object relocated (P1.2 + FINAL)

This replaces the "kept guarded" state of §14.11–§14.12.

**Design.** C_SoundscapeSystem (`0x10733778`, `0x180` bytes) ends with its 2 per-slot blocks (`0xa8` at `+0x30`), and a ConVar follows at `0x107338f8`, so it cannot grow in place. STORE 89 `SOUNDSCAPE_SYSTEM` is a store of `0x30 + 4·0xa8 = 0x2d0` bytes. All 39 absolute references to the object are rewritten (targets `+0`, `+0x1c`, `+0x28`, `+0x30`, `+0xd0`, `+0xd4`; all are relocations in code).

**Why no per-access rewrite is needed.** Every block access is either this-relative or `slot·0xa8 + abs`, and both follow the store. This removes the NONLINEAR blocker of §14.12.

**Construction (answers the open question of §14.12).** The runtime patches at map time, before the client's static initializers. The static initializer `0x104fcbe0` therefore runs the ctor `0x1009c1b0` through the rewritten reference and constructs the object in the store. The old `.bss` bytes are all zero in the file (asserted) and are never touched.

**M3N ×6** (counted loops over the blocks → cap):

| Site | Change |
|---|---|
| `0x1009c1dd` | ctor: block count−1 |
| `0x1009c31f`, `0x1009c326` | dtor: block count−1 and end offset `0x30 + n·0xa8 + 0x8c` |
| `0x1009b953`, `0x1009ba4e`, `0x1009bc9b` | the three ACTIVE_SPLITSCREEN_PLAYER_GUARD loops |

**Guards.** G1, G2 and G11–G14 are now cap-run: they run slot < cap and trap slot ≥ cap. `guard_loop` gained the cap-run bound. The FINAL build now rebuilds 15 cap-run guard trampolines.

**Invariants (asserted).**
- The reference set: 39 references with the 6 target offsets above.
- The two references to `0x107338f8` are `mov ecx, imm` (the ConVar's `this`), not end pointers.
- In the soundscape translation unit (`0x1009ac00..0x1009e600`) the only `cmp r,2` are the three M3N loops and two argc compares (`0x1009e44b`, `0x1009e4e2`).
- No instruction there indexes a stack array by a register.

**(H):**
- Callees outside the translation unit hold no 2-wide per-slot state. The slot-2 proof raised no unclassified access, but it only sees slot-derived accesses.
- The engine plays the looping ambients of slots 2–3 correctly.

### 18.2 Door / render glitch: not found (read-only)

- **Area portals (doors) are merged for all players (confirmed).**
  - Client: `render->SetAreaState` is called once, for slot 0 only (`0x10069b51`, vanilla).
  - Server: `ClientSetupVisibility` (`0x100f24a0`) collects the eye origins. Slot 1 is native; slots 2–3 are added by the M8 helper.
  - Server: `UpdateAreaBits` (`0x1018a440`) merges the area bits of every entry of the player's split-screen vector (`0x1007ac10`), in a counted loop.
- **(H):** that vector contains slots 2–3.
- **Flashlight depth pool:** unchanged, 1 per view (`0x100c5a2c`: 8 with `-tools`, else 1). Raising it was not tried. Other players' flashlights casting no shadow is vanilla behaviour.
- **Flashlight shutdown loop** `0x100d036c`: already bounded by M3.
- **Next:** a screenshot or a precise description is needed: which view, what the door looks like, and whether it happens while the door moves.

### 18.3 Exports

SPEC `6bd360ed…c7eb`.

| Spec | Writes | Trampolines | Stores | Notes |
|---|---|---|---|---|
| P1.1 | 693 | 86 | 84 | records identical |
| P1.2 | 1109 | 121 | 90 | +1 STORE (39 refs), +6 M3N |
| FINAL | 1110 | 121 | 90 | same |

- **Self-tests (offline):** `selftest_p11_r4`, `selftest_p12_r4`, `selftest_p4_r4` pass with 0 problems.
- **Not verified:** a live run with the soundscape change.

### 18.4 P4 run 4 and the bright door (2026-12-02)

**P4 run 4** (SPEC `6bd360ed…c7eb`, soundscape store): AUTOMATED PASS. 4 humans, no exception, no tripwire, and the old-storage monitor stayed clean. Whether players 3–4 hear ambient soundscapes is not yet confirmed by the user.

**Bright door in a dark room** (user screenshots, `c1m1_hotel`; the door and its frame are lit while the room behind is dark, intermittently; a flickering lamp is behind the player). Read-only, cause not found.

- **Checked, correct:**
  - Both per-view flashlight list builders (`0x100cd220` depth textures, `0x100cd400` flashlights) skip a flashlight whose split-screen owner (`ClientShadow_t +0x10c`) is not the active slot.
  - The owner is set from the active slot at creation (`0x100d4607`).
  - The per-slot flashlight manager `0x100ee520` has 4 slots, and its shutdown loop is bounded by M3.
- **(H) leading explanation: vanilla.** The door and frame are dynamic props, lit by one lighting sample at their origin. That sample follows the flickering (light-style) lamp in the corridor, while the room's lightmaps do not. So the door brightens and dims on its own.
- **To confirm:** an unpatched 1-player run standing at the same door. If the door flickers there too, it is not the mod.
