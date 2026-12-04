# Phase 2n: split-screen viewport layout (2026-11-28)

## What the screenshot showed, and why

The views of the 3-player run were laid out as player 1 top centre, player 2 bottom left and player 3 bottom right, with black areas on both sides of the top view.

**This is the game's own 3-player layout, not a fault in the patch.** `VGUI_UpdateScreenSpaceBounds` (client `0x101b3450`) branches on the number of active players:

| Players | Native branch | Native rectangles (client area x, y, w, h) |
|---|---|---|
| 1 | default (`0x101b3545`) | the whole area |
| 2 | `0x101b3670` | `ss_verticalsplit 0`: top / bottom halves at full width. `ss_verticalsplit 1`: left / right halves at full height. The ConVar is at `0x107a2088`; its value is read through `[0x107a20a4]+0x30` |
| 3 | `0x101b35f6` | P1 `(x + (w − w/2)/2, y, w/2, h/2)` (top centre); P2 `(x, y+h/2, w/2, h/2)`; P3 `(x+w/2, y+h/2, w/2, h/2)` |
| 4 | `0x101b3567` | 2×2 quadrants |

- The rectangles go into the game's own 4-entry table `0x107a2020` (stride 0x14: x, y, w, h).
- This table is **not** moved by M1: it already has 4 entries natively.
- Every consumer reads it back through `0x101b2c70`: view rendering, and HUD bounds via `0x101b3010` → `0x101b2ed0`.
- `(x, y, w, h)` are the arguments the function is called with. That is the game's real client area, so the layout follows the window size.

So the views were not scattered by a coordinate bug. Player 3 was given exactly the rectangle the game's 3-player design assigns. Rendering and HUD use the same table, so they are consistent with each other.

## Change (P1.2 and later; P1.1 unchanged)

The 3-player branch is replaced by a DLL helper. The 1-, 2- and 4-player branches are untouched.

| Item | Detail |
|---|---|
| Site | client `0x101b35f6`, 5 bytes `8b c7 99 2b c2` (`mov eax,edi; cdq; sub eax,edx`), the first instruction of the 3-player branch → `jmp` to a trampoline |
| Trampoline | `push [ebp+0x18]` (h); `push edi` (w); `push [ebp+0x10]` (y); `push ebx` (x); `push esi` (the function's list of active slots in screen order); `call helper_layout3`; `add esp,0x14`; `jmp client+0x1b36e4` (the function's common exit, which frees the slot list) |
| Helper | `helper_layout3(slots, x, y, w, h)` in `src/l4d2_4p/l4d2_4p.cpp`. It writes the 3 table entries and logs `LAYOUT3 …` whenever the area changes |
| Spec | runtime-owned `LAYOUT` block in `tools/export_patch_spec.py` (next to `TRIPWIRE`), stage ≠ P1.1. It asserts the site bytes and the exit bytes. New fixup symbol `H_LAYOUT3` (DLL, checker, launcher) |

**Layouts**, with `hw = w/2` and `hh = h/2`; the right and bottom cells take the odd pixel:

| Layout | P1 | P2 | P3 |
|---|---|---|---|
| **T** (default) | `(x, y, hw, hh)` | `(x+hw, y, w−hw, hh)` | `(x, y+hh, w, h−hh)`, the whole bottom half |
| **2×2** (`L4D2_4P_LAYOUT3=2x2`) | as T | as T | `(x, y+hh, hw, h−hh)`; the bottom right stays unused |

**Aspect ratio.** In the T layout, player 3's view is a full-width half-height strip, the same shape as each view of the native 2-player horizontal split. The game builds each view's projection from its rectangle, as it already does for that native case. Whether that holds for slot 2 is checked in the live run (H).

**Measured rectangles (diagnostics).** In P1.2, the DLL logs `RECTS s0 … s3 …` whenever table `0x107a2020` changes (the heap thread checks it once a second). That gives the real rectangles for the 1-, 2- and 3-player phases of a run.

## Offline validation

- **Export:** P1.2 has 809 writes and 105 trampolines (+1 site, +1 trampoline). P1.1 is byte-identical to the current `patch_spec_p11.txt`.
- **Self-test** (`research/phase2k/selftest_p12_layout/`): checker **PASS, 0 problems**. The checker accepts the trampoline's `call` to `H_LAYOUT3`.
- **`selftest.exe … --layout-test`** calls the helper directly and checks the T shape, exact coverage of the area and no overlap:

| Area | P1 | P2 | P3 | Result |
|---|---|---|---|---|
| 0,0 1280×720 | 0,0 640×360 | 640,0 640×360 | 0,360 1280×360 | PASS |
| 0,0 1920×1080 | 0,0 960×540 | 960,0 960×540 | 0,540 1920×540 | PASS |
| 0,0 2560×1440 | 0,0 1280×720 | 1280,0 1280×720 | 0,720 2560×720 | PASS |
| 0,0 1281×721 | 0,0 640×360 | 640,0 641×360 | 0,360 1281×361 | PASS |
| 16,9 1600×900 | 16,9 800×450 | 816,9 800×450 | 16,459 1600×450 | PASS |

With `L4D2_4P_LAYOUT3=2x2`, P3 is `0,360 640×360` at 1280×720, as intended. The test's T-shape assertion fails for 2×2 by design.

## Not done / to verify live

- The real screen: projection and FOV of the wide P3 view, HUD placement inside each rectangle, and the crosshair. Check with the console closed and the game unpaused, so the pause menu and console overlays are not mistaken for layout faults.
- 2-player vertical split (`ss_verticalsplit 1`): native, unchanged. To be checked in the 2-player phase of a non-`--direct-3p` run.
- Pause-menu and console ownership: not changed.
- 4 players: out of scope for now (user, 2026-11-28).

## Run 10 (2026-11-28): T layout in the table, 3D views still narrow → letterbox root cause

The run went 1 → 2 → 3 players (`SPEC 68dd1cbc`). The `RECTS` logs:

| Phase | Rects (x, y, w, h) |
|---|---|
| 1 player | `s0 0,0 1280x720` |
| 2 players | `s0 0,0 640x720`, `s1 640,0 640x720` (side by side, because `ss_splitmode 0` = automatic picks vertical on widescreen) |
| 3 players | `LAYOUT3 T`: `s0 0,0 640x360`, `s1 640,0 640x360`, `s2 0,360 1280x360` |

The user's screenshot of the 3-player phase:
- the **HUDs fill exactly these rects**;
- each **3D view is a narrow box of about 318×360, centred in its rect**, with black around it.

**Root cause (confirmed from code).**
- `CSplitScreenLetterBox::GetSettings` (`0x101b2d70`, `this` = `0x106deb38`) chooses one of three 2-player profiles: `SPLITSCREEN_NONWIDESCREEN_HORIZONTAL_SPLIT`, `…_WIDESCREEN_HORIZONTAL_SPLIT`, `…_WIDESCREEN_VERTICAL_SPLIT`. The choice depends only on whether the screen is widescreen and on `ss_verticalsplit`. It returns "no letterbox" only when `[0x106deb9c]` (the active split player count) is 1.
- `0x101b2ed0` (the 3D view rect) then fits the profile's target aspect inside the slot's rect: `ratio = target / (w/h)`, pillarbox or letterbox.
- With 3 players, the vertical-split profile (target about 640/720 = 0.889) was applied to every view, giving 360×0.889 ≈ 320 px wide.
- `GetHudBounds` (`0x101b3010`) does not letterbox in this state, so the HUD and the 3D view disagreed.

**Fix (P1.2+, LAYOUT block):** `W client.dll 1b2d83 010f84 → 020f85`. `cmp [edi+0x64],1 / je no-letterbox` becomes `cmp [edi+0x64],2 / jne no-letterbox`.
- The letterbox profiles now apply only when exactly 2 players are active, as in the stock game.
- 1 player is unchanged (no letterbox).
- With 3 (and later 4) players, each 3D view uses its whole rect, so the 3D view, the HUD and the rect table agree.

The projection then follows each rect's own aspect. P1/P2 are 640×360 (16:9). P3 is 1280×360, the same shape as each view of the native 2-player horizontal split. Its field of view is (H) not verified yet: it may be wider horizontally than the 2-player profile gives.

**2 players top/bottom by default.** `ss_splitmode` (a native ConVar, archived; 0 = automatic, 1 = horizontal, 2 = vertical) is now set by the launcher before the map loads. The new option is `--splitmode`, default **1** (top/bottom); `--splitmode 2` gives side by side. The game code is not changed for this.

**Offline:**
- P1.2 now has 814 writes (+1); P1.1 is byte-identical.
- Checker **PASS, 0 problems**. In the patched image, bytes `0x101b2d80` are `83 7f 64 02 0f 85 bf 00 00 00`.
- Trap test exit `0xDEAD4005`; `--layout-test` **PASS**.

**Not covered yet:**
- The P3 field of view on the wide strip.
- One unpatched 2-iteration loop in `0x101b3710` (`0x101b37cd`, `cmp esi,2`). It shows or hides per-slot panels (vf `0x84`), and slot 2's panel is never toggled. The HUD shows, so its effect is unknown. Noted for the generator.
- 1920×1080 has not been run live (the test window is 1280×720; `-w`/`-h` are launcher constants).

## Run 11 (2026-11-28/29): layout confirmed

With the letterbox fix and `--splitmode 1`, the logged `RECTS` were:
- 1 player: `0,0 1280x720`;
- 2 players: `0,0 1280x360` and `0,360 1280x360` (top/bottom);
- 3 players: `LAYOUT3 T`, `0,0 640x360`, `640,0 640x360`, `0,360 1280x360`.

The user reports the views fill their areas ("it works okay").

Still open:
- the player-3 field of view on the wide strip, not separately reviewed;
- 1920×1080 not run live;
- (corrected 2026-11-29: the `0x101b37cd` loop is already staged in P1.2, `W 1b37cd 83fe02 → 83fe03`).

## HUD per view for 2, 3 and 4 players (2026-12-02)

**User report (p4_menu20, 2 players, top/bottom):** player 1's teammate panels hung across the split line, and player 2 had no teammate panels.

**Cause: stock layout.** In `scripts/HudLayout.res`, `CHudTeamDisplay` has `if_split_screen_horizontal { "ypos" "c-59" }`. Valve places one shared teammate strip at the centre of the whole screen, across the split line. Each view lays out its own HUD, so every view below the top one draws that strip outside its own rect, where it is clipped. The 3-player bottom strip used the same horizontal branch through HUDCOND, so player 3 had the same gap. Quadrants (4 players) already got `if_split_screen_active` only, which is why 4 players looked right.

**Fix:** a change to the HUDCOND trampolines in `tools/export_patch_spec.py`, which applies to the P1.2 and FINAL specs.
- With 2 or more valid split rects, every view gets only `if_split_screen_active`: the single-player layout inside its own rect.
- With 1 view, the original code runs.
- Before the fix, HUDCOND acted only from 3 rects and sent the wide strip to the horizontal branch.

**Untested:**
- Live 2-, 3- and 4-player views after this change.
- The 2-player vertical split, where each half is tall and narrow: the single-player layout may crowd it.
- Idle players: their bot takes over and the player spectates; the HUD should follow the view's own slot.

### Update: per-view teammate strip (2026-12-02, run p4_menu22: the user reports "Look right")

The fix above was not enough. Run p4_menu21 showed why: `CHudTeamDisplay` is positioned in **full-screen** coordinates, and every view draws the same strip at the same place, clipped to its own rect. With the single-player `r73`, the strip showed only in the bottom view, below that view's own-health panel. Each view therefore needs its own full-screen position.

**Runtime:** new helper `H_HUDCOND` = `helper_hudcond(conds)`, in `src/l4d2_4p/l4d2_4p.cpp`.
- The HudLayout.res condition builder (`0x101e1680`) gets its own HUDCOND trampoline at its `ss_verticalsplit` step (`0x101e1724`): `push esi; call H_HUDCOND`. If the helper returns 1, the trampoline jumps to the `.res` load at `0x101e17cd`; otherwise the original code runs.
- With 2 or more views, the helper adds conditions through the builder's own AddCondition (`0x101e0e90`):
  - `if_split_screen_top`, when the view's rect y is 0, or `if_split_screen_bottom`;
  - `if_split_screen_left` or `_right`, when another view shares the row.
  `if_split_screen_active` is already set.
- The other two builders keep active-only for 2 or more views.

**Addon** (lobby session, `build/l4d2_4p_menu.vpk`): carries `scripts/hudlayout.res`, the stock file with only the `CHudTeamDisplay` block replaced:
- top `ypos c-85`;
- bottom `ypos r85`;
- left `xpos 5 wide 300`;
- right `xpos c5 wide 300`.
Units are full-screen proportional. The strip is raised about 12 units from stock so it lines up with each view's own-health panel. The stock horizontal/vertical blocks are removed.

**Side effect:** with the addon installed and the runtime not loaded, a stock 2-player split puts the strip at `r73` on the full screen. Remove the addon for unpatched baseline runs.

**Stock behaviour kept:** the strip lists only non-local teammates. Split-screen partners are left out, because each partner sees their own health in their own view.

**Verified live:** 2 players top/bottom (p4_menu22).
**Not yet verified:** 3 and 4 players with this build, idle players, and the 2-player vertical split.
