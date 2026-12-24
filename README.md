<p align="center">
  <img src="docs/assets/banner.svg" alt="L4D2 Local Co-op: native split-screen for up to 4 players on one PC" width="100%">
</p>

<!--
  STATUS: update this by hand when Steam updates the game.
  Working:   https://img.shields.io/badge/status-working-3BB89A?style=for-the-badge
  Outdated:  https://img.shields.io/badge/status-outdated%20(game%20updated)-E0393E?style=for-the-badge
  Also change the game build in the second badge and in the FAQ.
-->
<p align="center">
  <img alt="Status: working" src="https://img.shields.io/badge/status-working-3BB89A?style=for-the-badge">
  <img alt="Game build 26770911" src="https://img.shields.io/badge/game%20build-26770911-2C313A?style=for-the-badge&logo=steam&logoColor=white">
</p>

<p align="center">
  <a href="../../releases/latest"><img alt="Download" src="https://img.shields.io/badge/download-Setup.exe-E0393E?style=for-the-badge&logo=windows&logoColor=white"></a>
  <img alt="Version 0.8.2" src="https://img.shields.io/badge/version-0.8.2-2C313A?style=for-the-badge">
  <img alt="Players 1 to 4" src="https://img.shields.io/badge/players-1--4-3BB89A?style=for-the-badge">
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-4C8DF0?style=for-the-badge">
  <a href="../../stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/SeHaziq/L4D2-LocalCoop?style=for-the-badge&logo=github&color=F2A33A"></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#install">Install</a> ·
  <a href="#how-to-play">How to play</a> ·
  <a href="#supported-controllers">Controllers</a> ·
  <a href="#known-issues">Known issues</a> ·
  <a href="#report-a-bug-or-help-out">Report a bug</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="#star-history">Star history</a>
</p>

---

> [!NOTE]
> **This project is AI-assisted.** It was developed with the help of an AI coding assistant, then tested by hand on real hardware.

**L4D2 Local Co-op** brings back couch co-op in Left 4 Dead 2 on PC. Plug in up to four controllers and everyone plays on one screen, each with their own view, HUD and controls. Under the hood it uses the game's own split-screen code, raised from 2 players to 4.

Your game files are never changed. The mod patches the game in memory only, and it starts from its own shortcut. Steam's Play button still starts the normal game.

> [!IMPORTANT]
> **Local Co-op is free.** If you paid for it, you were scammed. Only download it from this page's [Releases](../../releases).

⭐ **If you enjoy Local Co-op, please star this repo.** It's free, and it helps a lot: more stars means more people find the project.

## Features

- **Up to 4 players on one PC.** Every player gets their own camera, viewmodel, HUD, hints and kill feed.
- **Console-style lobby.** A **Local Co-op** card leads the main menu. Players join with their own pad and pick a survivor.
- **Game modes:** Campaign, Realism, Survival and the co-op Mutations.
- **Layouts that fill the screen** for 2, 3 and 4 players.
- **Named players.** Guests show up as *Player 2*, *Player 3* and *Player 4*.
- **Readable teammate panels**, scaled to 75% so they fit in a split view.
- **Clean audio.** Every sound plays once, at normal volume. Other split-screen mods can play each sound two or four times over, once per player.
- **One app does it all.** Setup installs, repairs, uninstalls and launches.
- **Safe by design.** The mod checks your game build before it patches anything. It refuses any build it doesn't know.
- **Addon/Mods Compatability.** This mod should work with others addon and mods installed.

<p align="center">
  <img src="docs/assets/layouts.svg" alt="Split layouts for 2, 3 and 4 players" width="80%">
</p>

## Screenshots

<p align="center">
  <img src="docs/screenshots/gameplay-4p.webp" alt="Four players in split screen on Dead Center" width="100%">
  <br><sub>Four players on one screen, each with their own view and HUD</sub>
</p>

<p align="center">
  <img src="docs/screenshots/lobby.webp" alt="The Local Co-op lobby with four players" width="100%">
  <br><sub>The Local Co-op lobby: guests join with their own pad and show up as Player 2, 3 and 4</sub>
</p>

## Install

**Requirements:** Windows 10 or 11, Left 4 Dead 2 on Steam (game build **26770911**), and one controller per player.

1. Download **`L4D2LocalCoop-Setup-<version>.exe`** from the [latest release](../../releases/latest).
2. Run it. It finds your Left 4 Dead 2 folder and checks that the game version is supported.
3. Tick **I understand** and click **Install**. Then start the game from the **L4D2 Local Co-op** shortcut on your desktop.

Run Setup again at any time to **repair**, **uninstall** or **launch**. You can also uninstall from Windows *Settings › Apps › Installed apps*.

**Steam Deck / SteamOS (experimental, not tested by us):** see the [Steam Deck guide](docs/steam-deck.md).

<p align="center">
  <img src="docs/installer/PageSetup.png" alt="Setup: install page" width="32%">
  <img src="docs/installer/PageManage.png" alt="Setup: manage an existing install" width="32%">
  <img src="docs/installer/PageDone.png" alt="Setup: done" width="32%">
</p>

## How to play

1. Start the game from the **L4D2 Local Co-op** shortcut.
2. On the main menu, open the **Local Co-op** card and pick a mode.
3. Each guest presses any button on their pad to join the lobby.
4. The host presses **Start** to begin.

| Action in the lobby | Control |
|---|---|
| Join | Any button on a free pad |
| Pick a survivor | Left stick or d-pad |
| Leave | **B** |
| Start the game | **Start** (host) |

## Supported controllers

Local Co-op is built for **every player on a controller**. The game's split-screen reads controllers through XInput, the Xbox controller standard on Windows. Steam Input turns other controllers into XInput pads, so with Steam Input on, most controllers work.

| Controller | Status |
|---|---|
| Xbox 360 / Xbox One / Xbox Series | ✅ Works |
| Other XInput pads (most "Xbox-style" pads) | ✅ Works |
| PlayStation 5 (DualSense) | ✅ Works with Steam Input (tested) |
| Nintendo Switch Pro Controller | ✅ Works with Steam Input (tested) |
| PlayStation 4 (DualShock 4) | ✅ Works with Steam Input |
| Generic / DirectInput pads | ⚠️ Should work with Steam Input, not tested |
| Keyboard and mouse | ⚠️ Not tested in a mix with pads, and most likely won't work |

> [!TIP]
> For PlayStation, Switch and generic pads, turn on Steam Input: *Steam › Settings › Controller*, enable the support for that controller type.
>
> Connect every controller the same way: all through Steam Input, or all as plain XInput pads. If you mix the two, one pad can send the same press twice.

## Known issues

- **PlayStation and Switch controllers need Steam Input.** Without it, the game doesn't see them as split-screen pads.
- **Mixing keyboard and mouse with controllers is not tested** and most likely won't work. Play with every player on a controller.
- **Not every map and mode has been tested.** If something breaks, please [report it](#report-a-bug-or-help-out).
- **Mixing Steam Input pads with native XInput pads** can make one pad send the same button twice. Connect all pads the same way.
- **Every Steam update of Left 4 Dead 2 stops Local Co-op** until a new version is released. Check the status badge at the top. Steam's normal game keeps working.

## Report a bug or help out

This is a one-person project, and not every campaign, map and game mode has been played through. If you find a bug, please [open an issue](../../issues/new). Say which map and mode it was, how many players, and which controllers. Screenshots help a lot.

**Performance:** Local Co-op was tested on an NVIDIA RTX 5070 Ti only. On weaker PCs, 3 or 4 players may run slower or stutter, because the game draws the world once for each view. If you get a big FPS drop or lag, please report it with your CPU, GPU, resolution and player count.

Pull requests are welcome too: fixes, testing notes, or support for more modes.

## How it works

| Part | What it does |
|---|---|
| **Launcher** (`L4D2LocalCoop.exe`) | Checks the game files against the supported build. Then it starts the game with the runtime loaded and, for that session only, adds the menu add-on. |
| **Runtime** (`l4d2_4p.dll`) | Applies the patch list in memory: about 1,100 writes across `engine.dll`, `client.dll` and `server.dll`. These raise the engine's split-screen limit from 2 to 4 and give each player separate state. |
| **Patch spec** (`patch_spec_p4.txt`) | Lists every patched byte, together with the bytes the runtime expects to find there first. If any of them differ, nothing is patched. |
| **Menu add-on** (`l4d2_4p_menu.vpk`) | The Local Co-op card, lobby, layouts and HUD. It is removed again when the session ends. |
| **Setup** (`L4D2LocalCoop-Setup-<version>.exe`) | A WPF installer with everything inside it: install, repair, uninstall and launch. |

The full engineering log is in [`docs/`](docs/README.md): from the first feasibility study to the patch spec, the test procedure, and the port to each new Steam build.

## Build from source

You need Windows, Git Bash, the [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases) i686 toolchain (release `20261104`, unpacked to `toolchain/`), Python 3.14 with `tools/requirements.txt`, and the .NET Framework 4 C# compiler, which ships with Windows.

```bash
export GAME="C:/Program Files (x86)/Steam/steamapps/common/Left 4 Dead 2"   # your game folder
mkdir -p build
python tools/build_menu_vpk.py
bash tools/build_installer.sh
```

The output goes to `build/`, which is not in the repo. `build_installer.sh` hashes the game files and writes them to `supported.txt`, so the package only accepts the build you built it against. It also packs `L4D2LocalCoop-SteamDeck-<version>.zip`. The same source and game build give the same files: see [how to check a release](docs/antivirus.md#check-a-download).

## FAQ

<details>
<summary><b>Can I play Local Co-op online?</b></summary>

No. A Local Co-op session is an offline game hosted on your PC, for the players sitting at it. Friends over the internet can't join it, and you can't take your split-screen group onto an online server. To play online, start Left 4 Dead 2 from Steam as usual. That game is the normal, unchanged game.
</details>

<details>
<summary><b>Does it work with Steam Remote Play Together?</b></summary>

Not tested. Remote Play Together sends a remote friend's input as a virtual controller, so in theory they could join like a local pad. We haven't tried it.
</details>

<details>
<summary><b>My antivirus says it's a virus.</b></summary>

The launcher loads the mod into the game's memory, which some malware also does, so some antivirus programs flag it. Read [why it happens and how to check your download](docs/antivirus.md) before you decide to run it.
</details>

<details>
<summary><b>Can I get VAC banned?</b></summary>

Local Co-op starts the game with `-insecure`, which turns VAC off for that session. You can't join VAC-secured servers while it runs. When you start the game through Steam as usual, nothing changes.
</details>

<details>
<summary><b>Steam updated the game and Local Co-op won't start.</b></summary>

That's expected. The mod only patches game builds it has been checked against, so a new build needs a new patch spec. Wait for an update to Local Co-op. Your normal game is not affected.
</details>

<details>
<summary><b>Does it change my game files?</b></summary>

No. All patching happens in memory. The only file it puts in the game folder is the menu add-on, and only while a Local Co-op session is running.
</details>

<details>
<summary><b>Will in-memory patching make the game lag?</b></summary>

No. The patches are written once while the game starts, which takes a few milliseconds, and after that they cost nothing. FPS does drop with more players, because the game draws the world once for each view. That happens in any split-screen game.
</details>

<details>
<summary><b>Which game build is supported?</b></summary>

Steam build **26770911** (the update of 29 Nov 2026).
</details>

## Star history

If Local Co-op made your couch nights better, a ⭐ helps others find it.

<p align="center">
<a href="https://star-history.com/#SeHaziq/L4D2-LocalCoop&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=SeHaziq/L4D2-LocalCoop&type=Date&theme=dark">
    <img alt="Star history chart" src="https://api.star-history.com/svg?repos=SeHaziq/L4D2-LocalCoop&type=Date" width="600">
  </picture>
</a>
</p>

## Disclaimer

This is a fan project. It is not affiliated with or endorsed by Valve Corporation. *Left 4 Dead 2* is a trademark of Valve Corporation. You need your own copy of the game from Steam. Use the mod at your own risk.
