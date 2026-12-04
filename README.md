<!--
  STATUS: update this by hand when Steam updates the game.
  Working:   https://img.shields.io/badge/status-working-3BB89A?style=flat-square
  Outdated:  https://img.shields.io/badge/status-outdated%20(game%20updated)-E0393E?style=flat-square
  Also change the game build badge, and "Supported game build" under Requirements.
-->

<div align="center">

<img src="docs/assets/banner.svg" alt="L4D2 Local Co-op: native split-screen for up to 4 players on one PC" width="100%">

<br><br>

<img alt="Status: working" src="https://img.shields.io/badge/status-working-3BB89A?style=flat-square">
<img alt="Game build 26770911" src="https://img.shields.io/badge/game%20build-26770911-2C313A?style=flat-square&logo=steam&logoColor=white">
<img alt="Version 0.7.0" src="https://img.shields.io/badge/version-0.7.0-2C313A?style=flat-square">
<img alt="Players 1 to 4" src="https://img.shields.io/badge/players-1--4-2C313A?style=flat-square">
<img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-2C313A?style=flat-square&logo=windows&logoColor=white">

<br><br>

<a href="../../releases/latest"><img alt="Download Setup.exe" src="https://img.shields.io/badge/Download-Setup.exe-E0393E?style=for-the-badge&logo=windows&logoColor=white"></a>

<br><br>

<a href="#features">Features</a>
&nbsp;&nbsp;·&nbsp;&nbsp;
<a href="#install">Install</a>
&nbsp;&nbsp;·&nbsp;&nbsp;
<a href="#how-to-play">How to play</a>
&nbsp;&nbsp;·&nbsp;&nbsp;
<a href="#controllers">Controllers</a>
&nbsp;&nbsp;·&nbsp;&nbsp;
<a href="#known-issues">Known issues</a>
&nbsp;&nbsp;·&nbsp;&nbsp;
<a href="#faq">FAQ</a>

</div>

<br>

**L4D2 Local Co-op** brings couch co-op back to Left 4 Dead 2 on PC. Plug in up to four controllers and play together on one screen. Each player gets their own view, HUD and controls. It works by raising the game's own split-screen code from 2 players to 4.

Your game files are never changed. Local Co-op starts from its own shortcut, and Steam's **Play** button still starts the normal game.

> [!IMPORTANT]
> **Local Co-op is free.** If you paid for it, you were scammed. Only download it from this page's [Releases](../../releases).

<br>

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <b>Up to 4 players on one PC</b><br>
      <sub>Every player gets their own camera, viewmodel, HUD, hints and kill feed.</sub>
    </td>
    <td width="50%" valign="top">
      <b>Console-style lobby</b><br>
      <sub>A Local Co-op card leads the main menu. Players join with their own pad and pick a survivor.</sub>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <b>Game modes</b><br>
      <sub>Campaign, Realism, Survival and the co-op Mutations.</sub>
    </td>
    <td valign="top">
      <b>Layouts that fill the screen</b><br>
      <sub>Top and bottom for 2 players, a T for 3 players, quadrants for 4.</sub>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <b>Split-screen HUD</b><br>
      <sub>Guests show up as Player 2, 3 and 4. Teammate panels are scaled to fit each view.</sub>
    </td>
    <td valign="top">
      <b>One app for everything</b><br>
      <sub>Setup installs, repairs, uninstalls and launches.</sub>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <b>Leaves your game alone</b><br>
      <sub>Patches are applied in memory only. Steam's normal game is not affected.</sub>
    </td>
    <td valign="top">
      <b>Safe by design</b><br>
      <sub>It checks your game build first, and refuses to patch any build it doesn't know.</sub>
    </td>
  </tr>
</table>

<br>

<div align="center">
  <img src="docs/assets/layouts.svg" alt="Split layouts for 2, 3 and 4 players" width="85%">
</div>

<br>

## Install

**Requirements**

- Windows 10 or 11
- Left 4 Dead 2 on Steam, supported game build **26770911**
- One controller per player (see [Controllers](#controllers))

**Steps**

1. Download **`L4D2LocalCoop-Setup.exe`** from the [latest release](../../releases/latest).
2. Run it. It finds your Left 4 Dead 2 folder and checks that the game version is supported.
3. Tick **I understand** and click **Install**.
4. Start the game from the **L4D2 Local Co-op** shortcut on your desktop.

Run Setup again at any time to **repair**, **uninstall** or **launch**. You can also uninstall from Windows *Settings › Apps › Installed apps*.

<br>

<table>
  <tr>
    <td align="center" width="33%"><img src="docs/installer/PageSetup.png" alt="Install page"><br><sub>Install</sub></td>
    <td align="center" width="33%"><img src="docs/installer/PageManage.png" alt="Manage an existing install"><br><sub>Repair, uninstall or launch</sub></td>
    <td align="center" width="33%"><img src="docs/installer/PageDone.png" alt="Installed"><br><sub>Done</sub></td>
  </tr>
</table>

<br>

## How to play

1. Start the game from the **L4D2 Local Co-op** shortcut.
2. On the main menu, open the **Local Co-op** card and pick a mode.
3. Each guest presses any button on their pad to join the lobby.
4. The host presses **Start** to begin.

| In the lobby | Control |
|:--|:--|
| Join | Any button on a free pad |
| Pick a survivor | Left stick or d-pad |
| Leave | **B** |
| Start the game | **Start** (host) |

<br>

## Controllers

Local Co-op is built for **every player on a controller**. The game's split-screen reads controllers through XInput, the Xbox controller standard on Windows.

| Controller | Status | Notes |
|:--|:--:|:--|
| Xbox 360 / One / Series | ✅ | Built and tested with these. |
| Other XInput pads | ✅ | Most third-party "Xbox-style" pads. |
| PlayStation 4 (DualShock 4) | ⚠️ | Not fully tested. Needs Steam Input or another XInput wrapper. |
| PlayStation 5 (DualSense) | ❌ | Known issue, see [Known issues](#known-issues). |
| Generic / DirectInput pads | ⚠️ | Not tested. Needs an XInput wrapper such as Steam Input. |
| Keyboard and mouse | ⚠️ | Not tested in a mix with pads, and most likely won't work. |

> [!TIP]
> Connect every controller the same way: all through Steam Input, or all as plain XInput pads. If you mix the two, one pad can send the same press twice.

<br>

## Known issues

- **PlayStation 5 (DualSense) controllers don't work properly.** A possible workaround is to make the pad show up as an Xbox pad, using Steam Input or a tool such as DSX or DS4Windows. *We haven't confirmed that this works yet.*
- **Keyboard and mouse mixed with controllers** is not tested and most likely won't work. Play with every player on a controller.
- **Mixing Steam Input pads with native XInput pads** can make one pad send the same button twice.
- **Every Steam update of Left 4 Dead 2 stops Local Co-op** until a new version is released. Check the status badge at the top. Steam's normal game keeps working.

<br>

## FAQ

<details>
<summary><b>Can I play Local Co-op online?</b></summary>
<br>

No. A Local Co-op session is an offline game hosted on your PC, for the players sitting at it. Friends over the internet can't join it, and you can't take your split-screen group onto an online server.

To play online, start Left 4 Dead 2 from Steam as usual. That game is the normal, unchanged game.
</details>

<details>
<summary><b>Does it work with Steam Remote Play Together?</b></summary>
<br>

Not tested. Remote Play Together sends a remote friend's input as a virtual controller, so in theory they could join like a local pad. We haven't tried it.
</details>

<details>
<summary><b>Can I get VAC banned?</b></summary>
<br>

Local Co-op starts the game with `-insecure`, which turns VAC off for that session. You can't join VAC-secured servers while it runs. When you start the game through Steam as usual, nothing changes.
</details>

<details>
<summary><b>Does it change my game files?</b></summary>
<br>

No. All patching happens in memory. The only file it puts in the game folder is the menu add-on, and only while a Local Co-op session is running.
</details>

<details>
<summary><b>Will in-memory patching make the game lag?</b></summary>
<br>

No. The patches are written once while the game starts, which takes a few milliseconds, and after that they cost nothing. FPS does drop with more players, because the game draws the world once for each view. That happens in any split-screen game.
</details>

<details>
<summary><b>Steam updated the game and Local Co-op won't start.</b></summary>
<br>

That's expected. Local Co-op only patches game builds it has been checked against, so a new build needs a new version. Wait for an update to Local Co-op; the status badge at the top shows whether it's current. Your normal game is not affected.
</details>

<br>

## How it works

| Part | What it does |
|:--|:--|
| **Launcher** · `L4D2LocalCoop.exe` | Checks the game files against the supported build. Then it starts the game with the runtime loaded and, for that session only, adds the menu add-on. |
| **Runtime** · `l4d2_4p.dll` | Applies the patch list in memory: about 1,100 writes across `engine.dll`, `client.dll` and `server.dll`. These raise the split-screen limit from 2 to 4 and give each player separate state. |
| **Patch spec** · `patch_spec_p4.txt` | Lists every patched byte, together with the bytes the runtime expects to find there first. If any of them differ, nothing is patched. |
| **Menu add-on** · `l4d2_4p_menu.vpk` | The Local Co-op card, lobby, layouts and HUD. It is removed again when the session ends. |
| **Setup** · `L4D2LocalCoop-Setup.exe` | A WPF installer with everything inside it: install, repair, uninstall and launch. |

The full engineering log is in [`docs/`](docs/README.md): from the first feasibility study to the patch spec, the test procedure, and the port to each new Steam build.

<br>

## Build from source

You need:

- Windows and Git Bash
- The [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases) i686 toolchain, release `20261104`, unpacked to `toolchain/`
- Python 3.14 with `tools/requirements.txt`
- The .NET Framework 4 C# compiler, which ships with Windows

```bash
TC=toolchain/llvm-mingw-20261104-ucrt-x86_64/bin
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -shared -o build/l4d2_4p.dll src/l4d2_4p/l4d2_4p.cpp
python tools/build_menu_vpk.py
bash tools/build_installer.sh      # set GAME= to your Left 4 Dead 2 folder first
```

The output goes to `build/`. `build_installer.sh` hashes your game files into `supported.txt`, so the package only accepts the game build it was built against.

<br>

---

<div align="center">
<sub>
A free fan project. Not affiliated with or endorsed by Valve Corporation.<br>
<i>Left 4 Dead 2</i> is a trademark of Valve Corporation. You need your own copy of the game on Steam. Use at your own risk.
</sub>
</div>
