# Steam Deck / SteamOS (experimental)

Local Co-op can run on a Steam Deck through Proton. It uses the same mod files as on Windows; only the install and start scripts are different.

> **Experimental.** An early prototype was reported working on a Steam Deck. This version has not been tested on one. Please [report](https://github.com/SeHaziq/L4D2-LocalCoop/issues/new) what works and what doesn't.

The Steam Deck scripts are based on a contribution by [Magicianman13](https://github.com/Magicianman13).

## Install

1. In Steam, open Left 4 Dead 2 › **Properties › Compatibility**. Force **Proton Experimental** and let the Windows version of the game download.
2. Close the game and switch to **Desktop Mode**.
3. Download **`L4D2LocalCoop-SteamDeck-<version>.zip`** from the [latest release](https://github.com/SeHaziq/L4D2-LocalCoop/releases/latest) and extract it.
4. Open Konsole in the extracted folder and run:

   ```sh
   bash install.sh
   ```

   If the game is on an SD card or in another Steam library, pass its folder:

   ```sh
   bash install.sh "/path/to/Left 4 Dead 2"
   ```

5. The installer prints one line. Paste it into Left 4 Dead 2 › **Properties › General › Launch Options**. Save your old launch options first if you have any.
6. Press **Play** in Steam.

While that line is set, Play always starts Local Co-op. Clear it to play the normal game.

The installer refuses any game version the mod doesn't support, the same as on Windows.

## Controllers

Connect one controller per player. If the players are in the wrong order, use *Reorder Controllers* in Steam's quick access menu.

## Uninstall

Clear the launch options, then run `bash uninstall.sh` from the extracted folder. To go back to the Linux version of the game, turn off the forced Proton version.

## If it doesn't work

Attach `launcher.log` and `runtime.log` to your report. For a game in the default Steam library they are in:

```
~/.local/share/Steam/steamapps/compatdata/550/pfx/drive_c/users/steamuser/AppData/Local/L4D2LocalCoop/logs
```
