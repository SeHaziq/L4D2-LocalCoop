# Antivirus warnings

Some antivirus programs flag Local Co-op. The v0.8.0 Setup was flagged by 26 of 68 engines on VirusTotal ([issue 2](https://github.com/SeHaziq/L4D2-LocalCoop/issues/2)), and Windows Defender has blocked it on some PCs. We believe these are false positives. You don't have to take our word for it: the source is here, and you can check your download.

## Why it happens

- **The launcher loads a DLL into another program.** It starts `left4dead2.exe` as a debugged process and loads `l4d2_4p.dll` into it with `WriteProcessMemory` and `CreateRemoteThread`. The DLL then changes the game's code in memory. The mod can't work without this, but malware uses the same functions. See [`launcher.cpp`](../src/launcher/launcher.cpp) and [`l4d2_4p.cpp`](../src/l4d2_4p/l4d2_4p.cpp).
- **Setup carries the launcher and the DLL inside it,** which can look like a malware dropper.
- **The files are not signed,** and few people have downloaded them, so they have no reputation yet.

## What it does on your PC

- Setup writes to `%LOCALAPPDATA%\L4D2LocalCoop`, adds shortcuts, and adds its settings and uninstall entry under `HKEY_CURRENT_USER`. It doesn't ask for administrator rights.
- The launcher puts one menu add-on in `left4dead2\addons` and removes it when the game closes.
- Neither of them has code that goes online. Setup only has a button that opens this project's GitHub page in your browser.

## Check a download

Only download from this project's [Releases](https://github.com/SeHaziq/L4D2-LocalCoop/releases) page. GitHub shows a SHA-256 for every file there. Compare it with your copy in PowerShell:

```powershell
Get-FileHash .\L4D2LocalCoop-Setup-*.exe
```

From v0.8.2 you can also build the files yourself and get the same SHA-256. Check out the release tag, follow [Build from source](../README.md#build-from-source) with the same toolchain and game build, and compare your `build/SHA256SUMS.txt` with the release. The zip can differ with another Python version, because of its compression; the files inside should still match.

## If your antivirus blocks it

You can report the file to your antivirus company as a false positive. Whether you use these files is up to you. The source is all here, so you can check it and [build it yourself](../README.md#build-from-source).
