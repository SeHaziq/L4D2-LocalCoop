#!/usr/bin/env bash
# Build the player package (branch `installer`): build/L4D2LocalCoop.exe (launcher) and build/L4D2LocalCoop-Setup.exe
# (WPF installer with the payload embedded). Run from the project root in Git Bash.
# supported.txt = sha256 of the game files the shipped patch spec is for. The launcher and the installer refuse any other
# build. Shipped build: Steam buildid 26770911 (SPEC below, ported from the testbed's FINAL spec by tools/port_spec.py);
# the next Steam update means: port_spec.py again, new SPEC/GAME here, new BUILDS row in l4d2_4p.cpp.
set -euo pipefail
cd "$(dirname "$0")/.."
TC=toolchain/llvm-mingw-20261104-ucrt-x86_64/bin
GAME="${GAME:-D:/SteamLibrary/steamapps/common/Left 4 Dead 2}"   # set GAME to build against another install
[ -f "$GAME/bin/engine.dll" ] || { echo "Left 4 Dead 2 not found at $GAME: set GAME to your game folder"; exit 1; }
SPEC=research/phase2k/patch_spec_p4_b26770911.txt
FW=/c/Windows/Microsoft.NET/Framework64/v4.0.30319
OUT=build/installer
mkdir -p "$OUT"

$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -mwindows -municode -o build/L4D2LocalCoop.exe src/launcher/launcher.cpp -lbcrypt

: > "$OUT/supported.txt"
for f in bin/engine.dll left4dead2/bin/client.dll left4dead2/bin/server.dll; do
    echo "$(sha256sum "$GAME/$f" | cut -c1-64) $f" >> "$OUT/supported.txt"
done
grep -q '^SPEC ' $SPEC || { echo "patch_spec_p4.txt has no SPEC header"; exit 1; }

w() { cygpath -w "$1"; }
"$FW/csc.exe" -nologo -optimize+ -target:winexe -out:"$(w build/L4D2LocalCoop-Setup.exe)" \
    -win32manifest:"$(w src/installer/app.manifest)" -win32icon:"$(w src/installer/app.ico)" \
    -r:"$(w $FW/WPF/PresentationFramework.dll)" -r:"$(w $FW/WPF/PresentationCore.dll)" -r:"$(w $FW/WPF/WindowsBase.dll)" \
    -r:"$(w $FW/System.Xaml.dll)" -r:System.Windows.Forms.dll \
    -resource:"$(w build/L4D2LocalCoop.exe)",L4D2LocalCoop.exe \
    -resource:"$(w build/l4d2_4p.dll)",l4d2_4p.dll \
    -resource:"$(w $SPEC)",patch_spec_p4.txt \
    -resource:"$(w build/l4d2_4p_menu.vpk)",l4d2_4p_menu.vpk \
    -resource:"$(w $OUT/supported.txt)",supported.txt \
    "$(w src/installer/Program.cs)" "$(w src/installer/Core.cs)" "$(w src/installer/Ui.cs)"
ls -la build/L4D2LocalCoop.exe build/L4D2LocalCoop-Setup.exe
cat "$OUT/supported.txt"
python tools/build_steamdeck.py "$SPEC"
