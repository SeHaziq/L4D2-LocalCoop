#!/usr/bin/env bash
# Build the player package (branch `installer`): build/L4D2LocalCoop.exe (launcher) and build/L4D2LocalCoop-Setup-<version>.exe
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

VER=$(sed -n 's/.*const string Version = "\([0-9.]*\)".*/\1/p' src/installer/Core.cs)
[ -n "$VER" ] || { echo "no Version in src/installer/Core.cs"; exit 1; }
res() {   # res <file name> <description> <VFT type>: version details as build/<file name>.res.o
    printf '#define VER_NUM %s,0\n#define VER_STR "%s"\n#define VER_FILE "%s"\n#define VER_DESC "%s"\n#define VER_TYPE %s\n#include "../src/version.rc"\n' \
        "${VER//./,}" "$VER" "$1" "$2" "$3" > "build/$1.rc"
    $TC/i686-w64-mingw32-windres "build/$1.rc" -O coff -o "build/$1.res.o"
}
# --no-insert-timestamp: the same source gives the same file, so anyone can check a release (docs/antivirus.md)
res l4d2_4p.dll "L4D2 Local Co-op runtime" 2
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -shared -Wl,--no-insert-timestamp -o build/l4d2_4p.dll src/l4d2_4p/l4d2_4p.cpp build/l4d2_4p.dll.res.o
res L4D2LocalCoop.exe "L4D2 Local Co-op launcher" 1
$TC/i686-w64-mingw32-clang++ -O2 -static -Wall -mwindows -municode -Wl,--no-insert-timestamp -o build/L4D2LocalCoop.exe src/launcher/launcher.cpp build/L4D2LocalCoop.exe.res.o -lbcrypt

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
python tools/fix_build_stamp.py build/L4D2LocalCoop-Setup.exe
SETUP=L4D2LocalCoop-Setup-$VER.exe ZIP=L4D2LocalCoop-SteamDeck-$VER.zip
mv build/L4D2LocalCoop-Setup.exe "build/$SETUP"
ls -la build/L4D2LocalCoop.exe "build/$SETUP"
cat "$OUT/supported.txt"
python tools/build_steamdeck.py "$SPEC" "build/$ZIP"
(cd build && sha256sum "$SETUP" "$ZIP" L4D2LocalCoop.exe l4d2_4p.dll l4d2_4p_menu.vpk | tee SHA256SUMS.txt)
