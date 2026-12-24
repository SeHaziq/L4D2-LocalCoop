"""Pack the Steam Deck zip: the steamdeck/ scripts plus the payload files that Setup.exe embeds.

Usage: build_steamdeck.py <patch spec> <output zip>. Called by tools/build_installer.sh from the project root.
"""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ["install.sh", "launch.sh", "uninstall.sh"]
PAYLOAD = {
    "L4D2LocalCoop.exe": "build/L4D2LocalCoop.exe",
    "l4d2_4p.dll": "build/l4d2_4p.dll",
    "l4d2_4p_menu.vpk": "build/l4d2_4p_menu.vpk",
    "supported.txt": "build/installer/supported.txt",
}

spec, OUT = sys.argv[1], ROOT / sys.argv[2]
files = {}
for name, src in [("README.md", "docs/steam-deck.md")] + [(s, "steamdeck/" + s) for s in SCRIPTS]:
    files[name] = (ROOT / src).read_bytes().replace(b"\r\n", b"\n")  # bash needs LF
for name, src in {**PAYLOAD, "patch_spec_p4.txt": spec}.items():
    files["payload/" + name] = (ROOT / src).read_bytes()

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in files.items():
        info = zipfile.ZipInfo("L4D2LocalCoop-SteamDeck/" + name)   # fixed 1980 date: same input, same zip
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data)
print(OUT, OUT.stat().st_size)
