"""Pack build/L4D2LocalCoop-SteamDeck.zip: the steamdeck/ scripts plus the payload files that Setup.exe embeds.

Run from the project root after tools/build_installer.sh (which also calls this).
"""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "build/L4D2LocalCoop-SteamDeck.zip"
SCRIPTS = ["install.sh", "launch.sh", "uninstall.sh"]
PAYLOAD = {
    "L4D2LocalCoop.exe": "build/L4D2LocalCoop.exe",
    "l4d2_4p.dll": "build/l4d2_4p.dll",
    "l4d2_4p_menu.vpk": "build/l4d2_4p_menu.vpk",
    "supported.txt": "build/installer/supported.txt",
}

spec = sys.argv[1] if len(sys.argv) > 1 else "research/phase2k/patch_spec_p4_b26770911.txt"
files = {"README.md": (ROOT / "docs/steam-deck.md").read_bytes()}
for name in SCRIPTS:
    files[name] = (ROOT / "steamdeck" / name).read_bytes().replace(b"\r\n", b"\n")  # bash needs LF
for name, src in {**PAYLOAD, "patch_spec_p4.txt": spec}.items():
    files["payload/" + name] = (ROOT / src).read_bytes()

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data in files.items():
        info = zipfile.ZipInfo("L4D2LocalCoop-SteamDeck/" + name)   # fixed 1980 date: same input, same zip
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data)
print(OUT, OUT.stat().st_size)
