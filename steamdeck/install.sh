#!/usr/bin/env bash
# Steam Deck / SteamOS installer. Usage: bash install.sh ["/path/to/Left 4 Dead 2"]
set -euo pipefail
game="${1:-$HOME/.local/share/Steam/steamapps/common/Left 4 Dead 2}"
game=$(realpath -- "$game")
cd -- "$(dirname -- "$(realpath -- "$0")")"
[[ -f "$game/left4dead2.exe" ]] || { echo "left4dead2.exe not found in $game. Force Proton in Steam first, or pass your game folder." >&2; exit 1; }
if pgrep -f 'left4dead2\.exe' >/dev/null; then echo 'Close Left 4 Dead 2 first.' >&2; exit 1; fi
payload="$PWD/payload"
files=(supported.txt patch_spec_p4.txt L4D2LocalCoop.exe l4d2_4p_menu.vpk l4d2_4p.dll)
for file in "${files[@]}"; do
  [[ -f "$payload/$file" ]] || { echo "Missing payload file: $file" >&2; exit 1; }
done
(cd -- "$game"; sha256sum -c "$payload/supported.txt") || { echo 'Unsupported game build; nothing installed.' >&2; exit 1; }
dest="$HOME/.local/share/L4D2LocalCoop"
mkdir -p "$dest"
for file in "${files[@]}"; do cp -- "$payload/$file" "$dest/"; done
cp -- launch.sh "$dest/"
chmod +x "$dest/launch.sh"
printf 'game=Z:%s\r\n' "${game//\//\\}" > "$dest/launcher.cfg"
printf 'Installed in %s\n\nPaste this into the Steam launch options of Left 4 Dead 2:\n' "$dest"
printf '"%s" %%command%%\n' "$dest/launch.sh"
