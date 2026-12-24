#!/usr/bin/env bash
set -euo pipefail
dest="$HOME/.local/share/L4D2LocalCoop"
[[ -d "$dest" ]] || { echo 'Local Co-op is not installed.'; exit 0; }
if pgrep -f 'left4dead2\.exe' >/dev/null; then echo 'Close Left 4 Dead 2 first.' >&2; exit 1; fi
echo 'Remove the Steam launch options of Left 4 Dead 2 first.'
read -r -p "Remove $dest? [y/N] " answer
[[ "$answer" == y || "$answer" == Y ]] || exit 0
# After a crash the launcher's menu addon stays in the game folder; only a copy with the marker file is ours.
if [[ -f "$dest/launcher.cfg" ]]; then
  game=$(sed -n 's/\r$//; s/^game=Z://p' "$dest/launcher.cfg" | tr '\\' '/')
  vpk="$game/left4dead2/addons/l4d2_4p_menu.vpk"
  if [[ -f "$vpk.launcher" ]]; then rm -f -- "$vpk" "$vpk.launcher"; fi
fi
rm -rf -- "$dest"
echo 'Removed.'
