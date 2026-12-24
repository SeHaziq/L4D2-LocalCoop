#!/usr/bin/env bash
set -euo pipefail
root=$(dirname -- "$(realpath -- "$0")")
args=("$@")
for i in "${!args[@]}"; do
 if [[ ${args[i],,} == */left4dead2.exe || ${args[i],,} == left4dead2.exe ]]; then
   args[i]="$root/L4D2LocalCoop.exe"
   exec "${args[@]}"
 fi
done
echo 'No Windows L4D2 executable in Steam launch command. Check Proton compatibility settings.' >&2
exit 1
