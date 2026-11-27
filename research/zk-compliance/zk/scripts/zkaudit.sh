#!/usr/bin/env bash
# Run the zkaudit host binary from Windows through WSL. Arguments that are
# directories are expanded to the files inside them (sorted), so a corpus can be
# passed without relying on shell globbing across the Windows/WSL boundary.
#
#   wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/zk/scripts/zkaudit.sh execute /mnt/d/sih/dataset/real_world/cisco_ios
#
# Relative paths resolve from the caller's directory: this script must not cd,
# or files like a device key written with --out would land in the repo.
set -euo pipefail
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/zk-target}"
here="$(cd "$(dirname "$0")/.." && pwd)"
export ZKAUDIT_RULEPACK="${ZKAUDIT_RULEPACK:-$here/../reference/rulepack_cis_cisco_ios.json}"

expanded=()
for arg in "$@"; do
    if [ -d "$arg" ]; then
        while IFS= read -r file; do expanded+=("$file"); done < <(find "$arg" -maxdepth 1 -type f ! -name '*.json' | sort)
    else
        expanded+=("$arg")
    fi
done
exec "$CARGO_TARGET_DIR/release/zkaudit" "${expanded[@]}"
