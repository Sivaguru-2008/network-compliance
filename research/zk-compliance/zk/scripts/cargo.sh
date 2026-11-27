#!/usr/bin/env bash
# Run cargo on the zk workspace from Windows through WSL.
#
# Sources stay on the Windows drive (they are part of the repo); build output goes
# to a Linux-native directory because compiling across the /mnt/* 9p mount is slow.
#
#   wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/zk/scripts/cargo.sh <cargo args>
set -euo pipefail
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/zk-target}"
cd "$(dirname "$0")/.."
exec cargo "$@"
