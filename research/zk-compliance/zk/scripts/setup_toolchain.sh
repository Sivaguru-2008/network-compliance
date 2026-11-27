#!/usr/bin/env bash
# Reproducible prover toolchain setup (Linux / WSL2). No sudo required.
#
# Installs, into the user's home directory only:
#   rustup (stable, minimal profile)   -- https://sh.rustup.rs
#   rzup + the RISC Zero toolchain     -- https://risczero.com/install
#
# From Windows:  wsl -d Ubuntu -e bash /mnt/d/sih/research/zk-compliance/zk/scripts/setup_toolchain.sh
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1 && [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:$PATH"

if ! command -v rzup >/dev/null 2>&1; then
    curl -L --proto '=https' --tlsv1.2 -sSf https://risczero.com/install | bash
fi

rzup install

echo "--- installed ---"
rustc --version
cargo --version
cargo risczero --version
r0vm --version
