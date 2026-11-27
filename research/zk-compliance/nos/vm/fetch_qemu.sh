#!/usr/bin/env bash
# Unpack QEMU (system emulator + qemu-img) into ~/nos/root without root, the
# same way nos.sh installs FRRouting: `apt-get download` the .debs and every
# dependency not already installed, then `dpkg-deb -x` them.
set -euo pipefail
ROOT="$HOME/nos/root"
DEBS="$HOME/nos/debs/qemu"
mkdir -p "$ROOT" "$DEBS"
cd "$DEBS"

wanted="qemu-system-x86 qemu-utils qemu-system-data qemu-system-common ovmf seabios ipxe-qemu"
deps=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
        --no-breaks --no-replaces --no-enhances $wanted 2>/dev/null |
       grep -E '^[a-z0-9]' | sort -u)
todo=()
for pkg in $deps; do
    dpkg -s "$pkg" > /dev/null 2>&1 && continue          # already on the system
    apt-cache show "$pkg" > /dev/null 2>&1 || continue    # virtual package
    todo+=("$pkg")
done
echo "downloading ${#todo[@]} packages"
apt-get download "${todo[@]}" > /dev/null
for deb in *.deb; do dpkg-deb -x "$deb" "$ROOT"; done
export LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu"
"$ROOT/usr/bin/qemu-system-x86_64" --version | head -1
"$ROOT/usr/bin/qemu-img" --version | head -1
du -sh "$DEBS"
