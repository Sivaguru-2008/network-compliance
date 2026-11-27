#!/usr/bin/env bash
# nos/vendor/preflight.sh
#
# Preflight environment verification for Layer 4 real vendor images:
# - Juniper vJunos-router (containerlab)
# - Cisco IOL / IOSv (containerlab / CML)
#
# Checks:
#   1. /dev/kvm device node and permissions
#   2. Nested virtualization inside WSL2 (kvm_amd/kvm_intel nested=1)
#   3. Docker daemon accessibility
#   4. containerlab binary availability
#   5. Available / Free RAM inside WSL2 (>= 4 GB free, >= 8 GB total)
#
# Rule: If nested KVM is unavailable, print error, fix, and exit 1 immediately.
#       Do not fall back silently.

set -uo pipefail

BOLD="\033[1m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[0;33m"
BLUE="\033[0;34m"
NC="\033[0m"

pass() { printf "  [${GREEN}PASS${NC}] %s\n" "$1"; }
fail() { printf "  [${RED}FAIL${NC}] %s\n" "$1"; }
warn() { printf "  [${YELLOW}WARN${NC}] %s\n" "$1"; }
fix()  { printf "         ${BLUE}Fix:${NC} %s\n" "$1"; }

FAILED_CHECKS=0
KVM_CRITICAL_FAIL=0

printf "\n%b=== zkNetAudit Layer 4 Vendor Image Preflight Check ===%b\n\n" "$BOLD" "$NC"

# -------------------------------------------------------------------------
# Check 1: /dev/kvm existence and permissions
# -------------------------------------------------------------------------
printf "%b1. Checking /dev/kvm device node...%b\n" "$BOLD" "$NC"
if [ ! -e /dev/kvm ]; then
    fail "/dev/kvm does not exist in this WSL2 environment."
    fix "Ensure hardware virtualization (AMD-V / SVM or Intel VT-x) is enabled in UEFI/BIOS."
    fix "Verify WSL2 kernel supports KVM (WSL 2.0+ default kernel 5.15+ / 6.6+ includes KVM)."
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
    KVM_CRITICAL_FAIL=1
elif [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    fail "/dev/kvm exists ($(ls -l /dev/kvm)), but user '$USER' does not have read/write access."
    fix "Grant permissions: sudo usermod -aG kvm $USER && sudo chmod 666 /dev/kvm"
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
else
    pass "/dev/kvm is present with read/write access for user '$USER'."
fi

# -------------------------------------------------------------------------
# Check 2: Nested virtualization inside WSL2
# -------------------------------------------------------------------------
printf "\n%b2. Checking nested virtualization (/sys/module/kvm_*/parameters/nested)...%b\n" "$BOLD" "$NC"
NESTED_VAL=""
CPU_VENDOR=""

if [ -f /sys/module/kvm_amd/parameters/nested ]; then
    CPU_VENDOR="AMD (kvm_amd)"
    NESTED_VAL=$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || true)
elif [ -f /sys/module/kvm_intel/parameters/nested ]; then
    CPU_VENDOR="Intel (kvm_intel)"
    NESTED_VAL=$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null || true)
fi

if [ "$NESTED_VAL" = "1" ] || [ "$NESTED_VAL" = "Y" ] || [ "$NESTED_VAL" = "y" ]; then
    pass "Nested virtualization is ACTIVE (${CPU_VENDOR}, nested=${NESTED_VAL})."
else
    fail "Nested virtualization is UNAVAILABLE in WSL2 (nested='${NESTED_VAL:-missing}')."
    fix "Add the following lines to %USERPROFILE%\\.wslconfig in Windows:"
    fix "    [wsl2]"
    fix "    nestedVirtualization=true"
    fix "Then restart WSL2 from Windows PowerShell by executing:"
    fix "    wsl --shutdown"
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
    KVM_CRITICAL_FAIL=1
fi

# Critical safety enforcement: If nested KVM is unavailable, STOP immediately.
if [ "$KVM_CRITICAL_FAIL" -ne 0 ]; then
    printf "\n%b======================================================================%b\n" "$RED" "$NC"
    printf "%bCRITICAL STOP: Nested KVM virtualization is required for vendor images%b\n" "$RED" "$NC"
    printf "%b(vJunos-router / Cisco IOSv / IOL). Fallback is strictly disabled.%b\n" "$RED" "$NC"
    printf "%b======================================================================%b\n\n" "$RED" "$NC"
    exit 1
fi

# -------------------------------------------------------------------------
# Check 3: Docker daemon
# -------------------------------------------------------------------------
printf "\n%b3. Checking Docker...%b\n" "$BOLD" "$NC"
if ! command -v docker >/dev/null 2>&1; then
    fail "Docker CLI is not installed."
    fix "Install Docker: sudo apt-get update && sudo apt-get install -y docker.io"
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
else
    if ! docker info >/dev/null 2>&1; then
        fail "Docker daemon is not running or current user lacks docker group permission."
        fix "Start Docker: sudo service docker start"
        fix "Add user to docker group: sudo usermod -aG docker $USER (then re-login)"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
    else
        DOCKER_VER=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo "running")
        pass "Docker daemon is running (version: ${DOCKER_VER})."
    fi
fi

# -------------------------------------------------------------------------
# Check 4: Containerlab
# -------------------------------------------------------------------------
printf "\n%b4. Checking Containerlab...%b\n" "$BOLD" "$NC"
CLAB_BIN=""
if command -v clab >/dev/null 2>&1; then
    CLAB_BIN="clab"
elif command -v containerlab >/dev/null 2>&1; then
    CLAB_BIN="containerlab"
fi

if [ -n "$CLAB_BIN" ]; then
    CLAB_VER=$("$CLAB_BIN" version 2>/dev/null | grep -i "version:" | head -1 || echo "installed")
    pass "Containerlab is installed (${CLAB_VER})."
else
    fail "Containerlab is not installed."
    fix "Install containerlab using official installer:"
    fix "    bash -c \"\$(curl -sL https://get.containerlab.dev)\""
    FAILED_CHECKS=$((FAILED_CHECKS + 1))
fi

# -------------------------------------------------------------------------
# Check 5: Free and Total RAM in WSL2
# -------------------------------------------------------------------------
printf "\n%b5. Checking WSL2 RAM allocation...%b\n" "$BOLD" "$NC"
MEM_TOTAL_MB=$(free -m | awk '/Mem:/ {print $2}')
MEM_AVAIL_MB=$(free -m | awk '/Mem:/ {print $7}')

# vJunos requires ~4096-5120 MB RAM; Cisco IOL ~1024-2048 MB; client + syslog ~512 MB.
MIN_AVAIL_MB=4096
MIN_TOTAL_MB=8192

if [ -z "$MEM_TOTAL_MB" ] || [ -z "$MEM_AVAIL_MB" ]; then
    warn "Could not reliably parse 'free -m' output."
else
    if [ "$MEM_TOTAL_MB" -lt "$MIN_TOTAL_MB" ]; then
        fail "Total WSL2 memory is ${MEM_TOTAL_MB} MB (recommended: >= ${MIN_TOTAL_MB} MB / 12 GB)."
        fix "Set memory limit in %USERPROFILE%\\.wslconfig:"
        fix "    [wsl2]"
        fix "    memory=12GB"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
    elif [ "$MEM_AVAIL_MB" -lt "$MIN_AVAIL_MB" ]; then
        fail "Available memory is ${MEM_AVAIL_MB} MB (required: >= ${MIN_AVAIL_MB} MB for VM boot)."
        fix "Free memory inside WSL: sync; echo 3 | sudo tee /proc/sys/vm/drop_caches"
        fix "Stop unused containers or background tasks before running containerlab."
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
    else
        pass "RAM allocation is sufficient: ${MEM_AVAIL_MB} MB available / ${MEM_TOTAL_MB} MB total."
    fi
fi

# -------------------------------------------------------------------------
# Summary
# -------------------------------------------------------------------------
printf "\n%b----------------------------------------------------------------------%b\n" "$BOLD" "$NC"
if [ "$FAILED_CHECKS" -eq 0 ]; then
    printf "%bPreflight PASSED:%b System is ready for containerlab vendor topologies.\n" "$GREEN" "$NC"
    exit 0
else
    printf "%bPreflight COMPLETED with %d failure(s).%b Please apply the fixes above.\n" "$YELLOW" "$FAILED_CHECKS" "$NC"
    exit 2
fi
