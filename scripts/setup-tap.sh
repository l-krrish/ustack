#!/usr/bin/env bash
# Create a persistent TAP device owned by the invoking user, so ustack can
# attach to it without root.  Kernel side = 10.0.0.1/24, ustack = 10.0.0.2.
#
#   sudo scripts/setup-tap.sh [dev] [cidr]
#   sudo ip link del tap0            # to remove
set -euo pipefail
DEV=${1:-tap0}
CIDR=${2:-10.0.0.1/24}
OWNER=${SUDO_USER:-$(id -un)}

ip link show "$DEV" &>/dev/null || ip tuntap add dev "$DEV" mode tap user "$OWNER"
ip addr replace "$CIDR" dev "$DEV"
ip link set "$DEV" up
echo "$DEV up: kernel=$CIDR, owner=$OWNER. Run ustack with 10.0.0.2."
