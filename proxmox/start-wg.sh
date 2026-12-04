#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR="${CONFIG_DIR:-/config}"
WG_INTERFACE="${WG_INTERFACE:-wg0}"
WG_CONF="${CONFIG_DIR}/${WG_INTERFACE}.conf"

mkdir -p "${CONFIG_DIR}/tailscale"

# Apply Tailscale UDP GRO optimization if supported on LXC veth/host NIC
NETDEV=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}' || true)
if [ -n "${NETDEV}" ] && command -v ethtool >/dev/null 2>&1; then
  if ethtool -k "${NETDEV}" 2>/dev/null | grep -q "rx-udp-gro-forwarding"; then
    ethtool -K "${NETDEV}" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1 || true
  fi
fi

# Auto-start WireGuard tunnel on LXC boot if config exists (non-fatal)
if [ -f "${WG_CONF}" ]; then
  chmod 600 "${WG_CONF}"
  if ! ip link show "${WG_INTERFACE}" >/dev/null 2>&1; then
    wg-quick up "${WG_CONF}" || echo "[ts-wg-bridge] WARNUNG: wg-quick up ${WG_CONF} fehlgeschlagen (Web-UI startet trotzdem)." >&2
  fi
fi
