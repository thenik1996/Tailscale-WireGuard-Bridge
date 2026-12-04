#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR="${CONFIG_DIR:-/config}"
WG_INTERFACE="${WG_INTERFACE:-wg0}"
APP_PORT="${APP_PORT:-8080}"
TS_STATE_DIR="${CONFIG_DIR}/tailscale"
TS_SOCKET="/var/run/tailscale/tailscaled.sock"
TS_LOG="/var/log/tailscaled.log"
WG_CONF="${CONFIG_DIR}/${WG_INTERFACE}.conf"

log() {
  printf '[entrypoint] %s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

# Ensure persistent directories and /var/lib/tailscale symlink exist
mkdir -p "${CONFIG_DIR}" "${TS_STATE_DIR}" /var/run/tailscale /var/log
if [ ! -L /var/lib/tailscale ]; then
  rm -rf /var/lib/tailscale
  ln -s "${TS_STATE_DIR}" /var/lib/tailscale
fi

# Verify TUN device availability (required for tailscaled kernel mode)
if [ ! -c /dev/net/tun ]; then
  log "ERROR: /dev/net/tun wurde nicht gefunden."
  log "Docker:  --device /dev/net/tun:/dev/net/tun setzen."
  log "Proxmox: In /etc/pve/lxc/<CTID>.conf folgendes ergaenzen:"
  log "         lxc.cgroup2.devices.allow: c 10:200 rwm"
  log "         lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file"
  exit 1
fi

# Best-effort IP forwarding check (may already be set via sysctls or LXC host)
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# Apply Tailscale UDP GRO performance optimization if supported by host/container NIC
NETDEV=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}' || true)
if [ -n "${NETDEV}" ] && command -v ethtool >/dev/null 2>&1; then
  if ethtool -k "${NETDEV}" 2>/dev/null | grep -q "rx-udp-gro-forwarding"; then
    log "Aktiviere rx-udp-gro-forwarding auf ${NETDEV}"
    ethtool -K "${NETDEV}" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1 || true
  fi
fi

# Start tailscaled in background with persistent state in /config/tailscale
log "Starte tailscaled (State-Verzeichnis: ${TS_STATE_DIR})..."
tailscaled \
  --statedir="${TS_STATE_DIR}" \
  --state="${TS_STATE_DIR}/tailscaled.state" \
  --socket="${TS_SOCKET}" \
  >"${TS_LOG}" 2>&1 &
TAILSCALED_PID=$!

cleanup() {
  log "Fahre Dienste sauber herunter..."
  if [ -n "${UVICORN_PID:-}" ] && kill -0 "${UVICORN_PID}" 2>/dev/null; then
    kill -TERM "${UVICORN_PID}" 2>/dev/null || true
    wait "${UVICORN_PID}" 2>/dev/null || true
  fi
  if kill -0 "${TAILSCALED_PID}" 2>/dev/null; then
    kill -TERM "${TAILSCALED_PID}" 2>/dev/null || true
    wait "${TAILSCALED_PID}" 2>/dev/null || true
  fi
}
trap cleanup SIGTERM SIGINT

# Wait for tailscaled socket readiness
READY=0
for _ in $(seq 1 30); do
  if [ -S "${TS_SOCKET}" ] && tailscale --socket="${TS_SOCKET}" status --json >/dev/null 2>&1; then
    READY=1
    break
  fi
  if ! kill -0 "${TAILSCALED_PID}" 2>/dev/null; then
    log "ERROR: tailscaled wurde unerwartet beendet. Letzte Logzeilen:"
    tail -n 30 "${TS_LOG}" || true
    exit 1
  fi
  sleep 0.5
done

if [ "${READY}" -eq 1 ]; then
  log "tailscaled ist bereit."
else
  log "WARNUNG: tailscaled Socket nach 15s noch nicht bereit — starte Backend trotzdem zur Diagnose."
fi

# Auto-start WireGuard if persisted config exists (non-fatal so Web-UI stays reachable)
if [ -f "${WG_CONF}" ]; then
  chmod 600 "${WG_CONF}"
  log "Gefundene WireGuard-Konfiguration: ${WG_CONF}. Starte Tunnel..."
  if ip link show "${WG_INTERFACE}" >/dev/null 2>&1; then
    log "Interface ${WG_INTERFACE} existiert bereits."
  elif wg-quick up "${WG_CONF}"; then
    log "WireGuard-Tunnel ${WG_INTERFACE} erfolgreich gestartet."
  else
    log "WARNUNG: wg-quick up ${WG_CONF} fehlgeschlagen. Web-UI startet trotzdem fuer Fehleranalyse."
  fi
else
  log "Keine ${WG_CONF} vorhanden — warte auf Einrichtung ueber die Web-UI."
fi

log "Starte TS-WG-Bridge Web-UI & API auf Port ${APP_PORT}..."
uvicorn app.main:app --host 0.0.0.0 --port "${APP_PORT}" &
UVICORN_PID=$!

# Keep PID 1 supervising both uvicorn and tailscaled
wait -n "${UVICORN_PID}" "${TAILSCALED_PID}"
EXIT_CODE=$?
log "Ein Hintergrundprozess wurde beendet (Exit-Code: ${EXIT_CODE})."
cleanup
exit "${EXIT_CODE}"
