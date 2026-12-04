#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/ts-wg-bridge"
CONFIG_DIR="/config"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Fehler: Bitte als root ausfuehren (sudo ./proxmox/install-lxc.sh)." >&2
  exit 1
fi

if [ ! -c /dev/net/tun ]; then
  echo "=================================================================" >&2
  echo "FEHLER: /dev/net/tun ist in diesem LXC-Container nicht verfuegbar!" >&2
  echo "Bitte auf dem Proxmox-Host in /etc/pve/lxc/<CTID>.conf ergaenzen:" >&2
  echo "" >&2
  echo "  lxc.cgroup2.devices.allow: c 10:200 rwm" >&2
  echo "  lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file" >&2
  echo "" >&2
  echo "Danach den Container mit 'pct reboot <CTID>' neu starten." >&2
  echo "=================================================================" >&2
  exit 1
fi

echo "[1/6] Installiere Systempakete..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  wireguard-tools \
  iptables \
  iproute2 \
  procps \
  ethtool \
  openresolv \
  python3 \
  python3-pip \
  python3-venv

if ! command -v tailscale >/dev/null 2>&1; then
  echo "[2/6] Fuege offizielles Tailscale Debian Bookworm Repository hinzu..."
  mkdir -p --mode=0755 /usr/share/keyrings
  curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.noarmor.gpg \
    -o /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.tailscale-keyring.list \
    -o /etc/apt/sources.list.d/tailscale.list
  apt-get update
  apt-get install -y --no-install-recommends tailscale
else
  echo "[2/6] Tailscale ist bereits installiert."
fi

echo "[3/6] Wende Container-/LXC-Fixes auf wg-quick und sysctl an..."
if [ -f /usr/bin/wg-quick ]; then
  sed -i 's|\[\[ $proto == -4 \]\] && cmd sysctl -q net\.ipv4\.conf\.all\.src_valid_mark=1|[[ $proto == -4 ]] \&\& [[ $(sysctl -n net.ipv4.conf.all.src_valid_mark 2>/dev/null) != 1 ]] \&\& cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1|' /usr/bin/wg-quick
fi
if [ -f /usr/sbin/resolvconf ]; then
  sed -i 's|^RESTARTCMD=$|RESTARTCMD="true"|' /usr/sbin/resolvconf || true
fi

cat >/etc/sysctl.d/99-ts-wg-bridge.conf <<'EOF'
net.ipv4.ip_forward = 1
EOF
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

echo "[4/6] Richte persistentes /config-Verzeichnis und Tailscale-State ein..."
mkdir -p "${CONFIG_DIR}/tailscale"
systemctl stop tailscaled >/dev/null 2>&1 || true
if [ -d /var/lib/tailscale ] && [ ! -L /var/lib/tailscale ]; then
  cp -an /var/lib/tailscale/. "${CONFIG_DIR}/tailscale/" 2>/dev/null || true
  rm -rf /var/lib/tailscale
fi
if [ ! -L /var/lib/tailscale ]; then
  ln -s "${CONFIG_DIR}/tailscale" /var/lib/tailscale
fi
systemctl enable --now tailscaled

echo "[5/6] Installiere TS-WG-Bridge nach ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/proxmox"
cp -r "${REPO_ROOT}/app" "${INSTALL_DIR}/"
cp "${REPO_ROOT}/requirements.txt" "${INSTALL_DIR}/requirements.txt"
cp "${REPO_ROOT}/proxmox/start-wg.sh" "${INSTALL_DIR}/proxmox/start-wg.sh"
chmod +x "${INSTALL_DIR}/proxmox/start-wg.sh"

if [ ! -d "${INSTALL_DIR}/.venv" ]; then
  python3 -m venv "${INSTALL_DIR}/.venv"
fi
"${INSTALL_DIR}/.venv/bin/pip" install --no-cache-dir --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install --no-cache-dir -r "${INSTALL_DIR}/requirements.txt"

echo "[6/6] Richte systemd-Dienst ts-wg-bridge.service ein..."
cp "${REPO_ROOT}/proxmox/ts-wg-bridge.service" /etc/systemd/system/ts-wg-bridge.service
systemctl daemon-reload
systemctl enable --now ts-wg-bridge.service

LXC_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "<LXC-IP>")
echo ""
echo "================================================================="
echo "TS-WG-Bridge erfolgreich installiert!"
echo "Web-UI erreichbar unter: http://${LXC_IP}:8080"
echo "Status pruefen:           systemctl status ts-wg-bridge"
echo "Logs ansehen:             journalctl -u ts-wg-bridge -f"
echo "================================================================="
