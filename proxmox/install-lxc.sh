#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/ts-wg-bridge"
CONFIG_DIR="/config"
REPO_SLUG="${TSWG_REPO:-thenik1996/Tailscale-WireGuard-Bridge}"
REPO_REF="${TSWG_REF:-main}"
ARCHIVE_URL="https://github.com/${REPO_SLUG}/archive/${REPO_REF}.tar.gz"

TMP_SRC_DIR=""
cleanup_tmp() {
  if [ -n "${TMP_SRC_DIR}" ] && [ -d "${TMP_SRC_DIR}" ]; then
    rm -rf "${TMP_SRC_DIR}"
  fi
}
trap cleanup_tmp EXIT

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

# Determine source tree: local clone OR remote GitHub archive when executed as one-liner
REPO_ROOT=""
SELF_PATH="${BASH_SOURCE[0]:-}"
if [ -n "${SELF_PATH}" ] && [ -f "${SELF_PATH}" ]; then
  CANDIDATE_ROOT="$(cd "$(dirname "${SELF_PATH}")/.." && pwd)"
  if [ -f "${CANDIDATE_ROOT}/app/main.py" ] && [ -f "${CANDIDATE_ROOT}/requirements.txt" ]; then
    REPO_ROOT="${CANDIDATE_ROOT}"
  fi
fi

echo "[1/6] Installiere Systempakete..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  gnupg \
  tar \
  wireguard-tools \
  iptables \
  iproute2 \
  iputils-ping \
  procps \
  ethtool \
  openresolv \
  python3 \
  python3-pip \
  python3-venv

if [ -z "${REPO_ROOT}" ]; then
  echo "[1b/6] Lade TS-WG-Bridge Quellen von GitHub (${REPO_SLUG}@${REPO_REF})..."
  TMP_SRC_DIR="$(mktemp -d)"
  curl -fsSL "${ARCHIVE_URL}" | tar -xz -C "${TMP_SRC_DIR}"
  REPO_ROOT="$(find "${TMP_SRC_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  if [ -z "${REPO_ROOT}" ] || [ ! -f "${REPO_ROOT}/app/main.py" ]; then
    echo "Fehler: Konnte Quellcode-Archiv nicht korrekt laden." >&2
    exit 1
  fi
fi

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
mkdir -p "${CONFIG_DIR}"
systemctl stop tailscaled >/dev/null 2>&1 || true

# systemd StateDirectory=tailscale requires /var/lib/tailscale to be a real directory (not a symlink)
if [ -L /var/lib/tailscale ]; then
  rm -f /var/lib/tailscale
fi
mkdir -p /var/lib/tailscale
chmod 700 /var/lib/tailscale

# Migrate any existing state from /config/tailscale and expose /var/lib/tailscale under /config/tailscale
if [ -d "${CONFIG_DIR}/tailscale" ] && [ ! -L "${CONFIG_DIR}/tailscale" ]; then
  cp -an "${CONFIG_DIR}/tailscale/." /var/lib/tailscale/ 2>/dev/null || true
  rm -rf "${CONFIG_DIR}/tailscale"
fi
if [ ! -L "${CONFIG_DIR}/tailscale" ]; then
  ln -s /var/lib/tailscale "${CONFIG_DIR}/tailscale"
fi
systemctl enable --now tailscaled

echo "[5/6] Installiere TS-WG-Bridge nach ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/proxmox"
rm -rf "${INSTALL_DIR}/app"
cp -r "${REPO_ROOT}/app" "${INSTALL_DIR}/"
[ -f "${REPO_ROOT}/VERSION" ] && cp "${REPO_ROOT}/VERSION" "${INSTALL_DIR}/VERSION"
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
systemctl enable ts-wg-bridge.service
systemctl restart ts-wg-bridge.service

LXC_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "<LXC-IP>")
echo ""
echo "================================================================="
echo "TS-WG-Bridge erfolgreich installiert!"
echo "Web-UI erreichbar unter: http://${LXC_IP}:8080"
echo "Status pruefen:           systemctl status ts-wg-bridge"
echo "Logs ansehen:             journalctl -u ts-wg-bridge -f"
echo "================================================================="
