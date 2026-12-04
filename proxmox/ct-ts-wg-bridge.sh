#!/usr/bin/env bash
# Tailscale-WireGuard-Bridge (TS-WG-Bridge) Proxmox VE LXC Installer
# Usage on Proxmox VE Host:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/thenik1996/Tailscale-WireGuard-Bridge/main/proxmox/ct-ts-wg-bridge.sh)"

set -Eeuo pipefail

APP="TS-WG-Bridge"
REPO_SLUG="${TSWG_REPO:-thenik1996/Tailscale-WireGuard-Bridge}"
REPO_REF="${TSWG_REF:-main}"
ARCHIVE_URL="https://github.com/${REPO_SLUG}/archive/${REPO_REF}.tar.gz"
INSTALLER_IN_LXC="proxmox/install-lxc.sh"

# Colors
YW='\033[33m'
BL='\033[36m'
RD='\033[01;31m'
GN='\033[1;92m'
BGN='\033[4;92m'
CL='\033[m'

msg_info() {
  printf " ${YW}[..]${CL} %s\n" "$1"
}

msg_ok() {
  printf " ${GN}[OK]${CL} %s\n" "$1"
}

msg_error() {
  printf " ${RD}[ERR]${CL} %s\n" "$1" >&2
}

header_info() {
  clear 2>/dev/null || true
  cat <<'EOF'
  _____ ____      __        ______      ____       _     _
 |_   _/ ___|     \ \      / / ___|    | __ ) _ __(_) __| | __ _  ___
   | | \___ \ _____\ \ /\ / / |  _ ____|  _ \| '__| |/ _` |/ _` |/ _ \
   | |  ___) |_____|\ V  V /| |_| |____| |_) | |  | | (_| | (_| |  __/
   |_| |____/        \_/\_/  \____|    |____/|_|  |_|\__,_|\__, |\___|
                                                           |___/
EOF
  printf " ${BL}Tailscale ↔ FRITZ!Box WireGuard Subnet-Gateway (Proxmox VE LXC)${CL}\n\n"
}

trap 'msg_error "Abbruch in Zeile $LINENO (Exit-Code $?)."' ERR

# Pre-flight checks
if [ "$(id -u)" -ne 0 ]; then
  msg_error "Dieses Skript muss als root auf dem Proxmox-VE-Host ausgefuehrt werden."
  exit 1
fi

if ! command -v pct >/dev/null 2>&1 || ! command -v pveam >/dev/null 2>&1 || ! command -v pvesm >/dev/null 2>&1; then
  msg_error "Proxmox-VE-Werkzeuge (pct, pveam, pvesm) nicht gefunden."
  if [ -f /etc/debian_version ]; then
    printf "\n ${YW}Hinweis:${CL} Falls du dich bereits IN einem Debian-12-LXC befindest, nutze stattdessen:\n"
    printf "   bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/%s/%s/proxmox/install-lxc.sh)\"\n\n" "${REPO_SLUG}" "${REPO_REF}"
  fi
  exit 1
fi

has_whiptail=0
if command -v whiptail >/dev/null 2>&1 && [ -r /dev/tty ] && [ -w /dev/tty ]; then
  has_whiptail=1
fi

# Helper to select storage when multiple exist
select_storage() {
  local content_type="$1"
  local prompt_title="$2"
  local storages=()
  while IFS= read -r line; do
    [ -n "$line" ] && storages+=("$line")
  done < <(pvesm status -content "$content_type" 2>/dev/null | awk 'NR>1 && $3=="active" {print $1}')

  if [ "${#storages[@]}" -eq 0 ]; then
    msg_error "Kein aktiver Proxmox-Storage fuer Inhaltstyp '${content_type}' gefunden."
    exit 1
  elif [ "${#storages[@]}" -eq 1 ]; then
    echo "${storages[0]}"
    return 0
  fi

  if [ "$has_whiptail" -eq 1 ] && [ "${DEFAULTS:-0}" != "1" ]; then
    local menu_items=()
    for s in "${storages[@]}"; do
      menu_items+=("$s" "Proxmox Storage (${content_type})")
    done
    local chosen
    chosen=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "$prompt_title" \
      --menu "Bitte Ziel-Storage auswaehlen:" 16 60 6 "${menu_items[@]}" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty) || {
      msg_info "Installation durch Benutzer abgebrochen."
      exit 0
    }
    echo "$chosen"
  else
    echo "${storages[0]}"
  fi
}

# Defaults
NEXTID=$(pvesh get /cluster/nextid 2>/dev/null || echo "100")
var_ctid="${CTID:-$NEXTID}"
var_hostname="${HN:-ts-wg-bridge}"
var_disk="${DISK_SIZE:-4}"
var_cpu="${CORE_COUNT:-1}"
var_ram="${RAM_SIZE:-512}"
var_brg="${BRIDGE:-vmbr0}"
var_vlan="${VLAN:-}"
var_net="${NET:-dhcp}"
var_gw="${GATEWAY:-}"
var_dns="${DNS_SERVER:-1.1.1.1}"
var_unpriv="${UNPRIVILEGED:-1}"
var_onboot="${ONBOOT:-1}"

header_info

if [ "$has_whiptail" -eq 1 ] && [ "${DEFAULTS:-0}" != "1" ]; then
  if ! whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "${APP} LXC" \
    --yesno "Es wird ein neuer Debian-12-LXC fuer ${APP} (inkl. /dev/net/tun, WireGuard, Tailscale & Web-UI auf Port 8080) erstellt.\n\nFortfahren?" 11 64 </dev/tty >/dev/tty; then
    msg_info "Installation durch Benutzer abgebrochen."
    exit 0
  fi

  MODE=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "Einrichtungsmodus" \
    --menu "Konfiguration waehlen:" 13 64 2 \
    "default" "Standard (Debian 12, 1 vCPU, 512 MiB RAM, 4 GiB, DHCP)" \
    "advanced" "Erweitert (CTID, IP/Gateway, RAM, CPU, Storage, VLAN)" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty) || {
    msg_info "Installation durch Benutzer abgebrochen."
    exit 0
  }

  if [ "$MODE" = "advanced" ]; then
    var_ctid=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "CTID" --inputbox "Container-ID (CTID):" 8 54 "$var_ctid" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_hostname=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "Hostname" --inputbox "Hostname:" 8 54 "$var_hostname" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_disk=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "Disk" --inputbox "Disk-Groesse in GiB:" 8 54 "$var_disk" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_cpu=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "CPU" --inputbox "CPU-Kerne:" 8 54 "$var_cpu" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_ram=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "RAM" --inputbox "RAM in MiB:" 8 54 "$var_ram" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_brg=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "Netzwerk-Bridge" --inputbox "Proxmox-Bridge:" 8 54 "$var_brg" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_vlan=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "VLAN" --inputbox "VLAN-Tag (leer lassen fuer keines):" 8 54 "$var_vlan" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    var_net=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "IPv4-Adresse" --inputbox "IPv4 ('dhcp' oder CIDR z. B. 192.168.1.50/24):" 8 58 "$var_net" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    if [ "$var_net" != "dhcp" ]; then
      var_gw=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "Gateway" --inputbox "IPv4-Gateway (z. B. 192.168.1.1):" 8 54 "$var_gw" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
      var_dns=$(whiptail --backtitle "TS-WG-Bridge Proxmox Installer" --title "DNS-Server" --inputbox "DNS-Server:" 8 54 "$var_dns" 3>&1 1>&2 2>&3 </dev/tty >/dev/tty)
    fi
  fi
fi

# Validate CTID isn't already taken
if pct status "$var_ctid" >/dev/null 2>&1; then
  msg_error "Container-ID ${var_ctid} existiert bereits. Bitte andere CTID waehlen."
  exit 1
fi

TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-$(select_storage "vztmpl" "Template-Storage")}"
ROOTFS_STORAGE="${STORAGE:-$(select_storage "rootdir" "Container-RootFS-Storage")}"

msg_info "Verwende Template-Storage '${TEMPLATE_STORAGE}' und RootFS-Storage '${ROOTFS_STORAGE}' (CTID ${var_ctid})."

# Locate / download latest Debian 12 template
HOST_ARCH=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
msg_info "Aktualisiere Proxmox LXC-Template-Liste (pveam update)..."
pveam update >/dev/null

TEMPLATE=$(pveam available --section system | awk -v arch="$HOST_ARCH" '$2 ~ ("^debian-12-standard_.*_" arch "\\.") {print $2}' | sort -V | tail -n 1)
if [ -z "$TEMPLATE" ]; then
  msg_error "Kein Debian-12-LXC-Template fuer Architektur '${HOST_ARCH}' gefunden."
  exit 1
fi

if ! pveam list "$TEMPLATE_STORAGE" 2>/dev/null | grep -qF "$TEMPLATE"; then
  msg_info "Lade Debian-12-Template herunter: ${TEMPLATE}..."
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi
msg_ok "Template bereit: ${TEMPLATE}"

# Build network string
NET_OPT="name=eth0,bridge=${var_brg}"
if [ "$var_net" = "dhcp" ]; then
  NET_OPT="${NET_OPT},ip=dhcp"
else
  if [ -z "$var_gw" ]; then
    msg_error "Bei statischer IPv4 (${var_net}) muss ein Gateway angegeben werden."
    exit 1
  fi
  NET_OPT="${NET_OPT},ip=${var_net},gw=${var_gw}"
fi
if [ -n "$var_vlan" ]; then
  NET_OPT="${NET_OPT},tag=${var_vlan}"
fi

PCT_ARGS=(
  "$var_ctid" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}"
  --hostname "$var_hostname"
  --cores "$var_cpu"
  --memory "$var_ram"
  --swap 512
  --rootfs "${ROOTFS_STORAGE}:${var_disk}"
  --net0 "$NET_OPT"
  --features "nesting=1"
  --unprivileged "$var_unpriv"
  --ostype debian
  --onboot "$var_onboot"
)
if [ "$var_net" != "dhcp" ] && [ -n "$var_dns" ]; then
  PCT_ARGS+=(--nameserver "$var_dns")
fi

msg_info "Erstelle LXC-Container ${var_ctid} (${var_hostname})..."
pct create "${PCT_ARGS[@]}" >/dev/null
msg_ok "LXC ${var_ctid} erstellt."

# Configure /dev/net/tun passthrough on Proxmox host
LXC_CONF="/etc/pve/lxc/${var_ctid}.conf"
msg_info "Konfiguriere /dev/net/tun-Passthrough in ${LXC_CONF}..."
if ! grep -q "c 10:200 rwm" "$LXC_CONF"; then
  printf '\nlxc.cgroup2.devices.allow: c 10:200 rwm\n' >> "$LXC_CONF"
fi
if ! grep -q "/dev/net/tun" "$LXC_CONF"; then
  printf 'lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file\n' >> "$LXC_CONF"
fi
msg_ok "/dev/net/tun freigegeben."

msg_info "Starte LXC ${var_ctid}..."
pct start "$var_ctid"

# Wait for network inside LXC
msg_info "Warte auf Netzwerkverbindung im LXC..."
NET_READY=0
for _ in $(seq 1 30); do
  if pct exec "$var_ctid" -- sh -c 'ip -4 addr show dev eth0 2>/dev/null | grep -q "inet "' \
    && pct exec "$var_ctid" -- getent hosts github.com >/dev/null 2>&1; then
    NET_READY=1
    break
  fi
  sleep 1
done

if [ "$NET_READY" -ne 1 ]; then
  msg_error "Keine Internet-/DNS-Verbindung im LXC ${var_ctid} nach 30 Sekunden."
  msg_info "Pruefe das Container-Netzwerk mit: pct enter ${var_ctid}"
  exit 1
fi
msg_ok "LXC-Netzwerk online."

# Bootstrap curl/tar inside fresh Debian 12 LXC and run install-lxc.sh
msg_info "Installiere ${APP} im LXC ${var_ctid} (dies dauert ca. 1-2 Minuten)..."
pct exec "$var_ctid" -- env DEBIAN_FRONTEND=noninteractive bash -c '
  set -euo pipefail
  ARCHIVE_URL="$1"
  INSTALLER_PATH="$2"
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates tar >/dev/null
  TMP_DIR="$(mktemp -d)"
  cleanup_inner() { rm -rf "${TMP_DIR:-}"; }
  trap cleanup_inner EXIT
  curl -fsSL "${ARCHIVE_URL}" | tar -xz -C "${TMP_DIR}"
  SRC_DIR="$(find "${TMP_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  bash "${SRC_DIR}/${INSTALLER_PATH}"
' _ "${ARCHIVE_URL}" "${INSTALLER_IN_LXC}"

LXC_IP=$(pct exec "$var_ctid" -- hostname -I 2>/dev/null | awk '{print $1}' || echo "<LXC-IP>")

printf "\n"
msg_ok "${APP} Installation abgeschlossen!"
printf "  ${BL}Container ID:${CL}  %s (%s)\n" "$var_ctid" "$var_hostname"
printf "  ${BL}Web-UI URL:${CL}    ${BGN}http://%s:8080${CL}\n" "$LXC_IP"
printf "  ${BL}Konsole:${CL}       pct enter %s\n" "$var_ctid"
printf "  ${BL}Service-Logs:${CL}  pct exec %s -- journalctl -u ts-wg-bridge -f\n\n" "$var_ctid"
