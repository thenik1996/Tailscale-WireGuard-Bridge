# Tailscale-WireGuard-Bridge (TS-WG-Bridge)

Ein schlankes Gateway (Docker-Container oder nativer Proxmox Debian 12 LXC) mit moderner Web-UI auf Port **8080**, das ein entferntes **FRITZ!Box-WireGuard-Netzwerk** per automatischer Config-Bereinigung, NAT-Masquerading und Tailscale-Subnet-Routing nahtlos in dein Tailnet durchroutet.

---

## Funktionsumfang

- **Automatische FRITZ!Box `.conf`-Bereinigung:**
  - Entfernt `0.0.0.0/0` und `::/0` aus `[Peer] AllowedIPs` (verhindert, dass der Container- und Tailscale-Traffic in den WireGuard-Tunnel gezogen wird).
  - Leitet das LAN-Subnetz notfalls automatisch aus `[Interface] Address` ab und erlaubt eine manuelle Korrektur in der UI vor dem Tunnelstart.
  - Entfernt bzw. kommentiert `DNS = ...` aus, damit `resolvconf` im Container/LXC nicht abstürzt.
  - Injiziert automatisch `MASQUERADE`-NAT-, `FORWARD`- und TCP-MSS-Clamping-Regeln (`--clamp-mss-to-pmtu` gegen Paketfragmentierung).
- **FRITZ!Box DynDNS-Reresolve:** Hintergrund-Worker löst dynamische Endpoints (z. B. `*.myfritz.net`) alle 60 Sekunden neu auf und aktualisiert WireGuard nach der 24h-Zwangstrennung ohne Tunnel-Neustart.
- **Geführte Web-UI (DE/EN, Dark/Light):**
  - Live-Topologieleiste (`Tailnet ↔ Bridge NAT ↔ WireGuard ↔ Ziel-Subnetz`)
  - Dual-Status-Karten (Handshake-Alter, RX/TX-Traffic, Tailscale-IP, pro-Route-Freigabestatus)
  - 3-Schritte-Einrichtung inkl. klickbarer Tailscale-Login-URL und Live-Log-Konsole
- **Persistenz:** Alle Konfigurationen (`/config/wg0.conf`, `/config/bridge.json`) und der Tailscale-State (`/config/tailscale`, verlinkt nach `/var/lib/tailscale`) bleiben bei Neustarts erhalten und fahren beim Booten automatisch wieder hoch.

---

## Option 1: Betrieb mit Docker Compose

### Voraussetzungen
- Linux-Host (oder VM / LXC mit `nesting=1`) mit Docker & Docker Compose
- Kernel-Unterstützung für WireGuard (ab Linux 5.6 Standard) und `/dev/net/tun`

### Starten
```bash
docker compose build
docker compose up -d
```

Danach die Web-UI im Browser öffnen:
```
http://<SERVER-IP>:8080
```

Logs prüfen:
```bash
docker compose logs -f
```

---

## Option 2: Nativer Proxmox LXC (Debian 12 Bookworm — empfohlen)

Für Proxmox VE empfiehlt sich der direkte Betrieb in einem unprivilegierten **Debian 12 (Bookworm) LXC** ohne Docker-Overhead (~100–150 MB RAM).

### 1. LXC auf dem Proxmox-Host vorbereiten
Erstelle einen Debian-12-LXC (z. B. 1 vCPU, 512 MB RAM, 4 GB Disk, unprivilegiert) und füge auf dem **Proxmox-Host** in `/etc/pve/lxc/<CTID>.conf` die TUN-Freigabe hinzu:

```ini
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```

Container anschließend neu starten:
```bash
pct reboot <CTID>
```

*(Falls du stattdessen **Docker innerhalb eines Proxmox LXC** nutzen möchtest, aktiviere zusätzlich `features: nesting=1,keyctl=1` im LXC.)*

### 2. TS-WG-Bridge im LXC installieren
Projekt in den LXC kopieren (oder per `git clone` herunterladen) und das Installationsskript ausführen:

```bash
chmod +x proxmox/install-lxc.sh
./proxmox/install-lxc.sh
```

Das Skript richtet `wireguard-tools`, `tailscale`, `systemd` (`ts-wg-bridge.service`), `/config` sowie `net.ipv4.ip_forward=1` ein. Die Web-UI läuft direkt auf `http://<LXC-IP>:8080`.

---

## Schritt-für-Schritt-Inbetriebnahme

1. **FRITZ!Box WireGuard-Config exportieren:**
   In der FRITZ!Box unter *Internet → Freigaben → VPN (WireGuard)* eine Einzelgerät- oder LAN-LAN-Verbindung anlegen und die `.conf`-Datei herunterladen.
2. **Schritt 1 (Web-UI):**
   Die `.conf`-Datei per Drag & Drop hochladen (oder Text einfügen), das automatisch erkannte Ziel-Subnetz prüfen (z. B. `192.168.178.0/24`) und auf **„Speichern & WireGuard starten“** klicken.
3. **Schritt 2 (Web-UI):**
   Auf **„Tailscale verbinden“** klicken. Falls der Knoten noch nicht angemeldet ist, erscheint direkt ein klickbarer Login-Link (`https://login.tailscale.com/a/...`).
4. **Schritt 3 (Tailscale Admin-Konsole):**
   Einmalig in der [Tailscale Admin-Konsole](https://login.tailscale.com/admin/machines) bei der neuen Bridge-Maschine unter **`… → Edit route settings`** das angekündigte Subnetz aktivieren. Die Web-UI zeigt anschließend automatisch **„Freigegeben“** an.

---

## Wichtiger Hinweis zu doppelten Subnetzen

Viele FRITZ!Box-Router nutzen ab Werk das Standard-Subnetz **`192.168.178.0/24`**.
Wenn sich dein Client-Gerät (Laptop/Smartphone) ebenfalls in einem lokalen WLAN mit `192.168.178.0/24` befindet, haben lokale Netzwerkpakete Vorrang vor Tailscale-Subnet-Routen — Geräte im entfernten Netz sind dann nicht eindeutig adressierbar.

**Empfehlung:** Ändere entweder das Heimnetz der entfernten FRITZ!Box (z. B. auf `192.168.179.0/24`) oder dein lokales Heimnetz (z. B. auf `192.168.10.0/24` oder `10.10.0.0/24`), sodass beide Standorte eindeutige Subnetze besitzen.

---

## Danksagung & Lizenzen

- Dieses Projekt steht unter der [MIT-Lizenz](LICENSE).
- Inspiriert durch [TailGuard](https://github.com/juhovh/tailguard) von Juho Vähä-Herttua (MIT License) — insbesondere hinsichtlich der Container-/LXC-Fixes für `wg-quick` & `resolvconf`, TCP-MSS-Clamping, `ethtool` UDP-GRO sowie der Anzeige freigegebener Tailscale-Subnet-Routen. Details und der vollständige Lizenzhinweis befinden sich in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

