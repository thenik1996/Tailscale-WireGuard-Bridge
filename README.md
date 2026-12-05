# Tailscale-WireGuard-Bridge (TS-WG-Bridge)

Ein schlankes Gateway (Docker-Container oder nativer Proxmox Debian 12 LXC) mit moderner Web-UI auf Port **8080**, das ein entferntes **FRITZ!Box-WireGuard-Netzwerk** per automatischer Config-Bereinigung, NAT-Masquerading und Tailscale-Subnet-Routing nahtlos in dein Tailnet durchroutet.

![TS-WG-Bridge Dashboard](docs/screenshots/dashboard-dark.png)

---

## Funktionsumfang

- **Automatische FRITZ!Box `.conf`-Bereinigung:**
  - Entfernt `0.0.0.0/0` und `::/0` aus `[Peer] AllowedIPs` (verhindert, dass der Container- und Tailscale-Traffic in den WireGuard-Tunnel gezogen wird).
  - Leitet das LAN-Subnetz notfalls automatisch aus `[Interface] Address` ab und erlaubt eine manuelle Korrektur in der UI vor dem Tunnelstart.
  - Entfernt bzw. kommentiert `DNS = ...` aus, damit `resolvconf` im Container/LXC nicht abstürzt.
  - Injiziert automatisch `MASQUERADE`-NAT-, `FORWARD`- und TCP-MSS-Clamping-Regeln (`--clamp-mss-to-pmtu` gegen Paketfragmentierung).
- **FRITZ!Box DynDNS-Reresolve:** Hintergrund-Worker löst dynamische Endpoints (z. B. `*.myfritz.net`) alle 60 Sekunden neu auf und aktualisiert WireGuard nach der 24h-Zwangstrennung ohne Tunnel-Neustart.
- **Geführte Web-UI mit 3-Reiter-Navigation (DE/EN, Dark/Light):**
  - **Klare Aufteilung in `Startseite`, `FRITZ!Box` & `Einstellungen`:** Persistente Reiter-Leiste (`#startseite`, `#fritzbox`, `#einstellungen`) statt langer Einseiten-Ansicht.
  - **Portal-Schutz & optionale 2FA:** Passwort-Login (`scrypt` + signierte Session-Cookies), Brute-Force-Schutz sowie optionales TOTP (Authenticator-App mit QR-Code).
  - **Startseite mit Live-Traffic & Infos:** Live-Topologieleiste (`Tailnet ↔ Bridge NAT ↔ WireGuard ↔ Ziel-Subnetz`), Dual-Status-Karten (`RX/TX`, 2-Minuten-Verlaufskurven) sowie kompakte **Gateway- & System-Infos** (Kernel/NAT-Status, Versionen, Update-Hinweis, FRITZ!Box-Kurzstatus & Subnetz-Hinweis).
  - **FRITZ!Box-Reiter (TR-064 & Ping):** Liest über `Hosts:1` (HTTP Digest Auth, Port `49443` HTTPS / `49000` HTTP) automatisch LAN-/WLAN-Geräte aus. **Klickbare IP-Adressen** öffnen die jeweilige Geräte-Weboberfläche direkt per `http://<IP>` im neuen Tab (inkl. separatem Kopieren-Button), ergänzt durch per-Gerät- & manuellen **ICMP-Ping-Test**. Zugangsdaten werden wahlweise **Fernet-verschlüsselt** (`/config/fritzbox.json` + `/config/.fritzbox.key`, `0600`) oder **RAM-only** gehalten.
  - **Einstellungen-Reiter:** WireGuard-`.conf`-Einrichtung, Kernel-/NAT-Diagnose, DynDNS-Prüfung, 1-Klick-Updates (`Tailscale` & `TS-WG-Bridge`), Portal-Sicherheit & Live-Protokoll.
- **Persistenz:** Alle Konfigurationen (`/config/wg0.conf`, `/config/bridge.json`, `/config/auth.json` sowie optional `/config/fritzbox.json` + `/config/.fritzbox.key`) und der Tailscale-State (`/config/tailscale` bzw. `/var/lib/tailscale`) bleiben bei Neustarts erhalten und fahren beim Booten automatisch wieder hoch.

---

## Screenshots

### Startseite: Dashboard, Live-Durchsatz & Gateway-Infos
![Startseite mit Topologie, WireGuard, Tailscale, Live-Durchsatz und Gateway-Infos](docs/screenshots/dashboard-dark.png)

### FRITZ!Box-Reiter: Geräteliste, klickbare IPs & ICMP-Ping-Test
![FRITZ!Box Geräteliste mit Suche, klickbaren IP-Links im neuen Tab und Ping-Test](docs/screenshots/fritzbox-devices.png)

### Einstellungen-Reiter: Einrichtung, System, Updates & Live-Protokoll
![Einstellungen-Reiter mit Setup-Schritten, Systemdiagnose, Updates und Live-Protokoll](docs/screenshots/settings-tab.png)

### Sicherheit & optionale 2-Faktor-Authentifizierung (TOTP)
![Sicherheitsdialog zur Passwortänderung und TOTP-2FA-Einrichtung per QR-Code](docs/screenshots/security-2fa.png)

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

### Ein-Zeilen-Installation direkt auf dem Proxmox-VE-Host (wie bei community-scripts.org)

Führe diesen Befehl **in der Shell deines Proxmox-VE-Hosts** (`root@pve`) aus. Das Skript lädt bei Bedarf das Debian-12-Template, erstellt einen unprivilegierten LXC, trägt automatisch `/dev/net/tun` in `/etc/pve/lxc/<CTID>.conf` ein und installiert `TS-WG-Bridge` vollständig:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/thenik1996/Tailscale-WireGuard-Bridge/main/proxmox/ct-ts-wg-bridge.sh)"
```

*(Für automatische Standardwerte ohne Rückfragen: `DEFAULTS=1 bash -c "$(curl -fsSL https://raw.githubusercontent.com/thenik1996/Tailscale-WireGuard-Bridge/main/proxmox/ct-ts-wg-bridge.sh)"`)*

### Alternative: Manuelle Installation / Update in einem bestehenden Debian-12-LXC

Falls bereits ein Debian-12-LXC existiert, füge auf dem **Proxmox-Host** in `/etc/pve/lxc/<CTID>.conf` die TUN-Freigabe hinzu und starte den LXC mit `pct reboot <CTID>` neu:

```ini
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```

*(Falls du **Docker innerhalb eines Proxmox LXC** nutzen möchtest, aktiviere zusätzlich `features: nesting=1,keyctl=1` im LXC.)*

Anschließend **innerhalb des Debian-12-LXC** den In-LXC-Einzeiler ausführen (funktioniert auch für Updates):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/thenik1996/Tailscale-WireGuard-Bridge/main/proxmox/install-lxc.sh)"
```

Das Skript richtet `wireguard-tools`, `tailscale`, `systemd` (`ts-wg-bridge.service`), `/config` sowie `net.ipv4.ip_forward=1` ein. Die Web-UI läuft direkt auf `http://<LXC-IP>:8080`.

---

## Schritt-für-Schritt-Inbetriebnahme

1. **Erstanmeldung im Portal:**
   Beim ersten Öffnen der Web-UI (`http://<IP>:8080`) vergibst du ein Admin-Passwort (mind. 8 Zeichen). Optional kannst du anschließend oben über das Schloss-Symbol (**Sicherheit & 2-Faktor-Schutz**) eine Authenticator-App (TOTP) aktivieren.
   *(Passwort vergessen? Auf dem Host `/config/auth.json` löschen und den Container/Dienst neu starten.)*
2. **FRITZ!Box WireGuard-Config exportieren:**
   In der FRITZ!Box unter *Internet → Freigaben → VPN (WireGuard)* eine Einzelgerät- oder LAN-LAN-Verbindung anlegen und die `.conf`-Datei herunterladen.
3. **Schritt 1 (Reiter „Einstellungen“):**
   Im Reiter **Einstellungen** die `.conf`-Datei per Drag & Drop hochladen (oder Text einfügen), das automatisch erkannte Ziel-Subnetz prüfen (z. B. `192.168.178.0/24`) und auf **„Speichern & WireGuard starten“** klicken.
4. **Schritt 2 (Reiter „Einstellungen“ oder Startseite):**
   Auf **„Tailscale verbinden“** klicken. Falls der Knoten noch nicht angemeldet ist, erscheint direkt ein klickbarer Login-Link (`https://login.tailscale.com/a/...`).
5. **Schritt 3 (Tailscale Admin-Konsole):**
   Einmalig in der [Tailscale Admin-Konsole](https://login.tailscale.com/admin/machines) bei der neuen Bridge-Maschine unter **`… → Edit route settings`** das angekündigte Subnetz aktivieren. Die **Startseite** zeigt anschließend automatisch **„Bridge aktiv“** und **„Freigegeben“** an.
6. **(Optional) FRITZ!Box Heimnetz & Ping-Test (Reiter „FRITZ!Box“):**
   In der FRITZ!Box unter *Heimnetz → Netzwerk → Netzwerkeinstellungen* sicherstellen, dass **„Zugriff für Anwendungen zulassen“** (TR-064) aktiviert ist (empfohlen: separater FRITZ!Box-Benutzer mit Heimnetz-Rechten). Danach im Reiter **FRITZ!Box** die FRITZ!Box-IP sowie Zugangsdaten eintragen, optional zwischen verschlüsselter Speicherung und RAM-only wählen, erkannte Geräte-IPs direkt per Klick im neuen Tab öffnen oder die Erreichbarkeit mit **Ping** prüfen.

---

## Wichtiger Hinweis zu doppelten Subnetzen

Viele FRITZ!Box-Router nutzen ab Werk das Standard-Subnetz **`192.168.178.0/24`**.
Wenn sich dein Client-Gerät (Laptop/Smartphone) ebenfalls in einem lokalen WLAN mit `192.168.178.0/24` befindet, haben lokale Netzwerkpakete Vorrang vor Tailscale-Subnet-Routen — Geräte im entfernten Netz sind dann nicht eindeutig adressierbar.

**Empfehlung:** Ändere entweder das Heimnetz der entfernten FRITZ!Box (z. B. auf `192.168.179.0/24`) oder dein lokales Heimnetz (z. B. auf `192.168.10.0/24` oder `10.10.0.0/24`), sodass beide Standorte eindeutige Subnetze besitzen.

---

## Danksagung & Lizenzen

- Dieses Projekt steht unter der [MIT-Lizenz](LICENSE).
- Inspiriert durch [TailGuard](https://github.com/juhovh/tailguard) von Juho Vähä-Herttua (MIT License) — insbesondere hinsichtlich der Container-/LXC-Fixes für `wg-quick` & `resolvconf`, TCP-MSS-Clamping, `ethtool` UDP-GRO sowie der Anzeige freigegebener Tailscale-Subnet-Routen. Details und der vollständige Lizenzhinweis befinden sich in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

