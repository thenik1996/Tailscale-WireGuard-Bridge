# Third-Party Notices & Attributions

Dieses Projekt (**Tailscale-WireGuard-Bridge / TS-WG-Bridge**) ist eine eigenständige Implementierung in Python (FastAPI) und HTML/JS für Docker und Debian 12 Proxmox LXC. Einzelne Container-Resilienz-Snippets und Netzwerk-Ideen wurden aus dem Open-Source-Projekt **TailGuard** übernommen bzw. davon inspiriert.

---

## TailGuard (`github.com/juhovh/tailguard`)

- **Verwendete Teile:**
  - `sed`-Patch-Snippets für `/usr/bin/wg-quick` (`src_valid_mark`-Prüfung) und `/usr/sbin/resolvconf` (`RESTARTCMD="true"`) in `Dockerfile` und `proxmox/install-lxc.sh`
  - Architektonische Inspiration für TCP-MSS-Clamping (`--clamp-mss-to-pmtu`), Prüfung der Tailscale-Routenfreigabe, `ethtool` UDP-GRO-Tuning und periodisches Endpoint-DNS-Reresolve
- **Lizenz:** MIT License
- **Original-Repository:** https://github.com/juhovh/tailguard

```text
MIT License

Copyright (c) 2025-2026 Juho Vähä-Herttua

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
