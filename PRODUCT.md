# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

FastAPI + Uvicorn (Python 3.11+ on Debian Bookworm / Proxmox LXC) serving a zero-build single-page HTML5 + TailwindCSS (CDN) + Vanilla JS interface.

## Users

Homelab, Proxmox, and FRITZ!Box administrators who want to expose a remote FRITZ!Box LAN (via WireGuard) into their Tailscale tailnet without installing Tailscale on the FRITZ!Box itself.

## Product Purpose

Provide a single-screen gateway control plane on port `8080` to upload and sanitize FRITZ!Box WireGuard `.conf` files safely (stripping `0.0.0.0/0`, `::/0`, and conflicting `DNS` entries, injecting NAT masquerading and MSS clamping), authenticate and advertise subnet routes via Tailscale, verify route approval, monitor tunnel health, and inspect live logs.

## Positioning

Combines FRITZ!Box-specific `.conf` sanitization and DynDNS re-resolution with real-time Tailscale route-approval tracking and Proxmox LXC compatibility in one self-contained appliance.

## Operating Context

Accessed via local LAN or Tailscale IP over desktop or mobile browsers, typically in dark environments (homelab consoles), requiring immediate clarity on tunnel state, handshake freshness, route approval, and actionable error logs.

## Capabilities and Constraints

- Default UI language is German with an instant DE/EN toggle.
- Dark mode default with optional light mode toggle.
- No login screen inside the app (intended for trusted LAN/Tailnet administration).
- Must work cleanly with zero Node/npm build step inside `debian:bookworm-slim` and Debian 12 Proxmox LXC.
- Sensitive WireGuard keys (`PrivateKey`, `PresharedKey`) must always be redacted in UI previews.

## Product Principles

1. Status clarity before controls: show WireGuard, NAT bridge, and Tailscale readiness at a glance.
2. Safe by default: never allow `0.0.0.0/0` or conflicting DNS entries to hijack the container network.
3. Guided recovery: surface exact next steps (login URL, Tailscale Admin route approval, LXC TUN errors) inline.
