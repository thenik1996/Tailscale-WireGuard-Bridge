"""Bridge orchestration for WireGuard, Tailscale, DynDNS reresolve, and diagnostics."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from app.wg_config import (
    NAT_POSTDOWN_RULE,
    NAT_POSTUP_RULE,
    ParsedWireGuardConfig,
    redact_wireguard_config,
    sanitize_wireguard_config,
    validate_subnet_list,
)

logger = logging.getLogger("ts_wg_bridge")

_AUTH_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    async def run(self, args: list[str], timeout: float = 15.0) -> CommandResult: ...

    async def start_stream(self, args: list[str]) -> asyncio.subprocess.Process: ...


class SubprocessRunner:
    """Default async subprocess runner executing Linux networking tools."""

    async def run(self, args: list[str], timeout: float = 15.0) -> CommandResult:
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return CommandResult(returncode=127, stdout="", stderr=f"Befehl nicht gefunden: {args[0]}")

        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return CommandResult(returncode=124, stdout="", stderr=f"Timeout nach {timeout:.0f}s: {' '.join(args)}")

        return CommandResult(
            returncode=proc.returncode or 0,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
        )

    async def start_stream(self, args: list[str]) -> asyncio.subprocess.Process:
        return await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )


def format_bytes(num_bytes: int) -> str:
    """Format byte counts into readable IEC units."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def format_rate(bytes_per_sec: float) -> str:
    """Format throughput in Bytes/s cleanly for human display."""
    val = max(0.0, float(bytes_per_sec))
    if val < 1024.0:
        return f"{int(round(val))} B/s"
    if val < 1024.0 * 1024.0:
        return f"{val / 1024.0:.1f} KB/s"
    return f"{val / (1024.0 * 1024.0):.2f} MB/s"


def parse_semver(version_str: str | None) -> tuple[int, ...]:
    """Parse a semantic version like 'v1.2.0' or '1.92.1-t123' into a comparable tuple."""
    if not version_str:
        return ()
    core = version_str.strip().lstrip("vV").split("-", 1)[0].split("+", 1)[0]
    parts: list[int] = []
    for token in core.split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def get_bridge_version() -> str:
    """Read local TS-WG-Bridge version from VERSION file."""
    version_file = Path(__file__).resolve().parent.parent / "VERSION"
    try:
        val = version_file.read_text(encoding="utf-8").strip()
        if val:
            return val
    except OSError:
        pass
    return "1.2.0"


class HttpJsonFetcher(Protocol):
    async def get_json(self, url: str, timeout: float = 5.0) -> dict | list: ...


class UrllibJsonFetcher:
    """Default async JSON fetcher using stdlib urllib in a worker thread."""

    async def get_json(self, url: str, timeout: float = 5.0) -> dict | list:
        def _fetch() -> dict | list:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": f"TS-WG-Bridge/{get_bridge_version()}",
                    "Accept": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))

        return await asyncio.to_thread(_fetch)


class TrafficTracker:
    """Lightweight kernel counter reader (/sys/class/net/*/statistics) for live throughput."""

    def __init__(
        self,
        wg_interface: str = "wg0",
        ts_interface: str = "tailscale0",
        sys_net_dir: Path | str = "/sys/class/net",
        maxlen: int = 60,
    ) -> None:
        self.wg_interface = wg_interface
        self.ts_interface = ts_interface
        self.sys_net_dir = Path(sys_net_dir)
        self._history: deque[dict] = deque(maxlen=maxlen)
        self._last_sample: dict[str, tuple[float, int, int]] = {}
        self._latest_rates: dict[str, tuple[int, int]] = {
            wg_interface: (0, 0),
            ts_interface: (0, 0),
        }

    def _read_counters(self, iface: str) -> tuple[int, int] | None:
        stats_dir = self.sys_net_dir / iface / "statistics"
        try:
            rx = int((stats_dir / "rx_bytes").read_text(encoding="utf-8").strip())
            tx = int((stats_dir / "tx_bytes").read_text(encoding="utf-8").strip())
            return rx, tx
        except (OSError, ValueError):
            return None

    def sample(self, now_monotonic: float | None = None, now_epoch_ms: int | None = None) -> dict:
        now_m = time.monotonic() if now_monotonic is None else now_monotonic
        ts_ms = int(time.time() * 1000) if now_epoch_ms is None else now_epoch_ms

        for iface in (self.wg_interface, self.ts_interface):
            counters = self._read_counters(iface)
            if counters is None:
                self._last_sample.pop(iface, None)
                self._latest_rates[iface] = (0, 0)
                continue

            rx, tx = counters
            prev = self._last_sample.get(iface)
            if prev is not None:
                prev_t, prev_rx, prev_tx = prev
                dt = max(0.25, now_m - prev_t)
                rx_bps = int(max(0, rx - prev_rx) / dt) if rx >= prev_rx else 0
                tx_bps = int(max(0, tx - prev_tx) / dt) if tx >= prev_tx else 0
                self._latest_rates[iface] = (rx_bps, tx_bps)
            else:
                self._latest_rates[iface] = (0, 0)

            self._last_sample[iface] = (now_m, rx, tx)

        wg_rx, wg_tx = self._latest_rates.get(self.wg_interface, (0, 0))
        ts_rx, ts_tx = self._latest_rates.get(self.ts_interface, (0, 0))
        point = {
            "t": ts_ms,
            "wg_rx_bps": wg_rx,
            "wg_tx_bps": wg_tx,
            "ts_rx_bps": ts_rx,
            "ts_tx_bps": ts_tx,
        }
        self._history.append(point)
        return point

    def snapshot(self) -> dict:
        wg_rx, wg_tx = self._latest_rates.get(self.wg_interface, (0, 0))
        ts_rx, ts_tx = self._latest_rates.get(self.ts_interface, (0, 0))
        return {
            "sample_interval_seconds": 2,
            "wg": {
                "rx_bps": wg_rx,
                "tx_bps": wg_tx,
                "rx_rate_human": format_rate(wg_rx),
                "tx_rate_human": format_rate(wg_tx),
            },
            "ts": {
                "rx_bps": ts_rx,
                "tx_bps": ts_tx,
                "rx_rate_human": format_rate(ts_rx),
                "tx_rate_human": format_rate(ts_tx),
            },
            "history": list(self._history),
        }


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class BridgeLogBuffer:
    """Thread/async-safe bounded log buffer for UI live console."""

    def __init__(self, maxlen: int = 300) -> None:
        self._entries: deque[dict] = deque(maxlen=maxlen)
        self._counter = 0

    def add(self, level: str, source: str, message: str) -> None:
        clean = message.strip()
        if not clean:
            return
        self._counter += 1
        entry = {
            "id": self._counter,
            "timestamp": _utc_now_iso(),
            "level": level.upper(),
            "source": source,
            "message": clean,
        }
        self._entries.append(entry)
        py_level = getattr(logging, level.upper(), logging.INFO)
        logger.log(py_level, "[%s] %s", source, clean)

    def list(self, source: str | None = None, level: str | None = None, limit: int = 150) -> list[dict]:
        items = list(self._entries)
        if source and source != "all":
            items = [e for e in items if e["source"] == source]
        if level and level != "all":
            items = [e for e in items if e["level"] == level.upper()]
        if limit > 0:
            items = items[-limit:]
        return items

    def clear(self) -> None:
        self._entries.clear()


class BridgeManager:
    """Coordinates WireGuard, Tailscale, DynDNS reresolve, and runtime diagnostics."""

    def __init__(
        self,
        config_dir: Path | str | None = None,
        wg_interface: str | None = None,
        ts_interface: str | None = None,
        ts_socket: str | None = None,
        ts_hostname: str | None = None,
        runner: CommandRunner | None = None,
        http_fetcher: HttpJsonFetcher | None = None,
        sys_net_dir: Path | str = "/sys/class/net",
    ) -> None:
        self.config_dir = Path(config_dir or os.getenv("CONFIG_DIR", "/config"))
        self.wg_interface = wg_interface or os.getenv("WG_INTERFACE", "wg0")
        self.ts_interface = ts_interface or os.getenv("TS_DEVICE", "tailscale0")
        self.ts_socket = ts_socket or os.getenv("TS_SOCKET", "/var/run/tailscale/tailscaled.sock")
        self.ts_hostname = ts_hostname or os.getenv("TS_HOSTNAME", "ts-wg-bridge")
        self.runner: CommandRunner = runner or SubprocessRunner()
        self.http_fetcher: HttpJsonFetcher = http_fetcher or UrllibJsonFetcher()

        self.wg_conf_path = self.config_dir / f"{self.wg_interface}.conf"
        self.meta_path = self.config_dir / "bridge.json"

        self.logs = BridgeLogBuffer()
        self.traffic = TrafficTracker(
            wg_interface=self.wg_interface,
            ts_interface=self.ts_interface,
            sys_net_dir=sys_net_dir,
        )
        self._wg_lock = asyncio.Lock()
        self._ts_lock = asyncio.Lock()
        self._update_lock = asyncio.Lock()
        self._cached_auth_url: str | None = None
        self._last_dns_check_at: str | None = None
        self._last_dns_resolved_ip: str | None = None
        self._bg_login_task: asyncio.Task | None = None
        self._bg_update_task: asyncio.Task | None = None
        self._cached_ts_version: str | None = None
        self._cached_update_check: dict | None = None
        self._cached_update_checked_monotonic: float = 0.0
        self._update_job: dict = {
            "running": False,
            "target": None,
            "status": "idle",
            "last_message": None,
            "finished_at": None,
        }

    def _ts_cmd(self, *args: str) -> list[str]:
        return ["tailscale", f"--socket={self.ts_socket}", *args]

    def _load_meta(self) -> dict:
        if not self.meta_path.exists():
            return {}
        try:
            return json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_meta(self, data: dict) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.meta_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.meta_path)

    def _write_wg_conf_atomic(self, content: str) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.wg_conf_path.with_suffix(".conf.tmp")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.wg_conf_path)

    async def _is_wg_interface_up(self) -> bool:
        res = await self.runner.run(["ip", "link", "show", self.wg_interface], timeout=5.0)
        return res.returncode == 0

    def _meta_from_parsed(self, parsed: ParsedWireGuardConfig) -> dict:
        return {
            "target_subnets": parsed.target_subnets,
            "interface_addresses": parsed.interface_addresses,
            "endpoint_raw": parsed.endpoint_raw,
            "endpoint_host": parsed.endpoint_host,
            "endpoint_port": parsed.endpoint_port,
            "peer_public_key": parsed.peer_public_key,
            "sanitization": parsed.report.to_dict(),
            "updated_at": _utc_now_iso(),
        }

    def _ensure_meta(self) -> dict:
        meta = self._load_meta()
        if meta or not self.wg_conf_path.exists():
            return meta
        try:
            parsed = sanitize_wireguard_config(self.wg_conf_path.read_text(encoding="utf-8"))
            meta = self._meta_from_parsed(parsed)
            self._save_meta(meta)
            return meta
        except Exception:
            return {}

    async def upload_wg_config(
        self,
        raw_text: str,
        override_subnets: list[str] | str | None = None,
    ) -> dict:
        async with self._wg_lock:
            parsed = sanitize_wireguard_config(raw_text, override_subnets=override_subnets)
            was_up = await self._is_wg_interface_up()
            if was_up:
                await self._wg_down_unlocked()

            self._write_wg_conf_atomic(parsed.sanitized_config)
            meta = self._meta_from_parsed(parsed)
            self._save_meta(meta)

            self.logs.add(
                "INFO",
                "wg",
                f"WireGuard-Konfiguration gespeichert ({self.wg_conf_path}). "
                f"Ziel-Subnetze: {', '.join(parsed.target_subnets)}",
            )
            if parsed.report.removed_default_routes:
                self.logs.add(
                    "INFO",
                    "wg",
                    f"Default-Routen aus AllowedIPs entfernt: {', '.join(parsed.report.removed_default_routes)}",
                )
            if parsed.report.removed_dns:
                self.logs.add(
                    "INFO",
                    "wg",
                    f"DNS-Eintrag entfernt ({', '.join(parsed.report.removed_dns)}), um resolvconf-Konflikte zu vermeiden.",
                )

            return {
                "target_subnets": parsed.target_subnets,
                "endpoint_raw": parsed.endpoint_raw,
                "endpoint_host": parsed.endpoint_host,
                "endpoint_port": parsed.endpoint_port,
                "interface_addresses": parsed.interface_addresses,
                "sanitization": parsed.report.to_dict(),
                "redacted_config": redact_wireguard_config(parsed.sanitized_config),
                "was_running": was_up,
            }

    async def update_target_subnets(self, subnets: list[str] | str) -> dict:
        async with self._wg_lock:
            if not self.wg_conf_path.exists():
                raise FileNotFoundError("Keine WireGuard-Konfiguration vorhanden.")
            validated = validate_subnet_list(subnets)
            raw = self.wg_conf_path.read_text(encoding="utf-8")
            parsed = sanitize_wireguard_config(raw, override_subnets=validated)
            was_up = await self._is_wg_interface_up()
            if was_up:
                await self._wg_down_unlocked()

            self._write_wg_conf_atomic(parsed.sanitized_config)
            meta = self._meta_from_parsed(parsed)
            self._save_meta(meta)
            self.logs.add("INFO", "wg", f"Ziel-Subnetze aktualisiert: {', '.join(validated)}")

            if was_up:
                await self._wg_up_unlocked()

            return {
                "target_subnets": parsed.target_subnets,
                "restarted": was_up,
                "redacted_config": redact_wireguard_config(parsed.sanitized_config),
            }

    async def _wg_up_unlocked(self) -> dict:
        if not self.wg_conf_path.exists():
            raise FileNotFoundError("Keine /config/wg0.conf gefunden. Bitte zuerst in Schritt 1 hochladen.")

        os.chmod(self.wg_conf_path, 0o600)
        if await self._is_wg_interface_up():
            self.logs.add("INFO", "wg", f"Interface {self.wg_interface} war bereits aktiv — starte neu.")
            await self._wg_down_unlocked()

        res = await self.runner.run(["wg-quick", "up", str(self.wg_conf_path)], timeout=20.0)
        combined = "\n".join(part for part in (res.stdout.strip(), res.stderr.strip()) if part)
        if res.returncode != 0:
            self.logs.add("ERROR", "wg", f"wg-quick up fehlgeschlagen: {combined}")
            raise RuntimeError(combined or "wg-quick up fehlgeschlagen")

        self.logs.add("INFO", "wg", f"WireGuard-Tunnel {self.wg_interface} gestartet.")
        return {"ok": True, "output": combined}

    async def _wg_down_unlocked(self) -> dict:
        if not await self._is_wg_interface_up():
            return {"ok": True, "output": "Interface ist bereits getrennt."}
        if not self.wg_conf_path.exists():
            res = await self.runner.run(["ip", "link", "delete", "dev", self.wg_interface], timeout=10.0)
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or "Interface konnte nicht entfernt werden")
            self.logs.add("INFO", "wg", f"Interface {self.wg_interface} entfernt.")
            return {"ok": True, "output": res.stdout.strip()}

        res = await self.runner.run(["wg-quick", "down", str(self.wg_conf_path)], timeout=20.0)
        combined = "\n".join(part for part in (res.stdout.strip(), res.stderr.strip()) if part)
        if res.returncode != 0:
            self.logs.add("ERROR", "wg", f"wg-quick down fehlgeschlagen: {combined}")
            raise RuntimeError(combined or "wg-quick down fehlgeschlagen")

        self.logs.add("INFO", "wg", f"WireGuard-Tunnel {self.wg_interface} getrennt.")
        return {"ok": True, "output": combined}

    async def wg_up(self) -> dict:
        async with self._wg_lock:
            return await self._wg_up_unlocked()

    async def wg_down(self) -> dict:
        async with self._wg_lock:
            return await self._wg_down_unlocked()

    async def wg_restart(self) -> dict:
        async with self._wg_lock:
            await self._wg_down_unlocked()
            return await self._wg_up_unlocked()

    async def wg_delete_config(self) -> dict:
        async with self._wg_lock:
            if await self._is_wg_interface_up():
                try:
                    await self._wg_down_unlocked()
                except Exception as exc:
                    self.logs.add("WARN", "wg", f"Tunnel beim Zuruecksetzen nicht sauber beendet: {exc}")
            removed_files: list[str] = []
            for path in (self.wg_conf_path, self.meta_path):
                if path.exists():
                    path.unlink()
                    removed_files.append(str(path))
            self._last_dns_resolved_ip = None
            self._last_dns_check_at = None
            self.logs.add("INFO", "wg", "WireGuard-Konfiguration zurueckgesetzt und geloescht.")
            return {"ok": True, "removed": removed_files}

    def get_wg_config_preview(self) -> dict:
        meta = self._ensure_meta()
        if not self.wg_conf_path.exists():
            return {"exists": False, "redacted_config": None, "meta": meta}
        raw = self.wg_conf_path.read_text(encoding="utf-8")
        return {
            "exists": True,
            "path": str(self.wg_conf_path),
            "redacted_config": redact_wireguard_config(raw),
            "meta": meta,
        }

    async def get_wg_status(self) -> dict:
        meta = self._ensure_meta()
        has_config = self.wg_conf_path.exists()
        interface_up = await self._is_wg_interface_up()

        base = {
            "has_config": has_config,
            "interface": self.wg_interface,
            "interface_up": interface_up,
            "connected": False,
            "handshake_state": "offline",
            "target_subnets": meta.get("target_subnets", []),
            "interface_addresses": meta.get("interface_addresses", []),
            "configured_endpoint": meta.get("endpoint_raw"),
            "endpoint_host": meta.get("endpoint_host"),
            "endpoint_port": meta.get("endpoint_port"),
            "resolved_endpoint": None,
            "last_dns_check_at": self._last_dns_check_at,
            "last_dns_resolved_ip": self._last_dns_resolved_ip,
            "public_key": None,
            "listen_port": None,
            "peers": [],
            "latest_handshake_iso": None,
            "latest_handshake_ago_seconds": None,
            "rx_bytes": 0,
            "tx_bytes": 0,
            "rx_human": "0 B",
            "tx_human": "0 B",
            "sanitization": meta.get("sanitization", {}),
            "error": None,
        }

        if not interface_up:
            return base

        res = await self.runner.run(["wg", "show", self.wg_interface, "dump"], timeout=5.0)
        if res.returncode != 0:
            base["error"] = res.stderr.strip() or "wg show fehlgeschlagen"
            return base

        lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
        if not lines:
            return base

        iface_cols = lines[0].split("\t")
        if len(iface_cols) >= 4:
            # iface_cols[0] is PrivateKey — deliberately never exposed
            base["public_key"] = iface_cols[1] if iface_cols[1] != "(none)" else None
            try:
                base["listen_port"] = int(iface_cols[2])
            except ValueError:
                base["listen_port"] = None

        now = int(time.time())
        peers = []
        total_rx = 0
        total_tx = 0
        freshest_handshake = 0

        for peer_line in lines[1:]:
            cols = peer_line.split("\t")
            if len(cols) < 8:
                continue
            pub_key = cols[0]
            # cols[1] is preshared-key — never exposed
            endpoint = None if cols[2] in ("", "(none)") else cols[2]
            allowed_ips = [] if cols[3] in ("", "(none)") else [ip.strip() for ip in cols[3].split(",") if ip.strip()]
            try:
                handshake_epoch = int(cols[4])
            except ValueError:
                handshake_epoch = 0
            try:
                rx_b = int(cols[5])
            except ValueError:
                rx_b = 0
            try:
                tx_b = int(cols[6])
            except ValueError:
                tx_b = 0
            keepalive = None if cols[7] in ("", "off", "0") else cols[7]

            total_rx += rx_b
            total_tx += tx_b
            if handshake_epoch > freshest_handshake:
                freshest_handshake = handshake_epoch

            ago = max(0, now - handshake_epoch) if handshake_epoch > 0 else None
            iso = (
                datetime.fromtimestamp(handshake_epoch, tz=timezone.utc).isoformat()
                if handshake_epoch > 0
                else None
            )
            peers.append(
                {
                    "public_key": pub_key,
                    "endpoint": endpoint,
                    "allowed_ips": allowed_ips,
                    "latest_handshake_epoch": handshake_epoch,
                    "latest_handshake_iso": iso,
                    "latest_handshake_ago_seconds": ago,
                    "rx_bytes": rx_b,
                    "tx_bytes": tx_b,
                    "rx_human": format_bytes(rx_b),
                    "tx_human": format_bytes(tx_b),
                    "persistent_keepalive": keepalive,
                }
            )

        base["peers"] = peers
        base["rx_bytes"] = total_rx
        base["tx_bytes"] = total_tx
        base["rx_human"] = format_bytes(total_rx)
        base["tx_human"] = format_bytes(total_tx)
        if peers and peers[0]["endpoint"]:
            base["resolved_endpoint"] = peers[0]["endpoint"]

        if freshest_handshake > 0:
            ago = max(0, now - freshest_handshake)
            base["latest_handshake_ago_seconds"] = ago
            base["latest_handshake_iso"] = datetime.fromtimestamp(freshest_handshake, tz=timezone.utc).isoformat()
            if ago <= 180:
                base["connected"] = True
                base["handshake_state"] = "active"
            else:
                base["connected"] = False
                base["handshake_state"] = "stale"
        else:
            base["handshake_state"] = "waiting"
            base["connected"] = False

        return base

    async def reresolve_endpoint_dns(self, force: bool = False) -> dict:
        """Re-resolve WireGuard endpoint hostname (e.g. myfritz.net after 24h IP change)."""
        meta = self._ensure_meta()
        host = meta.get("endpoint_host")
        port = meta.get("endpoint_port")
        pubkey = meta.get("peer_public_key")

        if not host or not port:
            return {"checked": False, "reason": "Kein Endpoint konfiguriert"}

        try:
            ipaddress.ip_address(host)
            return {"checked": False, "reason": "Endpoint ist bereits eine statische IP-Adresse"}
        except ValueError:
            pass

        if not await self._is_wg_interface_up():
            return {"checked": False, "reason": "WireGuard-Interface ist nicht aktiv"}

        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        except socket.gaierror as exc:
            self._last_dns_check_at = _utc_now_iso()
            if force:
                self.logs.add("WARN", "dns", f"DNS-Aufloesung fuer {host} fehlgeschlagen: {exc}")
            return {"checked": True, "updated": False, "error": str(exc)}

        if not infos:
            return {"checked": True, "updated": False, "error": "Keine DNS-Adresse erhalten"}

        # Prefer IPv4 if available, else first resolved address
        ipv4_addrs = [info[4][0] for info in infos if info[0] == socket.AF_INET]
        resolved_ip = ipv4_addrs[0] if ipv4_addrs else infos[0][4][0]
        formatted_endpoint = f"[{resolved_ip}]:{port}" if ":" in resolved_ip else f"{resolved_ip}:{port}"
        self._last_dns_check_at = _utc_now_iso()
        self._last_dns_resolved_ip = resolved_ip

        # Compare against current live endpoint
        ep_res = await self.runner.run(["wg", "show", self.wg_interface, "endpoints"], timeout=5.0)
        current_ep = None
        if ep_res.returncode == 0:
            for line in ep_res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    if not pubkey:
                        pubkey = parts[0].strip()
                    current_ep = parts[1].strip()
                    break

        if not pubkey:
            return {"checked": True, "updated": False, "resolved_ip": resolved_ip}

        if current_ep != formatted_endpoint or force:
            upd = await self.runner.run(
                ["wg", "set", self.wg_interface, "peer", pubkey, "endpoint", formatted_endpoint],
                timeout=5.0,
            )
            if upd.returncode == 0:
                if current_ep != formatted_endpoint:
                    self.logs.add(
                        "INFO",
                        "dns",
                        f"FRITZ!Box DynDNS-IP aktualisiert: {host} -> {formatted_endpoint} (vorher {current_ep})",
                    )
                elif force:
                    self.logs.add("INFO", "dns", f"Endpoint DNS geprueft: {host} -> {formatted_endpoint}")
                return {"checked": True, "updated": current_ep != formatted_endpoint, "endpoint": formatted_endpoint}
            self.logs.add("WARN", "dns", f"wg set endpoint fehlgeschlagen: {upd.stderr.strip()}")
            return {"checked": True, "updated": False, "error": upd.stderr.strip()}

        return {"checked": True, "updated": False, "endpoint": formatted_endpoint}

    async def _get_ts_advertised_prefs(self) -> list[str]:
        res = await self.runner.run(self._ts_cmd("debug", "prefs"), timeout=5.0)
        if res.returncode != 0 or not res.stdout.strip():
            return []
        try:
            prefs = json.loads(res.stdout)
        except json.JSONDecodeError:
            return []
        routes = prefs.get("AdvertiseRoutes") or []
        return [str(r) for r in routes if r not in ("0.0.0.0/0", "::/0")]

    async def _get_ts_cli_version(self) -> str | None:
        res = await self.runner.run(self._ts_cmd("version"), timeout=3.0)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        first_line = res.stdout.strip().splitlines()[0].strip()
        if not first_line:
            return None
        return first_line.split()[0].split("-")[0]

    async def get_ts_status(self) -> dict:
        meta = self._ensure_meta()
        res = await self.runner.run(self._ts_cmd("status", "--json"), timeout=5.0)
        if res.returncode != 0:
            cli_ver = self._cached_ts_version or await self._get_ts_cli_version()
            if cli_ver:
                self._cached_ts_version = cli_ver
            return {
                "available": False,
                "backend_state": "Unavailable",
                "connected": False,
                "needs_login": False,
                "auth_url": self._cached_auth_url,
                "version": cli_ver,
                "ipv4": None,
                "ipv6": None,
                "hostname": self.ts_hostname,
                "dns_name": None,
                "tailnet_name": None,
                "user_login": None,
                "advertised_routes": [],
                "route_statuses": [],
                "all_routes_approved": False,
                "admin_console_url": "https://login.tailscale.com/admin/machines",
                "error": res.stderr.strip() or "tailscaled nicht erreichbar",
            }

        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            return {
                "available": False,
                "backend_state": "Error",
                "connected": False,
                "needs_login": False,
                "auth_url": self._cached_auth_url,
                "version": self._cached_ts_version,
                "error": f"Ungueltige tailscale JSON-Ausgabe: {exc}",
            }

        raw_ver = (data.get("Version") or "").strip()
        ts_version = raw_ver.split("-")[0] if raw_ver else (self._cached_ts_version or await self._get_ts_cli_version())
        if ts_version:
            self._cached_ts_version = ts_version

        backend_state = data.get("BackendState") or "Unknown"
        auth_url = data.get("AuthURL") or None
        if backend_state == "Running":
            self._cached_auth_url = None
            auth_url = None
        elif auth_url:
            self._cached_auth_url = auth_url
        else:
            auth_url = self._cached_auth_url

        self_node = data.get("Self") or {}
        ips = self_node.get("TailscaleIPs") or []
        ipv4 = next((ip for ip in ips if ":" not in ip), None)
        ipv6 = next((ip for ip in ips if ":" in ip), None)

        dns_name = (self_node.get("DNSName") or "").rstrip(".")
        hostname = self_node.get("HostName") or (dns_name.split(".")[0] if dns_name else self.ts_hostname)
        tailnet = (data.get("CurrentTailnet") or {}).get("Name")

        user_login = None
        user_id = self_node.get("UserID")
        users_map = data.get("User") or {}
        if user_id is not None and str(user_id) in users_map:
            u = users_map[str(user_id)]
            user_login = u.get("LoginName") or u.get("DisplayName")

        approved_set = set(self_node.get("PrimaryRoutes") or []) | set(self_node.get("AllowedIPs") or [])
        advertised_prefs = await self._get_ts_advertised_prefs()
        # Fallback if debug prefs didn't list them yet while NeedsLogin
        if not advertised_prefs and backend_state in ("Running", "NeedsLogin", "Starting"):
            advertised_prefs = meta.get("target_subnets", []) if backend_state == "Running" else advertised_prefs

        route_statuses = [
            {
                "route": route,
                "approved": route in approved_set,
            }
            for route in advertised_prefs
        ]
        all_routes_approved = bool(route_statuses) and all(r["approved"] for r in route_statuses)

        return {
            "available": True,
            "backend_state": backend_state,
            "connected": backend_state == "Running",
            "needs_login": backend_state == "NeedsLogin",
            "auth_url": auth_url,
            "version": ts_version,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "hostname": hostname,
            "dns_name": dns_name or None,
            "tailnet_name": tailnet,
            "user_login": user_login,
            "advertised_routes": advertised_prefs,
            "route_statuses": route_statuses,
            "all_routes_approved": all_routes_approved,
            "admin_console_url": "https://login.tailscale.com/admin/machines",
            "error": None,
        }

    async def _watch_tailscale_login_proc(self, proc: asyncio.subprocess.Process) -> None:
        """Consume remaining output of `tailscale up` until login finishes."""
        try:
            assert proc.stdout is not None
            while True:
                line_b = await proc.stdout.readline()
                if not line_b:
                    break
                line = line_b.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                url_match = _AUTH_URL_RE.search(line)
                if url_match:
                    self._cached_auth_url = url_match.group(0)
                self.logs.add("INFO", "ts", line)
            rc = await proc.wait()
            if rc == 0:
                self._cached_auth_url = None
                self.logs.add("INFO", "ts", "Tailscale-Anmeldung abgeschlossen und Tunnel aktiv.")
            else:
                self.logs.add("WARN", "ts", f"Tailscale-Anmeldeprozess beendet (Code {rc}).")
        except asyncio.CancelledError:
            if proc.returncode is None:
                proc.terminate()
            raise
        except Exception as exc:
            self.logs.add("WARN", "ts", f"Fehler im Login-Monitor: {exc}")

    async def connect_tailscale(
        self,
        routes: list[str] | str | None = None,
        hostname: str | None = None,
    ) -> dict:
        async with self._ts_lock:
            meta = self._ensure_meta()
            if routes is not None:
                target_routes = validate_subnet_list(routes)
            elif meta.get("target_subnets"):
                target_routes = validate_subnet_list(meta["target_subnets"])
            else:
                raise ValueError(
                    "Kein Ziel-Subnetz bekannt. Bitte zuerst in Schritt 1 eine WireGuard-Konfiguration laden."
                )

            if self._bg_login_task and not self._bg_login_task.done():
                self._bg_login_task.cancel()
                try:
                    await self._bg_login_task
                except BaseException:
                    pass

            routes_arg = ",".join(target_routes)
            args = self._ts_cmd("up", f"--advertise-routes={routes_arg}", "--accept-dns=false")
            chosen_host = (hostname or self.ts_hostname or "").strip()
            if chosen_host:
                args.append(f"--hostname={chosen_host}")

            self.logs.add("INFO", "ts", f"Starte Tailscale mit Subnet-Routing: {routes_arg} (--accept-dns=false)")
            try:
                proc = await self.runner.start_stream(args)
            except FileNotFoundError as exc:
                self.logs.add("ERROR", "ts", f"tailscale CLI nicht gefunden: {exc}")
                raise RuntimeError("tailscale CLI nicht gefunden") from exc

            captured_url: str | None = None
            output_lines: list[str] = []
            deadline = time.monotonic() + 6.0

            assert proc.stdout is not None
            while time.monotonic() < deadline:
                remaining = max(0.1, deadline - time.monotonic())
                try:
                    line_b = await asyncio.wait_for(proc.stdout.readline(), timeout=min(remaining, 1.0))
                except asyncio.TimeoutError:
                    # Check status --json in case AuthURL is already populated silently
                    st = await self.get_ts_status()
                    if st.get("auth_url"):
                        captured_url = st["auth_url"]
                        break
                    if proc.returncode is not None:
                        break
                    continue

                if not line_b:
                    break
                line = line_b.decode("utf-8", errors="replace").strip()
                if line:
                    output_lines.append(line)
                    self.logs.add("INFO", "ts", line)
                    match = _AUTH_URL_RE.search(line)
                    if match:
                        captured_url = match.group(0)
                        self._cached_auth_url = captured_url
                        break

            if proc.returncode is None:
                # Login is waiting in browser — keep monitoring asynchronously so HTTP request returns immediately
                self._bg_login_task = asyncio.create_task(self._watch_tailscale_login_proc(proc))
            else:
                rc = await proc.wait()
                if rc != 0 and not captured_url:
                    err_msg = "\n".join(output_lines) or f"tailscale up fehlgeschlagen (Exit-Code {rc})"
                    self.logs.add("ERROR", "ts", err_msg)
                    raise RuntimeError(err_msg)

            status = await self.get_ts_status()
            if captured_url and not status.get("auth_url"):
                status["auth_url"] = captured_url
            return {
                "ok": True,
                "auth_url": status.get("auth_url") or captured_url,
                "advertised_routes": target_routes,
                "status": status,
            }

    async def disconnect_tailscale(self) -> dict:
        async with self._ts_lock:
            if self._bg_login_task and not self._bg_login_task.done():
                self._bg_login_task.cancel()
            res = await self.runner.run(self._ts_cmd("down"), timeout=15.0)
            if res.returncode != 0:
                msg = res.stderr.strip() or res.stdout.strip() or "tailscale down fehlgeschlagen"
                self.logs.add("ERROR", "ts", msg)
                raise RuntimeError(msg)
            self.logs.add("INFO", "ts", "Tailscale-Verbindung getrennt.")
            return {"ok": True}

    async def logout_tailscale(self) -> dict:
        async with self._ts_lock:
            if self._bg_login_task and not self._bg_login_task.done():
                self._bg_login_task.cancel()
            self._cached_auth_url = None
            res = await self.runner.run(self._ts_cmd("logout"), timeout=15.0)
            if res.returncode != 0:
                msg = res.stderr.strip() or res.stdout.strip() or "tailscale logout fehlgeschlagen"
                self.logs.add("ERROR", "ts", msg)
                raise RuntimeError(msg)
            self.logs.add("INFO", "ts", "Tailscale abgemeldet (Node-Session zurueckgesetzt).")
            return {"ok": True}

    def _detect_runtime(self) -> str:
        if os.path.exists("/.dockerenv"):
            return "Docker"
        try:
            container_marker = Path("/run/systemd/container")
            if container_marker.exists() and "lxc" in container_marker.read_text(encoding="utf-8").lower():
                return "Proxmox LXC"
            environ_data = Path("/proc/1/environ").read_bytes()
            if b"container=lxc" in environ_data:
                return "Proxmox LXC"
        except OSError:
            pass
        return "Linux Host"

    async def get_diagnostics(self) -> dict:
        tun_ok = os.path.exists("/dev/net/tun")
        ip_forward_ok = False
        try:
            ip_forward_ok = Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="utf-8").strip() == "1"
        except OSError:
            ip_forward_ok = False

        nat_rule_ok = False
        mss_rule_ok = False
        if await self._is_wg_interface_up():
            nat_args = ["iptables", "-t", "nat", "-C", "POSTROUTING", "-o", self.wg_interface, "-j", "MASQUERADE"]
            nat_res = await self.runner.run(nat_args, timeout=3.0)
            nat_rule_ok = nat_res.returncode == 0

            mss_args = [
                "iptables",
                "-t",
                "mangle",
                "-C",
                "FORWARD",
                "-o",
                self.wg_interface,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ]
            mss_res = await self.runner.run(mss_args, timeout=3.0)
            mss_rule_ok = mss_res.returncode == 0

        return {
            "runtime": self._detect_runtime(),
            "tun_device": tun_ok,
            "ip_forward": ip_forward_ok,
            "nat_masquerade": nat_rule_ok,
            "tcp_mss_clamping": mss_rule_ok,
            "nat_postup_expected": NAT_POSTUP_RULE,
            "nat_postdown_expected": NAT_POSTDOWN_RULE,
        }

    async def get_update_status(self, force: bool = False) -> dict:
        """Check local & latest Tailscale and TS-WG-Bridge versions (cached 6h unless forced)."""
        runtime = self._detect_runtime()
        can_self_update = runtime in ("Proxmox LXC", "Linux Host")
        current_bridge = get_bridge_version()
        current_ts = self._cached_ts_version or await self._get_ts_cli_version()
        if current_ts:
            self._cached_ts_version = current_ts

        now = time.monotonic()
        cache_fresh = (
            not force
            and self._cached_update_check is not None
            and (now - self._cached_update_checked_monotonic) < 21600
        )
        if cache_fresh:
            cached = dict(self._cached_update_check)
            cached["runtime"] = runtime
            cached["can_self_update"] = can_self_update
            cached["tailscale"] = {**cached["tailscale"], "current": current_ts}
            cached["bridge"] = {**cached["bridge"], "current": current_bridge}
            cached["job"] = dict(self._update_job)
            return cached

        latest_ts: str | None = None
        ts_error: str | None = None
        try:
            ts_pkg = await self.http_fetcher.get_json("https://pkgs.tailscale.com/stable/?mode=json", timeout=5.0)
            if isinstance(ts_pkg, dict):
                raw = ts_pkg.get("TarballsVersion") or ts_pkg.get("Version") or ""
                latest_ts = str(raw).split("-")[0].strip() or None
        except Exception as exc:
            ts_error = str(exc)

        latest_bridge: str | None = None
        bridge_error: str | None = None
        repo_slug = os.getenv("TSWG_REPO", "thenik1996/Tailscale-WireGuard-Bridge")
        try:
            tags = await self.http_fetcher.get_json(
                f"https://api.github.com/repos/{repo_slug}/tags?per_page=1", timeout=5.0
            )
            if isinstance(tags, list) and tags:
                latest_bridge = str(tags[0].get("name", "")).lstrip("vV").strip() or None
        except Exception as exc:
            bridge_error = str(exc)

        ts_cur_t = parse_semver(current_ts)
        ts_lat_t = parse_semver(latest_ts)
        br_cur_t = parse_semver(current_bridge)
        br_lat_t = parse_semver(latest_bridge)

        result = {
            "runtime": runtime,
            "can_self_update": can_self_update,
            "tailscale": {
                "current": current_ts,
                "latest": latest_ts,
                "update_available": bool(ts_cur_t and ts_lat_t and ts_lat_t > ts_cur_t),
                "error": ts_error,
            },
            "bridge": {
                "current": current_bridge,
                "latest": latest_bridge,
                "update_available": bool(br_cur_t and br_lat_t and br_lat_t > br_cur_t),
                "error": bridge_error,
            },
            "checked_at": _utc_now_iso(),
            "job": dict(self._update_job),
        }
        self._cached_update_check = result
        self._cached_update_checked_monotonic = now
        return result

    async def start_tailscale_update(self) -> dict:
        """Upgrade the tailscale package asynchronously on Proxmox LXC / Linux host."""
        runtime = self._detect_runtime()
        if runtime == "Docker":
            raise ValueError(
                "Docker-Container bitte ueber das Host-Image aktualisieren (docker compose build --pull && docker compose up -d)."
            )

        async with self._update_lock:
            if self._update_job.get("running"):
                raise ValueError("Es laeuft bereits ein Update-Vorgang.")
            self._update_job = {
                "running": True,
                "target": "tailscale",
                "status": "running",
                "last_message": "Tailscale-Update gestartet...",
                "finished_at": None,
            }

        async def _run_upgrade() -> None:
            self.logs.add("INFO", "sys", "Starte Tailscale-Paket-Update via apt-get...")
            try:
                cmd = [
                    "env",
                    "DEBIAN_FRONTEND=noninteractive",
                    "bash",
                    "-c",
                    "apt-get update -qq && apt-get install -y --only-upgrade tailscale",
                ]
                proc = await self.runner.start_stream(cmd)
                assert proc.stdout is not None
                last_line = ""
                while True:
                    line_b = await proc.stdout.readline()
                    if not line_b:
                        break
                    line = line_b.decode("utf-8", errors="replace").strip()
                    if line:
                        last_line = line
                        self.logs.add("INFO", "ts", f"[update] {line}")
                rc = await proc.wait()
                self._cached_ts_version = None
                self._cached_update_check = None
                new_ver = await self._get_ts_cli_version()
                if rc == 0:
                    msg = f"Tailscale erfolgreich aktualisiert ({new_ver or 'aktuell'})."
                    self.logs.add("INFO", "sys", msg)
                    self._update_job = {
                        "running": False,
                        "target": "tailscale",
                        "status": "completed",
                        "last_message": msg,
                        "finished_at": _utc_now_iso(),
                    }
                else:
                    msg = f"Tailscale-Update fehlgeschlagen (Exit-Code {rc}): {last_line}"
                    self.logs.add("ERROR", "sys", msg)
                    self._update_job = {
                        "running": False,
                        "target": "tailscale",
                        "status": "failed",
                        "last_message": msg,
                        "finished_at": _utc_now_iso(),
                    }
            except Exception as exc:
                msg = f"Fehler beim Tailscale-Update: {exc}"
                self.logs.add("ERROR", "sys", msg)
                self._update_job = {
                    "running": False,
                    "target": "tailscale",
                    "status": "failed",
                    "last_message": msg,
                    "finished_at": _utc_now_iso(),
                }

        self._bg_update_task = asyncio.create_task(_run_upgrade())
        return {"ok": True, "job": dict(self._update_job)}

    async def start_bridge_update(self) -> dict:
        """Trigger a detached TS-WG-Bridge self-update via systemd-run on Proxmox LXC."""
        runtime = self._detect_runtime()
        if runtime == "Docker":
            raise ValueError(
                "Docker-Container bitte ueber das Host-Image aktualisieren (docker compose build --pull && docker compose up -d)."
            )

        async with self._update_lock:
            if self._update_job.get("running"):
                raise ValueError("Es laeuft bereits ein Update-Vorgang.")
            self._update_job = {
                "running": True,
                "target": "bridge",
                "status": "running",
                "last_message": "TS-WG-Bridge Update gestartet — Web-UI startet gleich neu...",
                "finished_at": None,
            }

        repo_slug = os.getenv("TSWG_REPO", "thenik1996/Tailscale-WireGuard-Bridge")
        repo_ref = os.getenv("TSWG_REF", "main")
        installer_url = f"https://raw.githubusercontent.com/{repo_slug}/{repo_ref}/proxmox/install-lxc.sh"
        shell_cmd = f'sleep 1 && bash -c "$(curl -fsSL {installer_url})"'

        if shutil.which("systemd-run"):
            unit = f"ts-wg-bridge-update-{int(time.time())}"
            res = await self.runner.run(
                ["systemd-run", f"--unit={unit}", "--description=TS-WG-Bridge Self-Update", "/bin/bash", "-c", shell_cmd],
                timeout=10.0,
            )
            if res.returncode != 0:
                self._update_job["running"] = False
                self._update_job["status"] = "failed"
                raise RuntimeError(res.stderr.strip() or "systemd-run fehlgeschlagen")
        else:
            await asyncio.create_subprocess_exec("/bin/bash", "-c", shell_cmd, start_new_session=True)

        self.logs.add("INFO", "sys", "TS-WG-Bridge Self-Update gestartet (Dienst startet automatisch neu).")
        return {"ok": True, "job": dict(self._update_job)}

    def get_suggested_fritzbox_ip(self) -> str:
        """Guess remote FRITZ!Box gateway IP (e.g. 192.168.178.1) from target_subnets."""
        meta = self._ensure_meta()
        for cidr in meta.get("target_subnets", []):
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if isinstance(net, ipaddress.IPv4Network) and net.num_addresses >= 4:
                    return str(net.network_address + 1)
            except ValueError:
                continue
        return "192.168.178.1"

    async def ping_host(self, target_ip: str) -> dict:
        """Run a safe single-packet ICMP ping to verify reachability through the bridge."""
        clean = (target_ip or "").strip()
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError as exc:
            raise ValueError(f"Ungueltige Ziel-IP-Adresse: '{target_ip}'") from exc

        import sys

        if ip_obj.version == 6:
            args = ["ping", "-6", "-c", "1", "-W", "2", str(ip_obj)]
        elif sys.platform == "darwin":
            args = ["ping", "-c", "1", "-t", "2", str(ip_obj)]
        else:
            args = ["ping", "-c", "1", "-W", "2", str(ip_obj)]

        res = await self.runner.run(args, timeout=5.0)
        combined = "\n".join(part for part in (res.stdout.strip(), res.stderr.strip()) if part)
        rtt_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", combined)
        rtt_ms = float(rtt_match.group(1)) if rtt_match else None
        ok = res.returncode == 0
        if ok:
            self.logs.add("INFO", "sys", f"Ping zu {ip_obj} erfolgreich ({rtt_ms if rtt_ms is not None else '?'} ms).")
        else:
            self.logs.add("WARN", "sys", f"Ping zu {ip_obj} fehlgeschlagen.")
        return {
            "ok": ok,
            "target": str(ip_obj),
            "rtt_ms": rtt_ms,
            "output": combined,
        }

    async def get_full_status(self) -> dict:
        wg, ts, diag = await asyncio.gather(
            self.get_wg_status(),
            self.get_ts_status(),
            self.get_diagnostics(),
        )
        # Compute overall bridge readiness
        if wg["connected"] and ts["connected"] and ts.get("all_routes_approved"):
            bridge_state = "active"
        elif wg["interface_up"] and ts["connected"] and not ts.get("all_routes_approved"):
            bridge_state = "awaiting_route_approval"
        elif ts.get("needs_login"):
            bridge_state = "awaiting_login"
        elif wg["has_config"] or ts["connected"]:
            bridge_state = "partial"
        else:
            bridge_state = "unconfigured"

        update_summary = None
        if self._cached_update_check is not None:
            update_summary = {
                "tailscale_update_available": self._cached_update_check["tailscale"]["update_available"],
                "tailscale_latest": self._cached_update_check["tailscale"]["latest"],
                "bridge_update_available": self._cached_update_check["bridge"]["update_available"],
                "bridge_latest": self._cached_update_check["bridge"]["latest"],
                "checked_at": self._cached_update_check["checked_at"],
            }

        return {
            "bridge_state": bridge_state,
            "bridge_version": get_bridge_version(),
            "timestamp": _utc_now_iso(),
            "wireguard": wg,
            "tailscale": ts,
            "diagnostics": diag,
            "traffic": self.traffic.snapshot(),
            "updates": {
                "summary": update_summary,
                "job": dict(self._update_job),
                "can_self_update": diag["runtime"] in ("Proxmox LXC", "Linux Host"),
            },
        }
