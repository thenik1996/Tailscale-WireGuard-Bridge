"""Optional FRITZ!Box TR-064 client for fetching LAN device hostnames, IPs, and online status."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import secrets
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol
from xml.sax.saxutils import escape as xml_escape

from cryptography.fernet import Fernet, InvalidToken

_SOAP_NS_HOSTS = "urn:dslforum-org:service:Hosts:1"
_MAX_XML_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
_MAX_FALLBACK_ENTRIES = 250


class FritzHttpResponse:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.body = body


class FritzTransport(Protocol):
    async def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        verify_tls: bool = False,
        timeout: float = 8.0,
    ) -> FritzHttpResponse: ...


class UrllibFritzTransport:
    """Async stdlib HTTPS/HTTP transport supporting self-signed FRITZ!Box certificates."""

    async def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        verify_tls: bool = False,
        timeout: float = 8.0,
    ) -> FritzHttpResponse:
        def _send() -> FritzHttpResponse:
            ctx = None
            if url.lower().startswith("https://"):
                if verify_tls:
                    ctx = ssl.create_default_context()
                else:
                    ctx = ssl._create_unverified_context()

            req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    return FritzHttpResponse(resp.status, dict(resp.headers.items()), resp.read(_MAX_XML_BYTES))
            except urllib.error.HTTPError as err:
                return FritzHttpResponse(err.code, dict(err.headers.items()), err.read(_MAX_XML_BYTES))

        return await asyncio.to_thread(_send)


def _parse_digest_challenge(header_val: str) -> dict[str, str]:
    """Parse WWW-Authenticate: Digest ... key-value pairs."""
    if not header_val or not header_val.lower().startswith("digest "):
        return {}
    raw = header_val[7:]
    parts: dict[str, str] = {}
    for match in re.finditer(r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', raw):
        key = match.group(1).lower()
        val = match.group(2) if match.group(2) is not None else match.group(3)
        parts[key] = val
    return parts


def _build_digest_header(
    method: str,
    uri: str,
    username: str,
    password: str,
    challenge: dict[str, str],
    nc_count: int = 1,
) -> str:
    realm = challenge.get("realm", "")
    nonce = challenge.get("nonce", "")
    qop_raw = challenge.get("qop", "")
    opaque = challenge.get("opaque")
    algo = challenge.get("algorithm", "MD5").upper()

    if algo.startswith("SHA-256"):
        hash_fn = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()
    else:
        hash_fn = lambda s: hashlib.md5(s.encode("utf-8")).hexdigest()

    ha1 = hash_fn(f"{username}:{realm}:{password}")
    if algo.endswith("-SESS"):
        cnonce = secrets.token_hex(8)
        ha1 = hash_fn(f"{ha1}:{nonce}:{cnonce}")
    else:
        cnonce = secrets.token_hex(8)

    ha2 = hash_fn(f"{method}:{uri}")
    qop_options = [q.strip() for q in qop_raw.split(",") if q.strip()]
    nc = f"{nc_count:08x}"

    if "auth" in qop_options:
        qop = "auth"
        response = hash_fn(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    else:
        qop = ""
        response = hash_fn(f"{ha1}:{nonce}:{ha2}")

    fields = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'response="{response}"',
    ]
    if "algorithm" in challenge:
        fields.append(f"algorithm={algo}")
    if opaque:
        fields.append(f'opaque="{opaque}"')
    if qop:
        fields.append(f"qop={qop}")
        fields.append(f"nc={nc}")
        fields.append(f'cnonce="{cnonce}"')

    return "Digest " + ", ".join(fields)


def _safe_xml_root(xml_bytes: bytes) -> ET.Element:
    text = xml_bytes.decode("utf-8", errors="replace")
    upper = text[:1024].upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Unsicheres XML-Dokument (DOCTYPE/ENTITY abgelehnt).")
    return ET.fromstring(text)


def _find_tag_text(elem: ET.Element, tag_name: str) -> str:
    for node in elem.iter():
        local = node.tag.rsplit("}", 1)[-1]
        if local == tag_name:
            return (node.text or "").strip()
    return ""


def _build_soap_envelope(action: str, params: dict[str, str | int] | None = None) -> bytes:
    param_xml = ""
    if params:
        param_xml = "".join(f"<{k}>{xml_escape(str(v))}</{k}>" for k, v in params.items())
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{_SOAP_NS_HOSTS}">{param_xml}</u:{action}>'
        "</s:Body>"
        "</s:Envelope>"
    )
    return xml_str.encode("utf-8")


def _sort_hosts(devices: list[dict]) -> list[dict]:
    def _key(item: dict):
        active_rank = 0 if item.get("active") else 1
        ip_str = item.get("ip") or ""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            ip_rank = (0, ip_obj.version, int(ip_obj))
        except ValueError:
            ip_rank = (1, 9, 0)
        return (active_rank, ip_rank, (item.get("name") or "").lower())

    return sorted(devices, key=_key)


def parse_host_list_xml(xml_bytes: bytes) -> list[dict]:
    """Parse FRITZ!Box X_AVM-DE_GetHostListPath XML payload into normalized device dicts."""
    root = _safe_xml_root(xml_bytes)
    devices: list[dict] = []
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1] != "Item":
            continue
        ip_addr = _find_tag_text(item, "IPAddress")
        mac = _find_tag_text(item, "MACAddress")
        name = _find_tag_text(item, "HostName") or mac or ip_addr or "Unbekannt"
        active = _find_tag_text(item, "Active") in ("1", "true", "True")
        iface_type = _find_tag_text(item, "InterfaceType")
        port_info = _find_tag_text(item, "X_AVM-DE_Port")
        speed = _find_tag_text(item, "X_AVM-DE_Speed")
        guest = _find_tag_text(item, "X_AVM-DE_Guest") in ("1", "true", "True")
        vpn = _find_tag_text(item, "X_AVM-DE_VPN") in ("1", "true", "True")
        devices.append(
            {
                "name": name,
                "ip": ip_addr or None,
                "mac": mac or None,
                "active": active,
                "interface_type": iface_type or None,
                "port": port_info or None,
                "speed_mbps": int(speed) if speed.isdigit() and int(speed) > 0 else None,
                "guest": guest,
                "vpn": vpn,
            }
        )
    return _sort_hosts(devices)


class FritzBoxManager:
    """Manages optional FRITZ!Box credentials (encrypted or RAM-only) and TR-064 queries."""

    def __init__(
        self,
        config_dir: Path | str | None = None,
        transport: FritzTransport | None = None,
    ) -> None:
        self.config_dir = Path(config_dir or os.getenv("CONFIG_DIR", "/config"))
        self.config_path = self.config_dir / "fritzbox.json"
        self.key_path = self.config_dir / ".fritzbox.key"
        self.transport: FritzTransport = transport or UrllibFritzTransport()

        self._mem_creds: dict | None = None
        self._cached_devices: list[dict] = []
        self._last_fetched_at: str | None = None
        self._last_error: str | None = None
        self._lock = asyncio.Lock()

    def _get_or_create_fernet(self) -> Fernet:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            key = self.key_path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            tmp = self.key_path.with_suffix(".key.tmp")
            tmp.write_bytes(key)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.key_path)
        return Fernet(key)

    def _load_creds(self) -> dict | None:
        if self._mem_creds is not None:
            return dict(self._mem_creds)
        if not self.config_path.exists() or not self.key_path.exists():
            return None
        try:
            payload = json.loads(self.config_path.read_text(encoding="utf-8"))
            fernet = Fernet(self.key_path.read_bytes().strip())
            password = fernet.decrypt(payload["password_enc"].encode("ascii")).decode("utf-8")
            return {
                "host": payload["host"],
                "port": int(payload.get("port", 49443)),
                "use_https": bool(payload.get("use_https", True)),
                "verify_tls": bool(payload.get("verify_tls", False)),
                "username": payload["username"],
                "password": password,
                "persisted": True,
            }
        except (OSError, KeyError, ValueError, InvalidToken, json.JSONDecodeError):
            return None

    def _save_creds(self, creds: dict, persist: bool) -> None:
        if persist:
            fernet = self._get_or_create_fernet()
            enc = fernet.encrypt(creds["password"].encode("utf-8")).decode("ascii")
            disk_payload = {
                "host": creds["host"],
                "port": int(creds["port"]),
                "use_https": bool(creds["use_https"]),
                "verify_tls": bool(creds.get("verify_tls", False)),
                "username": creds["username"],
                "password_enc": enc,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            tmp = self.config_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(disk_payload, indent=2), encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.config_path)
            self._mem_creds = {**creds, "persisted": True}
        else:
            if self.config_path.exists():
                self.config_path.unlink()
            self._mem_creds = {**creds, "persisted": False}

    def delete_config(self) -> dict:
        self._mem_creds = None
        self._cached_devices = []
        self._last_fetched_at = None
        self._last_error = None
        for p in (self.config_path, self.key_path):
            if p.exists():
                p.unlink()
        return {"ok": True}

    def get_public_status(self, suggested_host: str | None = None) -> dict:
        creds = self._load_creds()
        if not creds:
            return {
                "configured": False,
                "host": None,
                "port": 49443,
                "use_https": True,
                "username": None,
                "persisted": False,
                "suggested_host": suggested_host or "192.168.178.1",
                "devices": [],
                "last_fetched_at": None,
                "last_error": self._last_error,
            }
        return {
            "configured": True,
            "host": creds["host"],
            "port": creds["port"],
            "use_https": creds["use_https"],
            "username": creds["username"],
            "persisted": creds["persisted"],
            "suggested_host": suggested_host or creds["host"],
            "devices": self._cached_devices,
            "last_fetched_at": self._last_fetched_at,
            "last_error": self._last_error,
        }

    async def _digest_request(
        self,
        creds: dict,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> FritzHttpResponse:
        scheme = "https" if creds["use_https"] else "http"
        host = creds["host"].strip()
        if ":" in host and not host.startswith("["):
            host_part = f"[{host}]"
        else:
            host_part = host
        url = f"{scheme}://{host_part}:{int(creds['port'])}{path}"
        verify_tls = bool(creds.get("verify_tls", False))

        req_headers = dict(headers or {})
        resp = await self.transport.request(method, url, headers=req_headers, body=body, verify_tls=verify_tls)
        if resp.status != 401:
            return resp

        www_auth = resp.headers.get("www-authenticate", "")
        challenge = _parse_digest_challenge(www_auth)
        if not challenge:
            return resp

        auth_hdr = _build_digest_header(method, path, creds["username"], creds["password"], challenge)
        req_headers["Authorization"] = auth_hdr
        return await self.transport.request(method, url, headers=req_headers, body=body, verify_tls=verify_tls)

    async def _soap_call(self, creds: dict, action: str, params: dict[str, str | int] | None = None) -> ET.Element:
        body = _build_soap_envelope(action, params)
        headers = {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{_SOAP_NS_HOSTS}#{action}"',
        }
        resp = await self._digest_request(creds, "POST", "/upnp/control/hosts", headers=headers, body=body)
        if resp.status == 401:
            raise PermissionError("FRITZ!Box Anmeldung fehlgeschlagen (Benutzername oder Passwort falsch).")
        if resp.status >= 400:
            raise RuntimeError(f"FRITZ!Box TR-064 Fehler (HTTP {resp.status}) bei {action}.")
        return _safe_xml_root(resp.body)

    async def _fetch_hosts_with_creds(self, creds: dict) -> list[dict]:
        # Method A: Fast single-request host list XML
        try:
            root = await self._soap_call(creds, "X_AVM-DE_GetHostListPath")
            list_path = _find_tag_text(root, "NewX_AVM-DE_HostListPath")
            if list_path:
                if not list_path.startswith("/"):
                    list_path = "/" + list_path
                xml_resp = await self._digest_request(creds, "GET", list_path)
                if xml_resp.status == 200 and xml_resp.body:
                    return parse_host_list_xml(xml_resp.body)
        except PermissionError:
            raise
        except Exception:
            # Fall through to universal TR-064 GetGenericHostEntry loop
            pass

        # Method B: Universal TR-064 fallback
        count_root = await self._soap_call(creds, "GetHostNumberOfEntries")
        count_str = _find_tag_text(count_root, "NewHostNumberOfEntries")
        total = min(_MAX_FALLBACK_ENTRIES, int(count_str)) if count_str.isdigit() else 0

        sem = asyncio.Semaphore(5)

        async def _get_entry(idx: int) -> dict | None:
            async with sem:
                entry_root = await self._soap_call(creds, "GetGenericHostEntry", {"NewIndex": idx})
                ip_addr = _find_tag_text(entry_root, "NewIPAddress")
                mac = _find_tag_text(entry_root, "NewMACAddress")
                name = _find_tag_text(entry_root, "NewHostName") or mac or ip_addr or f"Host-{idx}"
                active = _find_tag_text(entry_root, "NewActive") in ("1", "true", "True")
                iface_type = _find_tag_text(entry_root, "NewInterfaceType")
                return {
                    "name": name,
                    "ip": ip_addr or None,
                    "mac": mac or None,
                    "active": active,
                    "interface_type": iface_type or None,
                    "port": None,
                    "speed_mbps": None,
                    "guest": False,
                    "vpn": False,
                }

        results = await asyncio.gather(*[_get_entry(i) for i in range(total)], return_exceptions=True)
        devices = [r for r in results if isinstance(r, dict)]
        return _sort_hosts(devices)

    async def connect_and_fetch(
        self,
        host: str,
        port: int,
        use_https: bool,
        username: str,
        password: str,
        persist: bool = True,
    ) -> list[dict]:
        clean_host = host.strip()
        clean_user = username.strip()
        if not clean_host:
            raise ValueError("FRITZ!Box IP/Hostname darf nicht leer sein.")
        if not clean_user or not password:
            raise ValueError("FRITZ!Box Benutzername und Passwort sind erforderlich.")
        if not (1 <= int(port) <= 65535):
            raise ValueError("Port muss zwischen 1 und 65535 liegen.")

        creds = {
            "host": clean_host,
            "port": int(port),
            "use_https": bool(use_https),
            "verify_tls": False,
            "username": clean_user,
            "password": password,
        }
        async with self._lock:
            try:
                devices = await self._fetch_hosts_with_creds(creds)
            except Exception as exc:
                self._last_error = str(exc)
                raise
            self._save_creds(creds, persist=persist)
            self._cached_devices = devices
            self._last_fetched_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None
            return devices

    async def refresh_hosts(self) -> list[dict]:
        creds = self._load_creds()
        if not creds:
            raise ValueError("Keine FRITZ!Box-Verbindung konfiguriert.")
        async with self._lock:
            try:
                devices = await self._fetch_hosts_with_creds(creds)
            except Exception as exc:
                self._last_error = str(exc)
                raise
            self._cached_devices = devices
            self._last_fetched_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None
            return devices
