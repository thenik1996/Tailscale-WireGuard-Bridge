"""Unit and integration tests for FRITZ!Box TR-064 client, Digest Auth, XML parsing, and Fernet storage."""

import os
import stat
from pathlib import Path

import pytest

from app.fritzbox import (
    FritzBoxManager,
    FritzHttpResponse,
    _build_digest_header,
    _parse_digest_challenge,
    parse_host_list_xml,
)

SAMPLE_HOSTLIST_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<List>
  <Item>
    <Index>1</Index>
    <IPAddress>192.168.178.50</IPAddress>
    <MACAddress>AA:BB:CC:DD:EE:02</MACAddress>
    <Active>0</Active>
    <HostName>drucker-buero</HostName>
    <InterfaceType>802.11</InterfaceType>
  </Item>
  <Item>
    <Index>2</Index>
    <IPAddress>192.168.178.10</IPAddress>
    <MACAddress>AA:BB:CC:DD:EE:01</MACAddress>
    <Active>1</Active>
    <HostName>proxmox-nas</HostName>
    <InterfaceType>Ethernet</InterfaceType>
    <X_AVM-DE_Speed>1000</X_AVM-DE_Speed>
    <X_AVM-DE_Guest>0</X_AVM-DE_Guest>
    <X_AVM-DE_VPN>0</X_AVM-DE_VPN>
  </Item>
  <Item>
    <Index>3</Index>
    <IPAddress>192.168.178.2</IPAddress>
    <MACAddress>AA:BB:CC:DD:EE:03</MACAddress>
    <Active>1</Active>
    <HostName>repeater-eg</HostName>
    <InterfaceType>802.11</InterfaceType>
    <X_AVM-DE_Speed>866</X_AVM-DE_Speed>
  </Item>
</List>"""


class FakeFritzTransport:
    def __init__(self, expected_user: str = "fritzreader", expected_pw: str = "Secret123!", fallback_mode: bool = False) -> None:
        self.expected_user = expected_user
        self.expected_pw = expected_pw
        self.fallback_mode = fallback_mode
        self.calls: list[tuple[str, str]] = []

    async def request(self, method: str, url: str, headers=None, body=None, verify_tls=False, timeout=8.0):
        self.calls.append((method, url))
        hdrs = headers or {}
        auth_hdr = hdrs.get("Authorization", "")
        if not auth_hdr:
            return FritzHttpResponse(
                401,
                {"WWW-Authenticate": 'Digest realm="HTTPS Access", nonce="abc123", qop="auth", algorithm=MD5'},
                b"",
            )
        if f'username="{self.expected_user}"' not in auth_hdr or self.expected_pw == "WRONG":
            return FritzHttpResponse(401, {}, b"")

        # Validate Digest response signature matches expected_pw
        challenge = {"realm": "HTTPS Access", "nonce": "abc123", "qop": "auth", "algorithm": "MD5"}
        # Extract response & cnonce & nc from auth_hdr to check user didn't pass wrong password
        import re
        resp_match = re.search(r'response="([^"]+)"', auth_hdr)
        cnonce_match = re.search(r'cnonce="([^"]+)"', auth_hdr)
        nc_match = re.search(r'nc=([^,\s]+)', auth_hdr)
        uri_match = re.search(r'uri="([^"]+)"', auth_hdr)
        if resp_match and cnonce_match and nc_match and uri_match:
            import hashlib
            ha1 = hashlib.md5(f"{self.expected_user}:HTTPS Access:{self.expected_pw}".encode()).hexdigest()
            ha2 = hashlib.md5(f"{method}:{uri_match.group(1)}".encode()).hexdigest()
            expected_resp = hashlib.md5(
                f"{ha1}:abc123:{nc_match.group(1)}:{cnonce_match.group(1)}:auth:{ha2}".encode()
            ).hexdigest()
            if resp_match.group(1) != expected_resp:
                return FritzHttpResponse(401, {}, b"")

        soap_action = hdrs.get("SOAPAction", "")
        if "X_AVM-DE_GetHostListPath" in soap_action:
            if self.fallback_mode:
                return FritzHttpResponse(500, {}, b"<Fault/>")
            return FritzHttpResponse(
                200,
                {},
                b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                b'<u:X_AVM-DE_GetHostListPathResponse xmlns:u="urn:dslforum-org:service:Hosts:1">'
                b"<NewX_AVM-DE_HostListPath>/lua/hostlist.lua?sid=test</NewX_AVM-DE_HostListPath>"
                b"</u:X_AVM-DE_GetHostListPathResponse></s:Body></s:Envelope>",
            )

        if "/lua/hostlist.lua" in url:
            return FritzHttpResponse(200, {}, SAMPLE_HOSTLIST_XML)

        if "GetHostNumberOfEntries" in soap_action:
            return FritzHttpResponse(
                200,
                {},
                b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                b"<NewHostNumberOfEntries>1</NewHostNumberOfEntries></s:Body></s:Envelope>",
            )

        if "GetGenericHostEntry" in soap_action:
            return FritzHttpResponse(
                200,
                {},
                b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                b"<NewIPAddress>192.168.178.77</NewIPAddress><NewMACAddress>11:22:33:44:55:66</NewMACAddress>"
                b"<NewActive>1</NewActive><NewHostName>fallback-nas</NewHostName><NewInterfaceType>Ethernet</NewInterfaceType>"
                b"</s:Body></s:Envelope>",
            )

        return FritzHttpResponse(404, {}, b"")


def test_parse_host_list_xml_sorts_online_and_ips():
    devices = parse_host_list_xml(SAMPLE_HOSTLIST_XML)
    assert [d["name"] for d in devices] == ["repeater-eg", "proxmox-nas", "drucker-buero"]
    assert devices[0]["active"] is True
    assert devices[0]["ip"] == "192.168.178.2"
    assert devices[1]["speed_mbps"] == 1000
    assert devices[2]["active"] is False


def test_parse_host_list_xml_rejects_xxe():
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_host_list_xml(b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><List/>')


def test_digest_challenge_parsing_and_header():
    ch = _parse_digest_challenge('Digest realm="HTTPS Access", nonce="xyz", qop="auth", algorithm=SHA-256')
    assert ch["realm"] == "HTTPS Access"
    hdr = _build_digest_header("POST", "/upnp/control/hosts", "admin", "pw", ch)
    assert "algorithm=SHA-256" in hdr
    assert 'username="admin"' in hdr


@pytest.mark.anyio
async def test_fritzbox_connect_encrypted_persistence_and_fallback(tmp_path: Path):
    transport = FakeFritzTransport()
    mgr = FritzBoxManager(config_dir=tmp_path, transport=transport)

    # Wrong password rejected
    with pytest.raises(PermissionError):
        await mgr.connect_and_fetch("192.168.178.1", 49443, True, "fritzreader", "WrongPW", persist=True)
    assert not mgr.config_path.exists()

    # Valid credentials fetch & persist encrypted
    devices = await mgr.connect_and_fetch("192.168.178.1", 49443, True, "fritzreader", "Secret123!", persist=True)
    assert len(devices) == 3
    assert mgr.config_path.exists()
    assert mgr.key_path.exists()
    assert stat.S_IMODE(os.stat(mgr.config_path).st_mode) == 0o600
    assert "Secret123!" not in mgr.config_path.read_text(encoding="utf-8")

    # Public status never leaks password
    pub = mgr.get_public_status()
    assert pub["configured"] is True
    assert "Secret123!" not in str(pub)

    # New manager instance decrypts from disk and refreshes cleanly
    mgr2 = FritzBoxManager(config_dir=tmp_path, transport=FakeFritzTransport(fallback_mode=True))
    refreshed = await mgr2.refresh_hosts()
    assert len(refreshed) == 1
    assert refreshed[0]["name"] == "fallback-nas"

    # Delete removes files
    mgr2.delete_config()
    assert not mgr2.config_path.exists()
    assert not mgr2.key_path.exists()


@pytest.mark.anyio
async def test_fritzbox_ram_only_mode(tmp_path: Path):
    mgr = FritzBoxManager(config_dir=tmp_path, transport=FakeFritzTransport())
    await mgr.connect_and_fetch("192.168.178.1", 49443, True, "fritzreader", "Secret123!", persist=False)
    assert not mgr.config_path.exists()
    assert mgr.get_public_status()["persisted"] is False
