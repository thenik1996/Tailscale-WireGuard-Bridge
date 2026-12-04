"""Unit tests for WireGuard config parsing, sanitization, and key redaction."""

import pytest

from app.wg_config import (
    NAT_POSTDOWN_RULE,
    NAT_POSTUP_RULE,
    parse_endpoint,
    redact_wireguard_config,
    sanitize_wireguard_config,
    validate_subnet_list,
)

SAMPLE_FRITZBOX_CONF = """[Interface]
PrivateKey = cHVibGljX3Rlc3RfcHJpdmF0ZV9rZXlfMTIzNDU2Nzg=
Address = 192.168.178.201/24
DNS = 192.168.178.1
DNS = fd00::1

[Peer]
PublicKey = cGVlcl9wdWJsaWNfa2V5XzEyMzQ1Njc4OTAxMjM0NTY=
PresharedKey = cHJlc2hhcmVkX3Rlc3Rfa2V5XzEyMzQ1Njc4OTAxMg==
AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0
Endpoint = abcdef123456.myfritz.net:51820
PersistentKeepalive = 25
"""


def test_fritzbox_config_sanitization():
    parsed = sanitize_wireguard_config(SAMPLE_FRITZBOX_CONF)

    assert parsed.target_subnets == ["192.168.178.0/24"]
    assert parsed.endpoint_host == "abcdef123456.myfritz.net"
    assert parsed.endpoint_port == 51820
    assert parsed.report.removed_default_routes == ["0.0.0.0/0", "::/0"]
    assert parsed.report.removed_dns == ["192.168.178.1", "fd00::1"]
    assert parsed.report.injected_nat_rules is True
    assert parsed.report.injected_mss_rules is True
    assert parsed.report.inferred_from_interface is False

    assert "AllowedIPs = 192.168.178.0/24" in parsed.sanitized_config
    assert "0.0.0.0/0" not in parsed.sanitized_config
    assert "::/0" not in parsed.sanitized_config
    assert f"PostUp = {NAT_POSTUP_RULE}" in parsed.sanitized_config
    assert f"PostDown = {NAT_POSTDOWN_RULE}" in parsed.sanitized_config
    assert "TCPMSS --clamp-mss-to-pmtu" in parsed.sanitized_config
    assert "\nDNS =" not in parsed.sanitized_config


def test_only_default_route_infers_subnet_from_interface_address():
    conf = """[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 192.168.178.201/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = demo.myfritz.net:51820
"""
    parsed = sanitize_wireguard_config(conf)
    assert parsed.target_subnets == ["192.168.178.0/24"]
    assert parsed.report.inferred_from_interface is True
    assert len(parsed.report.warnings) == 1
    assert "AllowedIPs = 192.168.178.0/24" in parsed.sanitized_config


def test_resanitizing_does_not_duplicate_nat_or_mss_rules():
    first = sanitize_wireguard_config(SAMPLE_FRITZBOX_CONF)
    second = sanitize_wireguard_config(first.sanitized_config)

    assert second.sanitized_config.count(NAT_POSTUP_RULE) == 1
    assert second.sanitized_config.count(NAT_POSTDOWN_RULE) == 1
    assert second.sanitized_config.count("TCPMSS --clamp-mss-to-pmtu") == 2  # 1 PostUp + 1 PostDown
    assert second.report.injected_nat_rules is False


def test_override_subnets_updates_allowed_ips():
    parsed = sanitize_wireguard_config(
        SAMPLE_FRITZBOX_CONF,
        override_subnets="192.168.179.0/24, 10.20.0.1/24",
    )
    assert parsed.target_subnets == ["192.168.179.0/24", "10.20.0.0/24"]
    assert "AllowedIPs = 192.168.179.0/24, 10.20.0.0/24" in parsed.sanitized_config


def test_validate_subnet_list_rejects_default_and_invalid_cidrs():
    with pytest.raises(ValueError, match="Default-Route"):
        validate_subnet_list("192.168.178.0/24, 0.0.0.0/0")
    with pytest.raises(ValueError, match="Ungueltiges Subnetz"):
        validate_subnet_list("not-a-cidr")
    with pytest.raises(ValueError, match="Mindestens ein"):
        validate_subnet_list("   ")


def test_invalid_configs_raise_clear_errors():
    with pytest.raises(ValueError, match="leer"):
        sanitize_wireguard_config("")
    with pytest.raises(ValueError, match=r"\[Peer\]"):
        sanitize_wireguard_config("[Interface]\nPrivateKey = x\nAddress = 10.0.0.2/24\n")
    with pytest.raises(ValueError, match="PrivateKey"):
        sanitize_wireguard_config("[Interface]\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = y\n")


def test_redact_wireguard_config_masks_secrets():
    redacted = redact_wireguard_config(SAMPLE_FRITZBOX_CONF)
    assert "cHVibGljX3Rlc3RfcHJpdmF0ZV9rZXlfMTIzNDU2Nzg=" not in redacted
    assert "cHJlc2hhcmVkX3Rlc3Rfa2V5XzEyMzQ1Njc4OTAxMg==" not in redacted
    assert "PrivateKey = [REDACTED]" in redacted
    assert "PresharedKey = [REDACTED]" in redacted
    assert "PublicKey = cGVlcl9wdWJsaWNfa2V5XzEyMzQ1Njc4OTAxMjM0NTY=" in redacted


def test_parse_endpoint_ipv4_ipv6_hostname():
    assert parse_endpoint("fritz.myfritz.net:51820") == ("fritz.myfritz.net", 51820)
    assert parse_endpoint("[2001:db8::1]:51820") == ("2001:db8::1", 51820)
    assert parse_endpoint("203.0.113.10:51820") == ("203.0.113.10", 51820)
