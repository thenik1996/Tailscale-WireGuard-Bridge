"""WireGuard configuration parser, validator, and sanitizer for TS-WG-Bridge."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field


NAT_POSTUP_RULE = "iptables -t nat -A POSTROUTING -o %i -j MASQUERADE"
NAT_POSTDOWN_RULE = "iptables -t nat -D POSTROUTING -o %i -j MASQUERADE"

EXTRA_POSTUP_RULES = (
    "iptables -A FORWARD -i tailscale0 -o %i -j ACCEPT",
    "iptables -A FORWARD -i %i -o tailscale0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "iptables -t mangle -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
)

EXTRA_POSTDOWN_RULES = (
    "iptables -D FORWARD -i tailscale0 -o %i -j ACCEPT || true",
    "iptables -D FORWARD -i %i -o tailscale0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || true",
    "iptables -t mangle -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true",
)

_KEY_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$")
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


@dataclass
class SanitizationReport:
    removed_default_routes: list[str] = field(default_factory=list)
    removed_dns: list[str] = field(default_factory=list)
    injected_nat_rules: bool = False
    injected_mss_rules: bool = False
    inferred_from_interface: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "removed_default_routes": self.removed_default_routes,
            "removed_dns": self.removed_dns,
            "injected_nat_rules": self.injected_nat_rules,
            "injected_mss_rules": self.injected_mss_rules,
            "inferred_from_interface": self.inferred_from_interface,
            "warnings": self.warnings,
        }


@dataclass
class ParsedWireGuardConfig:
    sanitized_config: str
    target_subnets: list[str]
    interface_addresses: list[str]
    endpoint_raw: str | None
    endpoint_host: str | None
    endpoint_port: int | None
    peer_public_key: str | None
    report: SanitizationReport


def validate_subnet_list(raw_subnets: list[str] | str) -> list[str]:
    """Validate and normalize a list or comma-separated string of CIDR subnets."""
    if isinstance(raw_subnets, str):
        tokens = [part.strip() for part in raw_subnets.split(",") if part.strip()]
    else:
        tokens = [str(part).strip() for part in raw_subnets if str(part).strip()]

    if not tokens:
        raise ValueError("Mindestens ein gueltiges Ziel-Subnetz (z. B. 192.168.178.0/24) ist erforderlich.")

    normalized: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f"Ungueltiges Subnetz/CIDR: '{token}'") from exc

        if net.prefixlen == 0:
            raise ValueError(
                f"Default-Route '{token}' ist als Bruecken-Subnetz nicht zulaessig (wuerde Container-Traffic umleiten)."
            )
        cidr = str(net)
        if cidr not in seen:
            seen.add(cidr)
            normalized.append(cidr)
    return normalized


def parse_endpoint(endpoint_str: str | None) -> tuple[str | None, int | None]:
    """Extract (host, port) from an IPv4, IPv6-bracketed, or hostname WireGuard endpoint."""
    if not endpoint_str:
        return None, None
    value = endpoint_str.strip()
    if not value:
        return None, None

    if value.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d+)$", value)
        if not match:
            raise ValueError(f"Ungueltiger IPv6-Endpoint: '{value}'")
        host, port_str = match.group(1), match.group(2)
    else:
        if ":" not in value:
            raise ValueError(f"Endpoint ohne Port: '{value}'")
        host, port_str = value.rsplit(":", 1)

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Ungueltiger Endpoint-Port: '{port_str}'") from exc

    if not (1 <= port <= 65535):
        raise ValueError(f"Endpoint-Port ausserhalb des gueltigen Bereichs (1-65535): {port}")
    return host.strip(), port


def _infer_subnets_from_addresses(addresses: list[str]) -> list[str]:
    """Derive candidate LAN subnets from [Interface] Address when AllowedIPs had only default routes."""
    inferred: list[str] = []
    seen: set[str] = set()
    for addr in addresses:
        try:
            iface = ipaddress.ip_interface(addr.strip())
        except ValueError:
            continue
        net = iface.network
        if isinstance(iface, ipaddress.IPv4Interface):
            if 0 < net.prefixlen < 32 and (net.is_private or net.is_link_local):
                cidr = str(net)
                if cidr not in seen:
                    seen.add(cidr)
                    inferred.append(cidr)
        elif isinstance(iface, ipaddress.IPv6Interface):
            if 0 < net.prefixlen < 128 and net.is_private:
                cidr = str(net)
                if cidr not in seen:
                    seen.add(cidr)
                    inferred.append(cidr)
    return inferred


def _split_sections(raw_text: str) -> list[tuple[str | None, list[str]]]:
    """Split INI config into ordered (section_name, raw_lines) chunks."""
    cleaned = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    sections: list[tuple[str | None, list[str]]] = []
    current_name: str | None = None
    current_lines: list[str] = []

    for line in cleaned.split("\n"):
        sec_match = _SECTION_RE.match(line)
        if sec_match:
            if current_name is not None or current_lines:
                sections.append((current_name, current_lines))
            current_name = sec_match.group(1).strip()
            current_lines = []
        else:
            current_lines.append(line)

    if current_name is not None or current_lines:
        sections.append((current_name, current_lines))
    return sections


def _has_rule_marker(lines: list[str], key_lower: str, marker: str) -> bool:
    for line in lines:
        match = _KEY_LINE_RE.match(line)
        if match and match.group(1).lower() == key_lower and marker in match.group(2):
            return True
    return False


def sanitize_wireguard_config(
    raw_text: str,
    override_subnets: list[str] | str | None = None,
) -> ParsedWireGuardConfig:
    """Parse, validate, and sanitize a WireGuard / FRITZ!Box configuration file."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Die WireGuard-Konfiguration ist leer.")

    sections = _split_sections(raw_text)
    interface_sections = [lines for name, lines in sections if name and name.lower() == "interface"]
    peer_sections = [lines for name, lines in sections if name and name.lower() == "peer"]

    if not interface_sections:
        raise ValueError("Fehlender [Interface]-Abschnitt in der WireGuard-Konfiguration.")
    if not peer_sections:
        raise ValueError("Fehlender [Peer]-Abschnitt in der WireGuard-Konfiguration.")

    report = SanitizationReport()
    interface_addresses: list[str] = []
    has_private_key = False
    endpoint_raw: str | None = None
    endpoint_host: str | None = None
    endpoint_port: int | None = None
    peer_public_key: str | None = None
    extracted_subnets: list[str] = []
    seen_subnets: set[str] = set()

    # First pass: inspect interface and peers
    for lines in interface_sections:
        for line in lines:
            match = _KEY_LINE_RE.match(line)
            if not match:
                continue
            key, val = match.group(1).lower(), match.group(2)
            if key == "privatekey" and val:
                has_private_key = True
            elif key == "address" and val:
                for token in val.split(","):
                    t = token.strip()
                    if t:
                        try:
                            ipaddress.ip_interface(t)
                        except ValueError as exc:
                            raise ValueError(f"Ungueltige Interface-Adresse: '{t}'") from exc
                        interface_addresses.append(t)

    if not has_private_key:
        raise ValueError("Im [Interface]-Abschnitt fehlt der PrivateKey.")
    if not interface_addresses:
        raise ValueError("Im [Interface]-Abschnitt fehlt die IP-Adresse (Address).")

    for lines in peer_sections:
        for line in lines:
            match = _KEY_LINE_RE.match(line)
            if not match:
                continue
            key, val = match.group(1).lower(), match.group(2)
            if key == "publickey" and val and peer_public_key is None:
                peer_public_key = val
            elif key == "endpoint" and val and endpoint_raw is None:
                endpoint_raw = val
                endpoint_host, endpoint_port = parse_endpoint(val)
            elif key == "allowedips" and val:
                for token in val.split(","):
                    item = token.strip()
                    if not item:
                        continue
                    try:
                        net = ipaddress.ip_network(item, strict=False)
                    except ValueError as exc:
                        raise ValueError(f"Ungueltiger AllowedIPs-Eintrag: '{item}'") from exc
                    if net.prefixlen == 0:
                        if item not in report.removed_default_routes:
                            report.removed_default_routes.append(item)
                        continue
                    cidr = str(net)
                    if cidr not in seen_subnets:
                        seen_subnets.add(cidr)
                        extracted_subnets.append(cidr)

    if not peer_public_key:
        raise ValueError("Im [Peer]-Abschnitt fehlt der PublicKey.")

    if override_subnets is not None:
        target_subnets = validate_subnet_list(override_subnets)
    elif extracted_subnets:
        target_subnets = extracted_subnets
    else:
        inferred = _infer_subnets_from_addresses(interface_addresses)
        if not inferred:
            raise ValueError(
                "In AllowedIPs waren nur Default-Routen (0.0.0.0/0 / ::/0) und es konnte kein privates Subnetz "
                "aus Address abgeleitet werden. Bitte Ziel-Subnetz manuell angeben."
            )
        target_subnets = inferred
        report.inferred_from_interface = True
        report.warnings.append(
            "AllowedIPs enthielt keine spezifischen LAN-Subnetze (nur Default-Route). "
            f"Subnetz {', '.join(inferred)} wurde aus [Interface] Address abgeleitet — bitte vor dem Start pruefen."
        )

    # Second pass: rewrite sections cleanly
    rebuilt_chunks: list[str] = []
    first_peer_updated = False

    for name, lines in sections:
        if name is None:
            non_empty = [ln for ln in lines if ln.strip()]
            if non_empty:
                rebuilt_chunks.extend(non_empty)
            continue

        sec_lower = name.lower()
        out_lines: list[str] = [f"[{name}]"]

        if sec_lower == "interface":
            cleaned_iface_lines: list[str] = []
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                match = _KEY_LINE_RE.match(line)
                if match:
                    k_lower, val = match.group(1).lower(), match.group(2)
                    if k_lower == "dns":
                        report.removed_dns.append(val)
                        cleaned_iface_lines.append(f"# Entfernt durch TS-WG-Bridge (Container-DNS-Schutz): DNS = {val}")
                        continue
                cleaned_iface_lines.append(line.rstrip())

            # Inject NAT MASQUERADE rules if not already present
            if not _has_rule_marker(cleaned_iface_lines, "postup", "MASQUERADE"):
                cleaned_iface_lines.append(f"PostUp = {NAT_POSTUP_RULE}")
                report.injected_nat_rules = True
            if not _has_rule_marker(cleaned_iface_lines, "postdown", "MASQUERADE"):
                cleaned_iface_lines.append(f"PostDown = {NAT_POSTDOWN_RULE}")
                report.injected_nat_rules = True

            # Inject Forwarding + TCP MSS clamping rules (TailGuard reliability upgrade)
            for rule in EXTRA_POSTUP_RULES:
                marker = "TCPMSS" if "TCPMSS" in rule else rule
                if not _has_rule_marker(cleaned_iface_lines, "postup", marker):
                    cleaned_iface_lines.append(f"PostUp = {rule}")
                    if "TCPMSS" in rule:
                        report.injected_mss_rules = True
            for rule in EXTRA_POSTDOWN_RULES:
                marker = "TCPMSS" if "TCPMSS" in rule else rule.replace(" || true", "")
                if not _has_rule_marker(cleaned_iface_lines, "postdown", marker):
                    cleaned_iface_lines.append(f"PostDown = {rule}")

            out_lines.extend(cleaned_iface_lines)

        elif sec_lower == "peer":
            saw_allowed_ips = False
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                match = _KEY_LINE_RE.match(line)
                if match and match.group(1).lower() == "allowedips":
                    if not saw_allowed_ips:
                        if not first_peer_updated:
                            out_lines.append(f"AllowedIPs = {', '.join(target_subnets)}")
                            first_peer_updated = True
                        else:
                            # Keep non-default subnets on secondary peers if any
                            kept = []
                            for tok in match.group(2).split(","):
                                tok = tok.strip()
                                if not tok:
                                    continue
                                net = ipaddress.ip_network(tok, strict=False)
                                if net.prefixlen != 0:
                                    kept.append(str(net))
                            if kept:
                                out_lines.append(f"AllowedIPs = {', '.join(kept)}")
                        saw_allowed_ips = True
                    continue
                out_lines.append(line.rstrip())

            if not saw_allowed_ips and not first_peer_updated:
                out_lines.append(f"AllowedIPs = {', '.join(target_subnets)}")
                first_peer_updated = True
        else:
            out_lines.extend(ln.rstrip() for ln in lines if ln.strip())

        rebuilt_chunks.append("\n".join(out_lines))

    sanitized_config = "\n\n".join(rebuilt_chunks).strip() + "\n"

    return ParsedWireGuardConfig(
        sanitized_config=sanitized_config,
        target_subnets=target_subnets,
        interface_addresses=interface_addresses,
        endpoint_raw=endpoint_raw,
        endpoint_host=endpoint_host,
        endpoint_port=endpoint_port,
        peer_public_key=peer_public_key,
        report=report,
    )


def redact_wireguard_config(raw_text: str) -> str:
    """Mask sensitive PrivateKey and PresharedKey values for UI/log inspection."""
    redacted_lines: list[str] = []
    for line in raw_text.splitlines():
        match = _KEY_LINE_RE.match(line)
        if match and match.group(1).lower() in ("privatekey", "presharedkey"):
            redacted_lines.append(f"{match.group(1)} = [REDACTED]")
        else:
            redacted_lines.append(line)
    return "\n".join(redacted_lines)
