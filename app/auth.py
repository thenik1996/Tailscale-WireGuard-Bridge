"""Portal authentication, signed session cookies, rate limiting, and optional TOTP 2FA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import struct
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import segno

SESSION_COOKIE_NAME = "tswg_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60
MIN_PASSWORD_LEN = 8


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(password: str) -> str:
    """Hash password with scrypt using a random 16-byte salt."""
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Passwort muss mindestens {MIN_PASSWORD_LEN} Zeichen lang sein.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${_b64url_encode(salt)}${_b64url_encode(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time password verification against a stored scrypt hash."""
    try:
        scheme, salt_b64, digest_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = _b64url_decode(salt_b64)
        expected = _b64url_decode(digest_b64)
    except Exception:
        return False
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(candidate, expected)


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret (RFC 6238)."""
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.strip().upper().replace(" ", "")
    padded += "=" * (-len(padded) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1, now: float | None = None) -> bool:
    """Verify a 6-digit TOTP code allowing +/- `window` 30-second steps."""
    clean = re_digits(code)
    if len(clean) != 6:
        return False
    ts = int(now if now is not None else time.time())
    step = ts // 30
    for offset in range(-window, window + 1):
        try:
            expected = _totp_at(secret, step + offset)
        except Exception:
            return False
        if hmac.compare_digest(clean, expected):
            return True
    return False


def re_digits(value: str) -> str:
    return "".join(ch for ch in (value or "") if ch.isdigit())


def build_totp_uri(secret: str, account: str = "admin", issuer: str = "TS-WG-Bridge") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}")
    params = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def render_totp_qr_svg(uri: str) -> str:
    """Render an inline SVG QR code for authenticator apps without external assets."""
    qr = segno.make(uri, error="M")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", xmldecl=False, scale=5, border=2, dark="#0f172a", light="#ffffff")
    return buf.getvalue().decode("utf-8")


class AuthManager:
    """Manages admin password, signed session cookies, rate limiting, and optional TOTP 2FA."""

    def __init__(self, config_dir: Path | str | None = None, enabled: bool = True) -> None:
        self.config_dir = Path(config_dir or os.getenv("CONFIG_DIR", "/config"))
        self.auth_path = self.config_dir / "auth.json"
        self.enabled = enabled
        self._pending_totp_secret: str | None = None
        self._failures: dict[str, list[float]] = defaultdict(list)

        env_pw = (os.getenv("ADMIN_PASSWORD") or "").strip()
        if self.enabled and env_pw and not self.auth_path.exists():
            if len(env_pw) >= MIN_PASSWORD_LEN:
                self.setup_initial_password(env_pw)

    def _load(self) -> dict:
        if not self.auth_path.exists():
            return {}
        try:
            return json.loads(self.auth_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save(self, data: dict) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.auth_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.auth_path)

    def is_configured(self) -> bool:
        data = self._load()
        return bool(data.get("password_hash") and data.get("session_secret"))

    def is_totp_enabled(self) -> bool:
        data = self._load()
        return bool(data.get("totp_enabled") and data.get("totp_secret"))

    def setup_initial_password(self, password: str) -> None:
        if self.is_configured():
            raise ValueError("Admin-Passwort wurde bereits eingerichtet.")
        data = {
            "password_hash": hash_password(password),
            "session_secret": secrets.token_hex(32),
            "totp_enabled": False,
            "totp_secret": None,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save(data)

    def change_password(self, current_password: str, new_password: str) -> None:
        data = self._load()
        if not data.get("password_hash"):
            raise ValueError("Kein bestehendes Passwort gefunden.")
        if not verify_password(current_password, data["password_hash"]):
            raise PermissionError("Aktuelles Passwort ist falsch.")
        data["password_hash"] = hash_password(new_password)
        # Rotate session secret to invalidate older sessions elsewhere
        data["session_secret"] = secrets.token_hex(32)
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._save(data)

    def check_rate_limit(self, client_ip: str) -> int:
        """Return remaining lockout seconds if rate-limited, else 0."""
        now = time.time()
        recent = [ts for ts in self._failures.get(client_ip, []) if now - ts < LOCKOUT_SECONDS]
        self._failures[client_ip] = recent
        if len(recent) >= MAX_FAILED_ATTEMPTS:
            oldest = min(recent)
            return max(1, int(LOCKOUT_SECONDS - (now - oldest)))
        return 0

    def record_failure(self, client_ip: str) -> None:
        now = time.time()
        self._failures[client_ip] = [ts for ts in self._failures[client_ip] if now - ts < LOCKOUT_SECONDS]
        self._failures[client_ip].append(now)

    def clear_failures(self, client_ip: str) -> None:
        self._failures.pop(client_ip, None)

    def verify_login(self, password: str, totp_code: str | None = None, client_ip: str = "unknown") -> dict:
        wait_sec = self.check_rate_limit(client_ip)
        if wait_sec > 0:
            raise TimeoutError(f"Zu viele Fehlversuche. Bitte {wait_sec} Sekunden warten.")

        data = self._load()
        if not data.get("password_hash"):
            raise ValueError("Portal wurde noch nicht eingerichtet.")

        if not verify_password(password, data["password_hash"]):
            self.record_failure(client_ip)
            raise PermissionError("Ungueltiges Passwort.")

        if data.get("totp_enabled") and data.get("totp_secret"):
            if not totp_code or not totp_code.strip():
                return {"authenticated": False, "requires_totp": True}
            if not verify_totp(data["totp_secret"], totp_code):
                self.record_failure(client_ip)
                raise PermissionError("Ungueltiger 2FA-Code.")

        self.clear_failures(client_ip)
        return {"authenticated": True, "requires_totp": False}

    def create_session_token(self) -> str:
        data = self._load()
        secret = data.get("session_secret")
        if not secret:
            raise ValueError("Session-Secret nicht verfuegbar.")
        payload = {
            "sub": "admin",
            "exp": int(time.time()) + SESSION_TTL_SECONDS,
            "nonce": secrets.token_hex(8),
        }
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def verify_session_token(self, token: str | None) -> bool:
        if not self.enabled:
            return True
        if not token or "." not in token:
            return False
        data = self._load()
        secret = data.get("session_secret")
        if not secret:
            return False
        try:
            payload_b64, sig_b64 = token.split(".", 1)
            expected_sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(expected_sig, actual_sig):
                return False
            payload = json.loads(_b64url_decode(payload_b64))
            return int(payload.get("exp", 0)) > int(time.time())
        except Exception:
            return False

    def begin_totp_setup(self) -> dict:
        if not self.is_configured():
            raise ValueError("Bitte zuerst ein Admin-Passwort festlegen.")
        secret = generate_totp_secret()
        self._pending_totp_secret = secret
        uri = build_totp_uri(secret)
        return {
            "secret": secret,
            "otpauth_uri": uri,
            "qr_svg": render_totp_qr_svg(uri),
        }

    def enable_totp(self, code: str) -> None:
        if not self._pending_totp_secret:
            raise ValueError("Kein aktives 2FA-Setup gestartet.")
        if not verify_totp(self._pending_totp_secret, code):
            raise ValueError("Bestaetigungscode ungueltig. Bitte Zeit auf dem Geraet und Code pruefen.")
        data = self._load()
        data["totp_enabled"] = True
        data["totp_secret"] = self._pending_totp_secret
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._save(data)
        self._pending_totp_secret = None

    def disable_totp(self, current_password: str, totp_code: str) -> None:
        data = self._load()
        if not data.get("password_hash") or not verify_password(current_password, data["password_hash"]):
            raise PermissionError("Passwort ist falsch.")
        if data.get("totp_enabled") and data.get("totp_secret"):
            if not verify_totp(data["totp_secret"], totp_code):
                raise PermissionError("Aktueller 2FA-Code ist ungueltig.")
        data["totp_enabled"] = False
        data["totp_secret"] = None
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._save(data)
