"""API integration tests for FastAPI endpoints with mocked system commands and auth."""

import asyncio
import json
import os
import stat
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.auth import AuthManager, _totp_at
from app.bridge import BridgeManager, CommandResult, TrafficTracker
from app.fritzbox import FritzBoxManager
from app.main import create_app
from tests.test_fritzbox import FakeFritzTransport


class FakeProcess:
    def __init__(self, lines: list[str], returncode: int = 0) -> None:
        self.stdout = asyncio.StreamReader()
        for ln in lines:
            self.stdout.feed_data((ln + "\n").encode("utf-8"))
        self.stdout.feed_eof()
        self.returncode = returncode

    async def wait(self) -> int:
        return self.returncode

    def terminate(self) -> None:
        pass


class FakeHttpFetcher:
    async def get_json(self, url: str, timeout: float = 5.0):
        if "pkgs.tailscale.com" in url:
            return {"TarballsVersion": "1.94.2"}
        if "api.github.com" in url:
            return [{"name": "v9.9.9"}]
        return {}


class FakeCommandRunner:
    def __init__(self) -> None:
        self.wg_up = False
        self.ts_state = "NeedsLogin"
        self.ts_routes_approved = False
        self.ts_advertised = []
        self.ts_version = "1.92.1-t12345"
        self.auth_url = "https://login.tailscale.com/a/test12345"
        self.calls: list[list[str]] = []

    async def run(self, args: list[str], timeout: float = 15.0) -> CommandResult:
        self.calls.append(args)
        cmd = args[0]

        if cmd == "ip" and args[1:3] == ["link", "show"]:
            return CommandResult(0 if self.wg_up else 1, "wg0: <POINTOPOINT,UP>" if self.wg_up else "", "")

        if cmd == "wg-quick":
            if args[1] == "up":
                self.wg_up = True
                return CommandResult(0, "wg-quick up ok", "")
            if args[1] == "down":
                self.wg_up = False
                return CommandResult(0, "wg-quick down ok", "")

        if cmd == "wg" and args[1:4] == ["show", "wg0", "dump"]:
            now = int(time.time()) - 12
            dump = (
                "SUPER_SECRET_PRIVATE_KEY\tPUBLIC_IFACE_KEY\t51820\toff\n"
                f"PEER_PUB_KEY\tPRESHARED_SECRET\t203.0.113.5:51820\t192.168.178.0/24\t{now}\t1048576\t524288\t25\n"
            )
            return CommandResult(0, dump, "")

        if cmd == "iptables":
            return CommandResult(0 if self.wg_up else 1, "", "")

        if cmd == "ping":
            return CommandResult(0, "64 bytes from 192.168.178.1: icmp_seq=1 ttl=64 time=14.2 ms", "")

        if cmd == "tailscale":
            if "version" in args:
                return CommandResult(0, f"{self.ts_version}\n  tailscale commit: abc", "")

            if "status" in args and "--json" in args:
                allowed = ["100.64.0.10/32"]
                if self.ts_routes_approved:
                    allowed.extend(self.ts_advertised or ["192.168.178.0/24"])
                payload = {
                    "Version": self.ts_version,
                    "BackendState": self.ts_state,
                    "AuthURL": self.auth_url if self.ts_state == "NeedsLogin" else "",
                    "CurrentTailnet": {"Name": "example.ts.net"},
                    "Self": {
                        "HostName": "ts-wg-bridge",
                        "DNSName": "ts-wg-bridge.example.ts.net.",
                        "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
                        "UserID": 42,
                        "AllowedIPs": allowed,
                        "PrimaryRoutes": list(self.ts_advertised) if self.ts_routes_approved else [],
                    },
                    "User": {
                        "42": {"LoginName": "admin@example.com", "DisplayName": "Admin"},
                    },
                }
                return CommandResult(0, json.dumps(payload), "")

            if "debug" in args and "prefs" in args:
                return CommandResult(0, json.dumps({"AdvertiseRoutes": self.ts_advertised}), "")

            if "down" in args:
                self.ts_state = "Stopped"
                return CommandResult(0, "", "")

            if "logout" in args:
                self.ts_state = "NoState"
                self.ts_advertised = []
                return CommandResult(0, "", "")

        return CommandResult(0, "", "")

    async def start_stream(self, args: list[str]) -> FakeProcess:
        self.calls.append(args)
        if args[0] == "env" and "tailscale" in " ".join(args):
            self.ts_version = "1.94.2-t99999"
            return FakeProcess(["Setting up tailscale (1.94.2) ..."], returncode=0)

        for arg in args:
            if arg.startswith("--advertise-routes="):
                raw = arg.split("=", 1)[1]
                self.ts_advertised = [r.strip() for r in raw.split(",") if r.strip()]
        if self.ts_state == "NeedsLogin":
            return FakeProcess(["To authenticate, visit:", f"    {self.auth_url}"], returncode=0)
        self.ts_state = "Running"
        return FakeProcess(["Success."], returncode=0)


SAMPLE_CONF = """[Interface]
PrivateKey = cHVibGljX3Rlc3RfcHJpdmF0ZV9rZXlfMTIzNDU2Nzg=
Address = 192.168.178.201/24
DNS = 192.168.178.1

[Peer]
PublicKey = cGVlcl9wdWJsaWNfa2V5XzEyMzQ1Njc4OTAxMjM0NTY=
AllowedIPs = 192.168.178.0/24, 0.0.0.0/0
Endpoint = fritzdemo.myfritz.net:51820
"""


def make_client(tmp_path: Path):
    runner = FakeCommandRunner()
    sys_net = tmp_path / "sys_net"
    (sys_net / "wg0" / "statistics").mkdir(parents=True)
    (sys_net / "wg0" / "statistics" / "rx_bytes").write_text("1000\n", encoding="utf-8")
    (sys_net / "wg0" / "statistics" / "tx_bytes").write_text("500\n", encoding="utf-8")

    manager = BridgeManager(
        config_dir=tmp_path,
        runner=runner,
        http_fetcher=FakeHttpFetcher(),
        sys_net_dir=sys_net,
    )
    auth = AuthManager(config_dir=tmp_path, enabled=True)
    fritz = FritzBoxManager(config_dir=tmp_path, transport=FakeFritzTransport())
    app = create_app(manager=manager, auth_manager=auth, fritzbox_manager=fritz)
    return TestClient(app), runner, manager, sys_net


def test_auth_gate_setup_login_and_2fa(tmp_path: Path):
    client, _runner, _mgr, _sys_net = make_client(tmp_path)
    with client:
        # Public endpoints work before setup
        assert client.get("/").status_code == 200
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/auth/status").json()["configured"] is False

        # Protected endpoints require auth
        assert client.get("/api/status").status_code == 401

        # Setup initial admin password
        setup_res = client.post("/api/auth/setup", json={"password": "MyBridgePassword1!"})
        assert setup_res.status_code == 200
        assert client.get("/api/status").status_code == 200

        # Setup & enable optional 2FA
        totp_setup = client.post("/api/auth/2fa/setup").json()
        assert "<svg" in totp_setup["qr_svg"]
        code = _totp_at(totp_setup["secret"], int(time.time()) // 30)
        assert client.post("/api/auth/2fa/enable", json={"code": code}).status_code == 200

        # Logout -> protected endpoint blocked
        client.post("/api/auth/logout")
        assert client.get("/api/status").status_code == 401

        # Login phase 1 requires TOTP
        login1 = client.post("/api/auth/login", json={"password": "MyBridgePassword1!"}).json()
        assert login1 == {"authenticated": False, "requires_totp": True}

        # Login phase 2 with TOTP succeeds
        login2 = client.post("/api/auth/login", json={"password": "MyBridgePassword1!", "totp_code": code}).json()
        assert login2 == {"authenticated": True, "requires_totp": False}
        assert client.get("/api/status").status_code == 200


def test_full_bridge_setup_updates_and_traffic(tmp_path: Path):
    client, runner, manager, sys_net = make_client(tmp_path)
    with client:
        client.post("/api/auth/setup", json={"password": "MyBridgePassword1!"})

        # 1. Upload FRITZ!Box .conf
        upload_res = client.post(
            "/api/wireguard/upload",
            files={"file": ("wg_config.conf", SAMPLE_CONF.encode("utf-8"), "text/plain")},
        )
        assert upload_res.status_code == 200
        body = upload_res.json()
        assert body["target_subnets"] == ["192.168.178.0/24"]
        assert "PrivateKey = [REDACTED]" in body["redacted_config"]
        assert stat.S_IMODE(os.stat(manager.wg_conf_path).st_mode) == 0o600

        # 2. Override subnet & start WireGuard
        sub_res = client.put("/api/wireguard/subnets", json={"target_subnets": "192.168.178.0/24", "start_tunnel": True})
        assert sub_res.status_code == 200
        assert runner.wg_up is True

        # 3. Connect Tailscale & receive Login URL
        ts_res = client.post("/api/tailscale/connect", json={})
        assert ts_res.status_code == 200
        assert ts_res.json()["auth_url"] == "https://login.tailscale.com/a/test12345"

        # 4. Simulate route approved & traffic increment
        runner.ts_state = "Running"
        runner.ts_routes_approved = True
        (sys_net / "wg0" / "statistics" / "rx_bytes").write_text("11000\n", encoding="utf-8")
        (sys_net / "wg0" / "statistics" / "tx_bytes").write_text("2500\n", encoding="utf-8")
        manager.traffic.sample()

        st_active = client.get("/api/status").json()
        assert st_active["bridge_state"] == "active"
        assert st_active["tailscale"]["version"] == "1.92.1"
        assert st_active["traffic"]["wg"]["rx_bps"] > 0
        assert len(st_active["traffic"]["history"]) >= 1
        assert "SUPER_SECRET_PRIVATE_KEY" not in json.dumps(st_active)

        # 5. Update check & Tailscale upgrade
        upd = client.post("/api/updates/check").json()
        assert upd["tailscale"]["current"] == "1.92.1"
        assert upd["tailscale"]["latest"] == "1.94.2"
        assert upd["tailscale"]["update_available"] is True
        assert upd["bridge"]["update_available"] is True

        upd_start = client.post("/api/updates/tailscale")
        assert upd_start.status_code == 202

        # 6. FRITZ!Box TR-064 & Ping test
        fb_res = client.post(
            "/api/fritzbox/connect",
            json={
                "host": "192.168.178.1",
                "port": 49443,
                "use_https": True,
                "username": "fritzreader",
                "password": "Secret123!",
                "persist": True,
            },
        )
        assert fb_res.status_code == 200
        assert len(fb_res.json()["devices"]) == 3

        ping_res = client.post("/api/diagnostics/ping", json={"target_ip": "192.168.178.1"})
        assert ping_res.status_code == 200
        assert ping_res.json()["ok"] is True
        assert ping_res.json()["rtt_ms"] == 14.2

        assert client.post("/api/diagnostics/ping", json={"target_ip": "bad-ip; rm -rf /"}).status_code == 400
        assert client.delete("/api/fritzbox/config").status_code == 200

        # 7. Delete config
        del_res = client.delete("/api/wireguard/config")
        assert del_res.status_code == 200
        assert not manager.wg_conf_path.exists()


def test_traffic_tracker_handles_counter_reset(tmp_path: Path):
    stats = tmp_path / "wg0" / "statistics"
    stats.mkdir(parents=True)
    (stats / "rx_bytes").write_text("5000", encoding="utf-8")
    (stats / "tx_bytes").write_text("2000", encoding="utf-8")

    tracker = TrafficTracker(wg_interface="wg0", ts_interface="tailscale0", sys_net_dir=tmp_path)
    p1 = tracker.sample(now_monotonic=10.0, now_epoch_ms=10000)
    assert p1["wg_rx_bps"] == 0

    (stats / "rx_bytes").write_text("15000", encoding="utf-8")
    (stats / "tx_bytes").write_text("4000", encoding="utf-8")
    p2 = tracker.sample(now_monotonic=12.0, now_epoch_ms=12000)
    assert p2["wg_rx_bps"] == 5000
    assert p2["wg_tx_bps"] == 1000

    # Counter reset (e.g. interface restarted) should clamp safely to 0 rather than negative
    (stats / "rx_bytes").write_text("100", encoding="utf-8")
    p3 = tracker.sample(now_monotonic=14.0, now_epoch_ms=14000)
    assert p3["wg_rx_bps"] == 0
