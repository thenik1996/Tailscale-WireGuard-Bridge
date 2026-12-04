"""API integration tests for FastAPI endpoints with mocked system commands."""

import asyncio
import json
import os
import stat
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.bridge import BridgeManager, CommandResult
from app.main import create_app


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


class FakeCommandRunner:
    def __init__(self) -> None:
        self.wg_up = False
        self.ts_state = "NeedsLogin"
        self.ts_routes_approved = False
        self.ts_advertised = []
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

        if cmd == "tailscale":
            if "status" in args and "--json" in args:
                allowed = ["100.64.0.10/32"]
                if self.ts_routes_approved:
                    allowed.extend(self.ts_advertised or ["192.168.178.0/24"])
                payload = {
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
        for arg in args:
            if arg.startswith("--advertise-routes="):
                raw = arg.split("=", 1)[1]
                self.ts_advertised = [r.strip() for r in raw.split(",") if r.strip()]
        if self.ts_state == "NeedsLogin":
            return FakeProcess(
                [
                    "To authenticate, visit:",
                    f"    {self.auth_url}",
                ],
                returncode=0,
            )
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
    manager = BridgeManager(config_dir=tmp_path, runner=runner)
    app = create_app(manager=manager)
    return TestClient(app), runner, manager


def test_index_and_health(tmp_path: Path):
    client, _runner, _mgr = make_client(tmp_path)
    with client:
        html_res = client.get("/")
        assert html_res.status_code == 200
        assert "TS-WG-Bridge" in html_res.text

        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"


def test_full_bridge_setup_flow(tmp_path: Path):
    client, runner, manager = make_client(tmp_path)
    with client:
        # 1. Upload FRITZ!Box .conf
        upload_res = client.post(
            "/api/wireguard/upload",
            files={"file": ("wg_config.conf", SAMPLE_CONF.encode("utf-8"), "text/plain")},
        )
        assert upload_res.status_code == 200
        body = upload_res.json()
        assert body["target_subnets"] == ["192.168.178.0/24"]
        assert body["sanitization"]["removed_default_routes"] == ["0.0.0.0/0"]
        assert "PrivateKey = [REDACTED]" in body["redacted_config"]
        assert "cHVibGljX3Rlc3RfcHJpdmF0ZV9rZXlfMTIzNDU2Nzg=" not in body["redacted_config"]

        # File exists with strict 0600 permissions
        mode = stat.S_IMODE(os.stat(manager.wg_conf_path).st_mode)
        assert mode == 0o600

        # 2. Override subnet & start WireGuard
        sub_res = client.put(
            "/api/wireguard/subnets",
            json={"target_subnets": "192.168.178.0/24", "start_tunnel": True},
        )
        assert sub_res.status_code == 200
        assert sub_res.json()["started"] is True
        assert runner.wg_up is True

        # 3. Connect Tailscale & receive Login URL
        ts_res = client.post("/api/tailscale/connect", json={})
        assert ts_res.status_code == 200
        assert ts_res.json()["auth_url"] == "https://login.tailscale.com/a/test12345"

        # 4. Simulate OAuth completed, route still pending approval
        runner.ts_state = "Running"
        runner.ts_routes_approved = False
        st_pending = client.get("/api/status").json()
        assert st_pending["bridge_state"] == "awaiting_route_approval"
        assert st_pending["wireguard"]["connected"] is True
        assert st_pending["wireguard"]["rx_human"] == "1.00 MiB"
        assert "SUPER_SECRET_PRIVATE_KEY" not in json.dumps(st_pending)
        assert st_pending["tailscale"]["all_routes_approved"] is False

        # 5. Simulate route approved in Tailscale Admin Console
        runner.ts_routes_approved = True
        st_active = client.get("/api/status").json()
        assert st_active["bridge_state"] == "active"
        assert st_active["tailscale"]["all_routes_approved"] is True

        # 6. Logs & config deletion
        logs_res = client.get("/api/logs").json()
        assert len(logs_res["entries"]) >= 2

        del_res = client.delete("/api/wireguard/config")
        assert del_res.status_code == 200
        assert not manager.wg_conf_path.exists()
        assert runner.wg_up is False
