"""FastAPI web application and API endpoints for Tailscale-WireGuard-Bridge (TS-WG-Bridge)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import SESSION_COOKIE_NAME, SESSION_TTL_SECONDS, AuthManager
from app.bridge import BridgeManager, get_bridge_version
from app.fritzbox import FritzBoxManager

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 256 * 1024  # 256 KiB


class SubnetsUpdateRequest(BaseModel):
    target_subnets: list[str] | str = Field(..., description="Ziel-Subnetze als Liste oder kommagetrennter String")
    start_tunnel: bool = Field(default=False, description="WireGuard-Tunnel nach Aktualisierung direkt starten/neustarten")


class TailscaleConnectRequest(BaseModel):
    routes: list[str] | str | None = Field(default=None, description="Zu annoncierende Subnetze")
    hostname: str | None = Field(default=None, description="Optionaler Tailscale-Hostname")


class AuthSetupRequest(BaseModel):
    password: str = Field(..., min_length=8)


class AuthLoginRequest(BaseModel):
    password: str
    totp_code: str | None = None


class AuthChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)


class TotpVerifyRequest(BaseModel):
    code: str


class TotpDisableRequest(BaseModel):
    password: str
    code: str


class FritzBoxConnectRequest(BaseModel):
    host: str = Field(..., min_length=1)
    port: int = Field(default=49443, ge=1, le=65535)
    use_https: bool = Field(default=True)
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)
    persist: bool = Field(default=True)


class PingRequest(BaseModel):
    target_ip: str = Field(..., min_length=1)


def _is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )


def create_app(
    manager: BridgeManager | None = None,
    auth_manager: AuthManager | None = None,
    fritzbox_manager: FritzBoxManager | None = None,
) -> FastAPI:
    bridge = manager or BridgeManager()
    auth_enabled = os.getenv("DISABLE_AUTH", "0") != "1"
    auth = auth_manager or AuthManager(config_dir=bridge.config_dir, enabled=auth_enabled)
    fritz = fritzbox_manager or FritzBoxManager(config_dir=bridge.config_dir)

    dns_interval = max(15, int(os.getenv("DNS_RERESOLVE_INTERVAL", "60")))
    traffic_interval = max(1, int(os.getenv("TRAFFIC_SAMPLE_INTERVAL", "2")))

    async def require_auth(request: Request) -> None:
        if not auth.enabled:
            return
        if not auth.is_configured():
            raise HTTPException(status_code=401, detail="Ersteinrichtung erforderlich: Bitte Admin-Passwort festlegen.")
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if not auth.verify_session_token(token):
            raise HTTPException(status_code=401, detail="Nicht angemeldet.")

    async def dns_reresolve_worker() -> None:
        while True:
            try:
                await asyncio.sleep(dns_interval)
                await bridge.reresolve_endpoint_dns(force=False)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                bridge.logs.add("WARN", "dns", f"Unerwarteter Fehler im DynDNS-Worker: {exc}")

    async def traffic_sampler_worker() -> None:
        bridge.traffic.sample()
        while True:
            try:
                await asyncio.sleep(traffic_interval)
                bridge.traffic.sample()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                bridge.logs.add("WARN", "sys", f"Fehler beim Lesen der Traffic-Zähler: {exc}")

    async def initial_update_probe() -> None:
        try:
            await asyncio.sleep(2)
            await bridge.get_update_status(force=False)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        bridge.logs.add("INFO", "sys", f"TS-WG-Bridge v{get_bridge_version()} Backend gestartet.")
        dns_task = asyncio.create_task(dns_reresolve_worker())
        traffic_task = asyncio.create_task(traffic_sampler_worker())
        probe_task = asyncio.create_task(initial_update_probe())
        try:
            yield
        finally:
            for t in (dns_task, traffic_task, probe_task):
                t.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t

    app = FastAPI(
        title="Tailscale-WireGuard-Bridge (TS-WG-Bridge)",
        version=get_bridge_version(),
        lifespan=lifespan,
    )
    app.state.bridge = bridge
    app.state.auth = auth
    app.state.fritz = fritz

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index():
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Frontend nicht gefunden.")
        return FileResponse(index_file, media_type="text/html; charset=utf-8")

    @app.get("/api/health")
    async def health():
        ts = await bridge.get_ts_status()
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "version": get_bridge_version(),
                "tailscaled_available": ts.get("available", False),
                "wg_has_config": bridge.wg_conf_path.exists(),
            },
        )

    # --- Authentication & Optional 2FA Endpoints ---

    @app.get("/api/auth/status")
    async def auth_status(request: Request):
        configured = auth.is_configured() if auth.enabled else True
        token = request.cookies.get(SESSION_COOKIE_NAME)
        authenticated = (not auth.enabled) or (configured and auth.verify_session_token(token))
        return {
            "enabled": auth.enabled,
            "configured": configured,
            "authenticated": authenticated,
            "totp_enabled": auth.is_totp_enabled() if auth.enabled else False,
        }

    @app.post("/api/auth/setup")
    async def auth_setup(payload: AuthSetupRequest, request: Request, response: Response):
        if not auth.enabled:
            return {"ok": True, "authenticated": True}
        try:
            auth.setup_initial_password(payload.password)
            token = auth.create_session_token()
            _set_session_cookie(response, request, token)
            bridge.logs.add("INFO", "sys", "Admin-Passwort bei Ersteinrichtung festgelegt.")
            return {"ok": True, "authenticated": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/login")
    async def auth_login(payload: AuthLoginRequest, request: Request, response: Response):
        if not auth.enabled:
            return {"authenticated": True, "requires_totp": False}
        client_ip = request.client.host if request.client else "unknown"
        try:
            result = auth.verify_login(payload.password, totp_code=payload.totp_code, client_ip=client_ip)
        except TimeoutError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PermissionError as exc:
            bridge.logs.add("WARN", "sys", f"Fehlgeschlagener Login-Versuch ({client_ip}).")
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        if result.get("authenticated"):
            token = auth.create_session_token()
            _set_session_cookie(response, request, token)
            bridge.logs.add("INFO", "sys", f"Admin angemeldet ({client_ip}).")
        return result

    @app.post("/api/auth/logout")
    async def auth_logout(response: Response):
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"ok": True}

    @app.post("/api/auth/password", dependencies=[Depends(require_auth)])
    async def auth_change_password(payload: AuthChangePasswordRequest, request: Request, response: Response):
        try:
            auth.change_password(payload.current_password, payload.new_password)
            token = auth.create_session_token()
            _set_session_cookie(response, request, token)
            bridge.logs.add("INFO", "sys", "Admin-Passwort aktualisiert.")
            return {"ok": True}
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/2fa/setup", dependencies=[Depends(require_auth)])
    async def auth_2fa_setup():
        try:
            return auth.begin_totp_setup()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/2fa/enable", dependencies=[Depends(require_auth)])
    async def auth_2fa_enable(payload: TotpVerifyRequest):
        try:
            auth.enable_totp(payload.code)
            bridge.logs.add("INFO", "sys", "2-Faktor-Authentifizierung (TOTP) aktiviert.")
            return {"ok": True, "totp_enabled": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/auth/2fa/disable", dependencies=[Depends(require_auth)])
    async def auth_2fa_disable(payload: TotpDisableRequest):
        try:
            auth.disable_totp(payload.password, payload.code)
            bridge.logs.add("INFO", "sys", "2-Faktor-Authentifizierung (TOTP) deaktiviert.")
            return {"ok": True, "totp_enabled": False}
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Protected Bridge & System Endpoints ---

    @app.get("/api/status", dependencies=[Depends(require_auth)])
    async def get_status():
        status = await bridge.get_full_status()
        status["fritzbox"] = fritz.get_public_status(suggested_host=bridge.get_suggested_fritzbox_ip())
        return status

    @app.post("/api/wireguard/upload", dependencies=[Depends(require_auth)])
    async def upload_wireguard_config(
        file: UploadFile | None = File(default=None),
        config_text: str | None = Form(default=None),
        target_subnets: str | None = Form(default=None),
        auto_start: bool = Form(default=False),
    ):
        raw_text = ""
        if file is not None:
            content = await file.read(MAX_UPLOAD_BYTES + 1)
            if len(content) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Konfigurationsdatei ueberschreitet 256 KiB.")
            try:
                raw_text = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise HTTPException(status_code=400, detail="Datei muss gueltiges UTF-8/ASCII sein.") from exc
        elif config_text is not None:
            if len(config_text.encode("utf-8")) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Konfigurationstext ueberschreitet 256 KiB.")
            raw_text = config_text
        else:
            raise HTTPException(
                status_code=400,
                detail="Bitte eine .conf-Datei hochladen oder den Konfigurationstext einfuegen.",
            )

        override = target_subnets.strip() if target_subnets and target_subnets.strip() else None
        try:
            result = await bridge.upload_wg_config(raw_text, override_subnets=override)
            if auto_start:
                await bridge.wg_up()
                result["started"] = True
            else:
                result["started"] = False
            return result
        except ValueError as exc:
            bridge.logs.add("WARN", "wg", f"Ungueltige Konfiguration: {exc}")
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            bridge.logs.add("ERROR", "wg", f"Fehler beim Verarbeiten der Konfiguration: {exc}")
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.put("/api/wireguard/subnets", dependencies=[Depends(require_auth)])
    async def update_wireguard_subnets(payload: SubnetsUpdateRequest):
        try:
            res = await bridge.update_target_subnets(payload.target_subnets)
            if payload.start_tunnel and not res.get("restarted"):
                await bridge.wg_up()
                res["started"] = True
            else:
                res["started"] = bool(res.get("restarted"))
            return res
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/wireguard/up", dependencies=[Depends(require_auth)])
    async def wireguard_up():
        try:
            return await bridge.wg_up()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/wireguard/down", dependencies=[Depends(require_auth)])
    async def wireguard_down():
        try:
            return await bridge.wg_down()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/wireguard/restart", dependencies=[Depends(require_auth)])
    async def wireguard_restart():
        try:
            return await bridge.wg_restart()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/wireguard/config", dependencies=[Depends(require_auth)])
    async def get_wireguard_config():
        return bridge.get_wg_config_preview()

    @app.delete("/api/wireguard/config", dependencies=[Depends(require_auth)])
    async def delete_wireguard_config():
        try:
            return await bridge.wg_delete_config()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/connect", dependencies=[Depends(require_auth)])
    async def connect_tailscale(payload: TailscaleConnectRequest | None = None):
        try:
            routes = payload.routes if payload else None
            hostname = payload.hostname if payload else None
            return await bridge.connect_tailscale(routes=routes, hostname=hostname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/disconnect", dependencies=[Depends(require_auth)])
    async def disconnect_tailscale():
        try:
            return await bridge.disconnect_tailscale()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/logout", dependencies=[Depends(require_auth)])
    async def logout_tailscale():
        try:
            return await bridge.logout_tailscale()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/diagnostics/reresolve", dependencies=[Depends(require_auth)])
    async def trigger_dns_reresolve():
        return await bridge.reresolve_endpoint_dns(force=True)

    @app.post("/api/diagnostics/ping", dependencies=[Depends(require_auth)])
    async def ping_target(payload: PingRequest):
        try:
            return await bridge.ping_host(payload.target_ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    # --- Optional FRITZ!Box TR-064 Device Discovery ---

    @app.get("/api/fritzbox/status", dependencies=[Depends(require_auth)])
    async def fritzbox_status():
        return fritz.get_public_status(suggested_host=bridge.get_suggested_fritzbox_ip())

    @app.post("/api/fritzbox/connect", dependencies=[Depends(require_auth)])
    async def fritzbox_connect(payload: FritzBoxConnectRequest):
        try:
            devices = await fritz.connect_and_fetch(
                host=payload.host,
                port=payload.port,
                use_https=payload.use_https,
                username=payload.username,
                password=payload.password,
                persist=payload.persist,
            )
            bridge.logs.add("INFO", "sys", f"FRITZ!Box ({payload.host}) verbunden — {len(devices)} Geräte geladen.")
            return fritz.get_public_status(suggested_host=bridge.get_suggested_fritzbox_ip())
        except PermissionError as exc:
            bridge.logs.add("WARN", "sys", f"FRITZ!Box Login fehlgeschlagen ({payload.host}).")
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            bridge.logs.add("ERROR", "sys", f"FRITZ!Box TR-064 Verbindung fehlgeschlagen: {exc}")
            raise HTTPException(status_code=502, detail=f"FRITZ!Box nicht erreichbar: {exc}") from exc

    @app.post("/api/fritzbox/refresh", dependencies=[Depends(require_auth)])
    async def fritzbox_refresh():
        try:
            devices = await fritz.refresh_hosts()
            bridge.logs.add("INFO", "sys", f"FRITZ!Box Geräteliste aktualisiert ({len(devices)} Geräte).")
            return fritz.get_public_status(suggested_host=bridge.get_suggested_fritzbox_ip())
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            bridge.logs.add("ERROR", "sys", f"FRITZ!Box Aktualisierung fehlgeschlagen: {exc}")
            raise HTTPException(status_code=502, detail=f"FRITZ!Box Aktualisierung fehlgeschlagen: {exc}") from exc

    @app.delete("/api/fritzbox/config", dependencies=[Depends(require_auth)])
    async def fritzbox_delete():
        fritz.delete_config()
        bridge.logs.add("INFO", "sys", "FRITZ!Box Zugangsdaten entfernt.")
        return fritz.get_public_status(suggested_host=bridge.get_suggested_fritzbox_ip())

    @app.get("/api/updates", dependencies=[Depends(require_auth)])
    async def get_updates():
        return await bridge.get_update_status(force=False)

    @app.post("/api/updates/check", dependencies=[Depends(require_auth)])
    async def check_updates():
        return await bridge.get_update_status(force=True)

    @app.post("/api/updates/tailscale", status_code=202, dependencies=[Depends(require_auth)])
    async def update_tailscale():
        try:
            return await bridge.start_tailscale_update()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/updates/bridge", status_code=202, dependencies=[Depends(require_auth)])
    async def update_bridge():
        try:
            return await bridge.start_bridge_update()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/logs", dependencies=[Depends(require_auth)])
    async def get_logs(
        source: str | None = Query(default=None),
        level: str | None = Query(default=None),
        limit: int = Query(default=150, ge=1, le=300),
    ):
        return {"entries": bridge.logs.list(source=source, level=level, limit=limit)}

    @app.delete("/api/logs", dependencies=[Depends(require_auth)])
    async def clear_logs():
        bridge.logs.clear()
        bridge.logs.add("INFO", "sys", "Log-Ansicht geleert.")
        return {"ok": True}

    return app


app = create_app()
