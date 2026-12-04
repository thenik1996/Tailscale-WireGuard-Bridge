"""FastAPI web application and API endpoints for Tailscale-WireGuard-Bridge (TS-WG-Bridge)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.bridge import BridgeManager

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


def create_app(manager: BridgeManager | None = None) -> FastAPI:
    bridge = manager or BridgeManager()
    dns_interval = max(15, int(os.getenv("DNS_RERESOLVE_INTERVAL", "60")))

    async def dns_reresolve_worker() -> None:
        while True:
            try:
                await asyncio.sleep(dns_interval)
                await bridge.reresolve_endpoint_dns(force=False)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                bridge.logs.add("WARN", "dns", f"Unerwarteter Fehler im DynDNS-Worker: {exc}")

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        bridge.logs.add("INFO", "sys", "TS-WG-Bridge Backend gestartet.")
        worker_task = asyncio.create_task(dns_reresolve_worker())
        try:
            yield
        finally:
            worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await worker_task

    app = FastAPI(
        title="Tailscale-WireGuard-Bridge (TS-WG-Bridge)",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.bridge = bridge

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
                "tailscaled_available": ts.get("available", False),
                "wg_has_config": bridge.wg_conf_path.exists(),
            },
        )

    @app.get("/api/status")
    async def get_status():
        return await bridge.get_full_status()

    @app.post("/api/wireguard/upload")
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

    @app.put("/api/wireguard/subnets")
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

    @app.post("/api/wireguard/up")
    async def wireguard_up():
        try:
            return await bridge.wg_up()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/wireguard/down")
    async def wireguard_down():
        try:
            return await bridge.wg_down()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/wireguard/restart")
    async def wireguard_restart():
        try:
            return await bridge.wg_restart()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/wireguard/config")
    async def get_wireguard_config():
        return bridge.get_wg_config_preview()

    @app.delete("/api/wireguard/config")
    async def delete_wireguard_config():
        try:
            return await bridge.wg_delete_config()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/connect")
    async def connect_tailscale(payload: TailscaleConnectRequest | None = None):
        try:
            routes = payload.routes if payload else None
            hostname = payload.hostname if payload else None
            return await bridge.connect_tailscale(routes=routes, hostname=hostname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/disconnect")
    async def disconnect_tailscale():
        try:
            return await bridge.disconnect_tailscale()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/tailscale/logout")
    async def logout_tailscale():
        try:
            return await bridge.logout_tailscale()
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/diagnostics/reresolve")
    async def trigger_dns_reresolve():
        return await bridge.reresolve_endpoint_dns(force=True)

    @app.get("/api/logs")
    async def get_logs(
        source: str | None = Query(default=None),
        level: str | None = Query(default=None),
        limit: int = Query(default=150, ge=1, le=300),
    ):
        return {"entries": bridge.logs.list(source=source, level=level, limit=limit)}

    @app.delete("/api/logs")
    async def clear_logs():
        bridge.logs.clear()
        bridge.logs.add("INFO", "sys", "Log-Ansicht geleert.")
        return {"ok": True}

    return app


app = create_app()
