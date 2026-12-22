"""REST API, WebSocket stream, and the dashboard itself."""

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .capture import CaptureError, list_interfaces
from .engine import SCENARIOS, Engine
from .services import CATEGORIES
from .storage import Storage

log = logging.getLogger("orion.api")
WEB = Path(__file__).parent / "web"
Mode = Literal["simulation", "live"]
Severity = Literal["info", "suspicious", "malicious"]


class LocalOnly:
    """
    Stops other websites open in the same browser from reading captured traffic
    or controlling ORION. Checks the Host header, and Origin where one is sent.
    """

    def __init__(self, app, hosts: set[str]):
        self.app, self.hosts = app, hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and "*" not in self.hosts:
            headers = {k.decode().lower(): v.decode("latin-1") for k, v in scope["headers"]}
            origin = headers.get("origin")
            if not (self._allowed("//" + headers.get("host", "")) and (origin is None or self._allowed(origin))):
                if scope["type"] == "websocket":
                    await receive()
                    await send({"type": "websocket.close", "code": 1008})
                else:
                    await PlainTextResponse("Host or origin not allowed. See --allow-host.",
                                            403)(scope, receive, send)
                return
        await self.app(scope, receive, send)

    def _allowed(self, url: str) -> bool:
        try:
            return urlsplit(url).hostname in self.hosts
        except ValueError:
            return False


class Dashboard(StaticFiles):
    """Makes the browser ask for the page every time, so an update shows at once."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


def create_app(db_path: str = "orion.db", mode: Mode = "simulation", interface: str | None = None,
               port: int | None = 8000, hosts: tuple[str, ...] = (), autostart: bool = True) -> FastAPI:

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        storage = Storage(db_path)
        engine = app.state.engine = Engine(storage, port)
        await engine.open()
        if autostart:
            try:
                await engine.switch(mode, interface)
            except CaptureError as exc:
                log.error("%s %s", exc.message, exc.fix)
                engine.fail(mode, interface, exc)
        yield
        await engine.close()
        storage.close()

    app = FastAPI(title="ORION IDS", version=__version__, lifespan=lifespan)
    app.add_middleware(LocalOnly, hosts={"localhost", "127.0.0.1", "::1", *hosts})
    engine = lambda: app.state.engine

    @app.exception_handler(CaptureError)
    async def capture_error(_, exc: CaptureError):
        return JSONResponse({"detail": exc.as_dict()}, 409)

    @app.get("/api/status")
    async def status():
        return {**engine().status(), "stats": engine().stats()}

    @app.get("/api/options")
    async def options():
        return {"scenarios": SCENARIOS, "categories": CATEGORIES}

    @app.get("/api/interfaces")
    async def interfaces():
        return await asyncio.to_thread(list_interfaces)

    @app.post("/api/mode")
    async def set_mode(mode: Mode = Body(embed=True), interface: str | None = Body(None, embed=True)):
        await engine().switch(mode, interface)
        return engine().status()

    @app.post("/api/control/{action}")
    async def control(action: Literal["start", "stop", "reset"]):
        await getattr(engine(), action)()
        return engine().status()

    @app.post("/api/simulate/{scenario}")
    async def simulate(scenario: str):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "Unknown attack")
        if engine().mode != "simulation" or engine().state != "running":
            raise HTTPException(409, "Test attacks only work while simulation is running")
        engine().simulate(scenario)
        return {"started": scenario}

    @app.get("/api/events")
    async def events(limit: int = Query(100, ge=1, le=1000), mode: Mode | None = None,
                     severity: Severity | None = None, protocol: str | None = None,
                     src_ip: str | None = None):
        await engine().save()
        return await asyncio.to_thread(engine().storage.events, limit, mode=mode, severity=severity,
                                       protocol=protocol, src_ip=src_ip)

    @app.get("/api/alerts")
    async def alerts(limit: int = Query(100, ge=1, le=1000), mode: Mode | None = None,
                     severity: Severity | None = None, acknowledged: bool | None = None):
        await engine().save()
        return await asyncio.to_thread(engine().storage.alerts, limit, mode=mode, severity=severity,
                                       acknowledged=acknowledged)

    @app.patch("/api/alerts/{alert_id}/acknowledge")
    async def acknowledge(alert_id: int):
        if not await engine().acknowledge(alert_id):
            raise HTTPException(404, "Alert not found")
        return {"acknowledged": True}

    @app.post("/api/alerts/acknowledge-all")
    async def acknowledge_all():
        await engine().acknowledge()
        return {"acknowledged": True}

    @app.get("/api/analytics/timeline")
    async def timeline(hours: int = Query(1, ge=1, le=168), mode: Mode | None = None):
        await engine().save()
        since = int(time.time() // 60) - hours * 60
        return await asyncio.to_thread(engine().storage.timeline, mode or engine().mode, since)

    @app.websocket("/ws")
    async def stream(ws: WebSocket):
        await ws.accept()
        queue: asyncio.Queue = asyncio.Queue(maxsize=200)
        queue.put_nowait({"type": "init", "data": engine().snapshot()})
        engine().listeners.add(queue)

        async def send():
            while (message := await queue.get()) is not None:
                await ws.send_text(json.dumps(message))
            await ws.close(1013)

        async def watch():                                  # notices when the browser leaves
            while True:
                await ws.receive_text()

        tasks = [asyncio.create_task(send()), asyncio.create_task(watch())]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if exc := task.exception():
                    if not isinstance(exc, (WebSocketDisconnect, RuntimeError)):
                        log.warning("WebSocket error: %s", exc)
        finally:
            engine().listeners.discard(queue)
            for task in tasks:
                task.cancel()

    if WEB.is_dir():
        app.mount("/", Dashboard(directory=WEB, html=True))
    return app
