"""FastAPI app: observer API, webhook receiver and static live dashboard."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import WEB_DIR
from .runtime import ExperimentRuntime


class StartRequest(BaseModel):
    rounds: int | None = Field(default=None, ge=1, le=1000)
    round_seconds: float | None = Field(default=None, gt=0.2, le=7200)


class HorizonRequest(BaseModel):
    rounds: int = Field(ge=1, le=1000)


def create_app(runtime: ExperimentRuntime) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await runtime.shutdown()

    app = FastAPI(
        title="AI 红蓝对抗实验平台",
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.runtime = runtime
    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        cur = runtime.current
        return {
            "ok": True,
            "version": app.version,
            "server_time": time.time(),
            "match_status": cur.status if cur is not None else "idle",
            "has_live_match": runtime.has_live_match,
            "config_path": runtime.config_path,
        }

    @app.get("/api/state")
    async def state() -> dict[str, Any]:
        return runtime.snapshot()

    @app.get("/api/config")
    async def config() -> dict[str, Any]:
        return runtime.config.summary()

    @app.post("/api/matches/start")
    async def start_match(payload: StartRequest | None = None) -> dict[str, Any]:
        try:
            override = payload.model_dump(exclude_none=True) if payload is not None else None
            orch = await runtime.start_match(config_override=override)
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"{type(exc).__name__}: {exc}") from exc
        return {"started": True, "match_id": orch.match_id}

    @app.post("/api/matches/stop", status_code=202)
    async def stop_match() -> dict[str, Any]:
        await runtime.stop_match()
        return {"stopping": True}

    @app.post("/api/matches/horizon")
    async def set_horizon(payload: HorizonRequest) -> dict[str, Any]:
        try:
            rounds = await runtime.set_rounds(payload.rounds)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "rounds_total": rounds}

    @app.get("/api/matches")
    async def list_matches() -> dict[str, Any]:
        return {"matches": runtime.list_matches()}

    @app.get("/api/matches/{match_id}")
    async def get_match(match_id: str) -> dict[str, Any]:
        try:
            snap = runtime.get_match_state(match_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if snap is None:
            raise HTTPException(status_code=404, detail="match not found")
        return {"match": snap}

    @app.get("/api/matches/{match_id}/events")
    async def get_match_events(
        match_id: str,
        after_seq: int = Query(default=0, ge=0),
        limit: int = Query(default=1000, ge=1, le=10000),
    ) -> dict[str, Any]:
        try:
            events = runtime.get_events(match_id, after_seq=after_seq, limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        last_seq = events[-1]["seq"] if events else after_seq
        return {"events": events, "last_seq": last_seq}

    @app.get("/api/live/events")
    async def live_events(
        after_seq: int = Query(default=0, ge=0),
        limit: int = Query(default=500, ge=1, le=5000),
    ) -> dict[str, Any]:
        cur = runtime.current
        if cur is None:
            return {"events": [], "last_seq": 0, "match_id": None}
        events = cur.events.get(after_seq=after_seq, limit=limit)
        return {
            "events": events,
            "last_seq": events[-1]["seq"] if events else after_seq,
            "match_id": cur.match_id,
        }

    @app.post("/api/internal/juice-webhook/{token}")
    async def juice_webhook(token: str, request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"ok": False, "detail": "invalid json"})
        if not isinstance(payload, dict):
            return JSONResponse(status_code=400, content={"ok": False, "detail": "invalid payload"})
        ok, detail = await runtime.handle_webhook(token, payload)
        if detail == "unauthorized":
            return JSONResponse(status_code=404, content={"ok": False})
        return JSONResponse(status_code=200, content={"ok": bool(ok), "detail": detail})

    return app
