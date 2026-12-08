import asyncio
import os
from collections import deque
from time import monotonic

from api.scan_routes import router

import psycopg
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from starlette.types import ASGIApp, Receive, Scope, Send


class RequestLimits:
    """Single-worker, service-wide rolling budget for the two public probes."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.scan_recent: deque[float] = deque()
        self.recent: deque[float] = deque()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            now = monotonic()
            budget = self.scan_recent if scope["path"] == "/scan" else self.recent
            while budget and budget[0] <= now - 60:
                budget.popleft()
            if len(budget) >= 120:
                await JSONResponse({"detail": "Wait one minute and retry."}, 429)(
                    scope, receive, send
                )
                return
            budget.append(now)
            if scope["path"] == "/scan" and scope["method"] == "POST":
                await self.app(scope, receive, send)
                return
            event = await receive()
            if event.get("body") or event.get("more_body"):
                await JSONResponse(
                    {"detail": "Send this request without a body."}, 413
                )(scope, receive, send)
                return
        await self.app(scope, receive, send)


def check_dependencies() -> None:
    from redis import Redis

    with psycopg.connect(
        host=os.getenv("DB_HOST", "postgres"),
        dbname="shield",
        user="shield",
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=2,
        options="-c statement_timeout=2000",
    ) as connection:
        connection.execute("SELECT 1").fetchone()
    with Redis(
        host=os.getenv("REDIS_HOST", "redis"),
        socket_connect_timeout=2,
        socket_timeout=2,
    ) as cache:
        cache.ping()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(RequestLimits)
app.include_router(router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/ready")
async def ready() -> JSONResponse:
    try:
        await asyncio.wait_for(asyncio.to_thread(check_dependencies), timeout=5)
    except (OSError, psycopg.Error, RedisError, KeyError):
        return JSONResponse({"status": "unavailable"}, 503)
    return JSONResponse({"status": "ready"})
