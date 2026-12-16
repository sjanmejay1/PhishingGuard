"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import __version__
from ..config import Settings, get_settings
from ..engine import Analyzer
from ..intel.base import build_http_client
from ..intel.manager import IntelManager
from .routes import router
from .security import BodySizeLimitMiddleware, SecurityHeadersMiddleware, SlidingWindowRateLimiter

log = logging.getLogger("phishanalyzer")


def quiet_http_client_logs() -> None:
    """httpx/httpcore log full request URLs at INFO; those contain looked-up URLs, IPs and hashes."""
    for name in ("httpx", "httpcore", "dkim", "spf"):
        logging.getLogger(name).setLevel(logging.WARNING)


def create_app(settings: Settings | None = None, *, start_background_tasks: bool = True) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    quiet_http_client_logs()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        client = build_http_client(settings.intel_timeout_seconds) if (
            settings.intel_online_lookups or settings.feeds_enabled) else None
        intel = IntelManager(settings, client)
        await intel.start(background_refresh=start_background_tasks)
        app.state.settings = settings
        app.state.intel = intel
        app.state.analyzer = Analyzer(settings, intel)
        app.state.semaphore = asyncio.Semaphore(settings.max_concurrent_analyses)
        app.state.rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute)
        if not settings.api_key_list:
            log.warning("API key authentication is DISABLED (API_KEYS is empty). Keep the backend bound to localhost.")
        try:
            yield
        finally:
            await intel.stop()
            if client is not None:
                await client.aclose()

    app = FastAPI(
        title="Phishing Email Analyzer API",
        version=__version__,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
        lifespan=lifespan,
    )

    # Middleware: the last one added is the outermost.
    if settings.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-API-Key"],
            allow_credentials=False,
            max_age=600,
        )
    # JSON escaping can inflate raw sources, so the transport cap is ~2x the email cap.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_email_bytes * 2 + 64 * 1024)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
    app.add_middleware(SecurityHeadersMiddleware, docs_enabled=settings.enable_docs)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo the submitted input (it may be an entire email) back to the client.
        errors = [{"loc": list(e.get("loc", ()))[:5], "msg": str(e.get("msg", ""))[:200]} for e in exc.errors()[:10]]
        return JSONResponse(status_code=422, content={"detail": "Invalid request.", "errors": errors})

    @app.exception_handler(StarletteHTTPException)
    async def http_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail},
                            headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = request.scope.get("state", {}).get("request_id", "-")
        # Exception messages can quote email content: log the type only, traceback at DEBUG level.
        log.error("Unhandled error request_id=%s type=%s", request_id, type(exc).__name__)
        log.debug("Traceback for request_id=%s", request_id, exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "Internal server error.", "request_id": request_id})

    app.include_router(router)
    return app
