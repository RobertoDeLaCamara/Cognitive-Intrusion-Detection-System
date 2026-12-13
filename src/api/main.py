"""FastAPI application — unified network defense orchestration API."""

import hmac
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from src.version import __version__
from fastapi.responses import JSONResponse

from .database import init_db
from .routers import alerts, predict
from .routers.websocket import router as ws_router
from .routers.auth import router as auth_router
from .auth import is_enabled as jwt_auth_enabled
from .routers.baseline import router as baseline_router
from .routers.engines import router as engines_router
from .routers.drift import router as drift_router
from .routers.assets import router as assets_router
from .routers.feedback import router as feedback_router
from .routers.guardian import router as guardian_router
from .metrics import setup_prometheus, setup_otel
from .rate_limit import RateLimitMiddleware
from ..config import API_KEY, JWT_SECRET, AUTH_DISABLED, CORS_ORIGINS, RATE_LIMIT_REQUESTS, GUARDIAN_ENABLED, TELEGRAM_BOT_TOKEN, LOKI_URL
from ..engines.registry import supervised, iforest, lstm

from ..config import setup_logging
setup_logging()
logger = logging.getLogger(__name__)


def _enforce_auth_configured(api_key: str, jwt_secret: str, auth_disabled: bool) -> None:
    """Fail closed: refuse to start unless an auth mode is configured."""
    if api_key or jwt_secret:
        return
    if auth_disabled:
        logger.warning(
            "Authentication is disabled (AUTH_DISABLED=true): all API endpoints are open."
        )
        return
    msg = (
        "Refusing to start: no authentication configured. Set API_KEY or JWT_SECRET, "
        "or set AUTH_DISABLED=true to run the API without authentication (lab/local only)."
    )
    logger.critical(msg)
    raise SystemExit(msg)


_enforce_auth_configured(API_KEY, JWT_SECRET, AUTH_DISABLED)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initialising database…")
    await init_db()

    # Start the baseline observability scrape thread if the collector is active.
    from ..pipeline import get_baseline_collector, get_window_trainer
    from ..engines.registry import baseline as _baseline_engine
    from .metrics import start_baseline_scrape
    if get_baseline_collector() is not None:
        start_baseline_scrape(
            collector_getter=get_baseline_collector,
            engine_getter=lambda: _baseline_engine,
            history_getter=lambda: (get_window_trainer().get_history() if get_window_trainer() else []),
            windows_total_getter=lambda: (get_window_trainer().get_windows_trained_total() if get_window_trainer() else 0),
        )

    logger.info("Cognitive Network Defense System API ready")

    # Start periodic cleanup task
    import asyncio
    cleanup_task = asyncio.create_task(_periodic_cleanup())

    # Guardian auto-response (Phase 10) — opt-in, off by default
    background_tasks = [cleanup_task]
    if GUARDIAN_ENABLED:
        from ..guardian.engine import guardian_loop, guardian_expiry_loop
        background_tasks.append(asyncio.create_task(guardian_loop()))
        background_tasks.append(asyncio.create_task(guardian_expiry_loop()))
        logger.info("Guardian auto-response enabled")
        if TELEGRAM_BOT_TOKEN:
            from ..guardian.telegram_listener import telegram_listener_loop
            background_tasks.append(asyncio.create_task(telegram_listener_loop()))

    # logwatch: attack detection from service logs (opt-in: needs LOKI_URL)
    if LOKI_URL:
        from ..logwatch.service import logwatch_loop
        background_tasks.append(asyncio.create_task(logwatch_loop()))
        logger.info("logwatch enabled (Loki at %s)", LOKI_URL)

    yield

    for task in background_tasks:
        task.cancel()
    logger.info("Shutdown")


async def _periodic_cleanup(interval: int = 300):
    """Periodic background task: clean expired suppression rules and prune rate limiter."""
    import asyncio
    from .database import AsyncSessionLocal
    from ..enrichment.suppression import cleanup_expired
    while True:
        await asyncio.sleep(interval)
        try:
            async with AsyncSessionLocal() as session:
                deleted = await cleanup_expired(session)
                if deleted:
                    logger.info("Cleaned %d expired suppression rules", deleted)
        except Exception as e:
            logger.warning("Suppression cleanup error: %s", e)
        try:
            from .rate_limit import prune_inactive
            await prune_inactive()
        except Exception as e:
            logger.warning("Rate limiter prune error: %s", e)


app = FastAPI(
    title="Cognitive Network Defense System API",
    description="Multi-engine network defense: supervised + unsupervised anomaly detection + rule-based heuristics",
    version=__version__,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS or ["http://localhost:3000"],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)

# Paths the API key never guards: probes, docs, and the login endpoint itself.
_KEY_EXEMPT_PATHS = ("/health", "/docs", "/openapi.json", "/metrics", "/ws/alerts", "/api/auth/token")


def api_key_required(path: str, jwt_enabled: bool) -> bool:
    """Whether a request to ``path`` must carry a valid X-API-Key.

    ``/api/auth/users*`` used to be exempt unconditionally on the assumption that
    JWT guards it, but ``require_role`` is a no-op when JWT is off, so in API-key-only
    mode anyone could create or delete users. It is exempt now only when JWT is on.
    """
    if path in _KEY_EXEMPT_PATHS:
        return False
    if path.startswith("/api/auth") and jwt_enabled:
        return False
    return True


def install_api_key_middleware(application: FastAPI, api_key: str) -> None:
    @application.middleware("http")
    async def auth_middleware(request: Request, call_next):
        if api_key_required(request.url.path, jwt_auth_enabled()):
            key = request.headers.get("X-API-Key", "")
            if not hmac.compare_digest(key, api_key):
                return JSONResponse(status_code=401, content={"detail": "Invalid API key"})
        return await call_next(request)


# Optional API-key auth middleware (legacy — use JWT for new deployments)
if API_KEY:
    install_api_key_middleware(app, API_KEY)

# Observability (Phase 7)
setup_prometheus(app)
setup_otel(app)

# Rate limiting (Phase 8)
if RATE_LIMIT_REQUESTS > 0:
    app.add_middleware(RateLimitMiddleware)

app.include_router(alerts.router)
app.include_router(predict.router)
app.include_router(ws_router)
app.include_router(auth_router)
app.include_router(baseline_router)
app.include_router(engines_router)
app.include_router(drift_router)
app.include_router(assets_router)
app.include_router(feedback_router)
app.include_router(guardian_router)


@app.get("/health")
async def health():
    capture_stats = getattr(app.state, "capture_stats", None)
    return {
        "status": "ok",
        "engines": {
            "supervised":       supervised.is_available,
            "isolation_forest": iforest.is_available,
            "lstm":             lstm.is_available,
            "rules":            True,
        },
        "capture_stats": capture_stats,
    }
