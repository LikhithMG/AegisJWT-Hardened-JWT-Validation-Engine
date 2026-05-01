"""
AegisJWT — FastAPI Application Entry Point
Hardened JWT Validation Engine with real-time security monitoring.

                ╔═══════════════════════════════════════════╗
                ║          🛡️ AEGIS JWT ENGINE 🛡️           ║
                ║   Zero-Trust Header Policy Enforcement    ║
                ║   Algorithm Confusion Attack Prevention   ║
                ║   Pre-Cryptographic Sanitization Layer    ║
                ╚═══════════════════════════════════════════╝
"""
import os
import sys
from datetime import datetime, timezone
from contextlib import asynccontextmanager

import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from loguru import logger

# Ensure backend dir is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import settings
from core.security import JWTValidationEngine
from middleware.rate_limiter import RateLimiter
from middleware.ip_reputation import IPReputationManager
from routes.ws import ws_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle management — startup & shutdown."""
    logger.info("="*60)
    logger.info("  🛡️  AegisJWT Hardened Validation Engine Starting...")
    logger.info("="*60)

    # Initialize Redis connection
    redis_client = None
    try:
        redis_client = await aioredis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True
        )
        await redis_client.ping()
        logger.info("✅ Redis connected successfully")
    except Exception as e:
        logger.warning(f"⚠️ Redis unavailable: {e} — running without caching")
        redis_client = None

    # Initialize database (non-blocking)
    try:
        from db.database import init_db
        await init_db()
        logger.info("✅ Database initialized")
    except Exception as e:
        logger.warning(f"⚠️ Database unavailable: {e} — running without persistence")

    # Initialize validation engine and services
    app.state.validation_engine = JWTValidationEngine(redis_client=redis_client)
    app.state.rate_limiter = RateLimiter(redis_client=redis_client)
    app.state.ip_reputation = IPReputationManager(redis_client=redis_client)
    app.state.ws_manager = ws_manager
    app.state.redis = redis_client

    # In-memory stats
    app.state.stats = {
        "total_requests": 0,
        "valid_tokens": 0,
        "attacks_blocked": 0,
        "attack_types": {},
        "start_time": datetime.now(timezone.utc),
        "recent_events": [],
    }

    logger.info("✅ Validation Engine armed and operational")
    logger.info(f"✅ Allowed algorithms: {settings.allowed_algorithms_list}")
    logger.info(f"✅ Rate limit: {settings.MAX_REQUESTS_PER_MINUTE} req/min")
    logger.info(f"✅ Ban threshold: {settings.BAN_THRESHOLD} attacks")
    logger.info("="*60)

    yield

    # Cleanup
    if redis_client:
        await redis_client.close()
    logger.info("🛡️ AegisJWT Engine shut down gracefully")


app = FastAPI(
    title="AegisJWT — Hardened JWT Validation Engine",
    description=(
        "Zero-Trust header policy enforcement with algorithm confusion prevention, "
        "pre-cryptographic sanitization, and real-time attack telemetry."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routes
from routes.validate import router as validate_router
from routes.dashboard import router as dashboard_router
from routes.ws import router as ws_router

app.include_router(validate_router)
app.include_router(dashboard_router)
app.include_router(ws_router)


# Health endpoint at root
@app.get("/api/health")
async def health():
    return {
        "status": "operational",
        "engine": "AegisJWT v1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# Serve frontend static files
frontend_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")

if os.path.exists(frontend_dir):
    # Mount subdirectories individually to allow root-level relative paths
    # This ensures that <link href="css/style.css"> works from the root
    for item in os.listdir(frontend_dir):
        item_path = os.path.join(frontend_dir, item)
        if os.path.isdir(item_path):
            app.mount(f"/{item}", StaticFiles(directory=item_path), name=item)

    @app.get("/")
    async def serve_frontend():
        index_path = os.path.join(frontend_dir, "index.html")
        return FileResponse(index_path)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.APP_HOST,
        port=settings.APP_PORT,
        reload=settings.DEBUG,
    )
