"""
AegisJWT — Dashboard Statistics API
Provides real-time stats and attack telemetry for the SOC dashboard.
"""
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from core.key_manager import key_manager

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", summary="Get dashboard statistics")
async def get_stats(request: Request):
    """Return current engine statistics for the SOC dashboard."""
    stats = request.app.state.stats
    rate_limiter = request.app.state.rate_limiter
    
    rl_stats = await rate_limiter.get_stats()

    total = stats["total_requests"] or 1
    block_rate = round((stats["attacks_blocked"] / total) * 100, 1)

    return {
        "total_requests": stats["total_requests"],
        "valid_tokens": stats["valid_tokens"],
        "attacks_blocked": stats["attacks_blocked"],
        "block_rate": block_rate,
        "attack_types": stats["attack_types"],
        "banned_ips": rl_stats.get("banned_ips", 0),
        "tracked_ips": rl_stats.get("tracked_ips", 0),
        "uptime_seconds": (datetime.now(timezone.utc) - stats["start_time"]).total_seconds(),
        "engine_version": "1.0.0",
        "recent_events": stats.get("recent_events", [])[-20:],
    }


@router.get("/health", summary="Health check")
async def health_check():
    """Application health endpoint."""
    return {
        "status": "operational",
        "engine": "AegisJWT v1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/keys/info", summary="Key management info")
async def key_info():
    """Return information about loaded keys (no secrets exposed)."""
    kids = key_manager.get_all_kids()
    return {
        "registered_kids": kids,
        "default_kid": key_manager.get_default_kid(),
        "algorithms": [key_manager.get_algorithm_for_kid(k) for k in kids],
    }


@router.get("/.well-known/jwks.json", summary="JWKS endpoint")
async def jwks_endpoint():
    """JSON Web Key Set endpoint for public key discovery."""
    return key_manager.get_jwks()
