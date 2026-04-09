"""
AegisJWT — Client Fingerprint Binding
Computes a unique fingerprint from client request metadata.
"""
import hashlib
from fastapi import Request
from core.config import settings


def compute_client_fingerprint(request: Request) -> str:
    """
    Compute a stable client fingerprint from request metadata.
    Used for context-aware token binding to prevent token theft/reuse.
    """
    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "unknown")
    accept_lang = request.headers.get("accept-language", "")

    raw = f"{ip}:{ua}:{accept_lang}:{settings.SECRET_KEY}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def get_client_ip(request: Request) -> str:
    """Extract real client IP considering proxy headers."""
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip
    if request.client:
        return request.client.host
    return "unknown"
