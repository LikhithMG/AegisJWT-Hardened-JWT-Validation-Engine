"""
AegisJWT — JWT Validation API Route
Main endpoint for the Hardened JWT Validation Engine.
"""
import hashlib
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel, Field
from loguru import logger

router = APIRouter(prefix="/api", tags=["Validation"])


class ValidateRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=10000, description="JWT token to validate")
    context_ip: Optional[str] = Field(None, description="Override client IP (for testing)")


class ValidateResponse(BaseModel):
    valid: bool
    attack_detected: Optional[str] = None
    attack_detail: Optional[str] = None
    claims: Optional[dict] = None
    layer_stopped: Optional[str] = None
    processing_ms: float = 0.0
    risk_score: int = 0
    header_claims: Optional[dict] = None
    fingerprint_hash: Optional[str] = None
    jti: Optional[str] = None
    steps: list = []


@router.post("/validate", response_model=ValidateResponse, summary="Validate JWT Token")
async def validate_token(req: ValidateRequest, request: Request):
    """
    Validate a JWT token through the 3-layer Hardened Validation Engine.
    
    - **Layer 1**: Pre-Validation Shield (structure, rate limits, header strip)
    - **Layer 2**: Crypto Trust Engine (algo enforcement, KID mapping, signature)
    - **Layer 3**: Post-Validation Security (JTI replay, context binding, claims)
    """
    from core.fingerprint import get_client_ip

    engine = request.app.state.validation_engine
    rate_limiter = request.app.state.rate_limiter
    ws_manager = request.app.state.ws_manager

    client_ip = req.context_ip or get_client_ip(request)
    user_agent = request.headers.get("user-agent", "unknown")

    # Pre-check: IP ban
    is_banned, ban_ttl = await rate_limiter.is_banned(client_ip)
    if is_banned:
        await ws_manager.broadcast({
            "type": "ip_banned",
            "ip": client_ip,
            "ttl": ban_ttl,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        raise HTTPException(
            status_code=403,
            detail=f"IP temporarily banned. Retry in {ban_ttl} seconds."
        )

    # Pre-check: Rate limit
    is_limited, remaining = await rate_limiter.is_rate_limited(client_ip)
    if is_limited:
        await ws_manager.broadcast({
            "type": "rate_limit_exceeded",
            "ip": client_ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Slow down.",
            headers={"Retry-After": "60"}
        )

    # Run the validation engine
    result = await engine.validate(
        token=req.token,
        client_ip=client_ip,
        user_agent=user_agent,
    )

    # Track the event
    token_hash = hashlib.sha256(req.token.encode()).hexdigest()[:16]

    if result.attack_detected:
        await rate_limiter.record_attack(client_ip)
        
        # Broadcast attack event to WebSocket clients
        await ws_manager.broadcast({
            "type": "attack_detected",
            "attack": result.attack_detected,
            "detail": result.attack_detail,
            "ip": client_ip,
            "risk_score": result.risk_score,
            "layer": result.layer_stopped,
            "token_hash": token_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        # Update in-memory stats
        stats = request.app.state.stats
        stats["total_requests"] += 1
        stats["attacks_blocked"] += 1
        stats["attack_types"][result.attack_detected] = stats["attack_types"].get(result.attack_detected, 0) + 1
        
        logger.warning(
            f"ATTACK BLOCKED: {result.attack_detected} from {client_ip} "
            f"(risk: {result.risk_score}, layer: {result.layer_stopped})"
        )
    else:
        # Broadcast valid token event
        await ws_manager.broadcast({
            "type": "token_validated",
            "ip": client_ip,
            "jti": result.jti,
            "processing_ms": result.processing_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        
        stats = request.app.state.stats
        stats["total_requests"] += 1
        stats["valid_tokens"] += 1

    return ValidateResponse(**result.to_dict())


class GenerateTokenRequest(BaseModel):
    subject: str = Field(default="demo-user", description="Token subject (sub claim)")
    issuer: Optional[str] = Field(None, description="Token issuer")
    bind_context: bool = Field(default=False, description="Bind to client context")
    expire_minutes: int = Field(default=30, ge=1, le=1440, description="Token lifetime in minutes")


@router.post("/generate", summary="Generate a signed JWT token (For testing)")
async def generate_token(req: GenerateTokenRequest, request: Request):
    """Generate a properly signed RS256 JWT token for testing the validation engine."""
    from core.security import create_access_token
    from core.fingerprint import get_client_ip, compute_client_fingerprint

    data = {"sub": req.subject}
    if req.issuer:
        data["iss"] = req.issuer
    if req.bind_context:
        data["ctx_fp"] = compute_client_fingerprint(request)

    token = create_access_token(data, expire_minutes=req.expire_minutes)
    
    return {
        "token": token,
        "subject": req.subject,
        "algorithm": "RS256",
        "expires_in_minutes": req.expire_minutes,
        "context_bound": req.bind_context,
    }


class AttackSimRequest(BaseModel):
    attack_type: str = Field(..., description="Type of attack to simulate")


@router.post("/simulate-attack", summary="Generate attack tokens for testing")
async def simulate_attack(req: AttackSimRequest, request: Request):
    """Generate various attack tokens for testing the hardened validation engine."""
    import json
    import base64
    import time
    
    attack_tokens = {}

    if req.attack_type == "alg_none":
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b'=').decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "attacker", "exp": int(time.time()) + 3600}).encode()).rstrip(b'=').decode()
        attack_tokens["token"] = f"{header}.{payload}."
        attack_tokens["description"] = "Token with alg: none — attempts to bypass signature verification"

    elif req.attack_type == "algorithm_confusion":
        from core.key_manager import key_manager
        pub_pem = key_manager.get_public_key_pem(key_manager.get_default_kid())
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b'=').decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "attacker", "exp": int(time.time()) + 3600}).encode()).rstrip(b'=').decode()
        import hmac
        sig = base64.urlsafe_b64encode(hmac.new(pub_pem, f"{header}.{payload}".encode(), "sha256").digest()).rstrip(b'=').decode()
        attack_tokens["token"] = f"{header}.{payload}.{sig}"
        attack_tokens["description"] = "HS256 token using RSA public key as HMAC secret — Algorithm Confusion Attack"

    elif req.attack_type == "kid_injection":
        header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "kid": "../../../../etc/passwd", "typ": "JWT"}).encode()).rstrip(b'=').decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "attacker", "exp": int(time.time()) + 3600}).encode()).rstrip(b'=').decode()
        attack_tokens["token"] = f"{header}.{payload}.invalid-signature"
        attack_tokens["description"] = "Token with directory traversal KID — attempts to use /etc/passwd as key file"

    elif req.attack_type == "expired":
        from core.security import create_access_token
        import jwt as pyjwt
        from core.key_manager import key_manager
        from cryptography.hazmat.primitives import serialization
        
        kid = key_manager.get_default_kid()
        priv = key_manager.get_private_key(kid)
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
        token = pyjwt.encode(
            {"sub": "user", "exp": int(time.time()) - 3600, "iss": "aegisjwt", "jti": "expired-test"},
            priv_pem, algorithm="RS256", headers={"kid": kid}
        )
        attack_tokens["token"] = token
        attack_tokens["description"] = "Properly signed but expired token"

    elif req.attack_type == "invalid_signature":
        from core.security import create_access_token
        token = create_access_token({"sub": "user"})
        parts = token.split(".")
        tampered = parts[0] + "." + parts[1] + ".tampered_signature_here"
        attack_tokens["token"] = tampered
        attack_tokens["description"] = "Valid header/payload but tampered signature"

    elif req.attack_type == "replay":
        from core.security import create_access_token
        token = create_access_token({"sub": "replay-victim"})
        attack_tokens["token"] = token
        attack_tokens["description"] = "Valid token — submit twice to trigger replay detection"

    else:
        attack_tokens["error"] = f"Unknown attack type: {req.attack_type}"
        attack_tokens["available"] = ["alg_none", "algorithm_confusion", "kid_injection", "expired", "invalid_signature", "replay"]

    attack_tokens["attack_type"] = req.attack_type
    return attack_tokens
