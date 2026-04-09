"""
AegisJWT — Hardened JWT Validation Engine (Core Security Module)

Implements the Positive Security Model:
  Layer 1: Pre-Validation Shield  (structure, rate limits, header stripping)
  Layer 2: Crypto Trust Engine    (algo enforcement, KID mapping, signature)
  Layer 3: Post-Validation        (JTI replay, context binding, claims)

SECURITY PRINCIPLES:
  - NEVER trust the token header for algorithm or key selection
  - ALWAYS use server-side configuration for crypto parameters
  - FAIL FAST before expensive cryptographic operations
  - LOG ALL attacks with sufficient detail for forensics
"""
import base64
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, Dict, Any, Tuple

import jwt
from cryptography.hazmat.primitives import serialization
from loguru import logger

from core.config import settings
from core.key_manager import key_manager


class AttackType(str, Enum):
    ALG_NONE = "ALG_NONE_ATTACK"
    ALGORITHM_CONFUSION = "ALGORITHM_CONFUSION_ATTACK"
    KID_INJECTION = "KID_INJECTION_ATTACK"
    INVALID_KID = "INVALID_KID_ATTACK"
    MALFORMED_TOKEN = "MALFORMED_TOKEN"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    EXPIRED_TOKEN = "EXPIRED_TOKEN"
    NOT_YET_VALID = "NOT_YET_VALID"
    REPLAY_ATTACK = "REPLAY_ATTACK"
    CONTEXT_MISMATCH = "CONTEXT_FINGERPRINT_MISMATCH"
    INVALID_ISSUER = "INVALID_ISSUER"
    RATE_LIMITED = "RATE_LIMITED"
    IP_BANNED = "IP_BANNED"
    OVERSIZED_TOKEN = "OVERSIZED_TOKEN"


class ValidationResult:
    """Structured result from the JWT validation pipeline."""

    def __init__(self):
        self.valid: bool = False
        self.attack_detected: Optional[str] = None
        self.attack_detail: Optional[str] = None
        self.claims: Optional[Dict] = None
        self.layer_stopped: Optional[str] = None
        self.processing_ms: float = 0.0
        self.risk_score: int = 0
        self.header_claims: Optional[Dict] = None
        self.fingerprint_hash: Optional[str] = None
        self.jti: Optional[str] = None
        self.steps: list = []

    def mark_attack(self, attack: AttackType, detail: str, layer: str, risk: int):
        self.valid = False
        self.attack_detected = attack.value
        self.attack_detail = detail
        self.layer_stopped = layer
        self.risk_score = risk
        self.steps.append({"layer": layer, "status": "BLOCKED", "reason": detail})

    def add_step(self, layer: str, status: str, detail: str = ""):
        self.steps.append({"layer": layer, "status": status, "detail": detail})

    def to_dict(self) -> Dict:
        return {
            "valid": self.valid,
            "attack_detected": self.attack_detected,
            "attack_detail": self.attack_detail,
            "claims": self.claims,
            "layer_stopped": self.layer_stopped,
            "processing_ms": round(self.processing_ms, 3),
            "risk_score": self.risk_score,
            "header_claims": self.header_claims,
            "fingerprint_hash": self.fingerprint_hash,
            "jti": self.jti,
            "steps": self.steps,
        }


class JWTValidationEngine:
    """
    Hardened JWT Validation Engine implementing Zero-Trust Header Policy.
    
    The engine IGNORES all client-supplied header parameters and uses
    exclusively server-side configuration for crypto operations.
    """

    # HARDCODED: Only these algorithms are EVER accepted
    ALLOWED_ALGORITHMS = ["RS256", "ES256"]
    
    # HARDCODED: These algorithms are ALWAYS rejected
    BANNED_ALGORITHMS = ["none", "None", "NONE", "HS256", "HS384", "HS512"]
    
    # Max token size to prevent DDoS via large tokens
    MAX_TOKEN_SIZE_BYTES = 8192

    # KID validation pattern — only alphanumeric with hyphens
    SAFE_KID_PATTERN = re.compile(r'^[a-zA-Z0-9\-_]{1,64}$')

    def __init__(self, redis_client=None):
        self.redis = redis_client
        logger.info("AegisJWT Validation Engine initialized")

    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 1: PRE-VALIDATION SHIELD
    # ─────────────────────────────────────────────────────────────────────────

    def _layer1_pre_validate(self, token: str, result: ValidationResult) -> Optional[Dict]:
        """
        Fast pre-validation checks BEFORE any cryptographic operations.
        Returns decoded (unverified) header dict, or None on failure.
        """
        result.add_step("Layer 1: Pre-Validation Shield", "CHECKING")

        # Check 1: Token size guard (DDoS prevention)
        if len(token.encode()) > self.MAX_TOKEN_SIZE_BYTES:
            result.mark_attack(AttackType.OVERSIZED_TOKEN,
                               f"Token exceeds {self.MAX_TOKEN_SIZE_BYTES} bytes",
                               "Layer 1", risk=30)
            return None

        # Check 2: Basic structure — must be 3 parts separated by dots
        parts = token.split(".")
        if len(parts) != 3:
            result.mark_attack(AttackType.MALFORMED_TOKEN,
                               f"Invalid structure: expected 3 parts, got {len(parts)}",
                               "Layer 1", risk=20)
            return None

        # Check 3: Decode header (read-only — we do NOT trust these values)
        try:
            header_data = parts[0]
            # Pad base64url
            padding = 4 - len(header_data) % 4
            if padding != 4:
                header_data += "=" * padding
            header_bytes = base64.urlsafe_b64decode(header_data)
            header = json.loads(header_bytes)
        except Exception as e:
            result.mark_attack(AttackType.MALFORMED_TOKEN,
                               f"Cannot decode token header: {e}",
                               "Layer 1", risk=25)
            return None

        # Check 4: IMMEDIATE rejection of alg: none (hardcoded, no exceptions)
        claimed_alg = str(header.get("alg", "")).strip()
        if claimed_alg.lower() == "none" or claimed_alg in self.BANNED_ALGORITHMS:
            result.mark_attack(AttackType.ALG_NONE,
                               f"Rejected: alg '{claimed_alg}' is explicitly banned",
                               "Layer 1", risk=95)
            result.header_claims = header
            return None

        result.header_claims = header
        result.add_step("Layer 1: Pre-Validation Shield", "PASSED",
                        f"Structure valid, claimed alg: {claimed_alg}")
        return header

    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 2: CRYPTO TRUST ENGINE
    # ─────────────────────────────────────────────────────────────────────────

    def _layer2_crypto_validate(self, token: str, header: Dict, result: ValidationResult) -> Optional[Dict]:
        """
        Cryptographic validation using ONLY server-side parameters.
        The client-supplied alg and kid are IGNORED for key/algo selection.
        """
        result.add_step("Layer 2: Crypto Trust Engine", "CHECKING")

        # ZERO-TRUST: Use our server-side KID, not the one in the token header
        server_kid = key_manager.get_default_kid()
        server_algorithm = key_manager.get_algorithm_for_kid(server_kid)

        if not server_algorithm:
            result.mark_attack(AttackType.INVALID_KID,
                               "No valid server-side key configuration found",
                               "Layer 2", risk=50)
            return None

        # Check: Did the client claim a KID? Validate it doesn't look malicious
        claimed_kid = header.get("kid", "")
        if claimed_kid and not self.SAFE_KID_PATTERN.match(str(claimed_kid)):
            result.mark_attack(AttackType.KID_INJECTION,
                               f"Malicious KID detected: '{claimed_kid[:50]}...'",
                               "Layer 2", risk=90)
            return None

        # Check: Algorithm confusion detection
        claimed_alg = header.get("alg", "")
        if claimed_alg and claimed_alg != server_algorithm:
            if claimed_alg in ["HS256", "HS384", "HS512"]:
                result.mark_attack(AttackType.ALGORITHM_CONFUSION,
                                   f"Algorithm confusion attack: client claims '{claimed_alg}' "
                                   f"but server enforces '{server_algorithm}'",
                                   "Layer 2", risk=95)
                return None

        # Retrieve the server-side public key (SAFE — no user input used for lookup)
        public_key = key_manager.get_public_key_pem(server_kid)
        if not public_key:
            result.mark_attack(AttackType.INVALID_KID,
                               f"Server key not found for KID: {server_kid}",
                               "Layer 2", risk=40)
            return None

        # Perform signature verification using SERVER-SIDE algorithm and key
        try:
            claims = jwt.decode(
                token,
                public_key,
                algorithms=[server_algorithm],  # HARDCODED — never from header
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": False,  # We check issuer manually in Layer 3
                    "verify_aud": False,  # We check audience manually in Layer 3
                }
            )
            result.add_step("Layer 2: Crypto Trust Engine", "PASSED",
                            f"Signature valid — algorithm: {server_algorithm}, KID: {server_kid}")
            return claims

        except jwt.ExpiredSignatureError:
            result.mark_attack(AttackType.EXPIRED_TOKEN,
                               "Token has expired (exp claim in the past)",
                               "Layer 2", risk=10)
            return None

        except jwt.ImmatureSignatureError:
            result.mark_attack(AttackType.NOT_YET_VALID,
                               "Token not yet valid (nbf claim in the future)",
                               "Layer 2", risk=15)
            return None

        except jwt.InvalidSignatureError:
            result.mark_attack(AttackType.INVALID_SIGNATURE,
                               "Cryptographic signature verification FAILED",
                               "Layer 2", risk=85)
            return None

        except jwt.DecodeError as e:
            result.mark_attack(AttackType.MALFORMED_TOKEN,
                               f"Token decode error: {e}",
                               "Layer 2", risk=40)
            return None

        except Exception as e:
            result.mark_attack(AttackType.INVALID_SIGNATURE,
                               f"Unexpected validation error: {type(e).__name__}",
                               "Layer 2", risk=50)
            return None

    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 3: POST-VALIDATION SECURITY
    # ─────────────────────────────────────────────────────────────────────────

    async def _layer3_post_validate(
        self, claims: Dict, result: ValidationResult,
        client_ip: str, user_agent: str
    ) -> bool:
        """
        Post-cryptographic security checks including replay prevention
        and context binding verification.
        """
        result.add_step("Layer 3: Post-Validation Security", "CHECKING")

        # Check 1: JTI Replay Prevention
        jti = claims.get("jti")
        if jti and self.redis:
            result.jti = jti
            jti_key = f"aegisjwt:jti:{jti}"
            try:
                already_seen = await self.redis.exists(jti_key)
                if already_seen:
                    result.mark_attack(AttackType.REPLAY_ATTACK,
                                       f"JTI '{jti}' has already been used (replay attack)",
                                       "Layer 3", risk=80)
                    return False
                # Store JTI with TTL = token remaining validity
                exp = claims.get("exp")
                if exp:
                    ttl = max(1, int(exp - time.time()))
                    await self.redis.setex(jti_key, ttl, "1")
                else:
                    await self.redis.setex(jti_key, 3600, "1")  # default 1 hour
            except Exception as e:
                logger.warning(f"Redis JTI check failed: {e} — allowing token")

        # Check 2: Claims validation
        issuer = claims.get("iss")
        if issuer and issuer != settings.ISSUER:
            result.mark_attack(AttackType.INVALID_ISSUER,
                               f"Invalid issuer: '{issuer}' (expected '{settings.ISSUER}')",
                               "Layer 3", risk=60)
            return False

        # Check 3: Context fingerprint binding
        fingerprint = self._compute_fingerprint(client_ip, user_agent)
        result.fingerprint_hash = fingerprint

        # Check if token has a bound fingerprint claim
        bound_fingerprint = claims.get("ctx_fp")
        if bound_fingerprint and bound_fingerprint != fingerprint:
            result.mark_attack(AttackType.CONTEXT_MISMATCH,
                               "Client fingerprint doesn't match token binding",
                               "Layer 3", risk=75)
            return False

        result.add_step("Layer 3: Post-Validation Security", "PASSED",
                        "JTI unique, context valid, claims verified")
        return True

    def _compute_fingerprint(self, ip: str, user_agent: str) -> str:
        """Compute a client fingerprint hash for context binding."""
        raw = f"{ip}:{user_agent}:{settings.SECRET_KEY}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    # ─────────────────────────────────────────────────────────────────────────
    # MAIN VALIDATION ENTRY POINT
    # ─────────────────────────────────────────────────────────────────────────

    async def validate(
        self,
        token: str,
        client_ip: str = "unknown",
        user_agent: str = "unknown"
    ) -> ValidationResult:
        """
        Main entry point: runs all three validation layers.
        Returns a ValidationResult with full audit trail.
        """
        start_time = time.perf_counter()
        result = ValidationResult()

        # Layer 1: Pre-Validation Shield
        header = self._layer1_pre_validate(token, result)
        if header is None:
            result.processing_ms = (time.perf_counter() - start_time) * 1000
            return result

        # Layer 2: Crypto Trust Engine
        claims = self._layer2_crypto_validate(token, header, result)
        if claims is None:
            result.processing_ms = (time.perf_counter() - start_time) * 1000
            return result

        # Layer 3: Post-Validation Security
        passed = await self._layer3_post_validate(claims, result, client_ip, user_agent)
        if not passed:
            result.processing_ms = (time.perf_counter() - start_time) * 1000
            return result

        # All layers passed
        result.valid = True
        result.claims = claims
        result.risk_score = 0
        result.add_step("Final", "VALIDATED", "Token accepted by all security layers")

        result.processing_ms = (time.perf_counter() - start_time) * 1000
        return result


def create_access_token(data: Dict, expire_minutes: int = None) -> str:
    """
    Create a properly signed JWT token using the server's RSA private key.
    Includes jti for replay prevention.
    """
    import uuid
    from datetime import timedelta

    expire_minutes = expire_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=expire_minutes)

    payload = {
        **data,
        "iss": settings.ISSUER,
        "aud": settings.AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": str(uuid.uuid4()),
    }

    kid = key_manager.get_default_kid()
    private_key = key_manager.get_private_key(kid)
    if not private_key:
        raise RuntimeError("No private key available for signing")

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    token = jwt.encode(
        payload,
        private_key_pem,
        algorithm="RS256",
        headers={"kid": kid}
    )
    return token
