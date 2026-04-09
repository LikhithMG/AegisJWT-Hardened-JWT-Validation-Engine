"""
AegisJWT — IP Reputation Manager
Tracks IP reputation scores based on validation history.
"""
from typing import Dict, Optional
from loguru import logger


class IPReputationManager:
    """
    Manages IP reputation scoring based on security event history.
    Integrates with Redis for persistence.
    """

    REPUTATION_PREFIX = "aegisjwt:reputation:"

    def __init__(self, redis_client=None):
        self.redis = redis_client

    async def get_reputation(self, ip: str) -> int:
        """Get reputation score for an IP (0=worst, 100=best)."""
        if not self.redis:
            return 100
        try:
            key = f"{self.REPUTATION_PREFIX}{ip}"
            score = await self.redis.get(key)
            return int(score) if score else 100
        except Exception:
            return 100

    async def penalize(self, ip: str, points: int = 10):
        """Reduce reputation score for an IP."""
        if not self.redis:
            return
        try:
            key = f"{self.REPUTATION_PREFIX}{ip}"
            current = await self.redis.get(key)
            current = int(current) if current else 100
            new_score = max(0, current - points)
            await self.redis.setex(key, 86400, str(new_score))  # 24hr TTL
            logger.info(f"IP {ip} reputation: {current} -> {new_score}")
        except Exception as e:
            logger.warning(f"Reputation update failed: {e}")

    async def reward(self, ip: str, points: int = 1):
        """Slowly restore reputation for valid requests."""
        if not self.redis:
            return
        try:
            key = f"{self.REPUTATION_PREFIX}{ip}"
            current = await self.redis.get(key)
            current = int(current) if current else 100
            new_score = min(100, current + points)
            await self.redis.setex(key, 86400, str(new_score))
        except Exception as e:
            logger.warning(f"Reputation reward failed: {e}")
