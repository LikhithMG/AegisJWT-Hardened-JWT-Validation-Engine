"""
AegisJWT — Redis-Backed Rate Limiter & IP Ban Manager
Implements sliding window rate limiting and automatic IP banning.
"""
import time
from typing import Optional, Tuple
from loguru import logger
from core.config import settings


class RateLimiter:
    """
    Redis-backed sliding window rate limiter with automatic IP banning.
    Tracks failed validation attempts and bans IPs exceeding threshold.
    """

    BAN_KEY_PREFIX = "aegisjwt:ban:"
    RATE_KEY_PREFIX = "aegisjwt:rate:"
    ATTACK_COUNT_PREFIX = "aegisjwt:attacks:"

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.max_requests = settings.MAX_REQUESTS_PER_MINUTE
        self.ban_threshold = settings.BAN_THRESHOLD
        self.ban_duration = settings.BAN_DURATION_MINUTES * 60

    async def is_banned(self, ip: str) -> Tuple[bool, int]:
        """Check if IP is currently banned. Returns (is_banned, seconds_remaining)."""
        if not self.redis:
            return False, 0
        try:
            ban_key = f"{self.BAN_KEY_PREFIX}{ip}"
            ttl = await self.redis.ttl(ban_key)
            if ttl > 0:
                return True, ttl
            return False, 0
        except Exception as e:
            logger.warning(f"Redis ban check failed: {e}")
            return False, 0

    async def is_rate_limited(self, ip: str) -> Tuple[bool, int]:
        """
        Sliding window rate limit check.
        Returns (is_limited, requests_remaining).
        """
        if not self.redis:
            return False, self.max_requests
        try:
            now = int(time.time())
            window_start = now - 60
            rate_key = f"{self.RATE_KEY_PREFIX}{ip}"

            async with self.redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(rate_key, 0, window_start)
                pipe.zadd(rate_key, {str(now): now})
                pipe.zcard(rate_key)
                pipe.expire(rate_key, 60)
                results = await pipe.execute()

            count = results[2]
            remaining = max(0, self.max_requests - count)
            return count > self.max_requests, remaining
        except Exception as e:
            logger.warning(f"Redis rate limit check failed: {e}")
            return False, self.max_requests

    async def record_attack(self, ip: str) -> int:
        """
        Record a security event for an IP. Returns total attack count.
        Auto-bans IP if count exceeds threshold.
        """
        if not self.redis:
            return 0
        try:
            attack_key = f"{self.ATTACK_COUNT_PREFIX}{ip}"
            count = await self.redis.incr(attack_key)
            await self.redis.expire(attack_key, 3600)  # Reset count after 1 hour

            if count >= self.ban_threshold:
                await self.ban_ip(ip, reason=f"Attack threshold exceeded ({count} attacks)")
                logger.warning(f"AUTO-BAN: IP {ip} banned after {count} attacks")

            return count
        except Exception as e:
            logger.warning(f"Redis attack record failed: {e}")
            return 0

    async def ban_ip(self, ip: str, reason: str = "Security violation"):
        """Manually ban an IP address for the configured duration."""
        if not self.redis:
            return
        try:
            ban_key = f"{self.BAN_KEY_PREFIX}{ip}"
            await self.redis.setex(ban_key, self.ban_duration, reason)
            logger.warning(f"IP BANNED: {ip} for {self.ban_duration}s — {reason}")
        except Exception as e:
            logger.error(f"Failed to ban IP {ip}: {e}")

    async def get_stats(self) -> dict:
        """Get current rate limiting statistics."""
        if not self.redis:
            return {}
        try:
            ban_keys = await self.redis.keys(f"{self.BAN_KEY_PREFIX}*")
            banned_count = len(ban_keys)
            attack_keys = await self.redis.keys(f"{self.ATTACK_COUNT_PREFIX}*")
            return {
                "banned_ips": banned_count,
                "tracked_ips": len(attack_keys),
            }
        except Exception:
            return {}
