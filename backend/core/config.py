"""
AegisJWT — Configuration Management
Loads and validates all environment variables using Pydantic Settings.
"""
import os
from pydantic_settings import BaseSettings
from pydantic import field_validator
from typing import List


class Settings(BaseSettings):
    # Application
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000
    DEBUG: bool = True
    APP_VERSION: str = "1.0.0"

    # Database
    DATABASE_URL: str = "postgresql://postgres:password@localhost:5432/aegisjwt"

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Security
    SECRET_KEY: str = "aegisjwt-dev-secret-key-replace-in-production"
    ALLOWED_ALGORITHMS: str = "RS256,ES256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    ISSUER: str = "aegisjwt"
    AUDIENCE: str = "aegisjwt-api"

    # Key Management
    RSA_PRIVATE_KEY_PATH: str = "keys/private_key.pem"
    RSA_PUBLIC_KEY_PATH: str = "keys/public_key.pem"
    RSA_KID: str = "rsa-2024"

    # Rate Limiting
    MAX_REQUESTS_PER_MINUTE: int = 60
    BAN_THRESHOLD: int = 10
    BAN_DURATION_MINUTES: int = 15

    # CORS
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    @property
    def allowed_algorithms_list(self) -> List[str]:
        return [a.strip() for a in self.ALLOWED_ALGORITHMS.split(",")]

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",")]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"


settings = Settings()
