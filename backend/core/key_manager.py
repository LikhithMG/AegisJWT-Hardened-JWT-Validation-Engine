"""
AegisJWT — Key Management System
Handles RSA/EC key pair generation, loading, and JWKS endpoint data.
Implements server-side KID → Key mapping to prevent injection attacks.
"""
import os
import json
import base64
from pathlib import Path
from typing import Dict, Optional, Any
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend
from loguru import logger

from core.config import settings


class KeyManager:
    """
    Manages cryptographic keys for JWT signing and verification.
    
    SECURITY: The KID → Key mapping is done entirely server-side.
    No client-supplied KID is ever used to access the filesystem or database.
    """

    def __init__(self):
        self._key_registry: Dict[str, Any] = {}
        self._jwks_cache: Optional[Dict] = None
        self._base_dir = Path(__file__).parent.parent / "keys"
        self._base_dir.mkdir(exist_ok=True)
        self._load_keys()

    def _load_keys(self):
        """Load RSA keys from filesystem into the secure key registry."""
        priv_path = self._base_dir / "private_key.pem"
        pub_path = self._base_dir / "public_key.pem"

        if not priv_path.exists() or not pub_path.exists():
            logger.warning("RSA keys not found — generating new key pair")
            self.generate_keys()
            return

        try:
            with open(priv_path, "rb") as f:
                private_key = serialization.load_pem_private_key(
                    f.read(), password=None, backend=default_backend()
                )
            with open(pub_path, "rb") as f:
                public_key = serialization.load_pem_public_key(
                    f.read(), backend=default_backend()
                )

            kid = settings.RSA_KID
            self._key_registry[kid] = {
                "private_key": private_key,
                "public_key": public_key,
                "algorithm": "RS256",
                "type": "RSA",
            }
            logger.info(f"Loaded RSA key pair with KID: {kid}")
        except Exception as e:
            logger.error(f"Failed to load RSA keys: {e}")
            raise

    def generate_keys(self):
        """Generate a new RSA 2048-bit key pair and save to disk."""
        logger.info("Generating new 2048-bit RSA key pair...")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()

        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
        pub_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        (self._base_dir / "private_key.pem").write_bytes(priv_pem)
        (self._base_dir / "public_key.pem").write_bytes(pub_pem)

        kid = settings.RSA_KID
        self._key_registry[kid] = {
            "private_key": private_key,
            "public_key": public_key,
            "algorithm": "RS256",
            "type": "RSA",
        }
        self._jwks_cache = None  # Invalidate cache
        logger.info(f"Generated new RSA key pair — KID: {kid}")

    def get_private_key(self, kid: str) -> Optional[Any]:
        """
        SECURITY: Safe KID lookup — never touches filesystem with user input.
        Returns private key object or None if KID not found.
        """
        entry = self._key_registry.get(kid)
        return entry["private_key"] if entry else None

    def get_public_key(self, kid: str) -> Optional[Any]:
        """
        SECURITY: Safe KID lookup — no filesystem or SQL access from KID.
        Returns public key object or None if KID not found.
        """
        entry = self._key_registry.get(kid)
        return entry["public_key"] if entry else None

    def get_public_key_pem(self, kid: str) -> Optional[bytes]:
        """Returns PEM-encoded public key bytes for a given KID."""
        key = self.get_public_key(kid)
        if key is None:
            return None
        return key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def get_algorithm_for_kid(self, kid: str) -> Optional[str]:
        """Returns the algorithm registered for this KID."""
        entry = self._key_registry.get(kid)
        return entry["algorithm"] if entry else None

    def get_all_kids(self) -> list:
        """Returns all registered KIDs."""
        return list(self._key_registry.keys())

    def get_default_kid(self) -> str:
        """Returns the default/current signing KID."""
        return settings.RSA_KID

    def _int_to_base64url(self, n: int) -> str:
        """Encode an integer as base64url for JWKS."""
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, 'big')).rstrip(b'=').decode()

    def get_jwks(self) -> Dict:
        """Generate JWKS (JSON Web Key Set) for public key discovery."""
        if self._jwks_cache:
            return self._jwks_cache

        keys = []
        for kid, entry in self._key_registry.items():
            pub_key = entry["public_key"]
            if entry["type"] == "RSA":
                pub_numbers = pub_key.public_key().public_numbers() if hasattr(pub_key, 'public_key') else pub_key.public_numbers()
                keys.append({
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": kid,
                    "n": self._int_to_base64url(pub_numbers.n),
                    "e": self._int_to_base64url(pub_numbers.e),
                })

        self._jwks_cache = {"keys": keys}
        return self._jwks_cache


# Singleton instance
key_manager = KeyManager()
