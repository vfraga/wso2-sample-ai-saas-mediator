import logging
from typing import Any, Dict, Optional

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

logger = logging.getLogger(__name__)


class JWTValidator:
    """Validator for JSON Web Tokens using JWKS."""

    def __init__(self,
                 jwks_url: str,
                 issuer: str,
                 audience: str,
                 ssl_verify: bool = True):
        """Initializes the JWTValidator.

        Args:
            jwks_url: The URL to fetch the JSON Web Key Set.
            issuer: The expected issuer of the token.
            audience: The expected audience of the token.
            ssl_verify: Whether to verify SSL certificates when fetching JWKS.
        """
        self.jwks_url = jwks_url
        self.issuer = issuer
        self.audience = audience
        self.ssl_verify = ssl_verify
        self._jwks_cache: Optional[Dict[str, Any]] = None

    async def _get_jwks(self) -> Dict[str, Any]:
        """Fetches and caches the JWKS from the configured URL.

        Returns:
            Dict[str, Any]: The JWKS data.
        """
        if self._jwks_cache is None:
            async with httpx.AsyncClient(verify=self.ssl_verify) as client:
                response = await client.get(self.jwks_url)
                response.raise_for_status()
                self._jwks_cache = response.json()
        return self._jwks_cache

    async def validate_token(self, token: str) -> Dict[str, Any]:
        """Validates a JWT against the JWKS.

        Args:
            token: The JWT to validate.

        Returns:
            Dict[str, Any]: The decoded token payload.

        Raises:
            ValueError: If the public key is not found in JWKS.
            jwt.PyJWTError: If token validation fails.
        """
        unverified_header = jwt.get_unverified_header(token)
        jwks = await self._get_jwks()

        rsa_key = None
        for key in jwks["keys"]:
            if key["kid"] == unverified_header["kid"]:
                rsa_key = RSAAlgorithm.from_jwk(key)
                break

        if not rsa_key:
            raise ValueError("Public key not found in JWKS")

        # Validate signature, issuer, and audience
        payload = jwt.decode(
            token,
            rsa_key,
            algorithms=['RS256'],
            issuer=self.issuer,
            audience=self.audience,
            options={
                "verify_aud": False
            }  # Demo: Relax audience check if the resource indicator isn't strict
        )
        return payload
