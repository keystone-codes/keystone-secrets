"""Verify an X-Keystone-Identity attestation (ES256, gateway JWKS)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import anyio
import jwt

_TYP = "keystone-identity+jwt"
_ALGORITHMS = ["ES256"]


@dataclass(frozen=True)
class VerifiedPerson:
    sub: str
    roles: tuple[str, ...]
    email: str | None


class IdentityRejected(Exception):
    """The attestation was not accepted. The message never contains the token."""


class IdentityVerifier:
    def __init__(
        self,
        *,
        jwks_url: str,
        issuer: str,
        leeway: int = 30,
        jwks_client: jwt.PyJWKClient | None = None,
    ) -> None:
        self._issuer = issuer.rstrip("/")
        self._leeway = leeway
        # PyJWT 2.15 caches a kid with no TTL when cache_keys is set. The 300s
        # lifespan applies only to the JWK set, so a rotated kid is re-fetched.
        self._client = jwks_client or jwt.PyJWKClient(
            jwks_url,
            cache_keys=False,
            cache_jwk_set=True,
            lifespan=300,
        )

    async def verify(self, token: str, *, audiences: Sequence[str]) -> VerifiedPerson:
        # PyJWKClient performs a blocking HTTP fetch; keep it off the event loop.
        return await anyio.to_thread.run_sync(self._verify, token, tuple(audiences))

    def _verify(self, token: str, audiences: tuple[str, ...]) -> VerifiedPerson:
        if not audiences:
            raise IdentityRejected("audience rejected")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise IdentityRejected("malformed identity") from None
        if header.get("typ") != _TYP:
            raise IdentityRejected("unexpected typ")
        # The caller pins ES256. The token's alg is never trusted, including none and HS256.
        if header.get("alg") != "ES256":
            raise IdentityRejected("unexpected algorithm")
        try:
            signing_key = self._client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=_ALGORITHMS,
                audience=list(audiences),
                leeway=self._leeway,
                options={"require": ["exp", "iat", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            raise IdentityRejected("expired") from None
        except jwt.InvalidAudienceError:
            raise IdentityRejected("audience rejected") from None
        except jwt.PyJWKClientError:
            raise IdentityRejected("unknown key") from None
        except jwt.PyJWTError:
            raise IdentityRejected("signature rejected") from None

        issuer = str(claims.get("iss") or "").rstrip("/")
        if issuer != self._issuer:
            raise IdentityRejected("issuer rejected")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise IdentityRejected("subject rejected")
        roles = claims.get("roles", [])
        if roles is None:
            roles = []
        if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles):
            raise IdentityRejected("roles rejected")
        email = claims.get("email")
        if email is not None and not isinstance(email, str):
            raise IdentityRejected("email rejected")
        email_text = email.strip() if isinstance(email, str) else ""
        return VerifiedPerson(
            sub=sub.strip().lower(),
            roles=tuple(roles),
            email=email_text or None,
        )
