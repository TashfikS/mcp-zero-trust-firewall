"""Multi-Tenant JWT Identity & Fail-Closed Authentication.

Validates inbound `Authorization: Bearer <jwt>` headers, enforces required multi-tenant
claims (`sub`, `tenant_id`, `role`, `jti`, `exp`), blocks `alg: none` / tampered / expired
tokens, and constructs an immutable `IdentityContext` for downstream policy checks.
"""

from __future__ import annotations

import os
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass

import jwt

JWT_ALGORITHM = "HS256"
DEFAULT_DEV_JWT_SECRET = "dev-only-firewall-hs256-secret-key-min-32-bytes!"

REQUIRED_CLAIMS = ["sub", "tenant_id", "role", "jti", "exp"]


class AuthError(Exception):
    """Raised when an inbound request fails Zero-Trust authentication (Fail-Closed)."""


@dataclass(frozen=True)
class IdentityContext:
    """Verified multi-tenant identity extracted from a signed JWT."""

    tenant_id: str
    user_id: str
    role: str
    agent_id: str
    jti: str
    exp: int


current_identity_var: ContextVar[IdentityContext | None] = ContextVar(
    "current_identity", default=None
)


def get_current_identity() -> IdentityContext | None:
    """Return the verified `IdentityContext` bound to the active async task."""
    return current_identity_var.get()


def get_jwt_secret(explicit_secret: str | None = None) -> str:
    """Resolve the HMAC signing secret from explicit config or environment."""
    return explicit_secret or os.environ.get("FIREWALL_JWT_SECRET", DEFAULT_DEV_JWT_SECRET)


def mint_access_token(
    *,
    user_id: str,
    tenant_id: str,
    role: str,
    agent_id: str = "default-agent",
    ttl_seconds: int = 3600,
    jti: str | None = None,
    secret: str | None = None,
) -> str:
    """Mint a signed HS256 JWT (simulating an upstream Identity Provider / IdP)."""
    now = int(time.time())
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "agent_id": agent_id,
        "jti": jti if jti is not None else f"tok_{uuid.uuid4().hex[:12]}",
        "iat": now,
        "exp": now + ttl_seconds,
    }
    signing_key = get_jwt_secret(secret)
    return jwt.encode(payload, signing_key, algorithm=JWT_ALGORITHM)


def verify_access_token(
    token: str,
    *,
    secret: str | None = None,
    agent_header: str | None = None,
) -> IdentityContext:
    """Cryptographically verify an HS256 JWT and extract `IdentityContext`.

    Fail-Closed guarantees:
    1. Explicitly pins `algorithms=["HS256"]` (blocks `alg: "none"` signature bypass).
    2. Requires `sub`, `tenant_id`, `role`, `jti`, and `exp` claims.
    3. Rejects empty-string claims (e.g. `tenant_id=""`).
    """
    signing_key = get_jwt_secret(secret)
    try:
        payload = jwt.decode(
            token,
            signing_key,
            algorithms=[JWT_ALGORITHM],
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("Token has expired") from exc
    except jwt.InvalidSignatureError as exc:
        raise AuthError("Invalid token signature") from exc
    except jwt.MissingRequiredClaimError as exc:
        raise AuthError(f"Missing required JWT claim: {exc.claim}") from exc
    except jwt.PyJWTError as exc:
        raise AuthError("Malformed or invalid JWT") from exc

    user_id = payload.get("sub")
    tenant_id = payload.get("tenant_id")
    role = payload.get("role")
    jti = payload.get("jti")
    exp = payload.get("exp")

    for field_name, val in (
        ("sub", user_id),
        ("tenant_id", tenant_id),
        ("role", role),
        ("jti", jti),
    ):
        if not isinstance(val, str) or not val.strip():
            raise AuthError(f"Claim '{field_name}' must be a non-empty string")

    if not isinstance(exp, int):
        raise AuthError("Claim 'exp' must be an integer timestamp")

    raw_agent = agent_header or payload.get("agent_id") or "default-agent"
    agent_id = str(raw_agent).strip() or "default-agent"

    return IdentityContext(
        tenant_id=tenant_id.strip(),
        user_id=user_id.strip(),
        role=role.strip(),
        agent_id=agent_id,
        jti=jti.strip(),
        exp=exp,
    )


def extract_bearer_token(authorization_header: str | None) -> str:
    """Validate and extract the raw JWT string from `Authorization: Bearer <token>`."""
    if not authorization_header or not authorization_header.strip():
        raise AuthError("Missing Authorization header")

    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthError("Authorization header must use 'Bearer <token>' format")

    return parts[1].strip()


def authenticate_bearer_header(
    authorization_header: str | None,
    *,
    secret: str | None = None,
    agent_header: str | None = None,
) -> IdentityContext:
    """Parse `Authorization: Bearer <token>` and return verified `IdentityContext`."""
    raw_token = extract_bearer_token(authorization_header)
    return verify_access_token(
        raw_token,
        secret=secret,
        agent_header=agent_header,
    )
