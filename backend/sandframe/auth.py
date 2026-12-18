"""Authentication: Supabase JWTs (guests and accounts) and personal API tokens (sfk_…)."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from fastapi import Depends, HTTPException, Request

from sandframe import db, settings

TOKEN_PREFIX = "sfk_"


@dataclass
class User:
    id: str
    anonymous: bool
    email: str | None = None
    via: str = "session"  # session | token


_jwks: tuple[float, Any] | None = None


def _jwks_client() -> jwt.PyJWKClient:
    global _jwks
    if _jwks is None or time.time() - _jwks[0] > 3600:
        _jwks = (time.time(), jwt.PyJWKClient(f"{settings.SUPABASE_URL}/auth/v1/.well-known/jwks.json",
                                              cache_keys=True, timeout=5))
    return _jwks[1]


async def _verify_remote(token: str) -> dict[str, Any]:
    """Fallback for projects still on a shared-secret (HS256) JWT: ask Supabase Auth."""
    async with httpx.AsyncClient(timeout=8) as c:
        r = await c.get(f"{settings.SUPABASE_URL}/auth/v1/user",
                        headers={"Authorization": f"Bearer {token}", "apikey": settings.SUPABASE_PUBLISHABLE_KEY})
    if r.status_code != 200:
        raise HTTPException(401, "Invalid or expired session")
    u = r.json()
    return {"sub": u["id"], "is_anonymous": u.get("is_anonymous", False), "email": u.get("email")}


async def _verify_jwt(token: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise HTTPException(401, "Malformed token")
    if header.get("alg", "").startswith(("ES", "RS")):
        try:
            key = _jwks_client().get_signing_key_from_jwt(token).key
            return jwt.decode(token, key, algorithms=[header["alg"]], audience="authenticated",
                              options={"require": ["exp", "sub"]})
        except jwt.ExpiredSignatureError:
            raise HTTPException(401, "Session expired")
        except jwt.PyJWTError:
            raise HTTPException(401, "Invalid session")
    return await _verify_remote(token)


async def _token_user(token: str) -> User:
    h = hashlib.sha256(token.encode()).hexdigest()
    row = await db.fetchone(
        "update public.api_tokens set last_used_at = now() where token_hash = %s and revoked_at is null "
        "returning owner", h)
    if not row:
        raise HTTPException(401, "Invalid API token")
    return User(id=str(row["owner"]), anonymous=False, via="token")


async def optional_user(request: Request) -> User | None:
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else request.headers.get("x-api-key", "").strip()
    if not token:
        return None
    if token.startswith(TOKEN_PREFIX):
        return await _token_user(token)
    claims = await _verify_jwt(token)
    return User(id=claims["sub"], anonymous=bool(claims.get("is_anonymous")), email=claims.get("email"))


async def current_user(user: User | None = Depends(optional_user)) -> User:
    if user is None:
        raise HTTPException(401, "Sign in (guest sessions are fine) or pass an API token")
    return user


def new_api_token() -> tuple[str, str, str]:
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return raw, raw[:10], hashlib.sha256(raw.encode()).hexdigest()
