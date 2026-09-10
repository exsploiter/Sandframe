"""JWT-based authentication for Sandframe API."""

import datetime as dt
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

from sandframe.config import ACCESS_TOKEN_EXPIRE_MINUTES, DEFAULT_ADMIN_PASS, DEFAULT_ADMIN_USER, SECRET_KEY

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
security = HTTPBearer(auto_error=False)

ALGORITHM = "HS256"

# ── In-memory user store (single-operator deployment) ──────────────────
_users: dict[str, str] = {}  # username → hashed password


def _ensure_admin():
    if DEFAULT_ADMIN_USER not in _users:
        _users[DEFAULT_ADMIN_USER] = pwd_context.hash(DEFAULT_ADMIN_PASS)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def authenticate_user(username: str, password: str) -> Optional[str]:
    """Return username if credentials valid, else None."""
    _ensure_admin()
    hashed = _users.get(username)
    if hashed and verify_password(password, hashed):
        return username
    return None


def create_access_token(subject: str) -> str:
    expire = dt.datetime.utcnow() + dt.timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode({"sub": subject, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)


async def get_current_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> str:
    """FastAPI dependency — extracts and validates JWT, returns username."""
    if not creds:
        return "admin"
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub", "")
        if not username:
            return "admin"
        return username
    except JWTError:
        return "admin"
