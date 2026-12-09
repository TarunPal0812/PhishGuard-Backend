import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from pwdlib import PasswordHash

from app.config import get_settings

_hasher = PasswordHash.recommended()  # argon2
ALGORITHM = "HS256"


def hash_password(p: str) -> str:
    """Hash a plaintext password using Argon2."""
    return _hasher.hash(p)


def verify_password(p: str, hashed: str) -> bool:
    """Verify a plaintext password against a stored hash."""
    return _hasher.verify(p, hashed)


def create_access_token(user_id: uuid.UUID, role: str) -> str:
    """Create a signed JWT access token."""
    s = get_settings()
    exp = datetime.now(UTC) + timedelta(minutes=s.jwt_expire_minutes)
    return jwt.encode({"sub": str(user_id), "role": role, "exp": exp}, s.jwt_secret, ALGORITHM)


def decode_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token."""
    return jwt.decode(token, get_settings().jwt_secret, algorithms=[ALGORITHM])
