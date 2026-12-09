from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select

from app.deps import Session
from app.limiter import limiter
from app.models import AuditLog, User
from app.schemas import RegisterIn, TokenOut
from app.security import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

# Constant-time-ish dummy hash to blunt user enumeration via timing
_DUMMY = hash_password("dummy-password-for-timing")


@router.post("/register", status_code=201)
async def register(body: RegisterIn, session: Session) -> dict[str, bool]:
    """Register a new employee account."""
    exists = await session.scalar(select(User).where(User.email == body.email.lower()))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    session.add(User(email=body.email.lower(), password_hash=hash_password(body.password)))
    await session.commit()
    return {"ok": True}


@router.post("/login", response_model=TokenOut)
@limiter.limit("5/minute")
async def login(
    request: Request,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    session: Session,
) -> TokenOut:
    """Authenticate a user and return a JWT bearer token."""
    user = await session.scalar(select(User).where(User.email == form.username.lower()))
    ok = verify_password(form.password, user.password_hash if user else _DUMMY)
    if not user or not ok:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password")
    session.add(AuditLog(actor_id=user.id, action="auth.login"))
    await session.commit()
    return TokenOut(access_token=create_access_token(user.id, user.role.value), role=user.role)
