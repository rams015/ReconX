from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy import select

from reconx.audit import append_audit
from reconx.errors import ApiError
from reconx.models import ApiToken, User


def generate_token() -> str:
    return f"rx_{secrets.token_urlsafe(32)}"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    id: int
    username: str
    role: str


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise ApiError(401, "unauthorized", "Missing Authorization header")
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ApiError(401, "unauthorized", "Invalid Authorization header")
    return parts[1].strip()


def get_current_user(request: Request) -> AuthenticatedUser:
    token = _extract_bearer_token(request)
    token_digest = hash_token(token)
    read_session_factory = request.app.state.read_session_factory

    with read_session_factory() as session:
        row = session.execute(
            select(User.id, User.username, User.role)
            .join(ApiToken, ApiToken.user_id == User.id)
            .where(ApiToken.token_hash == token_digest, ApiToken.revoked_at.is_(None))
        ).first()

    if row is None:
        raise ApiError(401, "unauthorized", "Invalid or revoked token")

    return AuthenticatedUser(id=row.id, username=row.username, role=row.role)


def require_roles(*roles: str) -> Callable[[Request, AuthenticatedUser], AuthenticatedUser]:
    allowed_roles = tuple(roles)

    def _dependency(
        request: Request,
        user: AuthenticatedUser = Depends(get_current_user),  # noqa: B008
    ) -> AuthenticatedUser:
        if user.role in allowed_roles:
            return user

        write_session_factory = request.app.state.write_session_factory
        env: str = request.app.state.settings.env
        with write_session_factory() as session:
            with session.begin():
                append_audit(
                    session,
                    env=env,
                    actor=user.username,
                    actor_role=user.role,
                    action="auth.forbidden",
                    outcome="denied",
                    reason_code="forbidden_role",
                    details={
                        "method": request.method,
                        "path": request.url.path,
                        "required_roles": list(allowed_roles),
                    },
                )

        raise ApiError(403, "forbidden_role", "Insufficient role for this operation")

    return _dependency
