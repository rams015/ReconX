from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence

from sqlalchemy import select

from reconx.audit import append_audit, verify_audit_chain
from reconx.auth import generate_token, hash_token
from reconx.config import Settings
from reconx.db import create_engines, create_session_factories
from reconx.models import ApiToken, User, utc_now_str

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")
CLI_ACTOR = "system:cli"


def _validate_username(username: str) -> str:
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must match [a-z0-9_.-]{1,64}")
    return username


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reconx.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create-user")
    p_create.add_argument("--username", required=True)
    p_create.add_argument("--role", required=True, choices=["operator", "reviewer", "admin"])

    p_issue = sub.add_parser("issue-token")
    p_issue.add_argument("--username", required=True)

    p_revoke = sub.add_parser("revoke-tokens")
    p_revoke.add_argument("--username", required=True)

    sub.add_parser("audit-verify")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    settings = Settings.from_env()
    write_engine, read_engine = create_engines(settings)
    write_session_factory, _ = create_session_factories(write_engine, read_engine)

    try:
        if args.command == "create-user":
            username = _validate_username(args.username)
            token = generate_token()
            now_str = utc_now_str()
            with write_session_factory() as session:
                with session.begin():
                    existing = session.scalar(select(User.id).where(User.username == username))
                    if existing is not None:
                        print(f"User already exists: {username}", file=sys.stderr)
                        return 1
                    user = User(username=username, role=args.role, created_at=now_str)
                    session.add(user)
                    session.flush()
                    session.add(
                        ApiToken(
                            user_id=user.id,
                            token_hash=hash_token(token),
                            created_at=now_str,
                            revoked_at=None,
                        )
                    )
                    append_audit(
                        session,
                        env=settings.env,
                        actor=CLI_ACTOR,
                        actor_role=None,
                        action="user.create",
                        outcome="allowed",
                        details={"username": username, "role": args.role},
                    )
                    append_audit(
                        session,
                        env=settings.env,
                        actor=CLI_ACTOR,
                        actor_role=None,
                        action="token.issue",
                        outcome="allowed",
                        details={"username": username},
                    )
            print(token)
            return 0

        if args.command == "issue-token":
            username = _validate_username(args.username)
            token = generate_token()
            now_str = utc_now_str()
            with write_session_factory() as session:
                with session.begin():
                    user_opt = session.scalar(select(User).where(User.username == username))
                    if user_opt is None:
                        print(f"User not found: {username}", file=sys.stderr)
                        return 1
                    session.add(
                        ApiToken(
                            user_id=user_opt.id,
                            token_hash=hash_token(token),
                            created_at=now_str,
                            revoked_at=None,
                        )
                    )
                    append_audit(
                        session,
                        env=settings.env,
                        actor=CLI_ACTOR,
                        actor_role=None,
                        action="token.issue",
                        outcome="allowed",
                        details={"username": username},
                    )
            print(token)
            return 0

        if args.command == "revoke-tokens":
            username = _validate_username(args.username)
            now_str = utc_now_str()
            with write_session_factory() as session:
                with session.begin():
                    user_opt = session.scalar(select(User).where(User.username == username))
                    if user_opt is None:
                        print(f"User not found: {username}", file=sys.stderr)
                        return 1
                    active_tokens = session.scalars(
                        select(ApiToken).where(
                            ApiToken.user_id == user_opt.id,
                            ApiToken.revoked_at.is_(None),
                        )
                    ).all()
                    for tok in active_tokens:
                        tok.revoked_at = now_str
                    append_audit(
                        session,
                        env=settings.env,
                        actor=CLI_ACTOR,
                        actor_role=None,
                        action="token.revoke",
                        outcome="allowed",
                        details={"username": username, "count": len(active_tokens)},
                    )
            return 0

        if args.command == "audit-verify":
            with write_session_factory() as session:
                with session.begin():
                    ok, bad_id = verify_audit_chain(session)
            if ok:
                return 0
            print(bad_id)
            return 1

        return 1
    finally:
        write_engine.dispose()
        read_engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
