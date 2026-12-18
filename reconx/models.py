from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, Text, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc_now_str() -> str:
    return format_utc(datetime.now(UTC))


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('operator', 'reviewer', 'admin')", name="ck_users_role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[str] = mapped_column(Text, nullable=False)


class ApiToken(Base):
    __tablename__ = "api_tokens"
    __table_args__ = (Index("ix_api_tokens_user_id", "user_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    created_at: Mapped[str] = mapped_column(Text, nullable=False)
    revoked_at: Mapped[str | None] = mapped_column(Text, nullable=True)


class Program(Base):
    __tablename__ = "programs"
    __table_args__ = (
        CheckConstraint(
            "length(trim(authorization_reference)) >= 3",
            name="ck_programs_auth_ref_len",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_programs_valid_window",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    name_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    authorization_reference: Mapped[str] = mapped_column(Text, nullable=False)
    authorization_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    valid_from: Mapped[str] = mapped_column(Text, nullable=False)
    valid_until: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[str] = mapped_column(Text, nullable=False)
    deactivated_at: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScopeRule(Base):
    __tablename__ = "scope_rules"
    __table_args__ = (
        CheckConstraint(
            "effect IN ('include', 'exclude')",
            name="ck_scope_rules_effect",
        ),
        CheckConstraint(
            "kind IN ('host', 'wildcard', 'ip', 'cidr')",
            name="ck_scope_rules_kind",
        ),
        Index(
            "uq_scope_rules_active",
            "program_id",
            "effect",
            "kind",
            "value",
            unique=True,
            sqlite_where=text("revoked_at IS NULL"),
        ),
        Index("ix_scope_rules_effect_revoked_at", "effect", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("programs.id", ondelete="RESTRICT"), nullable=False
    )
    effect: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[str] = mapped_column(Text, nullable=False)
    revoked_by: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    revoked_at: Mapped[str | None] = mapped_column(Text, nullable=True)


class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint("target_type IN ('host', 'ip')", name="ck_assessments_target_type"),
        CheckConstraint("profile IN ('inventory', 'baseline')", name="ck_assessments_profile"),
        CheckConstraint(
            "status IN ('pending_approval', 'approved', 'rejected', "
            "'queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_assessments_status",
        ),
        Index("ix_assessments_status_created_at", "status", "created_at"),
        Index("ix_assessments_program_id_created_at", "program_id", "created_at"),
        Index("ix_assessments_target", "target"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("programs.id", ondelete="RESTRICT"), nullable=False
    )
    target: Mapped[str] = mapped_column(Text, nullable=False)
    target_type: Mapped[str] = mapped_column(Text, nullable=False)
    profile: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    matched_rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scope_rules.id", ondelete="RESTRICT"), nullable=False
    )
    requested_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[str] = mapped_column(Text, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint("outcome IN ('allowed', 'denied')", name="ck_audit_log_outcome"),
        Index("ix_audit_log_ts", "ts"),
        Index("ix_audit_log_target", "target"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    actor_role: Mapped[str | None] = mapped_column(Text, nullable=True)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
