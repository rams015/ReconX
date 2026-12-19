from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from reconx.models import AuditLog, utc_now_str

GENESIS_PREV_HASH = "0" * 64
RESERVED_DETAILS_KEYS = frozenset({"self_approved", "requested_by_id", "resolved_ips_at_create"})


class AuditFailpointError(RuntimeError):
    """Raised when RECONX_AUDIT_FAILPOINT=before_commit is active in test mode."""


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_audit_hash(
    *,
    entry_id: int,
    ts: str,
    actor: str,
    actor_role: str | None,
    action: str,
    outcome: str,
    reason_code: str | None,
    program_id: int | None,
    target: str | None,
    details: str,
    prev_hash: str,
) -> str:
    payload = {
        "id": entry_id,
        "ts": ts,
        "actor": actor,
        "actor_role": actor_role,
        "action": action,
        "outcome": outcome,
        "reason_code": reason_code,
        "program_id": program_id,
        "target": target,
        "details": details,
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def get_last_audit_hash(session: Session) -> str:
    last_hash = session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    return last_hash if last_hash is not None else GENESIS_PREV_HASH


def append_audit(
    session: Session,
    *,
    env: str,
    actor: str,
    actor_role: str | None,
    action: str,
    outcome: Literal["allowed", "denied"],
    details: dict[str, Any],
    reason_code: str | None = None,
    program_id: int | None = None,
    target: str | None = None,
) -> AuditLog:
    forbidden_present = RESERVED_DETAILS_KEYS.intersection(details.keys())
    if forbidden_present:
        raise ValueError(f"Reserved audit details keys must not be emitted: {forbidden_present}")

    last_id = session.scalar(select(func.max(AuditLog.id))) or 0
    next_id = last_id + 1
    prev_hash = get_last_audit_hash(session)
    ts = utc_now_str()
    details_json = canonical_json(details)
    entry_hash = compute_audit_hash(
        entry_id=next_id,
        ts=ts,
        actor=actor,
        actor_role=actor_role,
        action=action,
        outcome=outcome,
        reason_code=reason_code,
        program_id=program_id,
        target=target,
        details=details_json,
        prev_hash=prev_hash,
    )

    entry = AuditLog(
        id=next_id,
        ts=ts,
        actor=actor,
        actor_role=actor_role,
        action=action,
        outcome=outcome,
        reason_code=reason_code,
        program_id=program_id,
        target=target,
        details=details_json,
        prev_hash=prev_hash,
        hash=entry_hash,
    )
    session.add(entry)
    session.flush()

    if env == "test":
        failpoint = os.environ.get("RECONX_AUDIT_FAILPOINT")
        if failpoint is not None:
            if failpoint == "before_commit":
                raise AuditFailpointError("Audit failpoint triggered: before_commit")
            raise ValueError(f"Invalid RECONX_AUDIT_FAILPOINT: {failpoint!r}")

    return entry


def verify_audit_chain(session: Session) -> tuple[bool, int | None]:
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    expected_prev_hash = GENESIS_PREV_HASH
    expected_id = 1
    for row in rows:
        if row.id != expected_id:
            return False, row.id
        if row.prev_hash != expected_prev_hash:
            return False, row.id
        expected_hash = compute_audit_hash(
            entry_id=row.id,
            ts=row.ts,
            actor=row.actor,
            actor_role=row.actor_role,
            action=row.action,
            outcome=row.outcome,
            reason_code=row.reason_code,
            program_id=row.program_id,
            target=row.target,
            details=row.details,
            prev_hash=row.prev_hash,
        )
        if row.hash != expected_hash:
            return False, row.id
        expected_prev_hash = row.hash
        expected_id += 1
    return True, None
