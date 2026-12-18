from __future__ import annotations

import concurrent.futures
import hashlib
import io
import json
import logging
import re
import sqlite3
from contextlib import redirect_stderr
from pathlib import Path

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from reconx import audit, scope
from reconx.audit import RESERVED_DETAILS_KEYS
from reconx.cli import main as cli_main
from reconx.main import create_app
from reconx.models import ApiToken, Assessment, AuditLog, Program, ScopeRule
from tests.conftest import AppEnv, cli_create_user, cli_issue_token


def _mk_program_and_rule(app_env: AppEnv) -> tuple[int, int]:
    pid = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": "Audit Corp", "authorization_reference": "AUTH-600"},
    ).json()["id"]
    rid = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "include", "pattern": "*.example.com"},
    ).json()["id"]
    return int(pid), int(rid)


def test_audit_log_rejects_update_delete_replace(app_env: AppEnv) -> None:
    conn = sqlite3.connect(app_env.db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_log SET actor = 'evil' WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_log WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute(
                "INSERT OR REPLACE INTO audit_log "
                "(id, ts, actor, actor_role, action, outcome, details, prev_hash, hash) "
                "VALUES (1, '2026-01-01T00:00:00.000000Z', 'x', NULL, 'x', 'allowed', "
                "'{}', 'a', 'b')"
            )
    finally:
        conn.close()


def test_audit_chain_verifies_and_detects_tampering(app_env: AppEnv) -> None:
    pid, _ = _mk_program_and_rule(app_env)

    def _create_one(i: int) -> int:
        r = app_env.client.post(
            "/assessments",
            headers=app_env.headers("operator"),
            json={"program_id": pid, "target": f"sub{i}.example.com"},
        )
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(_create_one, range(20)))
    assert all(c == 201 for c in codes)

    assert cli_main(["audit-verify"]) == 0

    conn = sqlite3.connect(app_env.db_path)
    try:
        conn.execute("DROP TRIGGER trg_audit_log_no_update")
        conn.execute("UPDATE audit_log SET target = 'tampered.example.com' WHERE id = 5")
        conn.commit()
    finally:
        conn.close()

    assert cli_main(["audit-verify"]) == 1


def test_action_fails_when_audit_write_fails(
    app_env: AppEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid, _ = _mk_program_and_rule(app_env)

    with app_env.app.state.read_session_factory() as session:
        p_before = session.scalar(select(func.count()).select_from(Program))
        r_before = session.scalar(select(func.count()).select_from(ScopeRule))
        a_before = session.scalar(select(func.count()).select_from(Assessment))

    monkeypatch.setenv("RECONX_AUDIT_FAILPOINT", "before_commit")

    r_prog = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": "Fail Corp", "authorization_reference": "AUTH-F99"},
    )
    assert r_prog.status_code == 500
    assert r_prog.json()["error"]["code"] == "internal_error"

    r_rule = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "include", "pattern": "fail.example.com"},
    )
    assert r_rule.status_code == 500
    assert r_rule.json()["error"]["code"] == "internal_error"

    r_assess = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "app.example.com"},
    )
    assert r_assess.status_code == 500
    assert r_assess.json()["error"]["code"] == "internal_error"

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Program)) == p_before
        assert session.scalar(select(func.count()).select_from(ScopeRule)) == r_before
        assert session.scalar(select(func.count()).select_from(Assessment)) == a_before

    monkeypatch.delenv("RECONX_AUDIT_FAILPOINT", raising=False)

    assert (
        app_env.client.post(
            "/programs",
            headers=app_env.headers("admin"),
            json={"name": "Fail Corp", "authorization_reference": "AUTH-F99"},
        ).status_code
        == 201
    )
    assert (
        app_env.client.post(
            f"/programs/{pid}/rules",
            headers=app_env.headers("admin"),
            json={"effect": "include", "pattern": "fail.example.com"},
        ).status_code
        == 201
    )
    assert (
        app_env.client.post(
            "/assessments",
            headers=app_env.headers("operator"),
            json={"program_id": pid, "target": "app.example.com"},
        ).status_code
        == 201
    )


def test_audit_prev_hash_uniqueness(app_env: AppEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    pid, _ = _mk_program_and_rule(app_env)

    with app_env.app.state.read_session_factory() as session:
        first_row = session.scalar(select(AuditLog).order_by(AuditLog.id.asc()).limit(1))
        assert first_row is not None
        existing_prev_hash = first_row.prev_hash
        stale_hash = first_row.hash
        count_before = session.scalar(select(func.count()).select_from(AuditLog))

    with pytest.raises(IntegrityError):
        with app_env.app.state.write_session_factory() as session:
            with session.begin():
                session.execute(
                    text(
                        "INSERT INTO audit_log "
                        "(id, ts, actor, actor_role, action, outcome, details, prev_hash, hash) "
                        "VALUES (9999, '2026-01-01T00:00:00.000000Z', 'x', NULL, 'x', "
                        "'allowed', '{}', :ph, 'unique_hash_9999')"
                    ),
                    {"ph": existing_prev_hash},
                )

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(AuditLog)) == count_before

    monkeypatch.setattr(audit, "get_last_audit_hash", lambda _session: stale_hash)

    resp = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "stale.example.com"},
    )
    assert resp.status_code == 500
    assert resp.json()["error"]["code"] == "internal_error"

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Assessment)) == 0


def test_database_busy_returns_503(
    migrated_db: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _ = migrated_db
    monkeypatch.setenv("RECONX_SQLITE_BUSY_TIMEOUT_MS", "0")
    app = create_app()
    admin_tok = cli_create_user("busy_admin", "admin")
    try:
        from fastapi.testclient import TestClient

        with TestClient(app) as client:
            pid = client.post(
                "/programs",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"name": "Busy Corp", "authorization_reference": "AUTH-B1"},
            ).json()["id"]
            client.post(
                f"/programs/{pid}/rules",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"effect": "include", "pattern": "example.com"},
            )

            locker = sqlite3.connect(db_path, isolation_level=None)
            locker.execute("BEGIN IMMEDIATE")
            try:
                resp = client.post(
                    "/assessments",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                    json={"program_id": pid, "target": "example.com"},
                )
                assert resp.status_code == 503
                assert resp.json()["error"]["code"] == "database_busy"
            finally:
                locker.execute("ROLLBACK")
                locker.close()

            with app.state.read_session_factory() as session:
                assert session.scalar(select(func.count()).select_from(Assessment)) == 0

            resp_ok = client.post(
                "/assessments",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"program_id": pid, "target": "example.com"},
            )
            assert resp_ok.status_code == 201
    finally:
        app.state.write_engine.dispose()
        app.state.read_engine.dispose()


def test_no_token_in_logs_or_db(app_env: AppEnv, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    stderr_buf = io.StringIO()
    issued_tokens = list(app_env.tokens.values())

    with redirect_stderr(stderr_buf):
        t_new_user = cli_create_user("token_check_user", "operator")
        t_extra = cli_issue_token("token_check_user")
        issued_tokens.extend([t_new_user, t_extra])

        pid = app_env.client.post(
            "/programs",
            headers=app_env.headers("admin"),
            json={"name": "Token Scan Corp", "authorization_reference": "AUTH-TS1"},
        ).json()["id"]
        app_env.client.post(
            f"/programs/{pid}/rules",
            headers=app_env.headers("admin"),
            json={"effect": "include", "pattern": "example.com"},
        )
        app_env.client.post(
            "/assessments",
            headers={"Authorization": f"Bearer {t_extra}"},
            json={"program_id": pid, "target": "example.com"},
        )
        cli_main(["revoke-tokens", "--username", "token_check_user"])

    token_pattern = re.compile(r"rx_[A-Za-z0-9_-]{20,}")
    assert not token_pattern.search(caplog.text)
    assert not token_pattern.search(stderr_buf.getvalue())

    expected_hashes = {hashlib.sha256(t.encode("utf-8")).hexdigest() for t in issued_tokens}
    with app_env.app.state.read_session_factory() as session:
        stored_hashes = set(session.scalars(select(ApiToken.token_hash)).all())
        assert stored_hashes == expected_hashes

    app_env.app.state.write_engine.dispose()
    app_env.app.state.read_engine.dispose()

    db_bytes = app_env.db_path.read_bytes()
    wal_path = Path(f"{app_env.db_path}-wal")
    wal_bytes = wal_path.read_bytes() if wal_path.exists() else b""
    for tok in issued_tokens:
        raw = tok.encode("utf-8")
        assert raw not in db_bytes
        assert raw not in wal_bytes


def test_internal_error_denies_and_audits(app_env: AppEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    pid, _ = _mk_program_and_rule(app_env)

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("simulated scope crash")

    monkeypatch.setattr(scope, "decide_scope", _boom)

    resp = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "app.example.com"},
    )
    assert resp.status_code == 500
    assert resp.json()["error"]["code"] == "internal_error"

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Assessment)) == 0
        err_audits = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "assessment.create",
                AuditLog.outcome == "denied",
                AuditLog.reason_code == "internal_error",
            )
        ).all()
        assert len(err_audits) == 1
        assert json.loads(err_audits[0].details) == {
            "reason_code": "internal_error",
            "matched_rule_id": None,
        }


def test_reserved_details_keys_not_emitted(
    app_env: AppEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid, _ = _mk_program_and_rule(app_env)

    # Allowed
    app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "ok.example.com"},
    )
    # Denied
    app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "nope.org"},
    )
    # invalid_target
    app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "http://bad"},
    )
    # auth.forbidden
    app_env.client.get("/audit", headers=app_env.headers("operator"))
    # internal_error
    monkeypatch.setattr(
        scope, "decide_scope", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom"))
    )
    app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "crash.example.com"},
    )

    with app_env.app.state.read_session_factory() as session:
        rows = session.scalars(select(AuditLog)).all()
        assert len(rows) >= 5
        for row in rows:
            details = json.loads(row.details)
            assert not RESERVED_DETAILS_KEYS.intersection(details.keys())
