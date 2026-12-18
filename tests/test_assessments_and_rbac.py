from __future__ import annotations

import hashlib
import sqlite3

from sqlalchemy import func, select, text

from reconx.cli import main as cli_main
from reconx.models import ApiToken, Assessment, AuditLog, Program
from tests.conftest import AppEnv


def _setup_program_with_rule(app_env: AppEnv, pattern: str = "example.com") -> tuple[int, int]:
    p = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": "Assess Corp", "authorization_reference": "AUTH-400"},
    )
    assert p.status_code == 201
    pid = int(p.json()["id"])
    r = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "include", "pattern": pattern},
    )
    assert r.status_code == 201
    return pid, int(r.json()["id"])


def test_out_of_scope_assessment_returns_403_and_is_audited(app_env: AppEnv) -> None:
    pid, _ = _setup_program_with_rule(app_env, "example.com")

    resp = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "other.com"},
    )
    assert resp.status_code == 403
    err = resp.json()["error"]
    assert err["code"] == "not_in_scope"
    assert err["reason_code"] == "not_in_scope"
    assert err["matched_rule_id"] is None

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Assessment)) == 0
        denied_rows = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "assessment.create",
                AuditLog.outcome == "denied",
            )
        ).all()
        assert len(denied_rows) == 1
        assert denied_rows[0].reason_code == "not_in_scope"


def test_in_scope_assessment_is_pending_approval_only(app_env: AppEnv) -> None:
    pid, rid = _setup_program_with_rule(app_env, "example.com")

    resp = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "example.com"},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "pending_approval"
    assert data["matched_rule_id"] == rid
    assert data["requested_by"] == "bob_operator"

    with app_env.app.state.read_session_factory() as session:
        allowed_rows = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "assessment.create",
                AuditLog.outcome == "allowed",
            )
        ).all()
        assert len(allowed_rows) == 1


def test_client_cannot_set_protected_fields(app_env: AppEnv) -> None:
    pid, rid = _setup_program_with_rule(app_env, "example.com")

    for field, val in [
        ("operator_approval", True),
        ("status", "approved"),
        ("requested_by", "alice_admin"),
        ("matched_rule_id", rid),
    ]:
        resp = app_env.client.post(
            "/assessments",
            headers=app_env.headers("operator"),
            json={"program_id": pid, "target": "example.com", field: val},
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "validation_error"

    with app_env.app.state.read_session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Assessment)) == 0


def test_rbac_matrix(app_env: AppEnv) -> None:
    pid, rid = _setup_program_with_rule(app_env, "example.com")
    aid = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "example.com"},
    ).json()["id"]

    matrix: list[tuple[str, str, str, dict[str, object] | None, set[str]]] = [
        ("GET", "/health", "/health", None, set()),
        (
            "POST",
            "/programs",
            "/programs",
            {"name": "RBAC Prog", "authorization_reference": "AUTH-R1"},
            {"admin"},
        ),
        ("GET", "/programs", "/programs", None, {"operator", "reviewer", "admin"}),
        (
            "POST",
            "/programs/{program_id}/deactivate",
            f"/programs/{pid}/deactivate",
            None,
            {"admin"},
        ),
        (
            "POST",
            "/programs/{program_id}/rules",
            f"/programs/{pid}/rules",
            {"effect": "include", "pattern": "sub.example.com"},
            {"admin"},
        ),
        (
            "GET",
            "/programs/{program_id}/rules",
            f"/programs/{pid}/rules",
            None,
            {"operator", "reviewer", "admin"},
        ),
        (
            "POST",
            "/programs/{program_id}/rules/{rule_id}/revoke",
            f"/programs/{pid}/rules/{rid}/revoke",
            None,
            {"admin"},
        ),
        (
            "POST",
            "/scope/check",
            "/scope/check",
            {"program_id": pid, "target": "example.com"},
            {"operator", "reviewer", "admin"},
        ),
        (
            "POST",
            "/assessments",
            "/assessments",
            {"program_id": pid, "target": "example.com"},
            {"operator", "admin"},
        ),
        (
            "GET",
            "/assessments/{assessment_id}",
            f"/assessments/{aid}",
            None,
            {"operator", "reviewer", "admin"},
        ),
        ("GET", "/audit", "/audit", None, {"reviewer", "admin"}),
    ]

    app_routes = {
        (method, route.path)
        for route in app_env.app.routes
        if hasattr(route, "methods")
        and not route.path.startswith("/openapi")
        and route.path not in ("/docs", "/docs/oauth2-redirect", "/redoc")
        for method in route.methods
        if method in {"GET", "POST", "PUT", "PATCH", "DELETE"}
    }
    matrix_routes = {(m, tmpl) for m, tmpl, _, _, _ in matrix}
    assert app_routes == matrix_routes, f"Missing/extra routes: {app_routes ^ matrix_routes}"

    for method, _tmpl, path, body, allowed_roles in matrix:
        if not allowed_roles:
            r = app_env.client.request(method, path)
            assert r.status_code == 200
            continue

        r_unauth = app_env.client.request(method, path, json=body)
        assert r_unauth.status_code == 401

        for role in ("operator", "reviewer", "admin"):
            if role not in allowed_roles:
                r_forb = app_env.client.request(
                    method, path, headers=app_env.headers(role), json=body
                )
                assert r_forb.status_code == 403
                assert r_forb.json()["error"]["code"] == "forbidden_role"
                assert "reason_code" not in r_forb.json()["error"]

    with app_env.app.state.read_session_factory() as session:
        forbidden_audits = session.scalars(
            select(AuditLog).where(AuditLog.action == "auth.forbidden")
        ).all()
        expected_denials = sum(
            len({"operator", "reviewer", "admin"} - allowed)
            for _, _, _, _, allowed in matrix
            if allowed
        )
        assert len(forbidden_audits) == expected_denials


def test_tokens_hashed_and_revocable(app_env: AppEnv) -> None:
    op_tok = app_env.tokens["operator"]
    expected_hash = hashlib.sha256(op_tok.encode("utf-8")).hexdigest()

    with app_env.app.state.read_session_factory() as session:
        hashes = session.scalars(select(ApiToken.token_hash)).all()
        assert expected_hash in hashes

    r_ok = app_env.client.get("/programs", headers=app_env.headers("operator"))
    assert r_ok.status_code == 200
    assert op_tok not in r_ok.text

    rc = cli_main(["revoke-tokens", "--username", "bob_operator"])
    assert rc == 0

    r_rev = app_env.client.get("/programs", headers=app_env.headers("operator"))
    assert r_rev.status_code == 401


def test_invalid_target_is_audited_others_422_are_not(app_env: AppEnv) -> None:
    pid, _ = _setup_program_with_rule(app_env, "example.com")

    with app_env.app.state.read_session_factory() as session:
        before = session.scalar(select(func.count()).select_from(AuditLog)) or 0

    r_bad_target = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "http://x"},
    )
    assert r_bad_target.status_code == 422
    assert r_bad_target.json()["error"]["code"] == "invalid_target"

    with app_env.app.state.read_session_factory() as session:
        after_target = session.scalar(select(func.count()).select_from(AuditLog)) or 0
        assert after_target == before + 1

    r_bad_prog = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": "", "authorization_reference": "AUTH-999"},
    )
    assert r_bad_prog.status_code == 422
    assert r_bad_prog.json()["error"]["code"] == "validation_error"

    with app_env.app.state.read_session_factory() as session:
        after_prog = session.scalar(select(func.count()).select_from(AuditLog)) or 0
        assert after_prog == after_target


def test_program_name_normalization_and_uniqueness(app_env: AppEnv) -> None:
    r1 = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": "Acme   Corp", "authorization_reference": "AUTH-500"},
    )
    assert r1.status_code == 201
    body1 = r1.json()
    assert body1["name"] == "Acme Corp"
    assert "name_key" not in body1

    with app_env.app.state.read_session_factory() as session:
        prog = session.get(Program, body1["id"])
        assert prog is not None
        assert prog.name == "Acme Corp"
        assert prog.name_key == "acme corp"

    for dup in ("ACME CORP", "acme corp", "Acme\tCorp"):
        r_dup = app_env.client.post(
            "/programs",
            headers=app_env.headers("admin"),
            json={"name": dup, "authorization_reference": "AUTH-501"},
        )
        assert r_dup.status_code == 409
        assert r_dup.json()["error"]["code"] == "duplicate_program"

    with app_env.app.state.read_session_factory() as session:
        audit_before = session.scalar(select(func.count()).select_from(AuditLog)) or 0

    for bad_name in ("Acme\u00a0Corp", "Acmé", "", "   \t\r\n", "a" * 121):
        r_bad = app_env.client.post(
            "/programs",
            headers=app_env.headers("admin"),
            json={"name": bad_name, "authorization_reference": "AUTH-502"},
        )
        assert r_bad.status_code == 422
        assert r_bad.json()["error"]["code"] == "validation_error"

    r_extra = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={
            "name": "Other Corp",
            "name_key": "other corp",
            "authorization_reference": "AUTH-503",
        },
    )
    assert r_extra.status_code == 422
    assert r_extra.json()["error"]["code"] == "validation_error"

    with app_env.app.state.read_session_factory() as session:
        audit_after = session.scalar(select(func.count()).select_from(AuditLog)) or 0
        assert audit_after == audit_before

    listed = app_env.client.get("/programs", headers=app_env.headers("operator")).json()
    assert len(listed["items"]) == 1
    assert listed["items"][0]["name"] == "Acme Corp"
    assert "name_key" not in listed["items"][0]

    audit_list = app_env.client.get("/audit", headers=app_env.headers("reviewer")).json()
    prog_audits = [e for e in audit_list["items"] if e["action"] == "program.create"]
    assert prog_audits[-1]["details"]["name"] == "Acme Corp"

    try:
        with app_env.app.state.write_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO programs (name, name_key, authorization_reference, "
                    "valid_from, created_by, created_at) "
                    "VALUES ('Acme2', 'acme corp', 'AUTH-504', '2026-01-01T00:00:00.000000Z', 1, "
                    "'2026-01-01T00:00:00.000000Z')"
                )
            )
        raise AssertionError("Expected IntegrityError for duplicate name_key")
    except Exception as exc:
        assert isinstance(exc, (sqlite3.IntegrityError,)) or "unique" in str(exc).lower()
