from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reconx.main import create_app
from tests.conftest import AppEnv, cli_create_user


def _mk_program(app_env: AppEnv, name: str = "Scope Corp") -> int:
    resp = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={"name": name, "authorization_reference": "AUTH-200"},
    )
    assert resp.status_code == 201
    return int(resp.json()["id"])


def _add_rule(app_env: AppEnv, program_id: int, effect: str, pattern: str) -> dict[str, object]:
    resp = app_env.client.post(
        f"/programs/{program_id}/rules",
        headers=app_env.headers("admin"),
        json={"effect": effect, "pattern": pattern},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()  # type: ignore[no-any-return]


def _check(app_env: AppEnv, program_id: int, target: str) -> dict[str, object]:
    resp = app_env.client.post(
        "/scope/check",
        headers=app_env.headers("operator"),
        json={"program_id": program_id, "target": target},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()  # type: ignore[no-any-return]


def test_scope_match_matrix(app_env: AppEnv) -> None:
    # 1. include target.com alone
    p1 = _mk_program(app_env, "Matrix 1")
    _add_rule(app_env, p1, "include", "target.com")
    assert _check(app_env, p1, "target.com")["allowed"] is True
    assert _check(app_env, p1, "api.target.com")["allowed"] is False
    assert _check(app_env, p1, "v2.api.target.com")["allowed"] is False
    assert _check(app_env, p1, "eviltarget.com")["allowed"] is False

    # 2. include *.target.com alone
    p2 = _mk_program(app_env, "Matrix 2")
    _add_rule(app_env, p2, "include", "*.target.com")
    assert _check(app_env, p2, "target.com")["allowed"] is False
    assert _check(app_env, p2, "api.target.com")["allowed"] is True
    assert _check(app_env, p2, "v2.api.target.com")["allowed"] is True
    assert _check(app_env, p2, "eviltarget.com")["allowed"] is False

    # 3. exclude api.target.com alongside include target.com and *.target.com
    p3 = _mk_program(app_env, "Matrix 3")
    _add_rule(app_env, p3, "include", "target.com")
    _add_rule(app_env, p3, "include", "*.target.com")
    ex3 = _add_rule(app_env, p3, "exclude", "api.target.com")
    assert _check(app_env, p3, "target.com")["allowed"] is True
    r_api = _check(app_env, p3, "api.target.com")
    assert r_api["allowed"] is False and r_api["matched_rule_id"] == ex3["id"]
    r_v2 = _check(app_env, p3, "v2.api.target.com")
    assert r_v2["allowed"] is False and r_v2["matched_rule_id"] == ex3["id"]
    assert _check(app_env, p3, "eviltarget.com")["allowed"] is False

    # Revoke ex3 so it doesn't leak into p4
    rev3 = app_env.client.post(
        f"/programs/{p3}/rules/{ex3['id']}/revoke", headers=app_env.headers("admin")
    )
    assert rev3.status_code == 200

    # 4. exclude *.api.target.com alongside includes (exclude created BEFORE include)
    p4 = _mk_program(app_env, "Matrix 4")
    ex4 = _add_rule(app_env, p4, "exclude", "*.api.target.com")
    _add_rule(app_env, p4, "include", "target.com")
    _add_rule(app_env, p4, "include", "*.target.com")
    assert _check(app_env, p4, "target.com")["allowed"] is True
    assert _check(app_env, p4, "api.target.com")["allowed"] is True
    r_v2_4 = _check(app_env, p4, "v2.api.target.com")
    assert r_v2_4["allowed"] is False and r_v2_4["matched_rule_id"] == ex4["id"]
    assert _check(app_env, p4, "eviltarget.com")["allowed"] is False

    # 5. CIDR include with IP exclude, and hostname vs IP rule separation
    p5 = _mk_program(app_env, "Matrix 5")
    _add_rule(app_env, p5, "include", "8.8.8.0/24")
    _add_rule(app_env, p5, "exclude", "8.8.8.8")
    assert _check(app_env, p5, "8.8.8.1")["allowed"] is True
    assert _check(app_env, p5, "8.8.8.8")["allowed"] is False
    assert _check(app_env, p5, "1.1.1.1")["allowed"] is False
    assert _check(app_env, p5, "8.8.8.1.example.com")["allowed"] is False


@pytest.mark.parametrize(
    "bad_target",
    [
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "010.0.0.1",
        "localhost",
        "http://example.com",
        "example.com:443",
        "exa\u212ample.com",  # Kelvin sign
        "example\u00a0.com",  # NBSP
        "example.com..",
        "fe80::1%eth0",
        "::ffff:8.8.8.8",
        "",
        "   \t\n",
    ],
)
def test_target_normalization_rejects_ambiguous_forms(app_env: AppEnv, bad_target: str) -> None:
    pid = _mk_program(app_env, "Norm Corp")
    resp = app_env.client.post(
        "/scope/check",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": bad_target},
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_target"

    _add_rule(app_env, pid, "include", "*.target.com")
    ok = _check(app_env, pid, "API.Target.COM.")
    assert ok["normalized_target"] == "api.target.com"
    assert ok["allowed"] is True


def test_dangerous_include_patterns_rejected(
    migrated_db: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    app1 = create_app()
    admin_tok = cli_create_user("admin_danger", "admin")
    try:
        with TestClient(app1) as c:
            pid = c.post(
                "/programs",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"name": "Danger Corp", "authorization_reference": "AUTH-300"},
            ).json()["id"]

            cases = [
                ("*", "invalid_pattern"),
                ("*.com", "invalid_pattern"),
                ("a.*.target.com", "invalid_pattern"),
                ("8.8.8.1/24", "invalid_pattern"),
                ("*.co.uk", "public_suffix"),
                ("*.github.io", "public_suffix"),
                ("0.0.0.0/0", "range_too_broad"),
                ("169.254.169.254", "nonglobal_range"),
            ]
            for pattern, expected_code in cases:
                r = c.post(
                    f"/programs/{pid}/rules",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                    json={"effect": "include", "pattern": pattern},
                )
                assert r.status_code == 422, f"{pattern}: {r.text}"
                assert r.json()["error"]["code"] == expected_code
    finally:
        app1.state.write_engine.dispose()
        app1.state.read_engine.dispose()

    monkeypatch.setenv("RECONX_ALLOW_NONGLOBAL_IPS", "true")
    app2 = create_app()
    try:
        with TestClient(app2) as c:
            r_ok = c.post(
                f"/programs/{pid}/rules",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"effect": "include", "pattern": "10.0.0.0/24"},
            )
            assert r_ok.status_code == 201

            r_bad = c.post(
                f"/programs/{pid}/rules",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"effect": "include", "pattern": "169.254.169.254"},
            )
            assert r_bad.status_code == 422
            assert r_bad.json()["error"]["code"] == "nonglobal_range"
    finally:
        app2.state.write_engine.dispose()
        app2.state.read_engine.dispose()


def test_exclusions_apply_across_programs(app_env: AppEnv) -> None:
    prog_a = _mk_program(app_env, "Program A")
    prog_b = _mk_program(app_env, "Program B")

    ex = _add_rule(app_env, prog_a, "exclude", "admin.target.com")
    _add_rule(app_env, prog_b, "include", "*.target.com")

    res1 = _check(app_env, prog_b, "admin.target.com")
    assert res1["allowed"] is False
    assert res1["reason_code"] == "excluded"
    assert res1["matched_rule_id"] == ex["id"]

    deact = app_env.client.post(f"/programs/{prog_a}/deactivate", headers=app_env.headers("admin"))
    assert deact.status_code == 200

    res2 = _check(app_env, prog_b, "admin.target.com")
    assert res2["allowed"] is False
    assert res2["reason_code"] == "excluded"

    rev = app_env.client.post(
        f"/programs/{prog_a}/rules/{ex['id']}/revoke",
        headers=app_env.headers("admin"),
    )
    assert rev.status_code == 200

    res3 = _check(app_env, prog_b, "admin.target.com")
    assert res3["allowed"] is True


def test_inactive_or_expired_program_denies(app_env: AppEnv) -> None:
    now = datetime.now(UTC)
    future = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={
            "name": "Future Corp",
            "authorization_reference": "AUTH-F1",
            "valid_from": (now + timedelta(hours=2)).isoformat(),
        },
    ).json()["id"]
    _add_rule(app_env, future, "include", "example.com")
    assert _check(app_env, future, "example.com")["reason_code"] == "program_inactive"

    expired = app_env.client.post(
        "/programs",
        headers=app_env.headers("admin"),
        json={
            "name": "Expired Corp",
            "authorization_reference": "AUTH-E1",
            "valid_from": (now - timedelta(hours=4)).isoformat(),
            "valid_until": (now - timedelta(hours=1)).isoformat(),
        },
    ).json()["id"]
    _add_rule(app_env, expired, "include", "example.com")
    assert _check(app_env, expired, "example.com")["reason_code"] == "program_inactive"

    deact_pid = _mk_program(app_env, "Deact Corp")
    inc = _add_rule(app_env, deact_pid, "include", "example.com")
    app_env.client.post(f"/programs/{deact_pid}/deactivate", headers=app_env.headers("admin"))
    assert _check(app_env, deact_pid, "example.com")["reason_code"] == "program_inactive"

    active_pid = _mk_program(app_env, "Revoked Inc Corp")
    inc2 = _add_rule(app_env, active_pid, "include", "example.com")
    app_env.client.post(
        f"/programs/{active_pid}/rules/{inc2['id']}/revoke",
        headers=app_env.headers("admin"),
    )
    res_rev = _check(app_env, active_pid, "example.com")
    assert res_rev["allowed"] is False
    assert res_rev["reason_code"] == "not_in_scope"
    assert inc["id"] != inc2["id"]


def test_underscore_policy(app_env: AppEnv) -> None:
    pid = _mk_program(app_env, "Underscore Corp")

    inc_bad = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "include", "pattern": "*.foo_bar.example.com"},
    )
    assert inc_bad.status_code == 422
    assert inc_bad.json()["error"]["code"] == "invalid_pattern"

    tgt_bad = app_env.client.post(
        "/assessments",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "foo_bar.example.com"},
    )
    assert tgt_bad.status_code == 422
    assert tgt_bad.json()["error"]["code"] == "invalid_target"

    ex1 = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "exclude", "pattern": "foo_bar.example.com"},
    )
    assert ex1.status_code == 201
    assert ex1.json()["pattern"] == "foo_bar.example.com"

    ex2 = app_env.client.post(
        f"/programs/{pid}/rules",
        headers=app_env.headers("admin"),
        json={"effect": "exclude", "pattern": "*.foo_bar.example.com"},
    )
    assert ex2.status_code == 201
    assert ex2.json()["pattern"] == "*.foo_bar.example.com"

    chk = app_env.client.post(
        "/scope/check",
        headers=app_env.headers("operator"),
        json={"program_id": pid, "target": "foo_bar.example.com"},
    )
    assert chk.status_code == 422
    assert chk.json()["error"]["code"] == "invalid_target"


def test_cidr_floor_boundaries(app_env: AppEnv) -> None:
    pid = _mk_program(app_env, "CIDR Floor Corp")

    for ok_cidr in ("8.8.0.0/16", "2606:4700:4700::/48"):
        r = app_env.client.post(
            f"/programs/{pid}/rules",
            headers=app_env.headers("admin"),
            json={"effect": "include", "pattern": ok_cidr},
        )
        assert r.status_code == 201, r.text

    for broad_cidr in ("8.8.0.0/15", "2606:4700:4700::/47", "0.0.0.0/0"):
        r = app_env.client.post(
            f"/programs/{pid}/rules",
            headers=app_env.headers("admin"),
            json={"effect": "include", "pattern": broad_cidr},
        )
        assert r.status_code == 422, r.text
        assert r.json()["error"]["code"] == "range_too_broad"


def test_special_range_6to4_teredo(
    migrated_db: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for allow_lab in ("false", "true"):
        monkeypatch.setenv("RECONX_ALLOW_NONGLOBAL_IPS", allow_lab)
        app = create_app()
        tok = cli_create_user(f"admin_{allow_lab}", "admin")
        try:
            with TestClient(app) as c:
                pid = c.post(
                    "/programs",
                    headers={"Authorization": f"Bearer {tok}"},
                    json={
                        "name": f"Teredo Corp {allow_lab}",
                        "authorization_reference": "AUTH-T1",
                    },
                ).json()["id"]

                for pat in ("2002:808:808::/48", "2001::/48"):
                    r = c.post(
                        f"/programs/{pid}/rules",
                        headers={"Authorization": f"Bearer {tok}"},
                        json={"effect": "include", "pattern": pat},
                    )
                    assert r.status_code == 422
                    assert r.json()["error"]["code"] == "nonglobal_range"

                for pat in ("2002::/16", "2001::/32"):
                    r = c.post(
                        f"/programs/{pid}/rules",
                        headers={"Authorization": f"Bearer {tok}"},
                        json={"effect": "include", "pattern": pat},
                    )
                    assert r.status_code == 422
                    assert r.json()["error"]["code"] == "range_too_broad"

                for tgt in (
                    "2002:808:808::1",
                    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
                ):
                    r = c.post(
                        "/assessments",
                        headers={"Authorization": f"Bearer {tok}"},
                        json={"program_id": pid, "target": tgt},
                    )
                    assert r.status_code == 403
                    body = r.json()["error"]
                    assert body["code"] == "nonglobal_target"
                    assert body["reason_code"] == "nonglobal_target"
                    assert body["matched_rule_id"] is None
        finally:
            app.state.write_engine.dispose()
            app.state.read_engine.dispose()
