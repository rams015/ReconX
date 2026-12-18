from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reconx.main import create_app
from tests.conftest import (
    cli_create_user,
    run_alembic_check,
    run_alembic_upgrade,
)


def test_migrations_from_empty_match_models(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "empty_mig.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("RECONX_DATABASE_URL", db_url)
    run_alembic_upgrade(db_url)
    run_alembic_check(db_url)


def test_data_persists_across_app_restart(migrated_db: tuple[Path, str]) -> None:
    _, db_url = migrated_db
    app1 = create_app()
    admin_tok = cli_create_user("admin1", "admin")
    op_tok = cli_create_user("op1", "operator")
    try:
        with TestClient(app1) as c1:
            p = c1.post(
                "/programs",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"name": "Persist Corp", "authorization_reference": "AUTH-101"},
            )
            assert p.status_code == 201
            pid = p.json()["id"]

            r = c1.post(
                f"/programs/{pid}/rules",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"effect": "include", "pattern": "example.com"},
            )
            assert r.status_code == 201

            a = c1.post(
                "/assessments",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"program_id": pid, "target": "example.com"},
            )
            assert a.status_code == 201
            aid = a.json()["id"]
    finally:
        app1.state.write_engine.dispose()
        app1.state.read_engine.dispose()

    app2 = create_app()
    try:
        with TestClient(app2) as c2:
            programs = c2.get("/programs", headers={"Authorization": f"Bearer {op_tok}"})
            assert programs.status_code == 200
            assert len(programs.json()["items"]) == 1
            assert programs.json()["items"][0]["name"] == "Persist Corp"

            rules = c2.get(f"/programs/{pid}/rules", headers={"Authorization": f"Bearer {op_tok}"})
            assert rules.status_code == 200
            assert len(rules.json()["items"]) == 1

            assessment = c2.get(
                f"/assessments/{aid}", headers={"Authorization": f"Bearer {op_tok}"}
            )
            assert assessment.status_code == 200
            assert assessment.json()["target"] == "example.com"
    finally:
        app2.state.write_engine.dispose()
        app2.state.read_engine.dispose()
