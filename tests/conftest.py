from __future__ import annotations

import io
import socket
from collections.abc import Generator
from contextlib import redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient

from alembic import command
from reconx.cli import main as cli_main
from reconx.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_alembic_upgrade(db_url: str) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")


def run_alembic_check(db_url: str) -> None:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.check(cfg)


def cli_create_user(username: str, role: str) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(["create-user", "--username", username, "--role", role])
    assert rc == 0
    return buf.getvalue().strip()


def cli_issue_token(username: str) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(["issue-token", "--username", username])
    assert rc == 0
    return buf.getvalue().strip()


@dataclass
class AppEnv:
    app: FastAPI
    client: TestClient
    db_path: Path
    db_url: str
    tokens: dict[str, str]

    def headers(self, role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[role]}"}


@pytest.fixture(autouse=True)
def _block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_connect = socket.socket.connect
    orig_socketpair = socket.socketpair
    in_socketpair = False

    def _wrapped_socketpair(*args: Any, **kwargs: Any) -> tuple[socket.socket, socket.socket]:
        nonlocal in_socketpair
        in_socketpair = True
        try:
            return orig_socketpair(*args, **kwargs)
        finally:
            in_socketpair = False

    def _deny_connect(self: socket.socket, address: Any) -> Any:
        if in_socketpair:
            return orig_connect(self, address)
        raise AssertionError("Outbound socket.connect or getaddrinfo is forbidden in C1 tests")

    def _deny(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Outbound socket.connect or getaddrinfo is forbidden in C1 tests")

    monkeypatch.setattr(socket, "socketpair", _wrapped_socketpair)
    monkeypatch.setattr(socket.socket, "connect", _deny_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)


@pytest.fixture()
def migrated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    db_path = tmp_path / "reconx_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("RECONX_ENV", "test")
    monkeypatch.setenv("RECONX_DATABASE_URL", db_url)
    monkeypatch.setenv("RECONX_ALLOW_NONGLOBAL_IPS", "false")
    monkeypatch.setenv("RECONX_SQLITE_BUSY_TIMEOUT_MS", "5000")
    monkeypatch.delenv("RECONX_AUDIT_FAILPOINT", raising=False)
    run_alembic_upgrade(db_url)
    return db_path, db_url


@pytest.fixture()
def app_env(migrated_db: tuple[Path, str]) -> Generator[AppEnv, None, None]:
    db_path, db_url = migrated_db
    app = create_app()
    tokens = {
        "admin": cli_create_user("alice_admin", "admin"),
        "operator": cli_create_user("bob_operator", "operator"),
        "reviewer": cli_create_user("carol_reviewer", "reviewer"),
    }
    with TestClient(app, raise_server_exceptions=False) as client:
        yield AppEnv(
            app=app,
            client=client,
            db_path=db_path,
            db_url=db_url,
            tokens=tokens,
        )
    app.state.write_engine.dispose()
    app.state.read_engine.dispose()
