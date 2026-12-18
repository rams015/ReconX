from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, sessionmaker

from reconx.config import Settings


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    if not database_url.startswith("sqlite:///"):
        return
    raw_path = database_url.removeprefix("sqlite:///")
    if not raw_path or raw_path == ":memory:" or raw_path.startswith("file:"):
        return
    Path(raw_path).parent.mkdir(parents=True, exist_ok=True)


def _configure_sqlite_pragmas(engine: Engine, busy_timeout_ms: int) -> None:
    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
        finally:
            cursor.close()


def create_engines(settings: Settings) -> tuple[Engine, Engine]:
    _ensure_sqlite_parent_dir(settings.database_url)
    connect_args = (
        {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
    )

    write_engine = create_engine(settings.database_url, connect_args=connect_args)
    read_engine = create_engine(settings.database_url, connect_args=connect_args)

    _configure_sqlite_pragmas(write_engine, settings.sqlite_busy_timeout_ms)
    _configure_sqlite_pragmas(read_engine, settings.sqlite_busy_timeout_ms)

    @event.listens_for(write_engine, "begin")
    def _on_begin(conn: Connection) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return write_engine, read_engine


def create_session_factories(
    write_engine: Engine, read_engine: Engine
) -> tuple[sessionmaker[Session], sessionmaker[Session]]:
    write_session = sessionmaker(bind=write_engine, expire_on_commit=False)
    read_session = sessionmaker(bind=read_engine, expire_on_commit=False)
    return write_session, read_session
