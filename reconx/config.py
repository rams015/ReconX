from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

EnvName = Literal["dev", "test", "prod"]

_VALID_ENVS: tuple[str, ...] = ("dev", "test", "prod")
_TRUE_VALUES = frozenset({"1", "true", "yes"})
_FALSE_VALUES = frozenset({"0", "false", "no", ""})


def _parse_bool(raw: str, name: str) -> bool:
    norm = raw.strip().lower()
    if norm in _TRUE_VALUES:
        return True
    if norm in _FALSE_VALUES:
        return False
    raise ValueError(f"Invalid boolean value for {name}: {raw!r}")


@dataclass(frozen=True, slots=True)
class Settings:
    env: EnvName = "dev"
    database_url: str = "sqlite:///./data/reconx.db"
    allow_nonglobal_ips: bool = False
    sqlite_busy_timeout_ms: int = 5000
    audit_failpoint: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        raw_env = os.environ.get("RECONX_ENV", "dev").strip()
        if raw_env not in _VALID_ENVS:
            raise ValueError(f"Invalid RECONX_ENV: {raw_env!r}")
        env: EnvName = raw_env  # type: ignore[assignment]

        database_url = os.environ.get("RECONX_DATABASE_URL", "sqlite:///./data/reconx.db").strip()
        if not database_url:
            raise ValueError("RECONX_DATABASE_URL must not be empty")

        allow_nonglobal_ips = _parse_bool(
            os.environ.get("RECONX_ALLOW_NONGLOBAL_IPS", "false"),
            "RECONX_ALLOW_NONGLOBAL_IPS",
        )

        raw_timeout = os.environ.get("RECONX_SQLITE_BUSY_TIMEOUT_MS", "5000").strip()
        try:
            busy_timeout_ms = int(raw_timeout)
        except ValueError as exc:
            raise ValueError(f"Invalid RECONX_SQLITE_BUSY_TIMEOUT_MS: {raw_timeout!r}") from exc
        if busy_timeout_ms < 0:
            raise ValueError("RECONX_SQLITE_BUSY_TIMEOUT_MS must be >= 0")

        audit_failpoint = os.environ.get("RECONX_AUDIT_FAILPOINT")
        if audit_failpoint is not None:
            if env != "test":
                raise ValueError("RECONX_AUDIT_FAILPOINT is only allowed when RECONX_ENV=test")
            if audit_failpoint != "before_commit":
                raise ValueError(
                    f"Invalid RECONX_AUDIT_FAILPOINT: {audit_failpoint!r}; expected 'before_commit'"
                )

        return cls(
            env=env,
            database_url=database_url,
            allow_nonglobal_ips=allow_nonglobal_ips,
            sqlite_busy_timeout_ms=busy_timeout_ms,
            audit_failpoint=audit_failpoint,
        )
