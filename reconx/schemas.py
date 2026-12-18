from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_WS_RUN_RE = re.compile(r"[ \t\r\n]+")


def normalize_program_name(raw: str) -> str:
    for ch in raw:
        code = ord(ch)
        if code > 127:
            raise ValueError("Program name must contain ASCII characters only")
        if (code < 32 and ch not in ("\t", "\r", "\n")) or code == 127:
            raise ValueError("Program name must not contain control characters")
    stripped = raw.strip(" \t\r\n")
    collapsed = _WS_RUN_RE.sub(" ", stripped)
    if not (1 <= len(collapsed) <= 120):
        raise ValueError("Program name length must be between 1 and 120 characters")
    return collapsed


def _require_tz(dt: datetime | None, field_name: str) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field_name} must include a timezone")
    return dt


class HealthResponse(BaseModel):
    status: str
    service: str


class ProgramCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    authorization_reference: str
    authorization_url: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        return normalize_program_name(v)

    @field_validator("authorization_reference")
    @classmethod
    def _validate_auth_ref(cls, v: str) -> str:
        trimmed = v.strip()
        if not (3 <= len(trimmed) <= 500):
            raise ValueError("authorization_reference must be 3 to 500 characters")
        return trimmed

    @field_validator("authorization_url")
    @classmethod
    def _validate_auth_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        parsed = urlparse(v)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("authorization_url must be an http or https URL")
        return v

    @field_validator("valid_from")
    @classmethod
    def _validate_valid_from(cls, v: datetime | None) -> datetime | None:
        return _require_tz(v, "valid_from")

    @field_validator("valid_until")
    @classmethod
    def _validate_valid_until(cls, v: datetime | None) -> datetime | None:
        return _require_tz(v, "valid_until")

    @model_validator(mode="after")
    def _validate_window(self) -> ProgramCreate:
        if self.valid_from is not None and self.valid_until is not None:
            if self.valid_until <= self.valid_from:
                raise ValueError("valid_until must be after valid_from")
        return self


class ProgramResponse(BaseModel):
    id: int
    name: str
    authorization_reference: str
    authorization_url: str | None
    valid_from: str
    valid_until: str | None
    deactivated_at: str | None
    created_at: str
    active: bool


class RuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    effect: Literal["include", "exclude"]
    pattern: str = Field(min_length=1, max_length=260)
    note: str | None = Field(default=None, max_length=500)


class RuleResponse(BaseModel):
    id: int
    program_id: int
    effect: str
    kind: str
    pattern: str
    note: str | None
    created_at: str
    revoked_at: str | None


class ScopeCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    program_id: int
    target: str = Field(min_length=0, max_length=2048)


class ScopeCheckResponse(BaseModel):
    allowed: bool
    reason_code: str | None
    normalized_target: str
    matched_rule_id: int | None


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    program_id: int
    target: str = Field(min_length=0, max_length=2048)
    profile: Literal["inventory", "baseline"] = "inventory"


class AssessmentResponse(BaseModel):
    id: int
    program_id: int
    target: str
    target_type: str
    profile: str
    status: str
    matched_rule_id: int
    requested_by: str
    created_at: str


class AuditEntryResponse(BaseModel):
    id: int
    ts: str
    actor: str
    actor_role: str | None
    action: str
    outcome: str
    reason_code: str | None
    program_id: int | None
    target: str | None
    details: dict[str, Any]
    prev_hash: str
    hash: str


class PaginatedList[T](BaseModel):
    items: list[T]
    next_after_id: int | None
