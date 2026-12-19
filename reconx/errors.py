from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError

logger = logging.getLogger("reconx.api")


class ApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        reason_code: str | None = None,
        matched_rule_id: int | None = None,
        include_scope_fields: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.reason_code = reason_code
        self.matched_rule_id = matched_rule_id
        self.include_scope_fields = include_scope_fields


def is_database_locked_error(exc: OperationalError) -> bool:
    msg = str(exc).lower()
    return "database is locked" in msg or "database table is locked" in msg


def error_response(
    status_code: int,
    code: str,
    message: str,
    *,
    reason_code: str | None = None,
    matched_rule_id: int | None = None,
    include_scope_fields: bool = False,
) -> JSONResponse:
    body: dict[str, Any] = {
        "code": code,
        "message": message,
    }
    if include_scope_fields:
        body["reason_code"] = reason_code
        body["matched_rule_id"] = matched_rule_id
    return JSONResponse(status_code=status_code, content={"error": body})


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _handle_api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return error_response(
            exc.status_code,
            exc.code,
            exc.message,
            reason_code=exc.reason_code,
            matched_rule_id=exc.matched_rule_id,
            include_scope_fields=exc.include_scope_fields,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(p) for p in first.get("loc", ()))
        msg = str(first.get("msg", "Validation error"))
        detail = f"{loc}: {msg}" if loc else msg
        return error_response(422, "validation_error", detail)

    @app.exception_handler(OperationalError)
    async def _handle_operational_error(_request: Request, exc: OperationalError) -> JSONResponse:
        if is_database_locked_error(exc):
            return error_response(503, "database_busy", "Database is busy, please retry")
        logger.exception("Unhandled database operational error")
        return error_response(500, "internal_error", "Internal server error")

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        logger.exception("Unhandled internal error")
        return error_response(500, "internal_error", "Internal server error")
