from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError

from reconx import scope
from reconx.audit import append_audit
from reconx.auth import AuthenticatedUser, require_roles
from reconx.config import Settings
from reconx.db import create_engines, create_session_factories
from reconx.errors import (
    ApiError,
    error_response,
    is_database_locked_error,
    register_exception_handlers,
)
from reconx.models import Assessment, AuditLog, Program, ScopeRule, User, format_utc, utc_now_str
from reconx.schemas import (
    AssessmentCreate,
    AssessmentResponse,
    AuditEntryResponse,
    HealthResponse,
    PaginatedList,
    ProgramCreate,
    ProgramResponse,
    RuleCreate,
    RuleResponse,
    ScopeCheckRequest,
    ScopeCheckResponse,
)

logger = logging.getLogger("reconx.api")

AllRoles = Annotated[AuthenticatedUser, Depends(require_roles("operator", "reviewer", "admin"))]
AdminOnly = Annotated[AuthenticatedUser, Depends(require_roles("admin"))]
OperatorOrAdmin = Annotated[AuthenticatedUser, Depends(require_roles("operator", "admin"))]
ReviewerOrAdmin = Annotated[AuthenticatedUser, Depends(require_roles("reviewer", "admin"))]


def _program_to_response(program: Program, now_str: str | None = None) -> ProgramResponse:
    check_ts = now_str or utc_now_str()
    active = (
        program.deactivated_at is None
        and program.valid_from <= check_ts
        and (program.valid_until is None or check_ts < program.valid_until)
    )
    return ProgramResponse(
        id=program.id,
        name=program.name,
        authorization_reference=program.authorization_reference,
        authorization_url=program.authorization_url,
        valid_from=program.valid_from,
        valid_until=program.valid_until,
        deactivated_at=program.deactivated_at,
        created_at=program.created_at,
        active=active,
    )


def _rule_pattern(rule: ScopeRule) -> str:
    return f"*.{rule.value}" if rule.kind == "wildcard" else rule.value


def _rule_to_response(rule: ScopeRule) -> RuleResponse:
    return RuleResponse(
        id=rule.id,
        program_id=rule.program_id,
        effect=rule.effect,
        kind=rule.kind,
        pattern=_rule_pattern(rule),
        note=rule.note,
        created_at=rule.created_at,
        revoked_at=rule.revoked_at,
    )


def _paginate_next(rows: Sequence[Any], limit: int) -> tuple[list[Any], int | None]:
    if len(rows) > limit:
        sliced = list(rows[:limit])
        return sliced, int(sliced[-1].id)
    return list(rows), None


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or Settings.from_env()
    write_engine, read_engine = create_engines(resolved_settings)
    write_session_factory, read_session_factory = create_session_factories(
        write_engine, read_engine
    )

    app = FastAPI(title="ReconX API", version="0.1.0")
    app.state.settings = resolved_settings
    app.state.write_engine = write_engine
    app.state.read_engine = read_engine
    app.state.write_session_factory = write_session_factory
    app.state.read_session_factory = read_session_factory

    register_exception_handlers(app)

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", service="reconx")

    @app.post("/programs", status_code=201, response_model=ProgramResponse)
    def create_program(
        payload: ProgramCreate,
        user: AdminOnly,
    ) -> ProgramResponse:
        now = datetime.now(UTC)
        now_str = format_utc(now)
        valid_from_dt = payload.valid_from or now
        valid_from_str = format_utc(valid_from_dt)
        valid_until_str = (
            format_utc(payload.valid_until) if payload.valid_until is not None else None
        )
        if valid_until_str is not None and valid_until_str <= valid_from_str:
            raise ApiError(422, "validation_error", "valid_until must be after valid_from")

        name_key = payload.name.casefold()

        with write_session_factory() as session:
            try:
                with session.begin():
                    existing = session.scalar(
                        select(Program.id).where(Program.name_key == name_key)
                    )
                    if existing is not None:
                        raise ApiError(409, "duplicate_program", "Program name already exists")

                    program = Program(
                        name=payload.name,
                        name_key=name_key,
                        authorization_reference=payload.authorization_reference,
                        authorization_url=payload.authorization_url,
                        valid_from=valid_from_str,
                        valid_until=valid_until_str,
                        created_by=user.id,
                        created_at=now_str,
                        deactivated_at=None,
                    )
                    session.add(program)
                    session.flush()

                    append_audit(
                        session,
                        env=resolved_settings.env,
                        actor=user.username,
                        actor_role=user.role,
                        action="program.create",
                        outcome="allowed",
                        program_id=program.id,
                        details={"program_id": program.id, "name": program.name},
                    )
            except IntegrityError as exc:
                raise ApiError(409, "duplicate_program", "Program name already exists") from exc

        return _program_to_response(program, now_str)

    @app.get("/programs", response_model=PaginatedList[ProgramResponse])
    def list_programs(
        _user: AllRoles,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        after_id: Annotated[int | None, Query(ge=0)] = None,
    ) -> PaginatedList[ProgramResponse]:
        with read_session_factory() as session:
            stmt = select(Program).order_by(Program.id.asc()).limit(limit + 1)
            if after_id is not None:
                stmt = stmt.where(Program.id > after_id)
            rows = session.scalars(stmt).all()

        sliced, next_after_id = _paginate_next(rows, limit)
        now_str = utc_now_str()
        return PaginatedList[ProgramResponse](
            items=[_program_to_response(p, now_str) for p in sliced],
            next_after_id=next_after_id,
        )

    @app.post("/programs/{program_id}/deactivate", response_model=ProgramResponse)
    def deactivate_program(
        program_id: int,
        user: AdminOnly,
    ) -> ProgramResponse:
        now_str = utc_now_str()
        with write_session_factory() as session:
            with session.begin():
                program = session.get(Program, program_id)
                if program is None:
                    raise ApiError(404, "program_not_found", "Program not found")
                if program.deactivated_at is not None:
                    raise ApiError(409, "already_deactivated", "Program is already deactivated")

                program.deactivated_at = now_str
                session.flush()

                append_audit(
                    session,
                    env=resolved_settings.env,
                    actor=user.username,
                    actor_role=user.role,
                    action="program.deactivate",
                    outcome="allowed",
                    program_id=program.id,
                    details={"program_id": program.id},
                )

        return _program_to_response(program, now_str)

    @app.post("/programs/{program_id}/rules", status_code=201, response_model=RuleResponse)
    def create_rule(
        program_id: int,
        payload: RuleCreate,
        user: AdminOnly,
    ) -> RuleResponse:
        try:
            parsed = scope.parse_rule_pattern(
                payload.pattern,
                payload.effect,
                allow_nonglobal_ips=resolved_settings.allow_nonglobal_ips,
            )
        except scope.RulePatternError as exc:
            raise ApiError(422, exc.code, exc.message) from exc

        now_str = utc_now_str()
        with write_session_factory() as session:
            try:
                with session.begin():
                    program = session.get(Program, program_id)
                    if program is None:
                        raise ApiError(404, "program_not_found", "Program not found")
                    if program.deactivated_at is not None:
                        raise ApiError(
                            409, "program_deactivated", "Cannot add rules to a deactivated program"
                        )

                    dup = session.scalar(
                        select(ScopeRule.id).where(
                            ScopeRule.program_id == program_id,
                            ScopeRule.effect == payload.effect,
                            ScopeRule.kind == parsed.kind,
                            ScopeRule.value == parsed.value,
                            ScopeRule.revoked_at.is_(None),
                        )
                    )
                    if dup is not None:
                        raise ApiError(409, "duplicate_rule", "Active rule already exists")

                    rule = ScopeRule(
                        program_id=program_id,
                        effect=payload.effect,
                        kind=parsed.kind,
                        value=parsed.value,
                        note=payload.note,
                        created_by=user.id,
                        created_at=now_str,
                        revoked_by=None,
                        revoked_at=None,
                    )
                    session.add(rule)
                    session.flush()

                    append_audit(
                        session,
                        env=resolved_settings.env,
                        actor=user.username,
                        actor_role=user.role,
                        action="rule.create",
                        outcome="allowed",
                        program_id=program_id,
                        details={
                            "rule_id": rule.id,
                            "effect": rule.effect,
                            "kind": rule.kind,
                            "pattern": _rule_pattern(rule),
                        },
                    )
            except IntegrityError as exc:
                raise ApiError(409, "duplicate_rule", "Active rule already exists") from exc

        return _rule_to_response(rule)

    @app.get("/programs/{program_id}/rules", response_model=PaginatedList[RuleResponse])
    def list_rules(
        program_id: int,
        _user: AllRoles,
        include_revoked: bool = False,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        after_id: Annotated[int | None, Query(ge=0)] = None,
    ) -> PaginatedList[RuleResponse]:
        with read_session_factory() as session:
            if session.get(Program, program_id) is None:
                raise ApiError(404, "program_not_found", "Program not found")

            stmt = (
                select(ScopeRule)
                .where(ScopeRule.program_id == program_id)
                .order_by(ScopeRule.id.asc())
                .limit(limit + 1)
            )
            if not include_revoked:
                stmt = stmt.where(ScopeRule.revoked_at.is_(None))
            if after_id is not None:
                stmt = stmt.where(ScopeRule.id > after_id)
            rows = session.scalars(stmt).all()

        sliced, next_after_id = _paginate_next(rows, limit)
        return PaginatedList[RuleResponse](
            items=[_rule_to_response(r) for r in sliced],
            next_after_id=next_after_id,
        )

    @app.post(
        "/programs/{program_id}/rules/{rule_id}/revoke",
        response_model=RuleResponse,
    )
    def revoke_rule(
        program_id: int,
        rule_id: int,
        user: AdminOnly,
    ) -> RuleResponse:
        now_str = utc_now_str()
        with write_session_factory() as session:
            with session.begin():
                if session.get(Program, program_id) is None:
                    raise ApiError(404, "program_not_found", "Program not found")

                rule = session.get(ScopeRule, rule_id)
                if rule is None or rule.program_id != program_id:
                    raise ApiError(404, "rule_not_found", "Rule not found")
                if rule.revoked_at is not None:
                    raise ApiError(409, "already_revoked", "Rule is already revoked")

                rule.revoked_at = now_str
                rule.revoked_by = user.id
                session.flush()

                append_audit(
                    session,
                    env=resolved_settings.env,
                    actor=user.username,
                    actor_role=user.role,
                    action="rule.revoke",
                    outcome="allowed",
                    program_id=program_id,
                    details={"rule_id": rule.id},
                )

        return _rule_to_response(rule)

    @app.post("/scope/check", response_model=ScopeCheckResponse)
    def check_scope(
        payload: ScopeCheckRequest,
        _user: AllRoles,
    ) -> ScopeCheckResponse:
        with read_session_factory() as session:
            try:
                decision = scope.decide_scope(
                    session,
                    payload.program_id,
                    payload.target,
                    allow_nonglobal_ips=resolved_settings.allow_nonglobal_ips,
                )
            except scope.InvalidTargetError as exc:
                raise ApiError(422, "invalid_target", str(exc)) from exc
            except scope.ProgramNotFoundError as exc:
                raise ApiError(404, "program_not_found", str(exc)) from exc

        return ScopeCheckResponse(
            allowed=decision.allowed,
            reason_code=decision.reason_code,
            normalized_target=decision.normalized_target,
            matched_rule_id=decision.matched_rule_id,
        )

    @app.post("/assessments", status_code=201, response_model=AssessmentResponse)
    def create_assessment(
        payload: AssessmentCreate,
        user: OperatorOrAdmin,
        _request: Request,
    ) -> AssessmentResponse | JSONResponse:
        now_str = utc_now_str()
        try:
            with write_session_factory() as session:
                with session.begin():
                    try:
                        decision = scope.decide_scope(
                            session,
                            payload.program_id,
                            payload.target,
                            allow_nonglobal_ips=resolved_settings.allow_nonglobal_ips,
                        )
                    except scope.InvalidTargetError as exc:
                        append_audit(
                            session,
                            env=resolved_settings.env,
                            actor=user.username,
                            actor_role=user.role,
                            action="assessment.create",
                            outcome="denied",
                            reason_code="invalid_target",
                            program_id=payload.program_id,
                            target=None,
                            details={
                                "reason_code": "invalid_target",
                                "raw_input": payload.target[:300],
                            },
                        )
                        session.commit()
                        raise ApiError(422, "invalid_target", str(exc)) from exc
                    except scope.ProgramNotFoundError as exc:
                        raise ApiError(404, "program_not_found", str(exc)) from exc

                    if not decision.allowed:
                        assert decision.reason_code is not None
                        append_audit(
                            session,
                            env=resolved_settings.env,
                            actor=user.username,
                            actor_role=user.role,
                            action="assessment.create",
                            outcome="denied",
                            reason_code=decision.reason_code,
                            program_id=payload.program_id,
                            target=decision.normalized_target,
                            details={
                                "reason_code": decision.reason_code,
                                "matched_rule_id": decision.matched_rule_id,
                            },
                        )
                        session.commit()
                        raise ApiError(
                            403,
                            decision.reason_code,
                            f"Target denied: {decision.reason_code}",
                            reason_code=decision.reason_code,
                            matched_rule_id=decision.matched_rule_id,
                            include_scope_fields=True,
                        )

                    assert decision.matched_rule_id is not None
                    assessment = Assessment(
                        program_id=payload.program_id,
                        target=decision.normalized_target,
                        target_type=decision.target_type,
                        profile=payload.profile,
                        status="pending_approval",
                        matched_rule_id=decision.matched_rule_id,
                        requested_by=user.id,
                        created_at=now_str,
                    )
                    session.add(assessment)
                    session.flush()

                    append_audit(
                        session,
                        env=resolved_settings.env,
                        actor=user.username,
                        actor_role=user.role,
                        action="assessment.create",
                        outcome="allowed",
                        program_id=payload.program_id,
                        target=decision.normalized_target,
                        details={
                            "assessment_id": assessment.id,
                            "matched_rule_id": decision.matched_rule_id,
                            "profile": assessment.profile,
                        },
                    )

            return AssessmentResponse(
                id=assessment.id,
                program_id=assessment.program_id,
                target=assessment.target,
                target_type=assessment.target_type,
                profile=assessment.profile,
                status=assessment.status,
                matched_rule_id=assessment.matched_rule_id,
                requested_by=user.username,
                created_at=assessment.created_at,
            )
        except ApiError:
            raise
        except OperationalError as exc:
            if is_database_locked_error(exc):
                raise
            logger.exception("Database operational error on POST /assessments")
        except Exception:
            logger.exception("Unhandled error on POST /assessments")

        try:
            with write_session_factory() as err_session:
                with err_session.begin():
                    append_audit(
                        err_session,
                        env=resolved_settings.env,
                        actor=user.username,
                        actor_role=user.role,
                        action="assessment.create",
                        outcome="denied",
                        reason_code="internal_error",
                        program_id=payload.program_id,
                        target=None,
                        details={
                            "reason_code": "internal_error",
                            "matched_rule_id": None,
                        },
                    )
        except Exception:
            logger.exception("Failed to append internal_error audit row")

        return error_response(500, "internal_error", "Internal server error")

    @app.get("/assessments/{assessment_id}", response_model=AssessmentResponse)
    def get_assessment(
        assessment_id: int,
        _user: AllRoles,
    ) -> AssessmentResponse:
        with read_session_factory() as session:
            row = session.execute(
                select(Assessment, User.username)
                .join(User, User.id == Assessment.requested_by)
                .where(Assessment.id == assessment_id)
            ).first()

        if row is None:
            raise ApiError(404, "assessment_not_found", "Assessment not found")

        assessment, username = row
        return AssessmentResponse(
            id=assessment.id,
            program_id=assessment.program_id,
            target=assessment.target,
            target_type=assessment.target_type,
            profile=assessment.profile,
            status=assessment.status,
            matched_rule_id=assessment.matched_rule_id,
            requested_by=username,
            created_at=assessment.created_at,
        )

    @app.get("/audit", response_model=PaginatedList[AuditEntryResponse])
    def list_audit(
        _user: ReviewerOrAdmin,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        after_id: Annotated[int | None, Query(ge=0)] = None,
    ) -> PaginatedList[AuditEntryResponse]:
        with read_session_factory() as session:
            stmt = select(AuditLog).order_by(AuditLog.id.asc()).limit(limit + 1)
            if after_id is not None:
                stmt = stmt.where(AuditLog.id > after_id)
            rows = session.scalars(stmt).all()

        sliced, next_after_id = _paginate_next(rows, limit)
        items = [
            AuditEntryResponse(
                id=entry.id,
                ts=entry.ts,
                actor=entry.actor,
                actor_role=entry.actor_role,
                action=entry.action,
                outcome=entry.outcome,
                reason_code=entry.reason_code,
                program_id=entry.program_id,
                target=entry.target,
                details=json.loads(entry.details),
                prev_hash=entry.prev_hash,
                hash=entry.hash,
            )
            for entry in sliced
        ]
        return PaginatedList[AuditEntryResponse](items=items, next_after_id=next_after_id)

    return app


app = create_app()
