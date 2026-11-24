from datetime import datetime, timezone
from pydantic import BaseModel, Field, HttpUrl
from typing import Literal


class ScopeCreate(BaseModel):
    asset: str = Field(min_length=1, max_length=253, description="Authorized hostname or IP")
    authorization_reference: str = Field(min_length=3, description="Ticket, approval ID, or authorization note")
    owner: str = Field(min_length=1, max_length=120)


class AssessmentCreate(BaseModel):
    asset: str
    profile: Literal["inventory", "baseline"] = "inventory"
    operator_approval: bool = False


class Finding(BaseModel):
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Literal["tentative", "firm", "certain"]
    evidence: str
    remediation: str


class Assessment(BaseModel):
    id: str
    asset: str
    status: Literal["queued", "running", "completed", "failed"]
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = []
