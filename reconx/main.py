from fastapi import FastAPI, HTTPException
from uuid import uuid4
from ipaddress import ip_address
import re

from .schemas import ScopeCreate, AssessmentCreate
from .scanner import run_assessment

app = FastAPI(title="ReconX API", version="0.1.0")

# In-memory starter storage; replace with a persistent database.
scope_registry: dict[str, dict] = {}
assessments: dict[str, dict] = {}


def normalize_asset(asset: str) -> str:
    value = asset.strip().lower()
    try:
        return str(ip_address(value))
    except ValueError:
        pass
    if len(value) > 253 or not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", value):
        raise HTTPException(status_code=422, detail="Enter a valid hostname or IP address")
    return value


@app.get("/health")
def health():
    return {"status": "ok", "service": "reconx"}


@app.post("/scope", status_code=201)
def add_scope(payload: ScopeCreate):
    asset = normalize_asset(payload.asset)
    scope_registry[asset] = {
        "asset": asset,
        "owner": payload.owner,
        "authorization_reference": payload.authorization_reference,
    }
    return scope_registry[asset]


@app.get("/scope")
def list_scope():
    return list(scope_registry.values())


@app.post("/assessments", status_code=202)
def create_assessment(payload: AssessmentCreate):
    asset = normalize_asset(payload.asset)
    if asset not in scope_registry:
        raise HTTPException(status_code=403, detail="Asset is not in the authorized scope registry")
    if not payload.operator_approval:
        raise HTTPException(status_code=400, detail="Explicit operator_approval=true is required")
    assessment_id = str(uuid4())
    # Queue placeholder: scanner is intentionally not invoked automatically.
    record = {
        "id": assessment_id,
        "asset": asset,
        "profile": payload.profile,
        "status": "queued",
        "findings": [],
        "note": "Queued only. Connect a reviewed worker before enabling active checks.",
    }
    assessments[assessment_id] = record
    return record


@app.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: str):
    record = assessments.get(assessment_id)
    if not record:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return record
