# ReconX — Authorized External Attack Surface & VAPT Platform

Starter scaffold for an asset inventory and vulnerability-assessment workflow. It deliberately does **not** launch scans or probe arbitrary hosts by default.

## Safety model
- Targets must be explicitly added to an authorization scope.
- Only assets in the local scope registry may be assessed.
- The scanner adapter is a stub until you implement and review it.
- Use only systems you own or have written permission to test.

## Run locally
```bash
cd ReconX
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e .
uvicorn reconx.main:app --reload
```
Open `http://127.0.0.1:8000/docs`.

## Starter API
- `GET /health`
- `POST /scope` — register an authorized hostname or IP with authorization metadata.
- `GET /scope` — list registered scope.
- `POST /assessments` — create a queued assessment for an in-scope asset.
- `GET /assessments/{assessment_id}` — retrieve assessment status and findings.

## Planned integrations
- Asset inventory: DNS records and manually verified domains.
- Service enumeration: Nmap, invoked only after scope validation and with explicit operator approval.
- Web checks: OWASP ZAP baseline / Nuclei templates, pinned and reviewed.
- Findings: evidence, severity, confidence, remediation and retest status.
- Reporting: HTML/PDF report with timestamps and scope statement.

## Not production-ready
Add authentication, role-based access, audit logging, rate limits, secure secret handling, worker isolation and approval workflows before any team deployment.
