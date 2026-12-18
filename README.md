# ReconX — Authorized External Attack Surface & VAPT Platform

Authorized attack surface assessment platform with SQLite persistence, strict program-scoped authorization, token-based RBAC, and a tamper-evident audit log. It does **not** launch scans or probe arbitrary hosts in C1.

## Scope & Safety Model
- Targets must be explicitly authorized under an active program's include rules.
- **Exclude always wins across programs**: unrevoked exclusions from every program apply to every scope decision, including deactivated and expired programs. For example, if program A excludes `admin.target.com` and program B includes `*.target.com`, a request under program B for `admin.target.com` is denied with `excluded` because of program A's rule.
- Public test IPs and targets are never contacted or resolved via DNS in C1.
- Use only systems you own or have written permission to test.

## Public Suffix List (PSL) Snapshot
- Include hostnames and wildcard bases are validated against a vendored Public Suffix List snapshot (including private suffixes) at `reconx/data/public_suffix_list.dat`.
- **Snapshot date**: `2026-12-17` (`VERSION: 2026-12-17_07-21-38_UTC`, `COMMIT: d55ac0cfb7319178f9a0fa26a12a5d259a553226`).
- **Manual refresh procedure** (never fetched at runtime or in tests):
  1. Download `https://publicsuffix.org/list/public_suffix_list.dat` to `reconx/data/public_suffix_list.dat`.
  2. Update `PSL_SNAPSHOT_DATE` in `reconx/psl.py` and the snapshot date in this `README.md` to match the file's `VERSION` header.
  3. Run `pytest` and commit the updated `.dat` file.

## Audit Log Guarantee
- The `audit_log` table is append-only (enforced by SQLite `BEFORE UPDATE`, `BEFORE DELETE`, and `BEFORE INSERT` id-existence triggers) and hash-chained (`prev_hash` + `hash` with `UNIQUE` constraints).
- The chain is **tamper-evident, not tamper-proof**: it detects modification and middle-deletion of rows, **not** truncation of the newest rows, and not a full rewrite by someone with direct file access. External checkpointing is out of scope for v0.1.0.

## Run Locally
```bash
cd ReconX
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
python -m reconx.cli create-user --username admin --role admin
uvicorn reconx.main:app --reload
```
Open `http://127.0.0.1:8000/docs`.

## API Endpoints (C1)
- `GET /health` — service health check (unauthenticated)
- `POST /programs`, `GET /programs`, `POST /programs/{id}/deactivate`
- `POST /programs/{id}/rules`, `GET /programs/{id}/rules`, `POST /programs/{id}/rules/{rule_id}/revoke`
- `POST /scope/check` — evaluate target scope without creating an assessment
- `POST /assessments`, `GET /assessments/{id}` — create (`pending_approval`) and inspect assessments
- `GET /audit` — paginated audit log (`reviewer`, `admin`)
