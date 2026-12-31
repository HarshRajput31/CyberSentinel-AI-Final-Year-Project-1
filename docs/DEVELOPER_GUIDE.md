# DEVELOPER_GUIDE.md — CyberSentinel AI

For contributors extending the platform. Read `CLAUDE.md` (engineering protocol) first.

## 1. Stack & layout

- **Backend:** Python 3.12, FastAPI, SQLAlchemy 2.0 (sync) + psycopg3, Alembic, Pydantic v2,
  PyJWT + argon2, scikit-learn/numpy/scipy (CPU-only), yara-python/pefile/asn1crypto, anthropic
  (opt-in). Lint `ruff`, types `mypy`, tests `pytest`.
- **Frontend:** React 18 + TypeScript + Vite + react-router v6; Vitest unit; Playwright e2e.
- **Datastore:** PostgreSQL 16. **Repo layout:** see `CLAUDE.md` §5.

```
backend/app/
  core/ (config, logging, errors)      db/ (models, session, base, migrations via ../migrations)
  api/v1/routes/ (one module per area)  schemas/ (Pydantic I/O)
  siem/  identity(L1) websec(L2) phishing(L4) malware(L5)   # labs
  twin/ (SVC-TWIN)  llm/ (SVC-LLM gateway)  agents/ (A1–A6)  reporting/ (Phase 10)
```

## 2. The lab module pattern

Each lab under `backend/app/<lab>/` follows: `schema` → analyzers → `scan` (orchestrator) →
`siem_bridge` (forward to SIEM) → `remediation` (reconcile by stable `finding_key` +
before/after + regression) → `synthetic` (deterministic generator, seeded) → `fixtures`
(committed JSONL). DB models mirror `<lab>_scan_runs`, snapshot/finding tables, and
`<lab>_remediation_items` (unique on `finding_key`); **one Alembic migration per phase**.
Routes live at `/api/v1/<lab>/*` with RBAC: viewer=read, analyst=scan/triage, admin=manage.

## 3. The agent contract

Agents implement `analyze(db, context) -> list[AgentFinding]` (`app/agents/base.py`). The
**deterministic analyzer owns the decision** (verdict/confidence/features/evidence); the
**SVC-LLM gateway** (`app/llm/`) only writes the rationale and is **offline/mock by default**.
A1 (`commander.py`) orchestrates A2–A6, isolates failures, correlates cross-lab, and persists an
`agent_runs` record. Add a specialist by subclassing `BaseAgent`, wrapping a lab service, and
registering it in `agents/registry.py`.

## 4. SIEM pipeline

`ingest_records` (parse → normalize → dedup by `dedup_hash`) → `run_detection` (Sigma-subset
rules in `detection_rules/sigma/`) → `correlate` (group alerts by entity key ip>user>host into
incidents). To add a source: add a `SourceType`, a `parse_<src>` in `siem/parsers.py`, and a
Sigma rule. Correlation unifies cross-lab events when they share an entity (e.g. attacker IP).

## 5. Running quality gates

```bash
cd backend && . .venv/bin/activate
ruff check app tests migrations        # lint
mypy app                               # types
pytest --cov=app                       # unit + integration (needs *_test DB)
alembic upgrade head && alembic downgrade base && alembic upgrade head   # migration round-trip

cd ../frontend
npm run typecheck && npm run build && npm run test && npm run test:e2e
```

CI mirrors these (`.github/workflows/ci.yml`), including a gitleaks secret scan.

## 6. Conventions

- **Docs are source of truth**, updated in the same change as code (ADR in `DECISION_LOG.md`,
  issues in `KNOWN_ISSUES.md`, results in `TEST_RESULTS.md`, RTM in `SOFTWARE_REQUIREMENTS.md`).
- Synthetic data only; secrets never committed (`.env*`, keys, blobs, samples git-ignored).
- Conventional-commit messages; every behaviour change references its `FR-`/`NFR-`.
- ML is CPU-only; LLM is API-based and off by default; deterministic cores must be testable
  offline.

## 7. Adding a migration

Create `backend/migrations/versions/00NN_<name>.py` with `down_revision` = the prior id;
register new models in `app/db/models/__init__.py`; verify up/down/re-up.
