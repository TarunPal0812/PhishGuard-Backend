# PhishGuard Backend

Asynchronous agentic phishing triage service built with **FastAPI**, **ARQ (Redis)**, **PostgreSQL (SQLAlchemy 2 + asyncpg + Alembic)**, and the **Groq Chat Completions API** (tool use), managed by **uv**.

---

## Architecture

```
HTTP Client ──▶ FastAPI API ──enqueue──▶ Redis (ARQ) ──▶ ARQ Worker ──▶ Agent Loop ──▶ Tools
                    │                                         │                         │
                    └──────────────────▶ PostgreSQL ◀─────────┘                 VirusTotal / RDAP /
                                 (users, reports, steps, actions, audit)        SSRF-safe tracer
```

### Core Design Principles

1. **Agent proposes, human disposes**: The agent has no write or blocking tools. It creates `ActionRequest` rows (`pending`) that only an `admin` user can approve or reject.
2. **Untrusted email isolation**:
   - Deterministic parsing (`app/services/email_parser.py`) extracts headers, `Authentication-Results` (`spf`, `dkim`, `dmarc`), display-name/reply-to mismatches, URLs, and attachment SHA-256 hashes before the LLM runs.
   - Email text is sanitized (`app/agent/sanitize.py`: strips zero-width/control characters, neutralizes `</untrusted_email>` fence escapes, truncates to 6,000 chars) and fenced inside `<untrusted_email>` tags (`app/agent/prompts.py`).
   - `ToolRunner` (`app/agent/tools.py`) enforces an allowlist so the agent can only query URLs, domains, and SHA-256 hashes extracted from the email.
3. **SSRF protection (`app/agent/netguard.py`)**: `assert_public_url` rejects non-`http(s)` schemes and resolves DNS to block private, loopback, link-local, and metadata IPs at every redirect hop using `HEAD` requests only (never fetches response bodies).
4. **Full auditability**: Every reasoning block, tool call, input, output, and verdict is persisted in `agent_steps`, and key user/admin/worker events are recorded in `audit_logs`.

---

## Project Structure

```
backend/
├── app/
│   ├── main.py              # FastAPI app, CORS, SlowAPI rate limits, security headers
│   ├── config.py            # Pydantic Settings (.env)
│   ├── db.py                # Async SQLAlchemy engine & session dependency
│   ├── models.py            # ORM models: User, Report, AgentStep, ActionRequest, AuditLog
│   ├── schemas.py           # Pydantic request/response schemas
│   ├── security.py          # Argon2 password hashing & HS256 JWT helpers
│   ├── deps.py              # current_user & require_admin dependencies
│   ├── limiter.py           # SlowAPI rate limiter instance
│   ├── worker.py            # ARQ worker job: run_investigation
│   ├── api/
│   │   ├── health.py        # GET /healthz, GET /readyz
│   │   ├── auth.py          # POST /api/auth/register, POST /api/auth/login
│   │   └── reports.py       # POST/GET /api/reports, action approval endpoint
│   ├── services/
│   │   └── email_parser.py  # Deterministic .eml parser (headers, HTML links, attachments)
│   └── agent/
│       ├── loop.py          # Manual Anthropic tool-use loop (step cap + forced verdict)
│       ├── prompts.py       # System prompt & fenced user message builder
│       ├── sanitize.py      # Control/zero-width/fence sanitization
│       ├── tools.py         # Tool schemas + ToolRunner allowlisting & VT/RDAP calls
│       └── netguard.py      # SSRF-safe redirect tracer (HEAD-only)
├── migrations/              # Alembic async migrations
├── scripts/
│   ├── seed_admin.py        # Create initial admin account
│   └── evaluate.py          # Run evaluation harness on data/samples/{phish,legit}
├── data/samples/            # Sample .eml files (phish, legit, adversarial)
├── tests/                   # Pytest unit & integration tests
├── docker-compose.yml       # Postgres 17, Redis 7, API, Worker
├── Dockerfile               # Multi-stage uv container
├── pyproject.toml           # Dependencies & ruff/mypy/pytest config
└── .env.example             # Environment variable template
```

---

## API Reference

| Method | Path | Auth | Rate Limit | Description |
|---|---|---|---|---|
| `GET` | `/healthz` | None | Default (120/min) | Liveness probe |
| `GET` | `/readyz` | None | Default (120/min) | Readiness probe (`SELECT 1` on Postgres) |
| `POST` | `/api/auth/register` | None | Default | Register an `employee` user (password min 12 chars) |
| `POST` | `/api/auth/login` | None | `5/minute` | OAuth2 form login; returns JWT `access_token` and `role` |
| `POST` | `/api/reports` | Bearer JWT | `10/minute` | Upload `.eml` (max 5 MB); enqueues `run_investigation` (`202 Accepted`) |
| `GET` | `/api/reports` | Bearer JWT | Default | List reports (employees see own; admins see all) |
| `GET` | `/api/reports/{report_id}` | Bearer JWT | Default | Report detail, timeline `steps`, and `actions` (`404` if not owner/admin) |
| `POST` | `/api/reports/{report_id}/actions/{action_id}` | Admin JWT | Default | Approve or reject a pending `ActionRequest` (`{"approve": true/false}`) |

Interactive OpenAPI docs are available at `http://localhost:8000/docs` when running locally.

---

## Environment Variables (`.env`)

Copy `.env.example` to `.env` and configure:

| Variable | Required | Default | Description |
|---|---|---|---|
| `DATABASE_URL` | Yes | — | Async Postgres URL (`postgresql+asyncpg://phish:phish@localhost:5432/phishguard`) |
| `REDIS_URL` | No | `redis://localhost:6379` | Redis DSN for ARQ job queue |
| `JWT_SECRET` | Yes | — | Random 32+ byte hex secret for signing JWTs |
| `JWT_EXPIRE_MINUTES` | No | `60` | Access token lifetime in minutes |
| `GROQ_API_KEY` | Yes | — | Groq API key for the investigation agent |
| `AGENT_MODEL` | No | `llama-3.3-70b-versatile` | Groq model ID used in `loop.py` |
| `AGENT_MAX_STEPS` | No | `8` | Max tool-use iterations before forcing `submit_verdict` |
| `VIRUSTOTAL_API_KEY` | Recommended | `None` | VirusTotal v3 API key (if omitted, VT tools return `unavailable`) |
| `URLSCAN_API_KEY` | Optional | `None` | Reserved for urlscan.io integration |
| `CORS_ORIGINS` | No | `["http://localhost:5173"]` | Allowed frontend origins |
| `MAX_UPLOAD_BYTES` | No | `5000000` | Maximum `.eml` upload size in bytes |

---

## Local Development

```bash
# 1. Configure environment
cp .env.example .env
# Edit .env with JWT_SECRET, GROQ_API_KEY, VIRUSTOTAL_API_KEY

# 2. Start PostgreSQL and Redis
docker compose up -d db redis

# 3. Install dependencies and run DB migrations
uv sync
uv run alembic upgrade head

# 4. Seed an admin account
ADMIN_PASSWORD='your-strong-passphrase' uv run python -m scripts.seed_admin admin@example.com

# 5. Start API (terminal 1) and ARQ worker (terminal 2)
uv run fastapi dev app/main.py
uv run arq app.worker.WorkerSettings
```

### Verification & Evaluation

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy app
uv run pytest
uv run python -m scripts.evaluate
```
