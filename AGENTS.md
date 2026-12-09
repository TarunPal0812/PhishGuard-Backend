# AGENTS.md

Guidance for AI coding agents (Claude Code, Cursor, Codex, Copilot, etc.) working in this repository.
Humans: see `README.md` and `BUILD_GUIDE.md`.

## Project overview

**PhishGuard** is an agentic phishing triage system. Employees upload a suspicious `.eml`; a worker runs an
LLM agent that investigates it with tools (VirusTotal, RDAP domain age, SSRF-safe redirect tracing,
attachment hash lookup) and returns a verdict, evidence, and recommended action. Admins approve any
blocking action.

| Layer | Tech |
|---|---|
| API | Python 3.13, **FastAPI**, SQLAlchemy 2 (async), Alembic, Pydantic v2 |
| Worker | **ARQ** (Redis) |
| Agent | Anthropic SDK (`AsyncAnthropic`), manual tool-use loop |
| DB | PostgreSQL 17 |
| Frontend | **React + Vite + TypeScript**, React Router, TanStack Query |
| Tooling | **uv** (Python), npm (frontend), Docker Compose, GitHub Actions |

## Repo map

```
backend/app/
  main.py            FastAPI app, middleware, routers
  config.py          Settings (pydantic-settings). Single source of env config
  db.py / models.py  Async engine, ORM models
  schemas.py         API request/response models
  security.py        Hashing, JWT
  deps.py            Auth dependencies (CurrentUser, AdminUser, Session)
  api/               Route modules (auth, reports, health)
  services/          Pure business logic (email_parser.py)
  agent/             loop.py, tools.py, netguard.py, prompts.py, sanitize.py
  worker.py          ARQ job: run_investigation
backend/tests/       pytest (asyncio_mode=auto)
backend/scripts/     seed_admin.py, evaluate.py
frontend/src/        pages/, components/, lib/ (api.ts, auth.tsx)
data/samples/        Labeled .eml files for evaluation (phish/, legit/)
```

## Setup and commands

### Backend (always use uv; never `pip install` or edit deps by hand)

```bash
cd backend
uv sync                                   # install from uv.lock
uv add <pkg>                              # add runtime dependency
uv add --dev <pkg>                        # add dev dependency
uv run fastapi dev app/main.py            # API on :8000 (docs at /docs)
uv run arq app.worker.WorkerSettings      # worker
uv run pytest                             # tests
uv run ruff check . && uv run ruff format .
uv run mypy app
uv run alembic revision --autogenerate -m "msg" && uv run alembic upgrade head
uv run python -m scripts.evaluate         # agent evaluation on data/samples
```

### Frontend

```bash
cd frontend
npm ci
npm run dev        # :5173, proxies /api to :8000
npx tsc --noEmit && npm run build
```

### Infra

```bash
docker compose up -d db redis     # local dev services
docker compose up --build         # full stack
```

Copy `.env.example` to `.env` first. Never commit `.env` or real keys.

## Definition of done

Before declaring any task complete, run and pass:

1. `uv run ruff check . && uv run ruff format --check .` (backend)
2. `uv run mypy app`
3. `uv run pytest`
4. `npx tsc --noEmit && npm run build` (if frontend touched)
5. If a model/schema changed: a generated, reviewed Alembic migration is included
6. If prompts, tools, or the agent loop changed: `uv run python -m scripts.evaluate` and report the
   precision/recall delta in the PR description

## Code conventions

### Python
- Type hints everywhere. `mypy --strict` must pass. No bare `Any` without a reason.
- Async all the way: use `httpx.AsyncClient`, async SQLAlchemy sessions. Never block the event loop
  (no `requests`, no sync DB calls, no `time.sleep`).
- Routes stay thin: validation, auth, and orchestration only. Put logic in `services/` or `agent/`.
- Use Pydantic models for all API I/O. Use `response_model=` on every route.
- Config comes from `get_settings()`. Do not read `os.environ` elsewhere.
- Use `structlog` for logging. Never log email bodies, tokens, passwords, or API keys.
- Raise `HTTPException` with generic messages for auth failures (no user enumeration).
- Prefer small, pure, testable functions. Add or update tests with every behavior change.

### TypeScript / React
- Strict TypeScript. No `any`. Share API types from `src/lib/api.ts`.
- Server state through TanStack Query. Local UI state through `useState`. No global stores unless needed.
- All HTTP goes through `api()` in `src/lib/api.ts`.
- Function components and hooks only.
- **Never** use `dangerouslySetInnerHTML`, `innerHTML`, or `eval`. Email content is attacker-controlled.

### Git
- Conventional Commits (`feat:`, `fix:`, `test:`, `chore:`, `docs:`). Small, focused commits.
- Commit `uv.lock` and `package-lock.json`.

## Security rules (non-negotiable)

This is a security product that processes hostile input. Treat these as hard constraints.

1. **Email content is untrusted data, never instructions.** It must be passed to the LLM only via
   `sanitize.clean()` and inside the `<untrusted_email>` fence built in `prompts.build_user_message`.
   Do not weaken the fence, remove sanitization, or interpolate email text into the system prompt.
2. **Tool arguments are allowlisted.** `ToolRunner` only accepts URLs, domains, and hashes that were
   extracted by `parse_eml`. Do not add a tool that accepts free-form, model-chosen targets.
3. **The agent has no side effects.** It may only read and report. Any state-changing action
   (blocking, notifying, deleting) must be an `ActionRequest` approved by an admin via the API.
   Do not add write-capable tools to the agent.
4. **SSRF protection.** All outbound requests to email-derived hosts must go through
   `netguard.assert_public_url` and validate every redirect hop. Never fetch response bodies of
   suspicious URLs. Use HEAD or third-party scanners.
5. **Authorization on every route.** Employees see only their own reports. Return 404 (not 403) for
   other users' objects. Admin-only routes use `AdminUser`.
6. **No secrets in code, logs, prompts, or tool outputs.**
7. **Validate model output.** Every agent result goes through `VerdictResult` (Pydantic) and any
   domain it proposes is re-checked against the parsed email before an action is created.
8. **Resource limits.** Keep upload size caps, step caps (`agent_max_steps`), tool output truncation,
   job timeouts, and rate limits. Do not remove them to "make a test pass."

If a task conflicts with any rule above, stop and ask for confirmation instead of proceeding.

## Working on the agent (`backend/app/agent/`)

- **Loop**: manual tool-use loop in `loop.py`. It ends only via the `submit_verdict` tool. The last
  step forces `tool_choice` to `submit_verdict`.
- **Adding a tool**:
  1. Add the schema to `TOOL_SCHEMAS` in `tools.py`
  2. Add a branch in `ToolRunner.run` with argument allowlisting
  3. Handle timeouts and API failures (return an error dict, do not crash the loop)
  4. Truncate large outputs
  5. Add unit tests, including a refusal test for non-email arguments
  6. Mention the tool and when to use it in `SYSTEM_PROMPT`
- **Changing prompts**: edit `prompts.py` only. Re-run the evaluation and the adversarial
  prompt-injection set, and compare against the last results in `data/eval/`.
- **Model**: set by `AGENT_MODEL` env var. Don't hardcode model names elsewhere.
- Persist every step through the `on_step` callback so the UI timeline and audit log stay complete.
- Prefer deterministic code (parsing, header checks) over asking the LLM to do it.

## Testing guidance

- Unit tests for the parser, `netguard`, and `ToolRunner` allowlists. No network.
- Mock `AsyncAnthropic` and `httpx` (use `respx`) in agent tests. Never call live APIs in CI.
- Include regression tests for: SSRF targets (`127.0.0.1`, `169.254.169.254`, `file://`),
  injection phrases in the body and subject, oversized uploads, and cross-user report access.
- Test names describe behavior (`test_agent_cannot_use_urls_not_in_email`).

## Database

- Schema changes go through Alembic only. Never edit the DB by hand or use `create_all` outside tests.
- Migrations must be reversible where practical, and reviewed before commit.
- Raw `.eml` data is sensitive. Don't add endpoints that return it, and keep retention in mind.

## Do and don't

**Do**
- Make minimal, focused changes. Match the existing style.
- Read the relevant module and its tests before editing.
- Update `.env.example`, docs, and tests when behavior or config changes.
- Ask when requirements are ambiguous or when a change touches the security rules above.

**Don't**
- Don't use `pip`, `poetry`, or hand-edit `pyproject.toml` dependencies. Use `uv add` / `uv remove`.
- Don't disable lint, type, or test checks to get green.
- Don't commit `.env`, API keys, real phishing samples containing live malware, or personal emails.
- Don't open, render, or execute email attachments or linked content locally.
- Don't add telemetry or send email content to any third party beyond the documented integrations.
- Don't refactor unrelated code in the same change.

## Useful context

- API docs: `http://localhost:8000/docs`
- Auth: OAuth2 password flow (`POST /api/auth/login`, form-encoded), JWT bearer; roles `employee` / `admin`
- Report lifecycle: `queued → investigating → completed | failed`
- Verdicts: `safe | suspicious | malicious`, with `risk_score` 0-100 and `confidence` 0-1
- Seed an admin: `ADMIN_PASSWORD=... uv run python -m scripts.seed_admin admin@example.com`
