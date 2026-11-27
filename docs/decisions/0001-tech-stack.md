# ADR 0001: Technology stack

- **Status:** Accepted
- **Date:** 2026-11-28

## Context

ThreatLens NT is a solo portfolio project that must cost $0, run entirely on a laptop,
show good security practice, and be simple enough to explain line by line in an interview.

## Decision

| Concern | Choice | Why |
|---|---|---|
| Language | Python 3.12 | Mature security/data ecosystem; 3.12 is supported until Oct 2028. |
| Web | FastAPI + Jinja2 + HTMX | Typed, small, server-rendered pages; no heavy JS build. |
| Database | PostgreSQL 16, SQLAlchemy 2.x, Alembic | ORM gives parameterised queries by default; Alembic gives reviewable schema history. |
| Config | pydantic-settings | Validates env vars at start-up; `SecretStr` masks passwords. |
| Scheduling | APScheduler 3.x in a separate worker container | Stable (4.x is still pre-release); a slow feed can't block the web app. |
| Email (dev) | Mailpit | Catches all mail locally, so nothing is accidentally sent to real people. |
| Packaging | uv + `uv.lock` | One tool installs Python 3.12 and dependencies; the lock file pins exact versions with hashes. |
| Quality | ruff, pytest + coverage, bandit, pip-audit, pre-commit, gitleaks | All free; catch style issues, bugs, insecure code, vulnerable dependencies and leaked secrets. |
| CI | GitHub Actions | Free for public repositories. |
| Runtime | Docker Compose | One command to start everything, same as CI. |

## Consequences

- Contributors need Docker (Docker Desktop, free for personal/educational use, or Colima) and uv.
- Exact dependency versions change only when `uv.lock` is updated deliberately.
