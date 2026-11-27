# ThreatLens NT

Plain-English cyber threat alerts for Northern Territory small businesses and community
organisations that have no IT security staff.

> **Status:** Phase 1 of 8 (foundation). Feed collection, matching, alerts and the dashboard
> are built in later phases. The full README (architecture, screenshots, demo) comes in Phase 8.

## Quick start

Prerequisites (all free): [Docker Desktop](https://www.docker.com/products/docker-desktop/)
(or [Colima](https://github.com/abiosoft/colima)), [uv](https://docs.astral.sh/uv/), `make`.

```bash
make env     # create .env with strong random passwords (once)
make up      # build and start db, migrate, app, worker, mail
```

| What | Where |
|---|---|
| Health check | <http://127.0.0.1:8000/health> |
| Readiness (includes database) | <http://127.0.0.1:8000/health/ready> |
| API docs (development only) | <http://127.0.0.1:8000/docs> |
| Mailpit inbox | <http://127.0.0.1:8025> |

## Development

```bash
uv sync      # install Python 3.12 + dependencies into .venv
make hooks   # install pre-commit hooks (ruff, bandit, gitleaks, ...)
make check   # lint + tests + bandit + pip-audit (same as CI)
make help    # list all commands
```

Tests never use the network or a real database.

## Security notes

- Secrets live only in `.env` (git-ignored). `.env.example` holds placeholders.
- The web app and worker use a least-privilege database role; only migrations can change
  the schema ([ADR 0002](docs/decisions/0002-separate-database-roles.md)).
- All ports listen on `127.0.0.1` only; the database has no host port.
- Containers run as a non-root user with a read-only filesystem and no Linux capabilities.

## Decisions

See [docs/decisions/](docs/decisions/).

## AI assistance

This project is developed with help from an AI coding assistant (Claude). All design
decisions are reviewed, and all code is read, tested and understood by the author.
