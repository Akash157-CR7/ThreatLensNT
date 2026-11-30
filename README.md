# ThreatLens NT

Plain-English cyber threat alerts for Northern Territory small businesses and community
organisations that have no IT security staff.

> **Status:** Phase 6 of 8. Feed collection (CISA KEV, ASD's ACSC, abuse.ch ThreatFox,
> MITRE ATT&CK), the organisation/asset inventory with product aliases, threat matching
> with a risk score, plain-English email alerts and the signed-in dashboard are working.
> Security hardening and final docs come in Phases 7-8.
> The full README (architecture, screenshots, demo) comes in Phase 8.

## Quick start

Prerequisites (all free): [Docker Desktop](https://www.docker.com/products/docker-desktop/)
(or [Colima](https://github.com/abiosoft/colima)), [uv](https://docs.astral.sh/uv/), `make`.

```bash
make env     # create .env with strong random passwords (once)
make up      # build and start db, migrate, app, worker, mail
make collect # optional: fetch every feed right now instead of waiting for the schedule
make seed    # load product aliases + 3 fictional demo businesses
make inventory  # list them
make match ORG=1 DRY=1  # which threats affect business 1, ranked by risk (saves nothing)
make alerts-preview ORG=1  # the plain-English email business 1 would get (sends nothing)
make alerts  # send it; read it in Mailpit at http://127.0.0.1:8025
make user EMAIL=you@example.com  # create a dashboard admin (asks for a password)
```

Then sign in to the dashboard at <http://127.0.0.1:8000>.

The worker collects each feed on its own schedule. To include ThreatFox, add a free
Auth-Key from <https://auth.abuse.ch/> to `.env` as `THREATFOX_AUTH_KEY` (see
[docs/DATA_SOURCES.md](docs/DATA_SOURCES.md)).

| What | Where |
|---|---|
| Dashboard (sign in) | <http://127.0.0.1:8000> |
| Health check | <http://127.0.0.1:8000/health> |
| Readiness (includes database) | <http://127.0.0.1:8000/health/ready> |
| API docs (development only) | <http://127.0.0.1:8000/docs> |
| Mailpit inbox | <http://127.0.0.1:8025> |

## Development

```bash
uv sync      # install Python 3.12 + dependencies into .venv
make hooks   # install pre-commit hooks (ruff, bandit, gitleaks, ...)
make test    # all tests, using a throwaway Postgres container
make test-unit  # only the tests that need no database
make check   # lint + tests + bandit + pip-audit (same as CI)
make help    # list all commands
```

Tests never use the network. Feed responses are saved fixtures in `tests/fixtures/`.

## Organisations and assets

Each business's software and devices are written in a small TOML file and imported with
`make import FILE=...`. Product names are mapped to the names threat feeds use by a
vendor-scoped alias table. See [docs/INVENTORY.md](docs/INVENTORY.md).

## Matching and risk score

Threats are matched to each business's products by explainable rules (exact names,
parts of combined names, KEV descriptions, same-vendor fuzzy matching, ASD text), and
uncertain matches are held for review instead of alerted on. Each match gets a 0-100
risk score: KEV > ransomware > recency > CVSS > confidence. See
[docs/MATCHING.md](docs/MATCHING.md).

## Plain-English alerts

Each email answers four questions: what is happening, does it affect you (which of your
products), what should you do (1-3 steps) and by when. A business's first email is one
summary of everything already known; after that, urgent matches (score 70+) are sent
straight away and the rest in a weekly digest. An outbox and a database constraint make
sure no match is ever emailed twice. See [docs/ALERTS.md](docs/ALERTS.md).

## Dashboard

Overview, organisations and their assets (add/edit inline), matches (filter, confirm or
dismiss), alert history and feed health, with ATT&CK techniques for this week's most active
malware. Sign-in uses argon2id, server-side sessions, CSRF tokens, rate limiting and a strict
Content Security Policy. See [docs/DASHBOARD.md](docs/DASHBOARD.md).

## Data sources

| Source | Licence | Key |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0 | none |
| [ASD's ACSC](https://www.cyber.gov.au/) alerts and advisories | CC BY 4.0, © Commonwealth of Australia | none |
| [abuse.ch ThreatFox](https://threatfox.abuse.ch/) | abuse.ch Terms of Use, non-commercial use only | free Auth-Key |
| [MITRE ATT&CK](https://attack.mitre.org/) | MITRE terms of use, attribution required | none |

Details, attribution and terms: [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

## Security notes

- Secrets live only in `.env` (git-ignored). `.env.example` holds placeholders.
- The web app and worker use a least-privilege database role; only migrations can change
  the schema ([ADR 0002](docs/decisions/0002-separate-database-roles.md)).
- All ports listen on `127.0.0.1` only; the database has no host port.
- Inventory files are validated in full before import (no partial imports), and real
  ones belong in the git-ignored `data/private/` folder.
- Containers run as a non-root user with a read-only filesystem and no Linux capabilities.

## Decisions

See [docs/decisions/](docs/decisions/).

## AI assistance

This project is developed with help from an AI coding assistant (Claude). All design
decisions are reviewed, and all code is read, tested and understood by the author.
