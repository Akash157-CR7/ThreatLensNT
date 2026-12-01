# ThreatLens NT

[![CI](https://github.com/Akash157-CR7/ThreatLensNT/actions/workflows/ci.yml/badge.svg)](https://github.com/Akash157-CR7/ThreatLensNT/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Akash157-CR7/ThreatLensNT/actions/workflows/codeql.yml/badge.svg)](https://github.com/Akash157-CR7/ThreatLensNT/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Plain-English cyber threat alerts for Northern Territory small businesses and community
organisations that have no IT security staff.**

## The problem

Threat intelligence is plentiful: CISA's Known Exploited Vulnerabilities catalogue,
alerts from the Australian Signals Directorate (ASD), abuse.ch, MITRE ATT&CK. But it is
scattered, technical, and written for large security teams. A Darwin bookkeeper, a
Katherine tour operator or an Alice Springs community centre won't read a CVE feed, and
can't tell which of the hundreds of new entries each month affect the software they run.

## What ThreatLens NT does

1. **Collects** threat data from free public feeds on a schedule.
2. **Normalises and stores** it, recording every feed run.
3. **Matches** each threat to the software each business *actually uses*, with explainable
   rules and a review step for uncertain matches.
4. **Emails a plain-English alert** that answers: what is happening, does it affect you,
   what should you do (1–3 steps), and by when.
5. **Shows** alerts, matches and feed health on a signed-in dashboard.

| Home: what needs your attention | A plain-English alert |
|---|---|
| ![Dashboard overview: organisations, matches by risk band, feed status](docs/images/overview.png) | ![An alert email answering what is happening, does it affect you, what to do, by when](docs/images/email.png) |

| Threats, in plain English | A business: what to fix first |
|---|---|
| ![Threats page: one row per threat, opened to show what is happening, what to do and by when](docs/images/threats.png) | ![A business page: risk overview, products to fix first, and its software and devices](docs/images/organisation.png) |

More: [review queue](docs/images/review.png) · [emails sent](docs/images/alerts.png) ·
[data sources](docs/images/feeds.png). The screenshots show the three **fictional** demo
businesses and public CISA KEV data.

## Architecture

```mermaid
flowchart LR
    feeds[["CISA KEV · ASD's ACSC<br/>ThreatFox · MITRE ATT&CK"]] -- https --> worker
    subgraph compose["Docker Compose, on your computer (127.0.0.1 only)"]
        worker["worker<br/>collect → match → alert"]
        app["app<br/>dashboard"]
        db[("PostgreSQL 16")]
        mail["Mailpit"]
    end
    worker --> db
    app --> db
    worker -- SMTP --> mail
    browser([Browser]) --> app
    browser -.-> mail
```

Containers, data flow, the alert outbox, sign-in and the database schema are in
**[docs/architecture.md](docs/architecture.md)**. The key decisions are in
[docs/decisions/](docs/decisions/) (8 short ADRs).

## Quick start: one command

You need (all free) [Docker Desktop](https://www.docker.com/products/docker-desktop/) or
[Colima](https://github.com/abiosoft/colima), `make` and `python3`. On Windows, use WSL 2.

```bash
make demo
```

This:
1. creates `.env` with random passwords;
2. builds and starts everything;
3. loads three fictional NT businesses and fetches the feeds;
4. matches them and emails each business its first summary;
5. creates a demo login.

It prints:

```
Dashboard:  http://127.0.0.1:8000   (Mailpit inbox: http://127.0.0.1:8025)
Sign in as: demo@threatlens.example
Password:   in data/private/demo-login.txt (git-ignored, readable only by you).
```

Other useful commands:

| Command | What it does |
|---|---|
| `make demo-tip` | A real product added to KEV in the last 30 days, to add live (it triggers an immediate alert) |
| `make alerts` / `make digest` | Send due alerts / the weekly digest now (to Mailpit) |
| `make match ORG=1 DRY=1` | Which threats affect business 1, ranked, and why (saves nothing) |
| `make alerts-preview ORG=1` | The email business 1 would get next (sends nothing) |
| `make demo-reset` | A fresh demo: clears matches and alerts, restores the demo businesses, empties Mailpit |
| `make user EMAIL=you@example.com` | Your own dashboard login (asks for a password) |
| `make help` | Everything else |

A 3-minute demo script you can follow to record a video is in
**[docs/DEMO.md](docs/DEMO.md)**.

To include ThreatFox (malware indicators), add a free Auth-Key from
<https://auth.abuse.ch/> to `.env` as `THREATFOX_AUTH_KEY`. Everything else works without it.

## Adding an organisation

**In the dashboard** (admins), go to **Organisations → Add an organisation**, then add its
software and devices on its page. Write names the way the business knows them ("M365",
"FortiGate"), and the alias table maps them to the names threat feeds use. Saving re-matches
the business straight away.

**From a file,** for several businesses at once or for scripting:

```toml
# data/private/my_business.toml   (data/private/ is git-ignored: inventories are private)
[[organisation]]
name = "Darwin Dive Supplies"
sector = "Retail"
town = "Darwin"
contact_email = "shop@darwindive.example"

  [[organisation.asset]]
  vendor = "Microsoft"
  product = "Microsoft 365"
  category = "office"

  [[organisation.asset]]
  vendor = "Fortinet"
  product = "FortiGate"
  version = "7.2.8"
  category = "firewall"
```

```bash
make import FILE=data/private/my_business.toml
make match ORG=<id>   # ids: make inventory
```

The whole file is validated before anything is saved, and every problem is listed with its
location. See [docs/INVENTORY.md](docs/INVENTORY.md).

## How it works

- **Matching ([docs/MATCHING.md](docs/MATCHING.md)):** names are normalised and aliased, then
  matched by fixed rules:
  - exact names;
  - parts of combined names ("iOS and iPadOS");
  - KEV "Multiple Products" descriptions;
  - fuzzy matching, within the same vendor only;
  - mentions in ASD text.

  Near misses go to **needs review** instead of becoming false alarms, and 19 trap tests
  ("Office" vs "OfficeScan", Apple iOS vs Cisco IOS…) keep them out. Each match gets a 0–100
  **risk score**, ordered KEV > ransomware > how new it is > CVSS > confidence.
- **Alerts ([docs/ALERTS.md](docs/ALERTS.md)):**
  - a business's first email is one summary, grouped by product;
  - new matches scoring 70 or more are emailed straight away;
  - the rest go in a weekly digest.

  The wording comes from tested rules, not an AI service, and a test keeps it at a Year 9
  reading level. An outbox plus a database constraint means no match is ever emailed twice
  and none is lost.
- **Dashboard ([docs/DASHBOARD.md](docs/DASHBOARD.md)):** FastAPI, Jinja2 and HTMX with no
  JavaScript framework:
  - a home page that says what needs attention, with a risk bar per business;
  - businesses, with "fix these first" and inline product editing;
  - threats, one row per threat with plain-English answers, tabs and live search;
  - a review queue for uncertain matches;
  - emails sent;
  - data sources, with MITRE ATT&CK techniques for this week's most active malware.

  It has a sidebar with icons, works on a phone, and follows the system's dark mode.

## Data sources and licences

| Source | What | Licence | Key |
|---|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities exploited in the wild | CC0 1.0 | none |
| [ASD's ACSC](https://www.cyber.gov.au/) | Australian alerts and advisories | CC BY 4.0, © Commonwealth of Australia | none |
| [abuse.ch ThreatFox](https://threatfox.abuse.ch/) | Malware indicators | abuse.ch Terms of Use (non-commercial; not an open licence, so not republished) | free Auth-Key |
| [MITRE ATT&CK](https://attack.mitre.org/) | Techniques used by malware | MITRE terms of use, attribution required | none |

ThreatLens NT is a **non-commercial** project. Attribution, terms and how each feed is
verified are in [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md). The project's own code is
[MIT licensed](LICENSE). The feeds keep their own licences.

## Security

A cybersecurity project should be built like one. The full threat model, how each
**OWASP Top 10:2025** category is handled, data retention, accepted risks and how to report a
vulnerability are in **[docs/SECURITY.md](docs/SECURITY.md)**. In short:

- **Sign-in:**
  - argon2id passwords, checked against known breaches (Have I Been Pwned, k-anonymity);
  - server-side sessions with hashed tokens;
  - CSRF tokens on every change;
  - rate-limited sign-in;
  - a strict Content Security Policy and security headers;
  - a security event log.
- **Infrastructure:**
  - least-privilege database roles;
  - every port on 127.0.0.1;
  - non-root, read-only containers with no capabilities and resource limits;
  - secrets only in git-ignored `.env`.
- **Untrusted input:** feeds are validated (pydantic, defusedxml), with size limits and https
  only. Templates are auto-escaped, and the ORM is the only way to the database.
- **Supply chain:**
  - locked dependency hashes;
  - images pinned by digest and Actions by commit SHA;
  - Dependabot with a 7-day cooldown;
  - CI gates for ruff, bandit, pip-audit, Trivy (image) and CodeQL.

## Development

```bash
uv sync          # Python 3.12 and dependencies in .venv (needs uv)
make hooks       # pre-commit: ruff, bandit, gitleaks, …
make test        # all tests, using a throwaway Postgres container
make check       # what CI runs: lint, tests, bandit, pip-audit
make scan        # Trivy scan of the Docker image
make screenshots # refresh the README screenshots (needs make demo and Google Chrome)
```

There are over 750 tests, at about 99% coverage. They never touch the network: feed responses
are saved fixtures in `tests/fixtures/`, and the database tests use a throwaway PostgreSQL.

**Stack:** Python 3.12, FastAPI, SQLAlchemy 2 and Alembic, PostgreSQL 16, Jinja2 and HTMX,
APScheduler, Mailpit, rapidfuzz, pydantic, pytest, ruff, bandit, pip-audit, Trivy, CodeQL,
GitHub Actions, Docker Compose.

| Service | Address |
|---|---|
| Dashboard | <http://127.0.0.1:8000> |
| Mailpit inbox | <http://127.0.0.1:8025> |
| Health / readiness | <http://127.0.0.1:8000/health>, `/health/ready` |
| API docs (development only) | <http://127.0.0.1:8000/docs> |

## Roadmap

- **Multi-factor authentication** (TOTP or passkeys): the biggest gap before real use.
- **Version-aware matching:** NVD CPE data (free key) to tell "you run an affected version"
  apart from "you run this product".
- **CVSS scores** from NVD, to fill the score's CVSS factor (neutral for now).
- **Linking ASD alerts to KEV** by the CVE IDs they mention.
- **Per-organisation access** for managed-service providers with several clients.
- **A deployment guide:** a TLS reverse proxy, a real mail service (SPF/DKIM), central logs, and
  backups.
- **Australian compliance:** a privacy notice (APPs) and consent and unsubscribe handling (Spam
  Act 2003).

## AI assistance

This project was built with **Claude Code** (Anthropic) as a pair programmer.

**How it was used.** I set the brief: the problem, the $0 and security constraints, the
stack, and eight phases. Before each phase, Claude proposed a written plan (files, decisions,
risks), and I approved it before any code was written. Claude wrote most of the code, tests
and documentation to those plans. After each phase it ran the tests, linters and security
scans, explained the results, and I reviewed the changes before they were committed.

**How the output was checked:**
- 750+ automated tests and full CI;
- live end-to-end checks against the running stack (feeds, emails in Mailpit, the dashboard
  in a browser);
- verifying every feed URL, API and licence against the provider's current documentation
  before relying on it.

These checks caught real mistakes, for example:
- an alias-conflict check that could never fail;
- settings that never reached the Docker containers;
- an email Message-ID that changed on every retry;
- an open-redirect pattern flagged by CodeQL.

**What that means for a reader:** the design decisions and trade-offs are documented in
[docs/decisions/](docs/decisions/) so they can be questioned. I can explain every part of the
system, and the tests show what it actually does.
