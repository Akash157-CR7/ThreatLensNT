# Architecture

ThreatLens NT is one Python code base run as three processes (web app, worker,
migrations) next to PostgreSQL and a local mail catcher, all in Docker Compose. Everything
runs on one computer and costs nothing.

## Containers

```mermaid
flowchart LR
    browser([Browser]) -- "http://127.0.0.1:8000" --> app
    you([You, in a terminal]) -- "make …" --> worker

    subgraph compose["Docker Compose (ports on 127.0.0.1 only)"]
        app["<b>app</b><br/>FastAPI + Jinja2 + HTMX<br/>dashboard, sign-in"]
        worker["<b>worker</b><br/>APScheduler<br/>collect · match · alert · retention"]
        migrate["<b>migrate</b><br/>Alembic (runs once, then exits)"]
        db[("<b>db</b><br/>PostgreSQL 16<br/>no host port")]
        mail["<b>mail</b><br/>Mailpit<br/>catches all email"]
    end

    app -- "SQL as threatlens_app<br/>(read/write rows only)" --> db
    worker -- "SQL as threatlens_app" --> db
    migrate -- "SQL as threatlens_owner<br/>(changes the schema)" --> db
    worker -- "SMTP :1025" --> mail
    worker -- "https" --> feeds[["CISA KEV · ASD's ACSC<br/>abuse.ch ThreatFox · MITRE ATT&CK"]]
    browser -. "http://127.0.0.1:8025" .-> mail
```

| Container | Image | Gets | Never gets |
|---|---|---|---|
| `db` | `postgres:16.16-alpine3.24` (pinned by digest) | superuser password (for its own init), role passwords | a host port |
| `migrate` | our image | the **owner** role (schema changes) | — |
| `app` | our image | the **app** role (rows only), sign-in and matching settings | owner password, ThreatFox key, SMTP login |
| `worker` | our image | the app role, feed, matching, alert and retention settings, ThreatFox key, SMTP login | owner password |
| `mail` | `axllent/mailpit` (pinned by digest) | — | — |

Our image is built in two stages, runs as a non-root user, and installs Debian security
updates. Containers run with a read-only filesystem, no Linux capabilities, and memory and
process limits. See [ADR 0002](decisions/0002-separate-database-roles.md) and
[SECURITY.md](SECURITY.md).

## Data flow: from feed to email

```mermaid
flowchart TD
    kev[["CISA KEV (JSON)"]] --> collectors
    asd[["ASD's ACSC (RSS)"]] --> collectors
    tf[["ThreatFox (API, key)"]] --> collectors
    attack[["MITRE ATT&CK (STIX)"]] --> attacksync

    collectors["Collectors<br/>fetch → validate (pydantic, defusedxml) → upsert"] --> threats[("threats")]
    collectors --> iocs[("iocs")]
    collectors --> runs[("feed_runs")]
    attacksync["ATT&CK sync<br/>weekly, all-or-nothing"] --> attackdb[("attack_software<br/>+ techniques")]

    inventory["Inventories<br/>TOML import or dashboard"] --> assets[("organisations<br/>assets")]
    aliases["Alias file<br/>M365 → microsoft / office"] --> aliasdb[("vendor_aliases<br/>product_aliases")]

    threats --> matcher
    assets --> matcher
    aliasdb --> matcher
    matcher["Matcher<br/>exact · component · description<br/>fuzzy (same vendor) · ASD text"] --> matches[("matches<br/>score · status")]

    matches -- "needs_review" --> review["Dashboard review<br/>confirm / dismiss"]
    review --> matches
    matches -- "matched / confirmed,<br/>not yet emailed" --> outbox["Alert outbox<br/>first summary · immediate (score ≥ 70) · weekly digest"]
    outbox --> alerts[("alerts<br/>alert_items UNIQUE (asset, threat)")]
    alerts --> smtp["SMTP"] --> mailpit["Mailpit inbox"]

    iocs --> feedspage["Data sources page:<br/>malware this week"]
    attackdb --> feedspage
```

**When it runs.** The worker collects each feed on its own schedule (KEV every 6 hours, ASD
every 2 hours, ThreatFox every 6 hours). After any run that brings new or changed threats, it
re-matches every business and sends the alerts that are due. Separately, it re-matches daily
(risk scores depend on a threat's age), sends the digest on Monday at 08:00 Darwin time,
refreshes ATT&CK weekly, and runs retention daily at 03:00.

## The alert outbox

```mermaid
sequenceDiagram
    participant W as Worker (run_alerts)
    participant DB as PostgreSQL
    participant M as Mail server

    Note over W,DB: Step 1, claim (one transaction, under the organisation's lock)
    W->>DB: lock organisation (pg_advisory_xact_lock)
    W->>DB: matches that are matched/confirmed with no alert_item yet
    W->>W: choose the kind (first / immediate / digest) and render text + HTML
    W->>DB: INSERT alert (pending) + alert_items
    Note right of DB: UNIQUE (asset_id, threat_id):<br/>a pair can never be claimed twice
    W->>DB: COMMIT

    Note over W,M: Step 2, deliver (second transaction)
    W->>DB: lock organisation, then load pending + failed alerts (under the attempt limit)
    W->>M: send the stored email (same Message-ID on every retry)
    alt accepted
        W->>DB: status = sent
    else failed
        W->>DB: status = failed, attempts + 1 (retried next run)
    end
    W->>DB: COMMIT
```

A crash between "accepted" and the final commit is the only way an email can go out twice.
No crash can lose one. See [ADR 0006](decisions/0006-alert-outbox-and-first-summary.md).

## Signing in

```mermaid
sequenceDiagram
    actor U as User
    participant A as app
    participant DB as PostgreSQL

    U->>A: GET /login
    A-->>U: form + login CSRF token (also set as a SameSite=Strict cookie)
    U->>A: POST /login (email, password, token)
    A->>A: Origin is this site? token matches cookie?
    A->>DB: failures for this email / IP in the last 15 min
    alt locked out
        A-->>U: 429 "Too many attempts"
    else
        A->>A: argon2id verify (a dummy hash for unknown emails: same timing)
        A->>DB: record the attempt
        alt wrong
            A-->>U: 401 "Email or password is incorrect."
        else right
            A->>DB: new session: SHA-256(token) + CSRF token
            A-->>U: 303 + cookie (HttpOnly, SameSite=Lax, __Host-/Secure in production)
        end
    end
    Note over U,A: Every later POST carries the session's CSRF token (form field or HTMX header)
```

See [DASHBOARD.md](DASHBOARD.md) and [ADR 0007](decisions/0007-dashboard-sessions-and-csrf.md).

## Database

```mermaid
erDiagram
    organisations ||--o{ assets : runs
    organisations ||--o{ matches : has
    organisations ||--o{ alerts : receives
    assets ||--o{ matches : "matched by"
    threats ||--o{ matches : "matches"
    alerts ||--o{ alert_items : covers
    assets ||--o{ alert_items : ""
    threats ||--o{ alert_items : ""
    users ||--o{ user_sessions : "signed in as"
    users ||--o{ matches : "reviewed"
    attack_software ||--o{ attack_software_techniques : uses

    organisations {
        int id
        string name
        string contact_email
        bool is_demo
    }
    assets {
        int id
        string vendor
        string product
        string version
        string category
    }
    threats {
        int id
        string source
        string external_id
        string vendor
        string product
        bool ransomware_flag
    }
    matches {
        int id
        string method
        float confidence
        int score
        string status
    }
    alerts {
        int id
        string kind
        string status
        int attempts
    }
    alert_items {
        int alert_id
        int asset_id
        int threat_id
        int score
    }
    users {
        int id
        string email
        string password_hash
        string role
    }
    user_sessions {
        int id
        string token_hash
        string csrf_token
    }
    attack_software {
        int id
        string attack_id
        string name
    }
    attack_software_techniques {
        int software_id
        string technique_id
        string technique_name
    }
```

Not shown: `iocs` (ThreatFox indicators), `feed_runs`, `login_attempts`, `vendor_aliases`
and `product_aliases`. Every table is created by an Alembic migration in
`migrations/versions/`, and a test fails if the models and migrations disagree.

## Where the code lives

| Folder | What | Docs |
|---|---|---|
| `app/collectors/` | One collector per feed, plus shared safe HTTP fetching | [DATA_SOURCES.md](DATA_SOURCES.md) |
| `app/inventory/` | Normaliser, alias resolver, TOML schemas, import | [INVENTORY.md](INVENTORY.md) |
| `app/matching/` | Matching engine (pure), risk score (pure), saving | [MATCHING.md](MATCHING.md) |
| `app/alerting/` | Plain-English wording (pure), content, templates, SMTP, outbox | [ALERTS.md](ALERTS.md) |
| `app/auth/` | Passwords, sessions, rate limiting, breached-password check | [DASHBOARD.md](DASHBOARD.md) |
| `app/web/` | Routes, templates, security headers, size limit | [DASHBOARD.md](DASHBOARD.md) |
| `app/attack/` | ATT&CK parse, sync, lookup | [DATA_SOURCES.md](DATA_SOURCES.md#mitre-attck) |
| `app/worker.py` | The schedule | this page |
| `app/*.py` CLIs | `collect`, `seed`, `inventory_cli`, `match`, `alerts`, `users`, `demo` | `make help` |

## Decisions

| ADR | Decision |
|---|---|
| [0001](decisions/0001-tech-stack.md) | Tech stack |
| [0002](decisions/0002-separate-database-roles.md) | Separate database roles (owner vs app) |
| [0003](decisions/0003-iocs-separate-table.md) | ThreatFox IOCs in their own table |
| [0004](decisions/0004-aliases-scoped-by-vendor.md) | Aliases scoped by vendor; canonical names follow KEV |
| [0005](decisions/0005-matching-and-risk-score.md) | Rule-based matching with a review band; weighted risk score |
| [0006](decisions/0006-alert-outbox-and-first-summary.md) | Alert outbox, first summary, rule-based wording |
| [0007](decisions/0007-dashboard-sessions-and-csrf.md) | Server-side sessions, CSRF tokens, vendored HTMX |
| [0008](decisions/0008-security-hardening.md) | Phase 7 hardening choices |
