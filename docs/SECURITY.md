# Security

ThreatLens NT is a non-commercial portfolio project that warns small businesses about
threats to the software they use. It holds a list of each business's software, their
contact emails, and the accounts that can change those lists, so it is a tempting target
itself.

This document covers:
- how to report a problem;
- the threat model;
- how each **OWASP Top 10:2025** category is handled;
- what data is kept and for how long;
- the risks that are accepted for now.

Last reviewed **2026-11-30** (Phase 7).

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Use **GitHub private vulnerability reporting**: the repository's **Security** tab, then
   **Report a vulnerability**.
2. If that button isn't there, open an issue that only asks for a private contact. Leave the
   details out.

Please include what you found, how to reproduce it, and what an attacker could gain. This is
a solo student project, so expect a reply within a week. Please allow 30 days before going
public. Only test against your own local copy (`make up`), never against someone else's
deployment.

## Threat model

### What we protect

| Asset | Why it matters |
|---|---|
| **Inventories** (each business's software and versions) | A ready-made map of which businesses run which vulnerable products. |
| **Contact emails** | Personal information (Privacy Act 1988), and the alert channel. |
| **Dashboard accounts** | An admin can change inventories, dismiss real warnings, or change where alerts go. |
| **Alert integrity** | A forged or suppressed alert could make a business ignore a real threat, or act on a fake one. |
| **Threat data integrity** | Poisoned feed data could cause false alerts or hide real ones. |
| **Secrets** | Database passwords, the ThreatFox key and SMTP credentials, all in `.env`. |

### Who might attack, and how

| Actor | Entry points |
|---|---|
| Someone on the internet or the local network | The dashboard (`:8000`): sign-in, forms, cookies. *By default it listens on 127.0.0.1 only.* |
| A malicious website the admin visits | Cross-site requests forged against the signed-in dashboard (CSRF), clickjacking |
| A compromised or malicious feed | The KEV JSON, ASD RSS (XML), the ThreatFox API and the ATT&CK STIX bundle: oversized, malformed or hostile content |
| A curious or careless viewer account | Trying to edit, review, or reach other pages |
| Supply chain | Python packages, container images, GitHub Actions, the vendored htmx file |
| Someone with a copy of the database | Password hashes, session tokens, personal data |

### Trust boundaries

```
 Browser ──https/http──▶ [ app container ]──SQL (app role)──▶ [ Postgres ]
                                                     ▲
 Feeds (KEV, ASD, ThreatFox, ATT&CK) ──https──▶ [ worker container ]──SMTP──▶ [ Mailpit / mail server ]
 Admin's terminal ──▶ CLI (`make user`, `make import`) ──────────┘
```

Rules for each boundary:
- **Everything that crosses a boundary is validated.** Feed data goes through pydantic and
  defusedxml. Forms and imports go through pydantic. Cookies and tokens get constant-time
  checks.
- **Neither container ever has the database owner's password.** Only `migrate` does.

### Main threats and mitigations

| # | Threat | Mitigation | Evidence |
|---|---|---|---|
| T1 | Password guessing or stuffing on sign-in | argon2id hashing; 5 failures per email or 20 per IP in 15 minutes, then 429; breached passwords refused; the same error message and timing for unknown emails | `tests/db/test_web_auth.py`, `tests/auth/` |
| T2 | Session theft or fixation | Random 256-bit token, stored hashed; `HttpOnly`, `SameSite=Lax`, `__Host-` and `Secure` in production; a new token at every sign-in; idle and maximum timeouts; server-side sign-out | `test_a_planted_session_cookie_is_replaced`, `test_sign_out_ends_the_session_everywhere` |
| T3 | CSRF | A per-session synchronizer token on every POST; `Origin` check; a double-submit token on the sign-in form | `test_post_with_another_sessions_token_is_refused` |
| T4 | XSS through feed or inventory text | Autoescaping everywhere, no `\|safe`; a strict CSP (`script-src 'self'`, no inline code); HTML stripped from feeds at collection | `tests/test_templates.py`, `test_hostile_text_is_escaped` |
| T5 | Viewer escalates to admin actions | Server-side role check on every change (`Admin` dependencies); hidden buttons are cosmetic only | `test_viewer_cannot_change_anything` |
| T6 | Hostile feed content (XML bombs, XXE, huge files) | defusedxml with DTDs forbidden; size caps (20 MB, or 80 MB for ATT&CK); https only; timeouts; invalid records skipped and counted | `tests/collectors/` (`xml_bomb.xml`, `xxe.xml`) |
| T7 | Email header injection or HTML injection in alerts | `EmailMessage` refuses line breaks in headers; `ALERT_FROM` validated; HTML email autoescaped with no remote content | `tests/alerting/test_mailer.py`, `test_render.py` |
| T8 | SQL injection | ORM with bound parameters only; the only raw SQL is a constant `SELECT 1` | code review; bandit; CodeQL |
| T9 | A leaked database dump | No plaintext passwords (argon2id) or session tokens (SHA-256 of a random token); feed API keys live in `.env`, not the database | `test_sign_in_sets_a_hardened_cookie_and_stores_only_a_hash` |
| T10 | Dependency or image compromise | `uv.lock` with hashes; images pinned by digest; Actions pinned by commit SHA; Dependabot with a 7-day cooldown; pip-audit, Trivy and CodeQL in CI; htmx stored in the repo after a sha512 check | `.github/` |
| T11 | Denial of service | 1 MB request body limit; container memory and process limits; rate-limited sign-in; bounded feed downloads | `test_streamed_large_body_is_refused` |
| T12 | Hiding an attack | `app.security` event log of sign-ins, lockouts, CSRF and forbidden attempts, and admin changes; log lines can't be forged | `tests/test_security_log.py`, `test_web_hardening.py` |

## OWASP Top 10:2025

| Category | How it applies here | Controls | Still open |
|---|---|---|---|
| **A01 Broken Access Control** | Every dashboard page; admin-only edits; organisation and asset IDs in URLs | All routes depend on `signed_in` (pages) or `admin_checked` (changes). An asset ID is checked against its organisation (`assets_of_another_business_are_off_limits`). `?next=` is limited to this site. The CSP has `frame-ancestors 'none'`. | All signed-in users see all organisations, which suits one service provider's staff. Multi-tenant use would need per-organisation permissions. |
| **A02 Security Misconfiguration** | Docker, FastAPI, Postgres, headers | Debug off by default; `/docs` only in development; no `Server` header; security headers on every response, including errors; a Trusted Host check; ports bound to 127.0.0.1; no database host port; non-root, read-only containers with no capabilities; memory and process limits; production refuses placeholder passwords, insecure cookies and SMTP without TLS. | Postgres trusts connections from *inside its own container* (the image default); only an attacker already in that container could use it. |
| **A03 Software Supply Chain Failures** | Python packages, images, Actions, htmx | Locked hashes (`uv sync --locked`); images pinned by tag and digest; Actions pinned to commit SHAs; Dependabot (uv, Actions, Docker, Compose) with a cooldown; pip-audit `--strict`, Trivy, CodeQL and bandit in CI; htmx stored in the repo after an integrity check; Trivy runs from its own pinned image rather than a third-party Action (which had a Feb 2026 advisory). | No signature checks on PyPI packages yet (sigstore attestations are not universal). |
| **A04 Cryptographic Failures** | Passwords, sessions, transport | argon2id (RFC 9106 defaults); `secrets` module for every token; SHA-256 of session tokens; TLS required for remote SMTP in production; HSTS and `Secure` cookies when served over https. | Local development uses plain http on 127.0.0.1. Production needs a TLS reverse proxy. The database isn't encrypted at rest (it relies on the host's disk encryption). |
| **A05 Injection** | SQL, HTML, email headers, XML, logs | ORM only; autoescaping; `EmailMessage`; defusedxml; control characters refused on input and replaced in log lines. | |
| **A06 Insecure Design** | Matching and alerting logic | Threat model (above); a review band before uncertain matches are alerted; people's decisions are never overwritten; an outbox so no alert is lost or sent twice; fixed-rule wording (no AI) that is predictable and tested. | |
| **A07 Authentication Failures** | Sign-in | argon2id; 12–128 character passwords; **breached-password check** (Have I Been Pwned, k-anonymity); rate limits; even timing; session timeouts and rotation; sign-out everywhere on disable or password change. | **No MFA** and no self-service reset yet. The per-IP limit is shared behind Docker's port forwarding. |
| **A08 Software or Data Integrity Failures** | Feed data, the vendored JS, ATT&CK | https only; schema validation of every record; ATT&CK replaced in one transaction (the old copy is kept on failure); vendored files kept byte-for-byte (excluded from formatters) with a recorded SHA-256. | Feeds aren't signed by their publishers, so we rely on TLS. A redirect could lead to any https host, but the URLs only come from settings. |
| **A09 Security Logging and Alerting Failures** | Detecting attacks | The `app.security` log records sign-ins, failures, lockouts, CSRF and forbidden attempts, user changes, inventory changes and match reviews, without passwords or tokens. 500 errors are logged with a reference. Every feed run is recorded with its status. | Logs go to container stdout (`docker compose logs`) with no central collection or alerting. A real deployment would ship them to a log service. |
| **A10 Mishandling of Exceptional Conditions** | Errors in the web app, worker and feeds | Unexpected errors show a page with a reference only, and the details are logged. Worker jobs catch and log failures without stopping the scheduler. A failing feed never stops the others. Size limits answer 413. SMTP and HIBP failures are handled explicitly (retry, or fail open with a warning). | |

## Data held, and how long it is kept

| Data | Where | Personal? | Kept |
|---|---|---|---|
| Organisation name, sector, town, contact email | `organisations` | The email may be | Until deleted (`make seed-clean`, or the CLI) |
| Software inventory | `assets` | No | Until changed or deleted |
| Matches, alerts (including the sent email text) | `matches`, `alerts` | The alert names the business and its email | Kept as the record of what was sent |
| Dashboard users (email, password hash, role) | `users` | Yes | Until removed |
| Sessions (token hash) | `user_sessions` | Linked to a user | Until expiry (30 minutes idle or 8 hours), then deleted daily |
| Sign-in attempts (email, IP address) | `login_attempts` | Yes | **1 day** |
| ThreatFox IOCs | `iocs` | No | **180 days** after last seen (`IOC_RETENTION_DAYS`) |
| Feed runs | `feed_runs` | No | **180 days**, but each source's latest run is always kept (`FEED_RUN_RETENTION_DAYS`) |
| Security log (emails, IP addresses) | container logs | Yes | As long as Docker keeps container logs |

**Privacy:**
- Real inventories belong in the git-ignored `data/private/` folder.
- Before serving real businesses, a privacy notice (Australian Privacy Principles) and consent
  for alert emails (Spam Act 2003) would be needed. See [ALERTS.md](ALERTS.md).

## Accepted risks and future work

1. **No multi-factor authentication** (TOTP or passkeys). This is the biggest remaining gap
   for a real deployment.
2. **Per-IP rate limiting is shared** behind Docker port forwarding. A reverse proxy that is
   explicitly trusted would fix this.
3. **No central log collection or alerting** on security events.
4. **Plain http in local development.** Production needs a TLS reverse proxy, which turns on
   HSTS and `Secure`/`__Host-` cookies automatically.
5. **Feed redirects** can go to any https host. Mitigated: the URLs only come from settings,
   and there are size limits and timeouts.
6. **Postgres trusts local connections inside its container.** This is the upstream image
   default and isn't reachable from outside.
7. **No per-organisation access control.** All staff see all businesses.

## Tooling

| Tool | When | Fails on |
|---|---|---|
| ruff (including the `S` bandit rules) | pre-commit and CI | any finding |
| bandit | pre-commit (all severities), CI | high severity (CI) |
| gitleaks | pre-commit; GitHub secret scanning and push protection on the repo | any secret |
| pip-audit `--strict` | CI, `make audit` | any known vulnerability in a runtime dependency |
| Trivy (OS packages in the image) | CI, `make scan` | fixable HIGH or CRITICAL |
| CodeQL (`security-extended`) | CI on push and pull requests, weekly | reports to the Security tab |
| Dependabot | weekly | opens pull requests |
| pytest (768 tests, about 99% coverage) | pre-commit (lint), CI | any failure |
