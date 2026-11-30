# ADR 0008: Security hardening choices (Phase 7)

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

The Phase 7 review against the OWASP Top 10:2025 ([SECURITY.md](../SECURITY.md)) found
these gaps:
- no Host header check;
- no limit on request body size;
- no HSTS;
- no security event log;
- error pages handled only by the framework's defaults;
- no breached-password check;
- old data never deleted;
- container images pinned only by tag;
- no OS-level image scan;
- no static analysis beyond bandit.

## Decision

1. **Host check and size limit.** Starlette's `TrustedHostMiddleware` (`ALLOWED_HOSTS`),
   plus our own ASGI middleware that answers 413 above 1 MB. The size limit checks both the
   declared `Content-Length` and the bytes actually streamed.
2. **HSTS only when cookies are Secure.** Sending HSTS over plain-http development would lock
   the browser out of `127.0.0.1`.
3. **An `app.security` event log** in `key=value` lines rather than a database audit table.
   The app's own database role could edit a table, so it wouldn't be tamper-evident anyway.
   Shipping the logs elsewhere is a deployment concern.
4. **Error page with a reference.** A middleware catches unexpected errors inside the
   security-headers layer, so error pages still carry the CSP. The browser gets a reference
   only; the details are logged against it.
5. **Have I Been Pwned range API** for new passwords (k-anonymity, padding). It fails open
   with a warning, so an offline machine can still create users. It can be turned off
   (`PWNED_PASSWORDS_CHECK=false`).
6. **Retention:** a daily job deletes old IOCs, feed runs (keeping each source's latest),
   expired sessions and day-old sign-in attempts. Alerts are kept as the record of what was
   sent.
7. **Images pinned by tag and digest.** The runtime image installs Debian security updates
   at build time. Trivy found a fixable HIGH vulnerability in the newest official
   `python:3.12.16-slim-trixie` image, so this trades a little build reproducibility for not
   shipping fixable vulnerabilities.
8. **Trivy runs from its official image (pinned by digest)** on a saved copy of our image. It
   doesn't use `aquasecurity/trivy-action`, which had a script-injection advisory in
   February 2026, and it gets no Docker socket.
9. **CodeQL and Dependabot.** CodeQL is free for public repositories. Dependabot has a
   7-day cooldown, so brand-new releases (a common route for supply-chain attacks) wait a
   week.

## Consequences

- **More CI.** CI takes about 2 minutes longer (Trivy and CodeQL).
- **Rebuilds can pick up newer Debian packages,** because of the `apt-get upgrade`.
  Dependabot and Trivy keep watch.
- **Still to do before real use** (see SECURITY.md): MFA, a trusted reverse proxy with TLS,
  and central log collection.
