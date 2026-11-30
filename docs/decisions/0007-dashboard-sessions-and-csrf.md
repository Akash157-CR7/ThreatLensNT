# ADR 0007: Server-side sessions, synchronizer CSRF tokens, and a vendored HTMX

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

The brief asks for a dashboard with:
- argon2 password hashing;
- secure session cookies;
- CSRF protection;
- login rate limiting.

Everything must be $0 and run locally in Docker Compose, without extra services such as
Redis. This is a security portfolio project, so every choice needs to be explainable.

## Decision

1. **Sessions are stored server-side in PostgreSQL** (`user_sessions`), not as signed cookies.
   - A signed cookie (Starlette's `SessionMiddleware`) can't be revoked before it expires. A
     database session can: sign-out, disabling a user and changing a password all end
     sessions immediately.
   - The cookie carries a random 256-bit token. Only its SHA-256 hash is stored.
   - Sessions end after 30 idle minutes or 8 hours in total.
2. **CSRF uses the synchronizer-token pattern.**
   - Each session has a random token, sent in a hidden form field or an HTMX header, and
     compared in constant time.
   - The `Origin` check and `SameSite=Lax` are a second layer of defence.
   - The sign-in form uses a double-submit cookie, because there is no session yet.
3. **Rate limiting is stored in PostgreSQL** (`login_attempts`): 5 failures per email and
   20 per IP address in 15 minutes. It needs no extra service and survives restarts.
4. **argon2id via `argon2-cffi`,** with the library's RFC 9106 defaults, upgrading old hashes at
   sign-in. Unknown emails still run a dummy verification, to keep the timing even.
5. **htmx is vendored, not loaded from a CDN.** The file was checked against npm's sha512 and
   its own SHA-256 is recorded. The Content Security Policy is `'self'` only, with no inline
   scripts or styles, and a test scans the templates to keep it that way.
6. **Two roles, admin and viewer,** checked on the server for every edit. Hiding buttons is
   not the protection.
7. **ATT&CK is reduced to two small tables** (software and their techniques), refreshed from
   MITRE's STIX bundle at most weekly and swapped in one transaction.

## Consequences

- **A database query on every page.** It looks up the session, and updates `last_seen_at` at
  most once a minute. That's fine at this scale.
- **The per-IP limit is less useful in Docker.** Every local request comes from the same
  Docker network address. The per-email limit still works. Production would need to trust
  its own reverse proxy explicitly.
- **MFA and password reset are not built.** There's no MFA and no self-service password reset
  yet. Admins reset passwords with `python -m app.users password`.
- **Phase 7 builds on this.** The OWASP review covers the headers and protections here rather
  than adding them.
