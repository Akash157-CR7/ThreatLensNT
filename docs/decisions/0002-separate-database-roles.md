# ADR 0002: Separate database roles for migrations and runtime

- **Status:** Accepted
- **Date:** 2026-11-28

## Context

If the web app connects as a database superuser or table owner, any SQL injection or
compromised dependency could drop tables, create new ones, or change permissions.

## Decision

Use three Postgres roles, created by `docker/db/init.sh` when the database is first created:

| Role | Used by | Can do |
|---|---|---|
| `postgres` (superuser) | the `db` container only | everything; never given to our code |
| `threatlens_owner` | the one-shot `migrate` service (Alembic) | create/alter/drop tables in the `threatlens` database |
| `threatlens_app` | `app` and `worker` | connect; `SELECT/INSERT/UPDATE/DELETE` rows; nothing else |

Default privileges mean every table the owner creates is automatically usable by the app role.
Docker Compose passes each service only the passwords it needs.

## Consequences

- An extra `migrate` service in Compose; `app` and `worker` wait for it to finish successfully.
- Changing role passwords after first start requires recreating the database volume
  (`docker compose down -v`), because init scripts only run on an empty volume.
- Addresses OWASP A01 (Broken Access Control) and limits the impact of A03 (Injection).
