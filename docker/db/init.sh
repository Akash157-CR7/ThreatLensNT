#!/bin/sh
# Runs ONCE, when the Postgres data volume is first created (official image feature:
# scripts in /docker-entrypoint-initdb.d/). If you change these passwords later,
# you must recreate the volume: `docker compose down -v` (this deletes all data).
#
# Creates two roles:
#   owner - owns the database and schema; used only by Alembic migrations.
#   app   - can connect and read/write rows; cannot create, alter or drop tables.
set -eu

: "${DB_NAME:?}" "${DB_OWNER_USER:?}" "${DB_OWNER_PASSWORD:?}" "${DB_APP_USER:?}" "${DB_APP_PASSWORD:?}"

# Values are passed as psql variables and inserted with :'x' (quoted literal) and
# :"x" (quoted identifier), so psql escapes them; nothing is string-concatenated.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    -v db_name="$DB_NAME" \
    -v owner_user="$DB_OWNER_USER" -v owner_password="$DB_OWNER_PASSWORD" \
    -v app_user="$DB_APP_USER" -v app_password="$DB_APP_PASSWORD" <<'SQL'
CREATE ROLE :"owner_user" LOGIN PASSWORD :'owner_password';
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password';

-- By default every role may connect to (and make temp tables in) any database,
-- including the built-in ones. Our roles have no business there; lock it down.
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE template1 FROM PUBLIC;

CREATE DATABASE :"db_name" OWNER :"owner_user";
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO :"app_user";

\connect :"db_name"

-- In Postgres 15+ the public schema belongs to the database owner (our owner role).
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Any table/sequence the owner creates later (via migrations) is automatically
-- readable/writable by the app role, but the app role can never change the schema.
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_user" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner_user" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
SQL
