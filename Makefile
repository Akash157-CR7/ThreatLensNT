# Shortcuts for common tasks. Run `make help` to list them.
.DEFAULT_GOAL := help
.PHONY: help demo demo-reset demo-tip demo-password screenshots env up down logs ps migrate collect seed seed-clean inventory import match alerts-preview alerts digest user test test-unit test-db-up test-db-down lint format security audit scan check hooks

DEMO_LOGIN = data/private/demo-login.txt
MAILPIT = http://127.0.0.1:$${MAILPIT_UI_PORT:-8025}

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-15s %s\n", $$1, $$2}'

demo: ## ONE COMMAND: build, start, load demo data and create a demo login
	@test -f .env || python3 scripts/generate_env.py
	docker compose up -d --build --wait app db mail worker
	python3 scripts/demo_helper.py password $(DEMO_LOGIN)
	docker compose run --rm -T worker python -m app.demo setup < $(DEMO_LOGIN)
	@echo ""
	@echo "Dashboard:  http://127.0.0.1:8000   (Mailpit inbox: http://127.0.0.1:8025)"
	@echo "Sign in as: demo@threatlens.example"
	@python3 scripts/demo_helper.py where $(DEMO_LOGIN)

demo-reset: ## Fresh demo businesses and an empty Mailpit inbox (for recording)
	python3 scripts/demo_helper.py empty-mailpit $(MAILPIT)
	docker compose run --rm -T worker python -m app.demo reset

demo-tip: ## A real, recent KEV product to add live (it triggers an immediate alert)
	docker compose run --rm -T worker python -m app.demo tip

demo-password: ## New random password for the demo login (if you lost it)
	python3 scripts/demo_helper.py password $(DEMO_LOGIN) --replace
	docker compose run --rm -T worker python -m app.demo password < $(DEMO_LOGIN)
	@python3 scripts/demo_helper.py where $(DEMO_LOGIN)

screenshots: ## Refresh the README screenshots (needs make demo and Google Chrome)
	uv run --group docs python scripts/screenshots.py

env: ## Create .env with random passwords (first time only; needs only python3)
	python3 scripts/generate_env.py

up: ## Build and start all containers
	docker compose up -d --build

down: ## Stop all containers (keeps the database)
	docker compose down

logs: ## Follow container logs
	docker compose logs -f

ps: ## Show container status
	docker compose ps

migrate: ## Apply database migrations
	docker compose run --rm migrate

collect: ## Run every collector once now (in the worker container)
	docker compose run --rm worker python -m app.collect all

seed: ## Load the alias table and the 3 fictional demo businesses
	docker compose run --rm worker python -m app.seed

seed-clean: ## Delete the demo businesses (keeps aliases and real organisations)
	docker compose run --rm worker python -m app.seed --remove-demo

inventory: ## List organisations (more: python -m app.inventory_cli --help)
	docker compose run --rm worker python -m app.inventory_cli orgs

# The file's folder is mounted read-only into a one-off container (the database has
# no host port, so the import has to run inside Docker).
import: ## Import an inventory file: make import FILE=data/private/my_business.toml
	@test -f "$(FILE)" || { echo "Usage: make import FILE=path/to/inventory.toml"; exit 2; }
	docker compose run --rm -v "$(abspath $(dir $(FILE))):/import:ro" worker \
		python -m app.inventory_cli import "/import/$(notdir $(FILE))"

match: ## Match threats to assets: make match ORG=1 [DRY=1]; without ORG, all (saves)
	docker compose run --rm worker python -m app.match \
		$(if $(ORG),--org "$(ORG)",--all) $(if $(DRY),--dry-run)

alerts-preview: ## Show the email due for a business, send nothing: make alerts-preview ORG=1
	@test -n "$(ORG)" || { echo "Usage: make alerts-preview ORG=1 [KIND=digest]"; exit 2; }
	docker compose run --rm worker python -m app.alerts preview --org "$(ORG)" \
		$(if $(KIND),--kind "$(KIND)")

alerts: ## Send due alerts (first summaries, urgent ones, retries) to Mailpit
	docker compose run --rm worker python -m app.alerts send $(if $(ORG),--org "$(ORG)")

digest: ## Send the weekly digest now (normally Monday 8am Darwin time)
	docker compose run --rm worker python -m app.alerts digest $(if $(ORG),--org "$(ORG)")

user: ## Add a dashboard user (asks for a password): make user EMAIL=you@example.com [ROLE=viewer]
	@test -n "$(EMAIL)" || { echo "Usage: make user EMAIL=you@example.com [ROLE=viewer]"; exit 2; }
	docker compose run --rm app python -m app.users create --email "$(EMAIL)" \
		$(if $(ROLE),--role "$(ROLE)")

TRIVY_IMAGE = aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb

TEST_DATABASE_URL ?= postgresql+psycopg://postgres:threatlens-test@127.0.0.1:55432/threatlens_test

test: test-db-up ## Run all tests (starts a throwaway Postgres in Docker)
	TEST_DATABASE_URL=$(TEST_DATABASE_URL) REQUIRE_DB_TESTS=1 uv run pytest; \
	status=$$?; $(MAKE) --no-print-directory test-db-down; exit $$status

test-unit: ## Run only tests that need no database (no Docker needed)
	uv run pytest --no-cov tests --ignore=tests/db

test-db-up: ## Start the disposable test database
	docker compose --profile test up -d --wait db-test

test-db-down: ## Stop and remove the test database (its data is in memory only)
	docker compose --profile test rm --stop --force db-test

lint: ## Check code style and common bugs
	uv run ruff check .
	uv run ruff format --check .

format: ## Auto-fix style issues
	uv run ruff check --fix .
	uv run ruff format .

security: ## Static security scan (bandit)
	uv run bandit -c pyproject.toml -r app scripts

audit: ## Check dependencies for known vulnerabilities
	uv export --locked --no-dev --no-emit-project --format requirements-txt -o requirements-audit.txt -q
	uv run pip-audit --strict --require-hashes --disable-pip -r requirements-audit.txt

scan: ## Scan the Docker image for OS vulnerabilities (Trivy, as in CI)
	docker build -q -f docker/Dockerfile -t threatlens-nt:scan . >/dev/null
	docker save threatlens-nt:scan -o .trivy-image.tar
	docker run --rm -v "$(CURDIR):/scan:ro" $(TRIVY_IMAGE) image --input /scan/.trivy-image.tar \
		--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --no-progress; \
	status=$$?; rm -f .trivy-image.tar; exit $$status

check: lint test security audit ## Everything CI runs (plus: make scan)

hooks: ## Install the git pre-commit hooks
	uv run pre-commit install
