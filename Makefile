# Shortcuts for common tasks. Run `make help` to list them.
.DEFAULT_GOAL := help
.PHONY: help env up down logs ps migrate test lint format security audit check hooks

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-10s %s\n", $$1, $$2}'

env: ## Create .env with random passwords (first time only)
	uv run python scripts/generate_env.py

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

test: ## Run the test suite with coverage
	uv run pytest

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

check: lint test security audit ## Everything CI runs

hooks: ## Install the git pre-commit hooks
	uv run pre-commit install
