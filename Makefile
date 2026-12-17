.PHONY: setup setup-backend setup-frontend dev-backend dev-frontend test lint typecheck frontend-check check clean

PYTHON ?= python
VENV_BIN := .venv/bin
ifeq ($(OS),Windows_NT)
	VENV_BIN := .venv/Scripts
endif

setup: setup-backend setup-frontend

setup-backend:
	uv venv .venv
	uv pip install --python $(VENV_BIN)/python -e ".[dev]"

setup-frontend:
	cd frontend && npm install

dev-backend:
	$(VENV_BIN)/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload

dev-frontend:
	cd frontend && npm run dev

test:
	$(VENV_BIN)/pytest

lint:
	$(VENV_BIN)/ruff check backend ml bench scripts

typecheck:
	$(VENV_BIN)/mypy backend/app

frontend-check:
	cd frontend && npm run typecheck && npm run build

check: lint typecheck test frontend-check

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache frontend/dist
