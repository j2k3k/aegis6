# Aegis-6 developer task runner.
#
# Targets mirror what CI runs in .github/workflows/test.yml so developers
# can validate locally before pushing. All targets use the currently-active
# Python (whatever `python` resolves to in your shell / venv).
#
# Common flow:
#   make install   # first-time setup
#   make check     # lint + typecheck + test (what CI runs)
#   make test      # just pytest
#   make fmt       # ruff --fix
#
# On Windows, run under Git Bash or WSL, or use `mingw32-make`.

PY      ?= python
PIP     ?= $(PY) -m pip
PYTEST  ?= $(PY) -m pytest
RUFF    ?= $(PY) -m ruff
MYPY    ?= $(PY) -m mypy

.PHONY: help install test test-fast test-cov lint lint-fix typecheck audit check check-load check-chaos frontend-build frontend-test clean

help:
	@echo "Aegis-6 local dev targets:"
	@echo "  make install         - Install package + dev extras (aegis6[dev])"
	@echo "  make test            - Run pytest (excludes slow/load/chaos)"
	@echo "  make test-fast       - Run pytest with -x (stop on first failure)"
	@echo "  make test-cov        - Run pytest with coverage + floor enforcement"
	@echo "  make lint            - ruff check"
	@echo "  make lint-fix        - ruff check --fix"
	@echo "  make typecheck       - mypy (now required; 0 errors expected)"
	@echo "  make audit           - pip-audit for known CVEs in deps"
	@echo "  make check           - lint + typecheck + test (mirrors CI)"
	@echo "  make check-load      - Run load/throughput tests"
	@echo "  make check-chaos     - Run chaos / failure-injection tests"
	@echo "  make frontend-build  - Build web/frontend dist"
	@echo "  make frontend-test   - Run vitest in web/frontend"
	@echo "  make clean           - Remove caches, coverage, build artifacts"

install:
	$(PIP) install -e ".[dev]"
	$(PIP) install ruff mypy pip-audit coverage hypothesis

test:
	$(PYTEST) tests/ -q --tb=short -m "not slow and not load and not chaos"

test-fast:
	$(PYTEST) tests/ -x --tb=short -m "not slow and not load and not chaos"

test-cov:
	$(PY) -m coverage run -m pytest tests/ -q --tb=short -m "not slow and not load and not chaos"
	$(PY) -m coverage report

check-load:
	$(PYTEST) tests/ -q --tb=short -m load

check-chaos:
	$(PYTEST) tests/ -q --tb=short -m chaos

lint:
	$(RUFF) check .

lint-fix:
	$(RUFF) check --fix .

typecheck:
	$(MYPY) --config-file pyproject.toml .

audit:
	-$(PIP) install pip-audit
	-$(PY) -m pip_audit --strict --desc on

check: lint typecheck test

frontend-build:
	cd web/frontend && npm ci && npm run build

frontend-test:
	cd web/frontend && npm test

clean:
	rm -rf .pytest_cache/ .ruff_cache/ .mypy_cache/ coverage.xml htmlcov/ .coverage
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
