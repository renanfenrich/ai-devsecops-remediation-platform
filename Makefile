PYTHON ?= python3.13
VENV := .venv
RUN := $(VENV)/bin/python

.PHONY: install format format-check lint typecheck test test-unit test-integration \
	schema schema-validate security fixture-ingest dry-run audit-verify sbom build validate clean

install:
	$(PYTHON) -m venv $(VENV)
	$(RUN) -m pip install --upgrade pip
	$(RUN) -m pip install -e '.[dev]'

format:
	$(RUN) -m ruff format .
	$(RUN) -m ruff check --fix .

format-check:
	$(RUN) -m ruff format --check .

lint:
	$(RUN) -m ruff check .

typecheck:
	$(RUN) -m mypy

test: test-unit test-integration

test-unit:
	$(RUN) -m pytest tests/unit

test-integration:
	$(RUN) -m pytest tests/integration

schema:
	$(RUN) scripts/export_schema.py --write

schema-validate:
	$(RUN) scripts/export_schema.py --check

security:
	$(RUN) -m bandit -c pyproject.toml -r src
	$(RUN) -m pip_audit
	git ls-files -z --cached --others --exclude-standard | \
		xargs -0 $(VENV)/bin/detect-secrets-hook --no-verify \
		--baseline .secrets.baseline

fixture-ingest:
	$(RUN) -m remediation_platform.cli ingest --source dependabot \
		--report fixtures/dependabot.json --repository octo-org/demo
	$(RUN) -m remediation_platform.cli ingest --source trivy \
		--report fixtures/trivy.json --repository octo-org/demo

dry-run:
	$(RUN) -m remediation_platform.cli dry-run --source dependabot \
		--report fixtures/dependabot.json --repository octo-org/demo \
		--allow-file requirements.txt --audit .artifacts/audit.jsonl

audit-verify:
	$(RUN) -m remediation_platform.cli verify-audit .artifacts/audit.jsonl

sbom:
	mkdir -p dist
	$(VENV)/bin/cyclonedx-py environment --output-format JSON \
		--output-file dist/sbom.cdx.json $(VENV)

build:
	$(RUN) -m build

validate: format-check lint typecheck test schema-validate security fixture-ingest dry-run audit-verify

clean:
	rm -rf build dist htmlcov
