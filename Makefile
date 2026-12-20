PYTHON ?= python
VENV ?= .venv
VENV_BIN := $(shell if [ -d "$(VENV)/Scripts" ]; then echo "$(VENV)/Scripts"; else echo "$(VENV)/bin"; fi)
PIP := $(VENV_BIN)/pip
PY := $(VENV_BIN)/python

.PHONY: setup demo test

setup:
	$(PYTHON) -m venv $(VENV)
	$(PIP) install -r requirements.txt

demo:
	$(PY) -m niko.cli run --scenario default --out reports/latest.json

test:
	$(PY) -m pytest -v
