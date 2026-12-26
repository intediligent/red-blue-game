.PHONY: install test validate serve-demo serve-default run-demo

UV = UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv
PY = .venv/bin/python
CLI = .venv/bin/redblue

install:
	$(UV) venv --python 3.12 .venv
	$(UV) pip install --python $(PY) -e '.[dev]'

test:
	.venv/bin/pytest -q

validate:
	$(CLI) validate-config --config configs/demo.yaml >/dev/null

serve-demo:
	$(CLI) serve --config configs/demo.yaml --port 8000

serve-default:
	$(CLI) serve --config configs/default.yaml --port 8000

run-demo:
	$(CLI) run --config configs/demo.yaml --port 8000
