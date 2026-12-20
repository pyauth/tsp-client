lint:
	ruff check .
	ruff format --check .
	mypy --check-untyped-defs tsp_client

test:
	coverage run --source=tsp_client -m unittest discover -s test -v

init_docs:
	cd docs; sphinx-quickstart

docs:
	sphinx-build docs docs/html

install:
	rm -rf dist
	python -m pip install build
	python -m build
	python -m pip install --upgrade "$$(echo dist/*.whl)[tests]"

.PHONY: test lint install init_docs docs

include common.mk
