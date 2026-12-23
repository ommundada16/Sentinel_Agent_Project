# No API key, GPU or Docker needed: tests and benchmarks use a scripted model and in-memory SQLite.
.PHONY: install test bench

install:
	pip install -r requirements-dev.txt

test:
	ruff check .
	pytest -q
	python -m evals.run_evals
	python -m evals.hard
	python -m evals.attacks
	python -m evals.oracle

bench:
	python -m evals.hard
	python -m evals.attacks
	python -m evals.oracle --sessions 2000 --seed 1
