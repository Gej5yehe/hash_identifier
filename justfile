# Justfile for Hash Identifier
# Usage: .\.bin\just.exe <command>

# Run the tool interactively
run *ARGS:
    uv run python -m hash_identifier {{ARGS}}

# Run all tests
test:
    uv run pytest -v

# Run tests with coverage
test-cov:
    uv run pytest -v --tb=short

# Lint with ruff
lint:
    uv run ruff check src/ tests/

# Format with ruff
fmt:
    uv run ruff format src/ tests/

# Run the Machine Learning Experiment
run-ml:
    uv run ml_experiment.py
