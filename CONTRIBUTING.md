# Contributing to `pipeward`

Thank you for helping improve `pipeward`!

## Development Setup

```bash
uv sync --extra dev
```

## Running Checks

Before opening a pull request, run all local checks:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pipeward scan .github/workflows --fail-on error
```

## Adding or Updating a Rule

1. Register rule metadata in `src/pipeward/rules.py`.
2. Implement the detection logic in `src/pipeward/analyzer.py` (never execute YAML or shell commands).
3. Add positive and negative unit tests in `tests/test_rules.py`.
4. Update the rule table in `README.md` and `CHANGELOG.md`.

## Pull Requests

- Keep changes focused and well-typed (`mypy --strict`).
- Follow MIT licensing and our [Code of Conduct](CODE_OF_CONDUCT.md).
- Never include real credentials, tokens, or private repository URLs in tests or issues.
