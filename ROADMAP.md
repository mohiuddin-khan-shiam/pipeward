# Roadmap

Planned improvements for future releases of `pipeward`:

- **v0.2.0:** Reusable workflow (`workflow_call`) cross-file permission propagation and `needs:` DAG cycle/cost diagnostics.
- **v0.3.0:** Auto-fix mode (`pipeward fix`) for `timeout-minutes`, `persist-credentials: false`, and deprecated workflow commands.
- **v0.4.0:** Custom user-defined policy rules loaded from declarative YAML/JSON specs (zero Python execution).
- **v0.5.0:** Optional `--offline-registry` metadata bundle for tracking Node.js runtime deprecation schedules across a broader catalog of community actions.
