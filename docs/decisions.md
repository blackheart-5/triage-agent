# Decisions

One entry per library or design decision: what, and the one-line reason it earns its place.

## Libraries

| Library | Reason |
| --- | --- |
| Python 3.11+ | Zeek and security data tooling is strongest in Python; 3.11 gives `StrEnum`, `tomllib` and better error messages. |
| `anthropic` | Official SDK with native tool use, so the agent loop is our code rather than a framework's. |
| `pydantic` v2 | Strict validation of tool inputs and the `Finding` output; a malformed LLM answer fails loudly instead of flowing into the report. |
| `pandas` | Reads Zeek TSV/JSON logs into typed columns with little code before they go into SQLite. |
| `sqlite3` (stdlib) | Store anyone can inspect with a standard client; parameterised queries make "no raw SQL from the model" easy to enforce. |
| `typer` | Small typed CLI with little boilerplate. |
| `pytest` | Standard test runner; markers keep live API tests out of CI. |
| `ruff` | One fast tool for linting and import order; rule `T20` enforces the no-`print()` rule. |
| `mypy` | Static types; strict flags on the agent, verifier and detectors where a type bug becomes a wrong verdict. |
| `setuptools` (build) | Default, widely understood build backend; no reason to add another. |

## Design

- **Deterministic detectors → LLM investigation → deterministic verifier.** Detectors are cheap and
  tuned for recall; the LLM adds precision and explanation; the verifier stops fabricated evidence
  or technique IDs from reaching a report. The LLM is never the last word.
- **Read-only tool allowlist.** The model can only call the query tools we define, which limits
  what a prompt injection in log data could make it do.
- **No default model ID in code.** `TRIAGE_MODEL` is required, so the model used for every result
  is explicit and recorded.
- **Structured logging via stdlib `logging` with a JSON formatter** (`triage_agent.log`), not a
  logging library: no extra dependency, and the output is machine-readable.
- **pandas without `pandas-stubs` (for now).** mypy treats pandas as untyped; adding the stubs is a
  new dependency and needs the owner's approval.
