# triage-agent

An LLM agent that triages Zeek network alerts and PQCScan cryptographic findings. Deterministic
detectors propose candidates, the agent investigates them with read-only tools and maps confirmed
findings to MITRE ATT&CK with cited log evidence, and a deterministic verifier checks every claim
before it reaches the report.

## Quickstart

```bash
python -m venv .venv
.venv/Scripts/activate
pip install -e ".[dev]"
pytest
ruff check .
mypy
```

Run deterministic triage over local evidence:

```bash
triage run --zeek-dir ../Project5_Zeek_IDS --cbom ../Project6_PQCScan/sample_cbom.json
```

This writes `traces/report.md`, `traces/report.json`, and
`traces/report.sarif.json`. Live Anthropic investigation requires
`ANTHROPIC_API_KEY` and `TRIAGE_MODEL`, plus `--live`.

Download MITRE ATT&CK Enterprise data locally before live technique verification:

```bash
python scripts/fetch_attack.py
```

## Measured local smoke run

Against the bundled Project 5 Zeek logs and Project 6 sample CBOM, the current
detectors imported 66 rows and produced 1 candidate: a quantum-vulnerable
RSA-1024 asset. Deterministic verification accepted it and emitted Markdown,
JSON, and SARIF reports. This is a smoke measurement, not a security benchmark.

- Design decisions: [docs/decisions.md](docs/decisions.md)
- Known limitations: [docs/limitations.md](docs/limitations.md)
- Evaluation: [eval/RESULTS.md](eval/RESULTS.md)
