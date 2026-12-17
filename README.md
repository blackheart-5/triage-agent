# triage-agent

An LLM agent that triages Zeek network alerts and PQCScan cryptographic findings. Deterministic
detectors propose candidates, the agent investigates them with read-only tools and maps confirmed
findings to MITRE ATT&CK with cited log evidence, and a deterministic verifier checks every claim
before it reaches the report.

**Status:** under construction. Quickstart, architecture and measured results will be added once
the evaluation harness has produced them.

- Design decisions: [docs/decisions.md](docs/decisions.md)
- Known limitations: [docs/limitations.md](docs/limitations.md)
