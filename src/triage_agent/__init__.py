"""triage-agent: LLM triage of Zeek alerts and PQCScan findings.

Pipeline: ingest -> store -> candidates (deterministic) -> agent (LLM, read-only
tools) -> verify (deterministic) -> report.
"""

__version__ = "0.0.1"
