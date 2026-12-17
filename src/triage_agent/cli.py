"""Command-line entry point (``triage``)."""

from __future__ import annotations

from pathlib import Path

import typer

from triage_agent import __version__
from triage_agent.agent.anthropic_client import AnthropicClient
from triage_agent.agent.protocol import Finding
from triage_agent.agent.tools import EvidenceTools
from triage_agent.attack.knowledge import AttackKnowledge
from triage_agent.candidates import detect_candidates
from triage_agent.ingest.cbom import ingest_cbom
from triage_agent.ingest.zeek import ingest_zeek_directory
from triage_agent.log import configure, get_logger
from triage_agent.report.renderer import write_reports
from triage_agent.store import EvidenceStore
from triage_agent.verify.verifier import verify_finding

app = typer.Typer(help="Triage Zeek alerts and PQCScan findings with an LLM agent.")
log = get_logger(__name__)


@app.callback()
def main() -> None:
    """Set up structured logging for every command."""
    configure()


@app.command()
def version() -> None:
    """Show the installed version."""
    typer.echo(__version__)


@app.command()
def run(
    zeek_dir: Path | None = typer.Option(None, help="Directory containing Zeek .log files"),
    cbom: Path | None = typer.Option(None, help="CycloneDX CBOM JSON file"),
    output: Path = typer.Option(Path("traces"), help="Directory for reports"),
    db: Path = typer.Option(Path("traces/evidence.db"), help="SQLite evidence database"),
    live: bool = typer.Option(False, help="Call Anthropic instead of using deterministic findings"),
) -> None:
    """Import evidence, generate candidates, and write verified reports."""
    store = EvidenceStore(db)
    imported = 0
    if zeek_dir is not None:
        imported += ingest_zeek_directory(store, zeek_dir)
    if cbom is not None:
        imported += ingest_cbom(store, cbom)

    attack = AttackKnowledge(Path("data/attack/enterprise-attack.json"))
    read_only = store.read_only_connection()
    candidates = detect_candidates(read_only)
    verified: list[Finding] = []
    rejected: list[dict[str, object]] = []
    client = AnthropicClient(EvidenceTools(read_only)) if live else None

    for candidate in candidates:
        if client is not None:
            prompt = (
                "Investigate this precomputed security candidate. Use only the provided "
                "read-only tools and cite evidence IDs. Return only Finding JSON.\n"
                f"candidate_id={candidate.candidate_id}\n"
                f"title={candidate.title}\n"
                f"summary={candidate.summary}\n"
                f"evidence_ids={list(candidate.evidence_ids)}"
            )
            finding = client.investigate(prompt)
        else:
            finding = Finding(
                candidate_id=candidate.candidate_id,
                confirmed=True,
                title=candidate.title,
                explanation=candidate.summary,
                evidence_ids=candidate.evidence_ids,
                technique_ids=(),
                severity=candidate.severity,
            )
        ok, reasons = verify_finding(finding, read_only, attack)
        if ok:
            verified.append(finding)
        else:
            rejected.append({"candidate_id": candidate.candidate_id, "reasons": reasons})

    read_only.close()
    store.close()
    write_reports(output, verified)
    log.info(
        "triage complete",
        extra={
            "fields": {
                "imported_rows": imported,
                "candidates": len(candidates),
                "verified": len(verified),
                "rejected": len(rejected),
            }
        },
    )


if __name__ == "__main__":
    app()
