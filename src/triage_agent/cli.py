"""Command-line entry point (``triage``).

Phase 0 only exposes ``version``; ``triage run`` arrives in Phase 8.
"""

from __future__ import annotations

import typer

from triage_agent import __version__
from triage_agent.log import configure, get_logger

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


if __name__ == "__main__":
    app()
