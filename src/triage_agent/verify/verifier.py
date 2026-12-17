"""Deterministic verification of proposed findings."""

from __future__ import annotations

import sqlite3

from triage_agent.agent.protocol import Finding
from triage_agent.attack.knowledge import AttackKnowledge


def verify_finding(
    finding: Finding,
    connection: sqlite3.Connection,
    attack: AttackKnowledge,
) -> tuple[bool, list[str]]:
    """Return whether a finding is supportable and a list of rejection reasons."""
    reasons: list[str] = []
    for evidence_id in finding.evidence_ids:
        row = connection.execute(
            "SELECT 1 FROM records WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if row is None:
            reasons.append(f"unknown evidence ID: {evidence_id}")
    for technique_id in finding.technique_ids:
        if not attack.exists(technique_id):
            reasons.append(f"unknown ATT&CK technique ID: {technique_id}")
    if not finding.confirmed and finding.technique_ids:
        reasons.append("unconfirmed findings cannot carry ATT&CK techniques")
    return not reasons, reasons
