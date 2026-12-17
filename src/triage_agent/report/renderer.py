"""Render verified findings as Markdown, JSON, and SARIF."""

from __future__ import annotations

import json
from pathlib import Path

from triage_agent.agent.protocol import Finding


def render_markdown(findings: list[Finding]) -> str:
    lines = ["# Triage Report", ""]
    if not findings:
        lines.extend(["No findings passed deterministic verification.", ""])
        return "\n".join(lines)
    for finding in findings:
        lines.extend(
            [
                f"## {finding.title}",
                "",
                f"- **Status:** {'confirmed' if finding.confirmed else 'candidate'}",
                f"- **Severity:** {finding.severity}",
                f"- **Evidence:** {', '.join(finding.evidence_ids)}",
                f"- **ATT&CK:** {', '.join(finding.technique_ids) or 'not mapped'}",
                "",
                finding.explanation,
                "",
            ]
        )
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    return json.dumps([finding.model_dump() for finding in findings], indent=2)


def render_sarif(findings: list[Finding]) -> str:
    results = [
        {
            "ruleId": finding.candidate_id,
            "level": "error" if finding.severity in {"high", "critical"} else "warning",
            "message": {"text": finding.explanation},
            "properties": {
                "evidenceIds": list(finding.evidence_ids),
                "techniqueIds": list(finding.technique_ids),
            },
        }
        for finding in findings
    ]
    document = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "triage-agent"}},
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def write_reports(directory: str | Path, findings: list[Finding]) -> None:
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    (root / "report.md").write_text(render_markdown(findings), encoding="utf-8")
    (root / "report.json").write_text(render_json(findings), encoding="utf-8")
    (root / "report.sarif.json").write_text(render_sarif(findings), encoding="utf-8")
