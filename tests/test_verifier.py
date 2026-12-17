"""Tests for read-only tools and deterministic verification."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from triage_agent.agent.protocol import Finding
from triage_agent.agent.tools import EvidenceTools
from triage_agent.attack.knowledge import AttackKnowledge
from triage_agent.report.renderer import render_json, render_markdown, render_sarif
from triage_agent.store import EvidenceStore
from triage_agent.verify.verifier import verify_finding


def test_read_only_tools_and_verifier_reject_unknown_evidence() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        store = EvidenceStore(root / "evidence.db")
        store.insert_record("ev-1", "zeek", "conn.log", json.dumps({"uid": "C1"}))
        store.commit()
        read_only = store.read_only_connection()
        tools = EvidenceTools(read_only)
        assert tools.get_record("ev-1")["source_name"] == "conn.log"

        finding = Finding(
            candidate_id="test",
            confirmed=True,
            title="Test finding",
            explanation="Evidence exists.",
            evidence_ids=("ev-missing",),
            technique_ids=(),
            severity="medium",
        )
        ok, reasons = verify_finding(
            finding,
            read_only,
            AttackKnowledge(root / "enterprise-attack.json"),
        )
        assert not ok
        assert "unknown evidence ID: ev-missing" in reasons
        read_only.close()
        store.close()


def test_attack_lookup_and_renderers() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        attack_file = root / "enterprise-attack.json"
        attack_file.write_text(
            json.dumps(
                {
                    "objects": [
                        {
                            "type": "attack-pattern",
                            "name": "Network Denial of Service",
                            "external_references": [
                                {
                                    "source_name": "mitre-attack",
                                    "external_id": "T1498",
                                }
                            ],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        attack = AttackKnowledge(attack_file)
        assert attack.resolve_name("Network Denial of Service") == "T1498"
        assert attack.exists("T1498")
        finding = Finding(
            candidate_id="network",
            confirmed=True,
            title="Network denial of service",
            explanation="High SYN count.",
            evidence_ids=("ev-1",),
            technique_ids=("T1498",),
            severity="high",
        )
        assert "Network denial" in render_markdown([finding])
        assert json.loads(render_json([finding]))[0]["candidate_id"] == "network"
        assert json.loads(render_sarif([finding]))["runs"]
