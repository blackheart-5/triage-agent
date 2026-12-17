"""Tests for Zeek TSV and CBOM ingestion."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from triage_agent.ingest.cbom import ingest_cbom
from triage_agent.ingest.zeek import ingest_zeek_directory
from triage_agent.store import EvidenceStore


def test_ingest_existing_zeek_logs() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        store = EvidenceStore(Path(temp_dir) / "evidence.db")
        source = Path(temp_dir)
        (source / "conn.log").write_text(
            "#separator \\x09\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
            "service\torig_pkts\tresp_pkts\thistory\n"
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tcount\tcount\tstring\n"
            "1.0\tC1\t192.0.2.1\t12345\t198.51.100.2\t443\ttcp\tssl\t2\t1\tShA\n",
            encoding="utf-8",
        )
        (source / "dns.log").write_text(
            "#separator \\x09\n"
            "#fields\tts\tuid\tid.orig_h\tquery\tqtype_name\tanswers\n"
            "#types\ttime\tstring\taddr\tstring\tstring\tvector[string]\n"
            "1.1\tD1\t192.0.2.1\tbank.example\tA\t198.51.100.10\n",
            encoding="utf-8",
        )
        count = ingest_zeek_directory(store, source)
        assert count == 2
        assert store.connection.execute("SELECT COUNT(*) FROM conn_records").fetchone()[0] == 1
        assert store.connection.execute("SELECT COUNT(*) FROM dns_records").fetchone()[0] == 1
        store.close()


def test_ingest_cbom_and_preserve_payload() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        store = EvidenceStore(Path(temp_dir) / "evidence.db")
        cbom = Path(temp_dir) / "test_cbom.json"
        cbom.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "components": [
                        {
                            "type": "cryptographic-asset",
                            "name": "RSA-1024",
                            "cryptoProperties": {
                                "algorithmProperties": {"quantumVulnerable": True}
                            },
                            "evidence": {"source": "rsa1024.pem"},
                            "properties": [
                                {"name": "risk_score", "value": "80"},
                                {"name": "nist_replacement", "value": "ML-KEM"},
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        count = ingest_cbom(store, cbom)
        assert count == 1
        row = store.connection.execute(
            "SELECT evidence_id, name, risk_score, quantum_vulnerable "
            "FROM crypto_assets WHERE name = 'RSA-1024'"
        ).fetchone()
        assert row is not None
        assert row["risk_score"] == 80
        assert row["quantum_vulnerable"] == 1
        assert (
            json.loads(
                store.connection.execute(
                    "SELECT payload FROM crypto_assets WHERE name = 'RSA-1024'"
                ).fetchone()["payload"]
            )["name"]
            == "RSA-1024"
        )
        store.close()
