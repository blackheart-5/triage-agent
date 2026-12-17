"""Tests for deterministic candidate detectors."""

from __future__ import annotations

import tempfile
from pathlib import Path

from triage_agent.candidates import detect_candidates
from triage_agent.store import EvidenceStore


def test_detectors_find_all_candidate_types() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        store = EvidenceStore(Path(temp_dir) / "evidence.db")
        for index in range(101):
            evidence_id = f"syn-{index}"
            store.insert_conn(
                evidence_id,
                {
                    "ts": "10.0",
                    "uid": evidence_id,
                    "id.orig_h": "192.0.2.1",
                    "id.orig_p": "40000",
                    "id.resp_h": "198.51.100.10",
                    "id.resp_p": "80",
                    "proto": "tcp",
                    "service": "-",
                    "history": "S",
                    "orig_pkts": "1",
                    "resp_pkts": "0",
                },
            )
        for index in range(101):
            evidence_id = f"icmp-{index}"
            store.insert_conn(
                evidence_id,
                {
                    "ts": "20.0",
                    "uid": evidence_id,
                    "id.orig_h": "192.0.2.5",
                    "id.orig_p": "0",
                    "id.resp_h": "198.51.100.10",
                    "id.resp_p": "0",
                    "proto": "icmp",
                    "service": "-",
                    "history": "-",
                    "orig_pkts": "1",
                    "resp_pkts": "0",
                },
            )
        store.insert_dns(
            "dns-a",
            {
                "ts": "30",
                "uid": "d1",
                "id.orig_h": "192.0.2.1",
                "query": "bank.example",
                "answers": "198.51.100.10",
            },
        )
        store.insert_dns(
            "dns-b",
            {
                "ts": "31",
                "uid": "d2",
                "id.orig_h": "192.0.2.1",
                "query": "bank.example",
                "answers": "203.0.113.10",
            },
        )
        store.insert_crypto_asset("crypto-a", "RSA-1024", "legacy.pem", 80, True, "ML-KEM", {})
        store.commit()
        read_only = store.read_only_connection()
        candidates = detect_candidates(read_only)
        read_only.close()
        detectors = {candidate.detector for candidate in candidates}
        assert {"syn_flood", "icmp_flood", "dns_conflict", "crypto_risk"} == detectors
        store.close()
