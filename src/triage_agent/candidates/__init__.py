"""Deterministic detectors that turn stored logs into Candidate objects.

Tuned for recall: they are cheap and explainable, and the agent supplies
precision.  Detectors never call the network or inspect anything outside the
imported SQLite store.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Candidate:
    """A detector-supported investigation prompt."""

    candidate_id: str
    title: str
    category: str
    severity: str
    evidence_ids: tuple[str, ...]
    summary: str
    detector: str


def _rows(
    connection: sqlite3.Connection,
    sql: str,
    parameters: Iterable[object] = (),
) -> list[sqlite3.Row]:
    return list(connection.execute(sql, tuple(parameters)).fetchall())


def detect_syn_flood(connection: sqlite3.Connection, threshold: int = 100) -> list[Candidate]:
    """Find 10-second windows with many SYN-only connections to one responder."""
    candidates: list[Candidate] = []
    grouped: dict[tuple[str, int], list[sqlite3.Row]] = defaultdict(list)
    for row in _rows(
        connection,
        "SELECT evidence_id, ts, resp_h, history FROM conn_records "
        "WHERE proto = 'tcp' AND ts IS NOT NULL "
        "AND history LIKE 'S%'",
    ):
        ts = row["ts"]
        if ts is None:
            continue
        grouped[(str(row["resp_h"]), int(float(ts) // 10) * 10)].append(row)
    for (responder, window), rows in sorted(grouped.items()):
        if len(rows) >= threshold:
            evidence_ids = tuple(str(row["evidence_id"]) for row in rows[:20])
            candidates.append(
                Candidate(
                    candidate_id=f"syn-flood:{responder}:{window}",
                    title=f"Possible TCP SYN flood against {responder}",
                    category="network",
                    severity="high",
                    evidence_ids=evidence_ids,
                    summary=(
                        f"{len(rows)} SYN-only TCP connections reached "
                        f"{responder} in a 10-second window."
                    ),
                    detector="syn_flood",
                )
            )
    return candidates


def detect_icmp_flood(connection: sqlite3.Connection, threshold: int = 100) -> list[Candidate]:
    """Find 10-second windows with many ICMP echo requests from one source."""
    candidates: list[Candidate] = []
    grouped: dict[tuple[str, int], list[sqlite3.Row]] = defaultdict(list)
    for row in _rows(
        connection,
        "SELECT evidence_id, ts, orig_h FROM conn_records WHERE proto = 'icmp' AND ts IS NOT NULL",
    ):
        ts = row["ts"]
        if ts is None:
            continue
        grouped[(str(row["orig_h"]), int(float(ts) // 10) * 10)].append(row)
    for (source, window), rows in sorted(grouped.items()):
        if len(rows) >= threshold:
            evidence_ids = tuple(str(row["evidence_id"]) for row in rows[:20])
            candidates.append(
                Candidate(
                    candidate_id=f"icmp-flood:{source}:{window}",
                    title=f"Possible ICMP flood from {source}",
                    category="network",
                    severity="high",
                    evidence_ids=evidence_ids,
                    summary=(
                        f"{len(rows)} ICMP connections originated from "
                        f"{source} in a 10-second window."
                    ),
                    detector="icmp_flood",
                )
            )
    return candidates


def detect_dns_conflict(connection: sqlite3.Connection) -> list[Candidate]:
    """Find DNS names with conflicting answer sets."""
    candidates: list[Candidate] = []
    grouped: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in _rows(
        connection,
        "SELECT evidence_id, ts, query, answers FROM dns_records WHERE query IS NOT NULL",
    ):
        grouped[str(row["query"])].append(row)
    for query, rows in sorted(grouped.items()):
        answers = {str(row["answers"]) for row in rows if row["answers"] not in (None, "-")}
        if len(answers) > 1:
            evidence_ids = tuple(str(row["evidence_id"]) for row in rows[:20])
            candidates.append(
                Candidate(
                    candidate_id=f"dns-conflict:{query}",
                    title=f"Possible DNS answer conflict for {query}",
                    category="network",
                    severity="medium",
                    evidence_ids=evidence_ids,
                    summary=f"Observed {len(answers)} distinct answer sets for DNS name {query}.",
                    detector="dns_conflict",
                )
            )
    return candidates


def detect_crypto_risk(connection: sqlite3.Connection, minimum_risk: int = 80) -> list[Candidate]:
    """Find quantum-vulnerable crypto assets with weak migration posture."""
    candidates: list[Candidate] = []
    for row in _rows(
        connection,
        "SELECT evidence_id, name, source, risk_score, nist_replacement "
        "FROM crypto_assets WHERE quantum_vulnerable = 1",
    ):
        risk = row["risk_score"]
        if isinstance(risk, int) and risk >= minimum_risk:
            evidence_id = str(row["evidence_id"])
            candidates.append(
                Candidate(
                    candidate_id=f"crypto-risk:{evidence_id}",
                    title=f"High-risk quantum-vulnerable asset: {row['name']}",
                    category="cryptography",
                    severity="high",
                    evidence_ids=(evidence_id,),
                    summary=(
                        f"{row['name']} in {row['source'] or 'unknown source'} has "
                        f"risk score {risk}; replacement: {row['nist_replacement'] or 'unknown'}."
                    ),
                    detector="crypto_risk",
                )
            )
    return candidates


def detect_candidates(connection: sqlite3.Connection) -> list[Candidate]:
    """Run all deterministic detectors in a stable order."""
    return [
        *detect_syn_flood(connection),
        *detect_icmp_flood(connection),
        *detect_dns_conflict(connection),
        *detect_crypto_risk(connection),
    ]
