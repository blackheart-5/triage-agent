"""SQLite storage for imported security evidence.

The store is the boundary between untrusted source data and the rest of the
agent.  All SQL is parameterized and the write API is exposed to the
application, while later agent tools receive read-only database connections.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    evidence_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    ts REAL,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
    evidence_id TEXT PRIMARY KEY,
    ts REAL,
    uid TEXT,
    orig_h TEXT,
    query TEXT,
    qtype_name TEXT,
    answers TEXT,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conn_records (
    evidence_id TEXT PRIMARY KEY,
    ts REAL,
    uid TEXT,
    orig_h TEXT,
    orig_p INTEGER,
    resp_h TEXT,
    resp_p INTEGER,
    proto TEXT,
    service TEXT,
    orig_pkts INTEGER,
    resp_pkts INTEGER,
    history TEXT,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crypto_assets (
    evidence_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT,
    risk_score INTEGER,
    quantum_vulnerable INTEGER NOT NULL,
    nist_replacement TEXT,
    payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conn_time ON conn_records(ts);
CREATE INDEX IF NOT EXISTS idx_dns_time ON dns_records(ts);
CREATE INDEX IF NOT EXISTS idx_dns_query ON dns_records(query);
CREATE INDEX IF NOT EXISTS idx_crypto_risk ON crypto_assets(risk_score);
"""


class EvidenceStore:
    """Create and query a local SQLite evidence store."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(str(self.path))
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(SCHEMA)

    def close(self) -> None:
        self.connection.close()

    def insert_record(
        self,
        evidence_id: str,
        source_type: str,
        source_name: str,
        payload_json: str,
        ts: float | None = None,
    ) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO records "
            "(evidence_id, source_type, source_name, ts, payload) VALUES (?, ?, ?, ?, ?)",
            (evidence_id, source_type, source_name, ts, payload_json),
        )

    def insert_dns(self, evidence_id: str, row: Mapping[str, str]) -> None:
        ts = float(row["ts"]) if row.get("ts") not in (None, "-", "") else None
        import json

        self.connection.execute(
            "INSERT OR REPLACE INTO dns_records "
            "(evidence_id, ts, uid, orig_h, query, qtype_name, answers, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id,
                ts,
                row.get("uid"),
                row.get("id.orig_h"),
                row.get("query"),
                row.get("qtype_name"),
                row.get("answers"),
                json.dumps(dict(row), sort_keys=True),
            ),
        )

    def insert_conn(self, evidence_id: str, row: Mapping[str, str]) -> None:
        ts = float(row["ts"]) if row.get("ts") not in (None, "-", "") else None
        import json

        def integer(name: str) -> int | None:
            value = row.get(name)
            return int(value) if value not in (None, "-", "") else None

        self.connection.execute(
            "INSERT OR REPLACE INTO conn_records "
            "(evidence_id, ts, uid, orig_h, orig_p, resp_h, resp_p, proto, "
            "service, orig_pkts, resp_pkts, history, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id,
                ts,
                row.get("uid"),
                row.get("id.orig_h"),
                integer("id.orig_p"),
                row.get("id.resp_h"),
                integer("id.resp_p"),
                row.get("proto"),
                row.get("service"),
                integer("orig_pkts"),
                integer("resp_pkts"),
                row.get("history"),
                json.dumps(dict(row), sort_keys=True),
            ),
        )

    def insert_crypto_asset(
        self,
        evidence_id: str,
        name: str,
        source: str | None,
        risk_score: int | None,
        quantum_vulnerable: bool,
        nist_replacement: str | None,
        payload: Mapping[str, object],
    ) -> None:
        import json

        self.connection.execute(
            "INSERT OR REPLACE INTO crypto_assets "
            "(evidence_id, name, source, risk_score, quantum_vulnerable, "
            "nist_replacement, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id,
                name,
                source,
                risk_score,
                int(quantum_vulnerable),
                nist_replacement,
                json.dumps(dict(payload), sort_keys=True),
            ),
        )

    def commit(self) -> None:
        self.connection.commit()

    def read_only_connection(self) -> sqlite3.Connection:
        """Return a read-only connection for agent tools."""
        connection = sqlite3.connect(
            f"file:{self.path.as_posix()}?mode=ro",
            uri=True,
        )
        connection.row_factory = sqlite3.Row
        return connection
