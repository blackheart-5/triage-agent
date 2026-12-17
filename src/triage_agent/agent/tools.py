"""Fixed read-only tool functions exposed to the LLM.

The model receives no SQL or filesystem interface.  Each tool accepts a small
Pydantic-validated identifier and returns evidence already loaded into SQLite.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from pydantic import BaseModel, Field


class EvidenceIdInput(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)


class ListInput(BaseModel):
    limit: int = Field(default=20, ge=1, le=100)


class EvidenceTools:
    """Allowlisted tools backed by a read-only SQLite connection."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def get_record(self, evidence_id: str) -> dict[str, Any] | None:
        data = EvidenceIdInput(evidence_id=evidence_id)
        row = self.connection.execute(
            "SELECT evidence_id, source_type, source_name, ts, payload "
            "FROM records WHERE evidence_id = ?",
            (data.evidence_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def list_connections(self, limit: int = 20) -> list[dict[str, Any]]:
        data = ListInput(limit=limit)
        rows = self.connection.execute(
            "SELECT evidence_id, ts, uid, orig_h, orig_p, resp_h, resp_p, "
            "proto, service, history FROM conn_records "
            "ORDER BY ts LIMIT ?",
            (data.limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def list_dns(self, limit: int = 20) -> list[dict[str, Any]]:
        data = ListInput(limit=limit)
        rows = self.connection.execute(
            "SELECT evidence_id, ts, uid, orig_h, query, qtype_name, answers "
            "FROM dns_records ORDER BY ts LIMIT ?",
            (data.limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def list_crypto_assets(self, limit: int = 20) -> list[dict[str, Any]]:
        data = ListInput(limit=limit)
        rows = self.connection.execute(
            "SELECT evidence_id, name, source, risk_score, quantum_vulnerable, "
            "nist_replacement FROM crypto_assets ORDER BY risk_score DESC LIMIT ?",
            (data.limit,),
        ).fetchall()
        return [dict(row) for row in rows]
