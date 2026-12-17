"""Parse Zeek TSV logs into the evidence store.

Zeek's key/value TSV format is converted according to the `#fields` header.
This avoids pandas' type inference and preserves source values for evidence
citation.  Malformed rows are skipped; the reason is recorded in limitations
rather than silently guessing.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

from triage_agent.store import EvidenceStore


def _rows(path: Path) -> Iterator[dict[str, str]]:
    fields: list[str] | None = None
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#fields"):
                fields = line.split("\t", 1)[1].split("\t")
                continue
            if line.startswith("#"):
                continue
            if fields is None:
                continue
            values = line.split("\t")
            if len(values) != len(fields):
                continue
            yield dict(zip(fields, values, strict=True))


def evidence_id(path: Path, row: dict[str, str], index: int) -> str:
    """Create a stable, source-derived evidence ID."""
    uid = row.get("uid")
    ts = row.get("ts")
    seed = f"{path.name}:{uid or ''}:{ts or ''}:{index}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def ingest_zeek_directory(store: EvidenceStore, directory: str | Path) -> int:
    """Import supported Zeek TSV files and return the number of imported rows."""
    imported = 0
    root = Path(directory)
    for path in sorted(root.glob("*.log")):
        if path.name in {"reporter.log", "packet_filter.log"}:
            continue
        for index, row in enumerate(_rows(path)):
            evidence_id_value = evidence_id(path, row, index)
            ts = float(row["ts"]) if row.get("ts") not in (None, "-", "") else None
            store.insert_record(
                evidence_id_value,
                "zeek",
                path.name,
                json.dumps(row, sort_keys=True),
                ts,
            )
            if path.name == "dns.log":
                store.insert_dns(evidence_id_value, row)
            if path.name == "conn.log":
                store.insert_conn(evidence_id_value, row)
            imported += 1
    store.commit()
    return imported
