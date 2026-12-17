"""Parse a CycloneDX 1.6 CBOM into the evidence store.

Only cryptographic-asset components are imported.  Raw component data remains
available in `payload`; the normalized fields support deterministic candidates.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from triage_agent.store import EvidenceStore


def ingest_cbom(store: EvidenceStore, path: str | Path) -> int:
    """Import cryptographic assets from a CycloneDX CBOM."""
    cbom_path = Path(path)
    with cbom_path.open("r", encoding="utf-8") as handle:
        document: dict[str, Any] = json.load(handle)

    imported = 0
    for index, component in enumerate(document.get("components", [])):
        if component.get("type") != "cryptographic-asset":
            continue
        crypto = component.get("cryptoProperties", {})
        algorithm = crypto.get("algorithmProperties", {})
        evidence = component.get("evidence", {})
        properties = {
            item.get("name"): item.get("value")
            for item in component.get("properties", [])
            if isinstance(item, dict)
        }
        name = str(component.get("name", "unknown"))
        source = evidence.get("source") if isinstance(evidence, dict) else None
        risk_value = properties.get("risk_score")
        try:
            risk_score = int(str(risk_value)) if risk_value not in (None, "") else None
        except (TypeError, ValueError):
            risk_score = None
        nist_replacement = properties.get("nist_replacement")
        seed = f"{cbom_path.name}:{index}:{name}:{source or ''}"
        evidence_id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
        store.insert_crypto_asset(
            evidence_id,
            name,
            source if isinstance(source, str) else None,
            risk_score,
            bool(algorithm.get("quantumVulnerable", False)),
            nist_replacement if isinstance(nist_replacement, str) else None,
            component,
        )
        store.insert_record(
            evidence_id,
            "cbom",
            cbom_path.name,
            json.dumps(component, sort_keys=True),
        )
        imported += 1
    store.commit()
    return imported
