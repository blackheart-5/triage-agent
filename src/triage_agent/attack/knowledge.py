"""Read-only MITRE ATT&CK local STIX 2.1 lookup.

Technique IDs are loaded from a local Enterprise ATT&CK bundle, never
hardcoded by the application.  The fetch script is the only code allowed to
download that bundle.
"""

from __future__ import annotations

import json
from pathlib import Path


class AttackKnowledge:
    """Resolve ATT&CK technique names and IDs from a local STIX bundle."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.by_id: dict[str, dict[str, object]] = {}
        self.by_name: dict[str, str] = {}
        if self.path.exists():
            with self.path.open("r", encoding="utf-8") as handle:
                bundle = json.load(handle)
            for item in bundle.get("objects", []):
                if item.get("type") != "attack-pattern":
                    continue
                external = item.get("external_references", [])
                attack_id = next(
                    (
                        str(reference["external_id"])
                        for reference in external
                        if isinstance(reference, dict)
                        and reference.get("source_name") == "mitre-attack"
                        and isinstance(reference.get("external_id"), str)
                    ),
                    None,
                )
                if attack_id is None:
                    continue
                self.by_id[attack_id] = item
                name = item.get("name")
                if isinstance(name, str):
                    self.by_name[name.casefold()] = attack_id

    def exists(self, technique_id: str) -> bool:
        return technique_id in self.by_id

    def resolve_name(self, name: str) -> str | None:
        return self.by_name.get(name.casefold())

    def search(self, text: str) -> list[str]:
        """Search names and descriptions for a short text phrase."""
        needle = text.casefold()
        matches: list[str] = []
        for technique_id, item in self.by_id.items():
            name = str(item.get("name", ""))
            description = str(item.get("description", ""))
            if needle in name.casefold() or needle in description.casefold():
                matches.append(technique_id)
        return matches
