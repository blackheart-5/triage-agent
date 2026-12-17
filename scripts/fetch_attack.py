"""Download the official MITRE Enterprise ATT&CK STIX 2.1 bundle.

The result is written only to data/attack and is ignored by git.  Run this
before ATT&CK verification.
"""

from __future__ import annotations

from pathlib import Path
from urllib.request import urlopen

URL = (
    "https://raw.githubusercontent.com/mitre-attack/"
    "attack-stix-data/master/enterprise-attack/enterprise-attack-2.1.json"
)


def main() -> None:
    destination = Path("data/attack/enterprise-attack.json")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urlopen(URL, timeout=60) as response:
        data = response.read()
    destination.write_bytes(data)


if __name__ == "__main__":
    main()
