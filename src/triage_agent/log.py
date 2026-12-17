"""Structured (JSON-lines) logging for the whole package.

Problem: the project bans print() and needs logs a machine can parse (agent traces,
eval runs). Approach: stdlib ``logging`` with a small JSON formatter, so there is no
extra dependency. Extra fields go in ``extra={"fields": {...}}``.
Limitation: no log rotation or async handlers; not needed for a CLI tool.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

_CONFIGURED = False


class JsonFormatter(logging.Formatter):
    """Formats a record as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            payload.update(fields)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure(level: int | str = logging.INFO) -> None:
    """Send JSON logs to stderr. Safe to call more than once."""
    global _CONFIGURED
    root = logging.getLogger("triage_agent")
    root.setLevel(level)
    if not _CONFIGURED:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
        root.propagate = False
        _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the ``triage_agent`` namespace."""
    if not name.startswith("triage_agent"):
        name = f"triage_agent.{name}"
    return logging.getLogger(name)
