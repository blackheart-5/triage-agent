"""Phase 0 smoke tests: the package imports, the CLI runs, logging emits JSON."""

from __future__ import annotations

import json
import logging

from typer.testing import CliRunner

import triage_agent
from triage_agent.cli import app
from triage_agent.log import JsonFormatter, get_logger


def test_version_is_set() -> None:
    assert triage_agent.__version__


def test_cli_version() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == triage_agent.__version__


def test_json_formatter_includes_extra_fields() -> None:
    record = logging.LogRecord("triage_agent.x", logging.INFO, __file__, 1, "hello", None, None)
    record.fields = {"tool": "get_connection", "latency_ms": 3}
    out = json.loads(JsonFormatter().format(record))
    assert out["msg"] == "hello"
    assert out["tool"] == "get_connection"
    assert out["latency_ms"] == 3


def test_get_logger_namespaces() -> None:
    assert get_logger("agent.loop").name == "triage_agent.agent.loop"
