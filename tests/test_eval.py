"""Tests for the reproducible scenario evaluation."""

from __future__ import annotations

from pathlib import Path

from eval.run_eval import run_scenarios


def test_labeled_scenarios_match_exactly() -> None:
    root = Path(__file__).resolve().parents[1]
    results = run_scenarios(root / "data" / "scenarios")
    assert results["scenario_count"] == 5
    assert results["exact_match_count"] == 5
    assert results["exact_match_rate"] == 1.0
    assert results["fp"] == 0
    assert results["fn"] == 0
