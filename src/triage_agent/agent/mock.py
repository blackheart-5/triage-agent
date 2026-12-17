"""Deterministic mock LLM client for tests and evaluation."""

from __future__ import annotations

from triage_agent.agent.protocol import Finding


class MockLLM:
    """Replay one or more prepared findings in order."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = list(findings)
        self.prompts: list[str] = []

    def investigate(self, prompt: str) -> Finding:
        self.prompts.append(prompt)
        if not self.findings:
            raise RuntimeError("mock LLM has no findings left")
        return self.findings.pop(0)
