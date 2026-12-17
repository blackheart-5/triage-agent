"""LLM interface and typed finding protocol.

The network client is behind this interface so tests use deterministic mock
responses and CI makes no API calls.
"""

from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field


class Finding(BaseModel):
    """A proposed finding from the LLM."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str = Field(min_length=1)
    confirmed: bool
    title: str = Field(min_length=1, max_length=200)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    technique_ids: tuple[str, ...] = Field(default_factory=tuple)
    severity: str = Field(pattern=r"^(low|medium|high|critical)$")


class LLMClient(Protocol):
    """Minimal interface for an agent response."""

    def investigate(self, prompt: str) -> Finding:
        """Return one validated finding proposal."""
