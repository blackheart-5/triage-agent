"""Anthropic tool-use client for live investigation.

This client only receives fixed read-only EvidenceTools.  It does not expose
shell, filesystem writes or arbitrary SQL to the model.
"""

from __future__ import annotations

import json
import os
from typing import Any, cast

from anthropic import Anthropic
from pydantic import ValidationError

from triage_agent.agent.protocol import Finding
from triage_agent.agent.tools import EvidenceTools


class AnthropicClient:
    """Investigate one prompt through Anthropic with a fixed tool allowlist."""

    def __init__(self, tools: EvidenceTools) -> None:
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        model = os.environ.get("TRIAGE_MODEL")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is required for live investigation")
        if not model:
            raise RuntimeError("TRIAGE_MODEL is required for live investigation")
        self.client = Anthropic(api_key=api_key)
        self.model = model
        self.tools = tools

    def investigate(self, prompt: str) -> Finding:
        messages: list[Any] = [{"role": "user", "content": prompt}]
        tool_definitions: list[dict[str, Any]] = [
            {
                "name": "get_record",
                "description": "Read one imported evidence record by evidence ID.",
                "input_schema": {
                    "type": "object",
                    "properties": {"evidence_id": {"type": "string"}},
                    "required": ["evidence_id"],
                },
            },
            {
                "name": "list_connections",
                "description": "List up to 100 imported network connections.",
                "input_schema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
                },
            },
            {
                "name": "list_dns",
                "description": "List up to 100 imported DNS records.",
                "input_schema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
                },
            },
            {
                "name": "list_crypto_assets",
                "description": "List up to 100 imported cryptographic assets.",
                "input_schema": {
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
                },
            },
        ]
        for _ in range(6):
            response = self.client.messages.create(
                model=self.model,
                max_tokens=1200,
                tools=cast(Any, tool_definitions),
                messages=cast(Any, messages),
            )
            tool_calls = [block for block in response.content if block.type == "tool_use"]
            if not tool_calls:
                text = "".join(block.text for block in response.content if block.type == "text")
                try:
                    return Finding.model_validate_json(text)
                except ValidationError as error:
                    raise RuntimeError("LLM did not return the required Finding JSON") from error

            tool_results: list[dict[str, object]] = []
            for call in tool_calls:
                name = call.name
                arguments = call.input if isinstance(call.input, dict) else {}
                if name == "get_record":
                    result: object = self.tools.get_record(str(arguments.get("evidence_id", "")))
                elif name == "list_connections":
                    result = self.tools.list_connections(int(str(arguments.get("limit", 20))))
                elif name == "list_dns":
                    result = self.tools.list_dns(int(str(arguments.get("limit", 20))))
                elif name == "list_crypto_assets":
                    result = self.tools.list_crypto_assets(int(str(arguments.get("limit", 20))))
                else:
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": call.id,
                            "content": json.dumps({"error": "tool not allowed"}),
                            "is_error": True,
                        }
                    )
                    continue
                if name in {
                    "get_record",
                    "list_connections",
                    "list_dns",
                    "list_crypto_assets",
                }:
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": call.id,
                            "content": json.dumps(result, default=str),
                        }
                    )
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})
        raise RuntimeError("LLM did not finish investigation within the tool-call limit")
