"""Opt-in real provider: Anthropic Messages API through the official SDK.

Off unless all of these hold, so tests and samples can never reach it:

* ``INCMAN_LLM_ENABLE=1`` in the environment;
* an API key in ``ANTHROPIC_API_KEY`` (read by the SDK; never logged);
* the optional extra is installed: ``uv sync --locked --extra llm``;
* the caller wraps it in ``BudgetedProvider`` with explicit caps (the CLI does).

Status: written against the SDK's documented ``messages.create`` call and not
run in this repository (no paid API calls were made for v0.2) ⚠️. The
response is converted with ``model_dump`` into the plain dict shape the
fixtures use.
"""

from __future__ import annotations

import os
from typing import Any

from .provider import ProviderError

ENABLE_ENV = "INCMAN_LLM_ENABLE"


class AnthropicProvider:
    name = "anthropic"
    real = True

    def __init__(self) -> None:
        if os.environ.get(ENABLE_ENV) != "1":
            raise ProviderError(f"real LLM calls are off; set {ENABLE_ENV}=1 to opt in (and set caps)")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise ProviderError("ANTHROPIC_API_KEY is not set")
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover - depends on the optional extra
            raise ProviderError("install the optional extra: uv sync --locked --extra llm") from exc
        self._client = anthropic.Anthropic()

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:  # pragma: no cover - never run in tests
        kwargs = {k: request[k] for k in ("model", "max_tokens", "messages") if k in request}
        if request.get("system"):
            kwargs["system"] = request["system"]
        if request.get("tools"):
            kwargs["tools"] = request["tools"]
        message = self._client.messages.create(**kwargs)
        data = message.model_dump(mode="json")
        return {"content": data["content"], "stop_reason": data["stop_reason"], "usage": data.get("usage", {}), "model": data.get("model")}
