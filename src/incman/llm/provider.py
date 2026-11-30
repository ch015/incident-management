"""Provider interface for the T3a LLM responder (DESIGN.md §7.3).

A request is a plain dict in the Messages API shape (model, system,
messages, tools, max_tokens). Its key is SHA-256 of its JCS form, which
covers model, parameters, prompt and conversation state at once (§7.3 cache
key). Responses are plain dicts: ``content`` blocks, ``stop_reason`` and
``usage`` with ``input_tokens`` / ``output_tokens``.

Providers:

* ``FixtureProvider``: replays recorded responses by request key. This is what
  tests and samples use; it never touches the network.
* ``CachingProvider``: content-addressed response cache in front of another
  provider; scoring can be rerun from the cache alone.
* ``BudgetedProvider``: stops before a call that could exceed the call,
  token or cost caps. The worst case of a call is its estimated input tokens
  plus ``max_tokens`` of output.
* ``AnthropicProvider`` (``real.py``): opt-in only, see there.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ..core.canon import canonical_bytes


class ProviderError(RuntimeError):
    pass


class FixtureMiss(ProviderError):
    pass


class BudgetExceeded(ProviderError):
    pass


def request_key(request: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(request)).hexdigest()


class Provider(Protocol):
    name: str

    def complete(self, request: dict[str, Any]) -> dict[str, Any]: ...


class FixtureProvider:
    """Replays ``{"request_sha256": ..., "response": ...}`` JSON Lines records."""

    name = "fixture"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.responses: dict[str, dict[str, Any]] = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                self.responses[rec["request_sha256"]] = rec["response"]

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        key = request_key(request)
        if key not in self.responses:
            raise FixtureMiss(f"no recorded response for request {key[:16]}... in {self.path}")
        return self.responses[key]


class RecordingProvider:
    """Wraps a provider and keeps every (key, response) for writing a fixture file."""

    def __init__(self, inner: Provider) -> None:
        self.inner = inner
        self.name = f"recording({inner.name})"
        self.records: list[dict[str, Any]] = []

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        response = self.inner.complete(request)
        self.records.append({"request_sha256": request_key(request), "response": response})
        return response

    def write(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with Path(path).open("w", encoding="utf-8") as fh:
            for rec in self.records:
                fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")


class CachingProvider:
    def __init__(self, inner: Provider, cache_dir: str | Path) -> None:
        self.inner = inner
        self.name = inner.name
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        key = request_key(request)
        path = self.dir / f"{key}.json"
        if path.exists():
            self.hits += 1
            return json.loads(path.read_text(encoding="utf-8"))["response"]
        self.misses += 1
        response = self.inner.complete(request)
        path.write_text(json.dumps({"request_sha256": key, "request": request, "response": response}, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        return response


@dataclass
class Budget:
    max_calls: int
    max_input_tokens: int
    max_output_tokens: int
    max_cost_usd: float
    input_usd_per_mtok: float
    output_usd_per_mtok: float
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    @property
    def cost_usd(self) -> float:
        return (self.input_tokens * self.input_usd_per_mtok + self.output_tokens * self.output_usd_per_mtok) / 1e6

    def check(self, request: dict[str, Any]) -> None:
        est_in = estimate_tokens(request)
        worst_out = int(request.get("max_tokens", 0))
        worst_cost = self.cost_usd + (est_in * self.input_usd_per_mtok + worst_out * self.output_usd_per_mtok) / 1e6
        if self.calls + 1 > self.max_calls:
            raise BudgetExceeded(f"call cap {self.max_calls} reached")
        if self.input_tokens + est_in > self.max_input_tokens:
            raise BudgetExceeded(f"input token cap {self.max_input_tokens} would be exceeded")
        if self.output_tokens + worst_out > self.max_output_tokens:
            raise BudgetExceeded(f"output token cap {self.max_output_tokens} would be exceeded")
        if worst_cost > self.max_cost_usd:
            raise BudgetExceeded(f"cost cap ${self.max_cost_usd} would be exceeded (worst case ${worst_cost:.4f})")

    def add(self, response: dict[str, Any]) -> None:
        usage = response.get("usage") or {}
        self.calls += 1
        self.input_tokens += int(usage.get("input_tokens", 0)) + int(usage.get("cache_read_input_tokens", 0) or 0) + int(usage.get("cache_creation_input_tokens", 0) or 0)
        self.output_tokens += int(usage.get("output_tokens", 0))
        self.log.append({"call": self.calls, "input_tokens": usage.get("input_tokens", 0), "output_tokens": usage.get("output_tokens", 0)})

    def report(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd_at_configured_prices": round(self.cost_usd, 6),
            "caps": {"calls": self.max_calls, "input_tokens": self.max_input_tokens, "output_tokens": self.max_output_tokens, "cost_usd": self.max_cost_usd},
        }


def estimate_tokens(request: dict[str, Any]) -> int:
    """Rough upper estimate: one token per 3 bytes of the JSON request."""
    return len(canonical_bytes(request)) // 3 + 1


class BudgetedProvider:
    def __init__(self, inner: Provider, budget: Budget) -> None:
        self.inner, self.budget = inner, budget
        self.name = inner.name

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        self.budget.check(request)
        response = self.inner.complete(request)
        self.budget.add(response)
        return response
