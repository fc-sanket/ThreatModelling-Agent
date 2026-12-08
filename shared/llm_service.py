"""
shared/llm_service.py
======================

The only place in this system that talks to a model.

Design notes that are load-bearing rather than incidental:

**Two tiers.** Decomposing a system and synthesising across subsystems is
reasoning-heavy and happens a handful of times per run; applying STRIDE to
one element happens hundreds of times. Running both on the same model means
either overpaying for the sweep or under-powering the architecture work, so
`Tier.WORKER` and `Tier.ARCHITECT` are separate and resolved per call.

**Prompt caching is structural, not an optimisation.** Every element in a
sweep sees the same system prompt and the same methodology skill — easily a
few thousand tokens, repeated once per element. The cache breakpoint sits on
the last system block so tools+system cache together; everything volatile
(the element under analysis) goes in the user turn, after the breakpoint.
Get that order wrong and the cache never hits.

**Refusals are a normal outcome here, not an error.** This is a security
tool, and current models run cyber-domain safety classifiers. A declined
request returns HTTP 200 with `stop_reason: "refusal"` — code that reads
`content[0]` unconditionally breaks on it. Threat modelling is defensive
work and rarely trips them, but "rarely" over hundreds of per-element calls
is not "never", so every response goes through `_extract_text`, which
checks `stop_reason` first and surfaces a refusal as typed, logged, and
non-fatal: one element is skipped, the sweep continues.

**No sampling parameters.** `temperature`, `top_p`, and `top_k` are rejected
by the current models (400). Determinism and variance are both steered
through prompts and `effort`.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import anthropic

from shared.budget import Budget
from shared.schemas import TokenUsage

log = logging.getLogger(__name__)

SKILLS_ROOT = Path(os.environ.get("SKILLS_ROOT", "/app/skills"))


class Tier(str, Enum):
    WORKER = "worker"
    ARCHITECT = "architect"


# Per-million-token prices, used only to enforce the cost cap and to report
# spend. Kept here rather than fetched so a run never depends on a pricing
# endpoint; update alongside model changes.
_PRICES: Dict[str, tuple] = {
    # model id: (input $/MTok, output $/MTok)
    "claude-opus-5": (5.00, 25.00),
    "claude-opus-4-8": (5.00, 25.00),
    "claude-sonnet-5": (3.00, 15.00),
    "claude-sonnet-4-6": (3.00, 15.00),
    "claude-haiku-4-5": (1.00, 5.00),
}

_DEFAULT_WORKER = "claude-sonnet-5"
_DEFAULT_ARCHITECT = "claude-opus-5"


class LLMRefusal(Exception):
    """The model's safety classifiers declined the request.

    Carries the category so a caller can tell a cyber-domain decline from a
    generic one, and so the run record can report precisely what was skipped.
    """

    def __init__(self, category: str, explanation: str = ""):
        self.category = category or "unspecified"
        self.explanation = explanation
        super().__init__(f"model declined ({self.category}): {explanation or 'no explanation'}")


@dataclass
class LLMResponse:
    text: str
    usage: TokenUsage
    stop_reason: str = ""
    raw: Any = None


def _price(model: str) -> tuple:
    for key, value in _PRICES.items():
        if model.startswith(key):
            return value
    return (5.00, 25.00)  # assume Opus-tier rather than under-count


def _cost(model: str, usage: Any) -> float:
    in_price, out_price = _price(model)
    cached = getattr(usage, "cache_read_input_tokens", 0) or 0
    written = getattr(usage, "cache_creation_input_tokens", 0) or 0
    fresh = getattr(usage, "input_tokens", 0) or 0
    out = getattr(usage, "output_tokens", 0) or 0
    # Cache reads bill ~0.1x, writes ~1.25x.
    dollars = (
        fresh * in_price
        + cached * in_price * 0.1
        + written * in_price * 1.25
        + out * out_price
    ) / 1_000_000
    return round(dollars, 6)


def _to_usage(model: str, raw_usage: Any) -> TokenUsage:
    return TokenUsage(
        input_tokens=getattr(raw_usage, "input_tokens", 0) or 0,
        output_tokens=getattr(raw_usage, "output_tokens", 0) or 0,
        cache_read_tokens=getattr(raw_usage, "cache_read_input_tokens", 0) or 0,
        cache_write_tokens=getattr(raw_usage, "cache_creation_input_tokens", 0) or 0,
        llm_calls=1,
        cost_usd=_cost(model, raw_usage),
    )


class LLMService:
    """Thin, opinionated wrapper over the Messages API."""

    def __init__(
        self,
        api_key: str = "",
        worker_model: str = "",
        architect_model: str = "",
        worker_max_tokens: int = 0,
        architect_max_tokens: int = 0,
    ):
        key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        # A bare constructor also resolves an `ant auth login` profile, so an
        # empty key is not necessarily a misconfiguration.
        self.client = anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()

        self.worker_model = worker_model or os.environ.get("TM_WORKER_MODEL", _DEFAULT_WORKER)
        self.architect_model = architect_model or os.environ.get(
            "TM_ARCHITECT_MODEL", _DEFAULT_ARCHITECT
        )
        self.worker_max_tokens = worker_max_tokens or int(
            os.environ.get("TM_WORKER_MAX_TOKENS", "8000")
        )
        self.architect_max_tokens = architect_max_tokens or int(
            os.environ.get("TM_ARCHITECT_MAX_TOKENS", "16000")
        )

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    def model_for(self, tier: Tier) -> str:
        return self.architect_model if tier == Tier.ARCHITECT else self.worker_model

    def max_tokens_for(self, tier: Tier) -> int:
        return (
            self.architect_max_tokens
            if tier == Tier.ARCHITECT
            else self.worker_max_tokens
        )

    # ------------------------------------------------------------------
    # Core call
    # ------------------------------------------------------------------

    def complete(
        self,
        system: str,
        messages: List[dict],
        *,
        tier: Tier = Tier.WORKER,
        effort: str = "high",
        max_tokens: int = 0,
        tools: Optional[Sequence[dict]] = None,
        budget: Optional[Budget] = None,
        cache_system: bool = True,
    ) -> LLMResponse:
        """One Messages API call.

        Streams whenever `max_tokens` is large enough to risk an HTTP
        timeout on a non-streaming request, and uses `get_final_message()`
        so callers never deal with events.
        """
        model = self.model_for(tier)
        tokens = max_tokens or self.max_tokens_for(tier)

        # Cache breakpoint on the last system block: render order is
        # tools -> system -> messages, so this caches tools+system together.
        system_blocks: List[dict] = [{"type": "text", "text": system}]
        if cache_system and len(system) > 2000:
            system_blocks[-1]["cache_control"] = {"type": "ephemeral"}

        kwargs: Dict[str, Any] = {
            "model": model,
            "max_tokens": tokens,
            "system": system_blocks,
            "messages": messages,
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": effort},
        }
        if tools:
            kwargs["tools"] = list(tools)

        response = self._send(kwargs, tokens)
        usage = _to_usage(model, response.usage)
        if budget is not None:
            budget.record_llm(usage.cost_usd)

        return LLMResponse(
            text=self._extract_text(response),
            usage=usage,
            stop_reason=getattr(response, "stop_reason", "") or "",
            raw=response,
        )

    def _send(self, kwargs: Dict[str, Any], tokens: int, attempts: int = 3) -> Any:
        """Issue the request, streaming for large outputs.

        The SDK already retries 429/5xx; this loop exists for the overload
        case where a sweep's concurrency briefly outruns the rate limit and
        a slightly longer backoff is cheaper than failing the element.
        """
        last: Exception | None = None
        for attempt in range(attempts):
            try:
                if tokens > 16000:
                    with self.client.messages.stream(**kwargs) as stream:
                        return stream.get_final_message()
                return self.client.messages.create(**kwargs)
            except anthropic.RateLimitError as e:
                last = e
                time.sleep(min(30, 2 ** attempt * 5))
            except anthropic.APIStatusError as e:
                if e.status_code and e.status_code >= 500:
                    last = e
                    time.sleep(min(20, 2 ** attempt * 3))
                    continue
                raise
        raise last if last else RuntimeError("request failed with no exception recorded")

    @staticmethod
    def _extract_text(response: Any) -> str:
        """Pull assistant text out of a response, refusal-aware.

        `stop_reason` is checked before `content` is touched: on a refusal
        the content list can be empty, so indexing it is a crash rather
        than a graceful skip.
        """
        if getattr(response, "stop_reason", "") == "refusal":
            details = getattr(response, "stop_details", None)
            raise LLMRefusal(
                getattr(details, "category", "") or "",
                getattr(details, "explanation", "") or "",
            )
        parts = [
            block.text
            for block in getattr(response, "content", []) or []
            if getattr(block, "type", "") == "text"
        ]
        return "\n".join(parts).strip()

    # ------------------------------------------------------------------
    # Tool-calling loop
    # ------------------------------------------------------------------

    def run_tool_loop(
        self,
        system: str,
        messages: List[dict],
        tools: Sequence[dict],
        execute: Callable[[str, dict], str],
        *,
        tier: Tier = Tier.WORKER,
        effort: str = "high",
        budget: Optional[Budget] = None,
        max_rounds: int = 25,
        on_round: Optional[Callable[[int, Any], None]] = None,
    ) -> LLMResponse:
        """Drive an explore-then-report loop against the filesystem tools.

        Hand-written rather than delegated to the SDK's tool runner because
        the budget rule in `shared/budget.py` has to sit *inside* the loop:
        when exploration capacity runs out we don't stop, we strip the tools
        and make one final call asking the model to report what it already
        found. A runner that owns the loop can't be told to do that.
        """
        model = self.model_for(tier)
        tokens = self.max_tokens_for(tier)
        convo = list(messages)
        total = TokenUsage()
        final_text = ""
        stop_reason = ""

        for round_index in range(max_rounds):
            exploring = budget is None or budget.may_explore()

            kwargs: Dict[str, Any] = {
                "model": model,
                "max_tokens": tokens,
                "system": [
                    {
                        "type": "text",
                        "text": system,
                        **(
                            {"cache_control": {"type": "ephemeral"}}
                            if len(system) > 2000
                            else {}
                        ),
                    }
                ],
                "messages": convo,
                "thinking": {"type": "adaptive"},
                "output_config": {"effort": effort},
            }
            if exploring:
                kwargs["tools"] = list(tools)

            response = self._send(kwargs, tokens)
            usage = _to_usage(model, response.usage)
            total = total.merge(usage)
            if budget is not None:
                budget.record_llm(usage.cost_usd)
            if on_round is not None:
                on_round(round_index, response)

            stop_reason = getattr(response, "stop_reason", "") or ""

            if stop_reason == "refusal":
                details = getattr(response, "stop_details", None)
                raise LLMRefusal(
                    getattr(details, "category", "") or "",
                    getattr(details, "explanation", "") or "",
                )

            # A server-side tool paused; re-send to resume. No extra user turn.
            if stop_reason == "pause_turn":
                convo.append({"role": "assistant", "content": response.content})
                continue

            tool_uses = [
                b for b in (response.content or []) if getattr(b, "type", "") == "tool_use"
            ]

            if not tool_uses:
                final_text = self._extract_text(response)
                break

            convo.append({"role": "assistant", "content": response.content})

            results = []
            for use in tool_uses:
                output = execute(use.name, dict(use.input or {}))
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": use.id,
                        "content": output or "(no output)",
                    }
                )
            if budget is not None:
                budget.record_tools(len(tool_uses))
            convo.append({"role": "user", "content": results})

            # Capacity just ran out: spend the grace round asking for a
            # write-up instead of letting the loop die mid-exploration.
            if budget is not None and not budget.may_explore() and budget.claim_grace():
                convo.append(
                    {
                        "role": "user",
                        "content": (
                            "Your exploration budget is now spent "
                            f"({budget.exhausted_reason}). Stop investigating and "
                            "report what you have established so far, in the "
                            "required output format. If some areas were left "
                            "unexamined, name them explicitly rather than "
                            "implying they were checked and found clean."
                        ),
                    }
                )

        return LLMResponse(text=final_text, usage=total, stop_reason=stop_reason)

    # ------------------------------------------------------------------
    # Skills
    # ------------------------------------------------------------------

    @staticmethod
    def load_skill(relative_path: str) -> str:
        """Read a methodology file from the shared skills volume.

        Raises loudly when missing: an agent running without its
        methodology silently degrades into generic advice, which is exactly
        the failure this project exists to avoid.
        """
        path = SKILLS_ROOT / relative_path
        if not path.exists():
            raise FileNotFoundError(f"required skill file not found: {path}")
        return path.read_text(encoding="utf-8")
