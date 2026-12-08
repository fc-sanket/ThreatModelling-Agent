"""
shared/budget.py
=================

Per-run spending caps, and the rule that makes them safe.

A threat-modeling sweep is a fan-out: every element in the DFD gets its own
exploration loop, and a model that finds an interesting thread will follow
it. Without a ceiling, one pathological subsystem can consume the whole run.

The naive fix — stop the moment a cap is hit — is worse than the problem.
It produces a run that *looks* complete (no error, a report is emitted) but
silently dropped whatever it was working on. A reader has no way to tell a
clean finding of "nothing here" from "we ran out of money mid-element".

So a cap never terminates work outright. It revokes the right to *explore*
and grants one final **grace round**: the element being worked on is told
its budget is gone and asked to report what it has. Everything it reached
is reported; everything it did not is listed by name in
`unreached`, which the run record and the report both carry.

Three counters, three different failure modes:
  * LLM calls  — guards against an element looping on its own output.
  * Tool calls — guards against a model reading an entire repository.
  * Cost       — the only one the user actually feels.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


class BudgetExceeded(Exception):
    """Raised only when a caller asks for work *after* the grace round.

    Hitting a cap is normal and handled; asking for more work once the
    grace round has been spent is a bug in the caller.
    """


@dataclass
class Budget:
    """Tracks one agent's spend against the run's caps."""

    max_llm_calls: int = 40
    max_tool_calls: int = 120
    max_cost_usd: float = 5.0

    llm_calls: int = 0
    tool_calls: int = 0
    cost_usd: float = 0.0

    grace_used: bool = False
    unreached: List[str] = field(default_factory=list)

    # 0 means unlimited for that dimension.
    def _over(self, used: int, cap: int) -> bool:
        return cap > 0 and used >= cap

    @property
    def llm_exhausted(self) -> bool:
        return self._over(self.llm_calls, self.max_llm_calls)

    @property
    def tools_exhausted(self) -> bool:
        return self._over(self.tool_calls, self.max_tool_calls)

    @property
    def cost_exhausted(self) -> bool:
        return self.max_cost_usd > 0 and self.cost_usd >= self.max_cost_usd

    @property
    def exhausted(self) -> bool:
        return self.llm_exhausted or self.tools_exhausted or self.cost_exhausted

    @property
    def exhausted_reason(self) -> str:
        if self.llm_exhausted:
            return f"llm call cap reached ({self.llm_calls}/{self.max_llm_calls})"
        if self.tools_exhausted:
            return f"tool call cap reached ({self.tool_calls}/{self.max_tool_calls})"
        if self.cost_exhausted:
            return f"cost cap reached (${self.cost_usd:.2f}/${self.max_cost_usd:.2f})"
        return ""

    # ------------------------------------------------------------------
    # Accounting
    # ------------------------------------------------------------------

    def record_llm(self, cost_usd: float = 0.0) -> None:
        self.llm_calls += 1
        self.cost_usd = round(self.cost_usd + cost_usd, 6)

    def record_tools(self, count: int = 1) -> None:
        self.tool_calls += count

    def note_unreached(self, name: str) -> None:
        """Record something the budget prevented us from analysing.

        This list is the honesty mechanism: it is surfaced in the run
        record and in the report, so an incomplete sweep reads as
        incomplete rather than as a clean bill of health.
        """
        if name and name not in self.unreached:
            self.unreached.append(name)

    # ------------------------------------------------------------------
    # The grace round
    # ------------------------------------------------------------------

    def may_explore(self) -> bool:
        """True while the agent is still allowed to gather information."""
        return not self.exhausted

    def claim_grace(self) -> bool:
        """Claim the one final reporting round. True if granted.

        Called when `exhausted` is already true: the agent stops exploring
        and makes one last call to write up what it found.
        """
        if self.grace_used:
            return False
        self.grace_used = True
        return True

    def require_capacity(self) -> None:
        if self.exhausted and self.grace_used:
            raise BudgetExceeded(self.exhausted_reason)

    def snapshot(self) -> dict:
        return {
            "llm_calls": self.llm_calls,
            "tool_calls": self.tool_calls,
            "cost_usd": round(self.cost_usd, 4),
            "grace_used": self.grace_used,
            "unreached": list(self.unreached),
            "exhausted_reason": self.exhausted_reason,
        }


def split_for_wave(total: Budget, wave_count: int) -> Budget:
    """Carve a per-wave budget out of a run-level one.

    Waves run concurrently, so each gets an equal slice rather than racing
    for a shared pool — one slow subsystem can't starve the rest.
    """
    n = max(1, wave_count)
    return Budget(
        max_llm_calls=max(4, total.max_llm_calls // n),
        max_tool_calls=max(10, total.max_tool_calls // n),
        max_cost_usd=round(total.max_cost_usd / n, 4) if total.max_cost_usd else 0.0,
    )
