"""
agents/blindspot_agent/agent.py
================================

Eight targeted passes aimed at what a STRIDE sweep reproducibly misses.

This agent is the reason the tool exists rather than being a wrapper around
a single prompt. A plain STRIDE sweep is systematic about *components* and
blind in specific, predictable ways — and the predictability is the useful
part: the gaps were forecast before a measurement run, and the measurement
confirmed exactly those gaps. They are not random noise to be absorbed by
trying harder; they are structural properties of the method:

  * STRIDE models components, so a bug in a *state machine* has no element
    to hang off.
  * STRIDE has no concurrency category at all, so a read-then-write race
    surfaces only if the reviewer already thought to ask.
  * A DFD draws one flow per source→sink, so a value that is harmless when
    written and dangerous when later read looks like two unrelated flows.
  * A framework protection that is off by default has no architectural
    signature whatsoever.

Each pass below targets one of those classes directly, with its own
methodology file and its own success criterion. They run *after* the sweep
and are given its findings, so re-discovering the same issue from a
different angle is recognised as agreement rather than reported twice.

A pass that genuinely does not apply — a concurrency pass on a stateless
static site — reports that and is recorded as skipped with its reason.
Silence and "not applicable" must not look the same in the output.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

from agents.base_agent import BaseAgent
from shared.budget import Budget
from shared.code_tools import TOOL_SCHEMA, execute_tool
from shared.finding_parse import dedupe_against, parse_findings
from shared.llm_service import LLMRefusal, LLMService, Tier
from shared.schemas import (
    AgentStatus,
    BlindspotInput,
    BlindspotOutput,
    BlindspotPass,
    DfdModel,
    Finding,
    Profile,
    TokenUsage,
)
from shared.structured_log import emit

# Each pass maps to its methodology file and a one-line framing used in the
# prompt. The framing is what orients the model before it reads the skill.
_PASSES: Dict[BlindspotPass, tuple] = {
    BlindspotPass.STATE_MACHINE: (
        "blindspots/state_machine.md",
        "Find lifecycle and workflow transitions that are not guarded.",
    ),
    BlindspotPass.CONCURRENCY: (
        "blindspots/concurrency.md",
        "Find read-then-write sequences on shared mutable state that can be raced.",
    ),
    BlindspotPass.SECOND_ORDER: (
        "blindspots/second_order.md",
        "Find values that are safe when stored and dangerous when later consumed.",
    ),
    BlindspotPass.FRAMEWORK_DEFAULTS: (
        "blindspots/framework_defaults.md",
        "Find protections this stack does NOT provide by default and nobody added.",
    ),
    BlindspotPass.NARROW_ENDPOINT: (
        "blindspots/narrow_endpoint.md",
        "Sweep individual routes against a bug-class checklist with no architectural tell.",
    ),
    BlindspotPass.DEPENDENCY: (
        "blindspots/dependency.md",
        "Find pinned dependency versions with known-vulnerable ranges.",
    ),
    BlindspotPass.CLIENT_SIDE: (
        "blindspots/client_side.md",
        "Find weaknesses in code that ships to the browser.",
    ),
    BlindspotPass.BUSINESS_RULE: (
        "blindspots/business_rule.md",
        "Find business decisions made from values the client controls.",
    ),
}

# Passes that cannot produce an honest result without reading code. Under the
# blind profile they are skipped with a reason rather than guessed at — a
# dependency-version finding inferred from an architecture document would be
# fabrication, and it would also leak source-level detail into a client
# deliverable, which the profile forbids outright.
_REQUIRES_SOURCE = {
    BlindspotPass.DEPENDENCY,
    BlindspotPass.CLIENT_SIDE,
    BlindspotPass.SECOND_ORDER,
}


class BlindspotAgent(BaseAgent):
    step_name = "blindspot"
    input_model = BlindspotInput
    output_model = BlindspotOutput

    def run(self, agent_input: BlindspotInput) -> BlindspotOutput:  # type: ignore[override]
        llm = LLMService()
        dfd = self._load_dfd(agent_input)

        budget = Budget(
            max_llm_calls=agent_input.max_llm_calls,
            max_tool_calls=agent_input.max_tool_calls,
            max_cost_usd=float(os.environ.get("TM_MAX_COST_USD", "5")),
        )

        root = Path(agent_input.source_path) if agent_input.source_path else None
        has_source = bool(root and root.is_dir())

        requested = agent_input.passes or list(BlindspotPass)
        findings: List[Finding] = []
        ran: List[BlindspotPass] = []
        skipped: List[BlindspotPass] = []
        reasons: Dict[str, str] = {}
        known_titles = list(agent_input.known_titles)

        for pass_name in requested:
            if pass_name in _REQUIRES_SOURCE and not has_source:
                skipped.append(pass_name)
                reasons[pass_name.value] = (
                    "requires source access; cannot be answered honestly from "
                    "architecture documents alone"
                )
                emit(
                    "warning",
                    f"skipping {pass_name.value}: no source access",
                    level="warning",
                )
                continue

            if not budget.may_explore() and budget.grace_used:
                skipped.append(pass_name)
                reasons[pass_name.value] = f"budget exhausted: {budget.exhausted_reason}"
                budget.note_unreached(pass_name.value)
                continue

            self.progress(f"blind-spot pass: {pass_name.value}", pass_name=pass_name.value)

            try:
                new = self._run_pass(
                    llm, agent_input, pass_name, dfd, budget, root, has_source, known_titles
                )
            except FileNotFoundError as e:
                # A missing methodology file is a deployment problem, not a
                # finding. Fail loudly for that pass rather than running it
                # with no methodology.
                skipped.append(pass_name)
                reasons[pass_name.value] = f"methodology file missing: {e}"
                emit("error", f"{pass_name.value}: {e}", level="error")
                continue
            except LLMRefusal as e:
                skipped.append(pass_name)
                reasons[pass_name.value] = f"model declined ({e.category})"
                self.note_skipped(pass_name.value, f"model declined ({e.category})")
                continue
            except Exception as e:
                skipped.append(pass_name)
                reasons[pass_name.value] = f"pass error: {e}"
                self.note_skipped(pass_name.value, f"pass error: {e}")
                continue

            ran.append(pass_name)
            findings.extend(new)
            known_titles.extend(f.title for f in new)
            emit(
                "finding",
                f"{pass_name.value}: {len(new)} new threat(s)",
                pass_name=pass_name.value,
                count=len(new),
            )

        self.usage = TokenUsage(llm_calls=budget.llm_calls, cost_usd=budget.cost_usd)

        return BlindspotOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            findings=findings,
            passes_run=ran,
            passes_skipped=skipped,
            skip_reasons=reasons,
            usage=self.usage,
        )

    # ------------------------------------------------------------------

    def _run_pass(
        self,
        llm: LLMService,
        agent_input: BlindspotInput,
        pass_name: BlindspotPass,
        dfd: DfdModel | None,
        budget: Budget,
        root,
        has_source: bool,
        known_titles: List[str],
    ) -> List[Finding]:
        skill_path, framing = _PASSES[pass_name]
        methodology = self.load_skill(skill_path)
        shared_rules = self.load_skill("blindspots/shared.md")

        system = (
            shared_rules.replace("{{PROFILE}}", agent_input.profile.value)
            + "\n\n---\n\n"
            + methodology
        )

        prompt_parts = [f"## Objective\n\n{framing}"]

        if dfd:
            prompt_parts.append(f"## System model\n\n{_dfd_summary(dfd)}")

        if known_titles:
            # Capped: the point is to prevent re-reporting, not to re-read the
            # whole prior pass.
            listed = "\n".join(f"- {t}" for t in known_titles[:60])
            prompt_parts.append(
                "## Already reported by earlier passes\n\n"
                f"{listed}\n\n"
                "Do not re-report these. If your analysis lands on the same "
                "underlying weakness, that is agreement between passes, not a "
                "second finding — skip it and look for what the earlier pass "
                "could not have seen."
            )

        prompt_parts.append(
            "Apply the methodology above. If this system genuinely has nothing "
            "in this class — and that is a legitimate finding — return an empty "
            "array and say why in the `note` field rather than manufacturing a "
            "weak finding to justify the pass.\n\n"
            "Return the JSON array described in your instructions and nothing else."
        )
        prompt = "\n\n".join(prompt_parts)

        if has_source:
            response = llm.run_tool_loop(
                system,
                [{"role": "user", "content": prompt}],
                TOOL_SCHEMA,
                lambda name, args: execute_tool(root, name, args),
                tier=Tier.WORKER,
                effort="xhigh",  # these passes are the hard, non-obvious ones
                budget=budget,
                max_rounds=18,
            )
        else:
            response = llm.complete(
                system,
                [{"role": "user", "content": prompt}],
                tier=Tier.WORKER,
                effort="xhigh",
                budget=budget,
            )

        parsed = parse_findings(
            response.text,
            run_id=agent_input.run_id,
            profile=agent_input.profile,
            source_pass=pass_name.value,
            dfd=dfd,
        )
        return dedupe_against(parsed, known_titles)

    @staticmethod
    def _load_dfd(agent_input: BlindspotInput) -> DfdModel | None:
        if agent_input.dfd is not None:
            return agent_input.dfd
        if agent_input.dfd_path and Path(agent_input.dfd_path).exists():
            return DfdModel.model_validate_json(
                Path(agent_input.dfd_path).read_text(encoding="utf-8")
            )
        return None


def _dfd_summary(dfd: DfdModel) -> str:
    """A compact model summary.

    These passes reason across the whole system rather than about one
    element, so they get breadth instead of the per-element depth the
    STRIDE sweep receives.
    """
    lines: List[str] = []
    for element in dfd.in_scope_elements():
        bits = [f"- **{element.name}** ({element.element_type.value})"]
        if element.technology:
            bits.append(f" — {element.technology}")
        if element.route_prefix:
            bits.append(f" at `{element.route_prefix}`")
        if element.trust_zone:
            bits.append(f" [zone: {element.trust_zone}]")
        if element.authentication:
            bits.append(f" [auth: {element.authentication}]")
        lines.append("".join(bits))
        if element.description:
            lines.append(f"    {element.description}")

    crossings = [f for f in dfd.flows if f.crosses_boundary]
    if crossings:
        lines.append("")
        lines.append("Trust boundary crossings:")
        for flow in crossings:
            source = dfd.element_by_id(flow.source_id)
            target = dfd.element_by_id(flow.target_id)
            lines.append(
                f"- {source.name if source else '?'} -> "
                f"{target.name if target else '?'}: {flow.name} "
                f"({flow.boundary_name or 'unnamed boundary'}"
                f"{', unauthenticated' if not flow.authenticated else ''})"
            )

    return "\n".join(lines)


if __name__ == "__main__":
    BlindspotAgent().execute()
