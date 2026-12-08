"""
agents/stride_agent/agent.py
=============================

The baseline sweep: every in-scope DFD element against every STRIDE category
that applies to its type.

Two design choices carry most of the weight.

**The category list comes from code, not from the prompt.** The per-element
matrix lives in `shared/stride_taxonomy.py`, and the wave item arrives with
its categories already decided. A prompt that says "apply all six STRIDE
categories" gets five on a bad day and invents a Repudiation threat against
a data flow on a worse one. Deciding in code makes completeness a property
of the system rather than of the model's memory, and keeps the sweep from
generating nonsense for element types where a category is meaningless.

**One element per call.** Batching several elements into one prompt is
cheaper and measurably worse: the model spends its attention on whichever
element looks most interesting and gives the rest a sentence each. Per-
element calls also mean a refusal or a parse failure costs one element
rather than the batch — and because they are independent, the orchestrator
can run several of these containers concurrently.

This agent reproduces roughly the recall a careful architectural pass
achieves. It is not meant to be the whole answer; the blind-spot passes
exist because this sweep has documented, predictable gaps.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from agents.base_agent import BaseAgent
from shared.budget import Budget, split_for_wave
from shared.code_tools import TOOL_SCHEMA, execute_tool
from shared.finding_parse import parse_findings
from shared.llm_service import LLMRefusal, LLMService, Tier
from shared.schemas import (
    AgentStatus,
    DfdModel,
    ElementType,
    Finding,
    Profile,
    StrideInput,
    StrideOutput,
    TokenUsage,
)
from shared.stride_taxonomy import DEFINITIONS, PROPERTY
from shared.structured_log import emit


class StrideAgent(BaseAgent):
    step_name = "stride"
    input_model = StrideInput
    output_model = StrideOutput

    def run(self, agent_input: StrideInput) -> StrideOutput:  # type: ignore[override]
        llm = LLMService()
        dfd = self._load_dfd(agent_input)

        budget = Budget(
            max_llm_calls=agent_input.max_llm_calls,
            max_tool_calls=agent_input.max_tool_calls,
            max_cost_usd=float(os.environ.get("TM_MAX_COST_USD", "5")),
        )

        system_base = self.load_skill("stride/prompt.md")
        root = Path(agent_input.source_path) if agent_input.source_path else None
        use_tools = agent_input.profile == Profile.EVIDENCE and root and root.is_dir()

        findings: List[Finding] = []
        covered: List[str] = []
        unreached: List[str] = []

        for index, item in enumerate(agent_input.wave):
            if not budget.may_explore() and budget.grace_used:
                # Capacity is gone and the grace round already spent. Name
                # what we never got to rather than letting the gap pass as
                # a clean result.
                unreached.append(item.element_name)
                budget.note_unreached(item.element_name)
                continue

            element = dfd.element_by_id(item.element_id) if dfd else None
            self.progress(
                f"STRIDE sweep {index + 1}/{len(agent_input.wave)}: {item.element_name}",
                element=item.element_name,
                categories=[c.value for c in item.categories],
            )

            try:
                element_findings = self._sweep_element(
                    llm, system_base, agent_input, item, element, dfd, budget, root, use_tools
                )
            except LLMRefusal as e:
                # One element declined is not a failed run.
                self.note_skipped(item.element_name, f"model declined ({e.category})")
                unreached.append(item.element_name)
                continue
            except Exception as e:
                self.note_skipped(item.element_name, f"analysis error: {e}")
                unreached.append(item.element_name)
                continue

            findings.extend(element_findings)
            covered.append(item.element_name)
            emit(
                "finding",
                f"{item.element_name}: {len(element_findings)} threat(s)",
                element=item.element_name,
                count=len(element_findings),
            )

        self.usage = TokenUsage(llm_calls=budget.llm_calls, cost_usd=budget.cost_usd)

        return StrideOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            wave_index=agent_input.wave_index,
            findings=findings,
            elements_covered=covered,
            elements_unreached=unreached,
            usage=self.usage,
        )

    # ------------------------------------------------------------------
    # Per-element analysis
    # ------------------------------------------------------------------

    def _sweep_element(
        self,
        llm: LLMService,
        system_base: str,
        agent_input: StrideInput,
        item,
        element,
        dfd,
        budget: Budget,
        root,
        use_tools: bool,
    ) -> List[Finding]:
        system = (
            system_base.replace("{{PROFILE}}", agent_input.profile.value)
            .replace("{{PROFILE_RULES}}", _profile_rules(agent_input.profile))
        )

        category_block = "\n".join(
            f"- **{c.value}** (attacks {PROPERTY[c]}): {DEFINITIONS[c]}"
            for c in item.categories
        )

        context = _element_context(element, dfd, item.element_type)
        prompt = (
            f"## Element under analysis\n\n{context}\n\n"
            f"## Categories to apply\n\n{category_block}\n\n"
            "Work through each category above in order. For each, decide "
            "whether a credible threat exists against *this* element given "
            "its role, its trust zone, and the flows that touch it. A "
            "category with no credible threat is a valid outcome — say so by "
            "omitting it rather than inventing something to fill the slot.\n\n"
            "Return the JSON array described in your instructions and nothing else."
        )

        if use_tools:
            response = llm.run_tool_loop(
                system,
                [{"role": "user", "content": prompt}],
                TOOL_SCHEMA,
                lambda name, args: execute_tool(root, name, args),
                tier=Tier.WORKER,
                effort="high",
                budget=budget,
                max_rounds=12,
            )
        else:
            response = llm.complete(
                system,
                [{"role": "user", "content": prompt}],
                tier=Tier.WORKER,
                effort="high",
                budget=budget,
            )

        return parse_findings(
            response.text,
            run_id=agent_input.run_id,
            profile=agent_input.profile,
            source_pass="stride",
            dfd=dfd,
            default_element_id=item.element_id,
            default_element_name=item.element_name,
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _load_dfd(agent_input: StrideInput) -> DfdModel | None:
        if agent_input.dfd is not None:
            return agent_input.dfd
        if agent_input.dfd_path and Path(agent_input.dfd_path).exists():
            return DfdModel.model_validate_json(
                Path(agent_input.dfd_path).read_text(encoding="utf-8")
            )
        return None


def _profile_rules(profile: Profile) -> str:
    """The profile's rules, injected into the prompt.

    Stated in the prompt as well as enforced in code, because a model that
    knows it is writing for a client writes differently from one told to
    sanitise afterwards — and the lint gate can only delete, not rephrase.
    """
    if profile == Profile.BLIND:
        return (
            "You are working from architecture and design information only. "
            "You have NOT seen source code and must not imply that you have.\n"
            "- Write conditionally: 'if input is not parameterised...', "
            "'could potentially...', 'unless the framework enforces...'.\n"
            "- Never cite a file path, a line number, a function name, or a "
            "payload. Never name a scanning or exploitation tool.\n"
            "- Do not assert that a vulnerability exists. Describe the threat "
            "and the condition under which it would be realised."
        )
    return (
        "You have read access to the source tree. Investigate before "
        "asserting.\n"
        "- Cite file paths and line numbers for every claim, and quote the "
        "specific lines you are relying on. A citation you did not read in "
        "this session will be rejected by the verifier.\n"
        "- Distinguish what the code actually does from what it might do. If "
        "a control exists but is weak, say which control and how it is weak.\n"
        "- If you could not confirm something, mark it as unconfirmed rather "
        "than asserting it."
    )


def _element_context(element, dfd, element_type: ElementType) -> str:
    """Everything the model needs about one element, including its edges.

    The flows are the important half. An element in isolation invites
    generic threats; an element plus 'this unauthenticated flow crosses
    into it from the internet' invites the real one.
    """
    if element is None:
        return f"Unknown element of type {element_type.value}."

    lines = [
        f"**{element.name}** ({element.element_type.value})",
        f"- Description: {element.description or 'not described'}",
        f"- Trust zone: {element.trust_zone or 'unspecified'}",
        f"- Technology: {element.technology or 'unspecified'}",
    ]
    if element.route_prefix:
        lines.append(f"- Route prefix: {element.route_prefix}")
    if element.authentication:
        lines.append(f"- Authentication: {element.authentication}")
    if element.privilege_level:
        lines.append(f"- Privilege level: {element.privilege_level}")

    attributes = []
    if element.internet_facing:
        attributes.append("internet-facing")
    if element.handles_credentials:
        attributes.append("handles credentials")
    if element.handles_pii:
        attributes.append("handles PII")
    if element.handles_payment:
        attributes.append("handles payment data")
    if attributes:
        lines.append(f"- Attributes: {', '.join(attributes)}")

    if dfd:
        inbound = [f for f in dfd.flows if f.target_id == element.element_id]
        outbound = [f for f in dfd.flows if f.source_id == element.element_id]

        def describe(flow, other_id: str, direction: str) -> str:
            other = dfd.element_by_id(other_id)
            bits = [
                f"  - {direction} {other.name if other else '?'}: {flow.name}"
            ]
            meta = []
            if flow.protocol:
                meta.append(flow.protocol)
            if flow.data_classification:
                meta.append(flow.data_classification)
            meta.append("authenticated" if flow.authenticated else "unauthenticated")
            meta.append("encrypted" if flow.encrypted else "cleartext")
            if flow.crosses_boundary:
                meta.append(f"CROSSES BOUNDARY: {flow.boundary_name or 'unnamed'}")
            bits.append(f" [{', '.join(meta)}]")
            return "".join(bits)

        if inbound:
            lines.append("- Inbound flows:")
            lines.extend(describe(f, f.source_id, "from") for f in inbound)
        if outbound:
            lines.append("- Outbound flows:")
            lines.extend(describe(f, f.target_id, "to") for f in outbound)

    return "\n".join(lines)


if __name__ == "__main__":
    StrideAgent().execute()
