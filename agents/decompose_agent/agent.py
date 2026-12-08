"""
agents/decompose_agent/agent.py
================================

Answers the first of the four threat-modeling questions: *what are we
building?*

Produces a data flow diagram — actors, processes, data stores, flows, and
the trust boundaries between them. Everything downstream is driven by this
model, which makes it the highest-leverage step in the pipeline: a missed
component is a component that never gets a STRIDE pass, and no amount of
care later recovers it.

Two things here are worth stating because they are easy to get wrong.

**Trust boundaries are the point, not decoration.** STRIDE applied to every
element uniformly produces a flat wall of threats. What makes the output
useful is knowing which flows cross a boundary — unauthenticated to
authenticated, user to admin, edge to data tier — because that is where the
real failures concentrate. The prompt pushes hard on boundary identification
and the schema marks `crosses_boundary` per flow.

**The agent runs under both profiles with the same code but different
inputs.** Under EVIDENCE it has filesystem tools and reads the tree; under
BLIND it is handed architecture documents and no tools at all. The blind
path is not a degraded mode — it is how a real engagement starts, and the
project's methodology requires that client deliverables come from it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from agents.base_agent import BaseAgent
from shared.code_tools import TOOL_SCHEMA, execute_tool, inventory
from shared.llm_json import extract_first_json_object
from shared.llm_service import LLMService, Tier
from shared.mermaid import dfd_to_mermaid
from shared.budget import Budget
from shared.schemas import (
    AgentStatus,
    DecomposeInput,
    DecomposeOutput,
    DfdElement,
    DfdFlow,
    DfdModel,
    ElementType,
    Profile,
    TokenUsage,
    TrustBoundary,
)
from shared.structured_log import emit


class DecomposeAgent(BaseAgent):
    step_name = "decompose"
    input_model = DecomposeInput
    output_model = DecomposeOutput

    def run(self, agent_input: DecomposeInput) -> DecomposeOutput:  # type: ignore[override]
        llm = LLMService()
        budget = Budget(
            max_llm_calls=int(os.environ.get("TM_MAX_LLM_CALLS", "40")),
            max_tool_calls=int(os.environ.get("TM_MAX_TOOL_CALLS", "150")),
            max_cost_usd=float(os.environ.get("TM_MAX_COST_USD", "5")),
        )

        skill = self.load_skill("decompose/prompt.md")
        system = skill.replace("{{PROFILE}}", agent_input.profile.value)

        if agent_input.profile == Profile.BLIND:
            raw = self._decompose_blind(llm, system, agent_input, budget)
        else:
            raw = self._decompose_evidence(llm, system, agent_input, budget)

        dfd = self._parse(raw, agent_input)
        workspace = Path(agent_input.workspace_path)
        dfd_path = workspace / "dfd_model.json"
        dfd_path.write_text(dfd.model_dump_json(indent=2), encoding="utf-8")

        mermaid_path = workspace / "DFD.md"
        mermaid_path.write_text(dfd_to_mermaid(dfd), encoding="utf-8")

        crossings = sum(1 for f in dfd.flows if f.crosses_boundary)
        emit(
            "lifecycle",
            "decomposition complete",
            subject="dfd_built",
            run_id=agent_input.run_id,
            elements=len(dfd.elements),
            flows=len(dfd.flows),
            boundary_crossings=crossings,
        )

        self.usage = self.usage.merge(
            TokenUsage(llm_calls=budget.llm_calls, cost_usd=budget.cost_usd)
        )

        return DecomposeOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            dfd=dfd,
            dfd_path=str(dfd_path),
            mermaid_path=str(mermaid_path),
            element_count=len(dfd.elements),
            flow_count=len(dfd.flows),
            boundary_crossing_count=crossings,
        )

    # ------------------------------------------------------------------
    # Blind: architecture documents, no filesystem access
    # ------------------------------------------------------------------

    def _decompose_blind(
        self, llm: LLMService, system: str, agent_input: DecomposeInput, budget: Budget
    ) -> str:
        chunks = []
        for path in agent_input.doc_paths:
            p = Path(path)
            if not p.exists():
                continue
            # Cap per-document size so one oversized file can't crowd out
            # the rest of the architecture description.
            text = p.read_text(encoding="utf-8", errors="replace")[:60_000]
            chunks.append(f"=== {p.name} ===\n{text}")

        if not chunks:
            raise ValueError("no readable architecture documents for blind decomposition")

        self.progress("decomposing from architecture documents", documents=len(chunks))

        prompt = (
            "Decompose the system described below into a data flow diagram.\n\n"
            + "\n\n".join(chunks)
            + "\n\nReturn the JSON object described in your instructions and nothing else."
        )
        response = llm.complete(
            system,
            [{"role": "user", "content": prompt}],
            tier=Tier.ARCHITECT,
            effort="high",
            budget=budget,
        )
        return response.text

    # ------------------------------------------------------------------
    # Evidence: explore the source tree
    # ------------------------------------------------------------------

    def _decompose_evidence(
        self, llm: LLMService, system: str, agent_input: DecomposeInput, budget: Budget
    ) -> str:
        root = Path(agent_input.source_path)
        if not root.is_dir():
            raise ValueError(f"source_path is not a directory: {root}")

        stats = inventory(root)
        orientation = self._orientation(root, stats)
        self.progress(
            "decomposing from source",
            files=stats["file_count"],
            languages=list(stats["languages"])[:6],
        )

        prompt = (
            "Decompose this codebase into a data flow diagram.\n\n"
            f"{orientation}\n\n"
            "Explore with the provided tools until you can account for every "
            "service, datastore, external actor, and the routes between them. "
            "Deployment manifests (docker-compose, Kubernetes, Terraform), "
            "reverse-proxy configuration, and connection strings tell you more "
            "about topology and trust boundaries than application code does — "
            "start there. When you have the full picture, return the JSON "
            "object described in your instructions and nothing else."
        )

        response = llm.run_tool_loop(
            system,
            [{"role": "user", "content": prompt}],
            TOOL_SCHEMA,
            lambda name, args: execute_tool(root, name, args),
            tier=Tier.ARCHITECT,
            effort="high",
            budget=budget,
            max_rounds=30,
        )
        return response.text

    @staticmethod
    def _orientation(root: Path, stats: dict) -> str:
        """A cheap deterministic map so the model's first tool call isn't
        spent discovering the repository has directories."""
        top: list[str] = []
        for entry in sorted(root.iterdir(), key=lambda p: (p.is_file(), p.name.lower())):
            if entry.name.startswith(".") or entry.name in {"node_modules", "__pycache__"}:
                continue
            top.append(f"{entry.name}/" if entry.is_dir() else entry.name)

        languages = ", ".join(f"{k} x{v}" for k, v in list(stats["languages"].items())[:10])
        return (
            f"Workspace root contains: {', '.join(top[:60])}\n"
            f"Source files: {stats['file_count']} ({languages})"
        )

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------

    def _parse(self, raw: str, agent_input: DecomposeInput) -> DfdModel:
        try:
            data = extract_first_json_object(raw)
        except json.JSONDecodeError as e:
            raise ValueError(f"decomposition did not return parseable JSON: {e}") from e

        elements: list[DfdElement] = []
        # Model-chosen ids are kept so flows can reference them by name.
        by_key: dict[str, str] = {}

        for item in data.get("elements", []) or []:
            try:
                element = DfdElement(
                    element_type=_element_type(item.get("type") or item.get("element_type")),
                    name=str(item.get("name", "")).strip(),
                    description=str(item.get("description", "")),
                    trust_zone=str(item.get("trust_zone", "")),
                    technology=str(item.get("technology", "")),
                    route_prefix=str(item.get("route_prefix", "")),
                    internet_facing=bool(item.get("internet_facing", False)),
                    handles_credentials=bool(item.get("handles_credentials", False)),
                    handles_pii=bool(item.get("handles_pii", False)),
                    handles_payment=bool(item.get("handles_payment", False)),
                    privilege_level=str(item.get("privilege_level", "")),
                    authentication=str(item.get("authentication", "")),
                    evidence_paths=[str(p) for p in (item.get("evidence_paths") or [])],
                )
            except Exception as e:
                emit("warning", f"dropped malformed DFD element: {e}", level="warning")
                continue
            elements.append(element)
            by_key[element.name.lower()] = element.element_id
            if item.get("id"):
                by_key[str(item["id"]).lower()] = element.element_id

        def resolve(ref: str) -> str:
            return by_key.get(str(ref or "").strip().lower(), "")

        flows: list[DfdFlow] = []
        for item in data.get("flows", []) or []:
            source = resolve(item.get("source") or item.get("source_id"))
            target = resolve(item.get("target") or item.get("target_id"))
            if not source or not target:
                emit(
                    "warning",
                    f"dropped flow with unresolved endpoint: {item.get('name', '?')}",
                    level="warning",
                )
                continue
            flows.append(
                DfdFlow(
                    name=str(item.get("name", "")) or "unnamed flow",
                    source_id=source,
                    target_id=target,
                    description=str(item.get("description", "")),
                    protocol=str(item.get("protocol", "")),
                    data_classification=str(item.get("data_classification", "")),
                    authenticated=bool(item.get("authenticated", False)),
                    encrypted=bool(item.get("encrypted", False)),
                    crosses_boundary=bool(item.get("crosses_boundary", False)),
                    boundary_name=str(item.get("boundary", "") or item.get("boundary_name", "")),
                    bidirectional=bool(item.get("bidirectional", False)),
                    evidence_paths=[str(p) for p in (item.get("evidence_paths") or [])],
                )
            )

        boundaries: list[TrustBoundary] = []
        for item in data.get("trust_boundaries", []) or data.get("boundaries", []) or []:
            boundaries.append(
                TrustBoundary(
                    name=str(item.get("name", "")) or "unnamed boundary",
                    description=str(item.get("description", "")),
                    outside_ids=[resolve(r) for r in (item.get("outside") or []) if resolve(r)],
                    inside_ids=[resolve(r) for r in (item.get("inside") or []) if resolve(r)],
                )
            )

        if not elements:
            raise ValueError("decomposition produced no DFD elements")

        return DfdModel(
            title=agent_input.title or str(data.get("title", "")) or "Threat Model",
            description=str(data.get("description", "")),
            profile=agent_input.profile,
            elements=elements,
            flows=flows,
            boundaries=boundaries,
            assumptions=[str(a) for a in (data.get("assumptions") or [])],
            open_questions=[str(q) for q in (data.get("open_questions") or [])],
        )


_TYPE_ALIASES = {
    "process": ElementType.PROCESS,
    "service": ElementType.PROCESS,
    "component": ElementType.PROCESS,
    "store": ElementType.DATA_STORE,
    "datastore": ElementType.DATA_STORE,
    "data_store": ElementType.DATA_STORE,
    "database": ElementType.DATA_STORE,
    "actor": ElementType.EXTERNAL_ACTOR,
    "external_actor": ElementType.EXTERNAL_ACTOR,
    "external": ElementType.EXTERNAL_ACTOR,
    "user": ElementType.EXTERNAL_ACTOR,
    "boundary": ElementType.TRUST_BOUNDARY,
    "trust_boundary": ElementType.TRUST_BOUNDARY,
}


def _element_type(value) -> ElementType:
    key = str(value or "process").strip().lower().replace("-", "_")
    return _TYPE_ALIASES.get(key, ElementType.PROCESS)


if __name__ == "__main__":
    DecomposeAgent().execute()
