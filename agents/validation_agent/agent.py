"""
agents/validation_agent/agent.py
=================================

The gate between "a model said this" and "this goes in a report".

Four things happen here, in this order, and the order matters:

1. **Evidence verification.** Every citation is re-derived from the file on
   disk. A model is very good at producing a plausible path, a plausible
   line number, and a plausible-looking snippet for a weakness that is real
   in general and absent from *this* codebase. The finding reads perfectly;
   the citation is fiction. Nobody notices until an engineer opens the file
   and the line isn't there — at which point the whole report is suspect.
   Checking is cheap; the credibility it protects is not.

2. **Demotion, not deletion.** An unverified citation does not kill the
   finding — the threat may well be real, it just hasn't earned the stronger
   claim. It drops from evidence-backed to reasoned and keeps its place.
   Deleting it would hide a real threat because the model mis-transcribed a
   line number.

3. **Deduplication.** The sweep and the blind-spot passes look at the same
   system from different angles, so the same weakness legitimately arrives
   twice. Merging is what keeps the finding count honest; left alone, the
   report looks padded and the reader discounts all of it.

4. **Profile enforcement.** The last checkpoint before rendering. Blind
   findings are stripped of citations and re-linted; anything still carrying
   source-level detail is held back rather than published. This is the
   mechanical guard against repeating a mistake this project already made
   once — shipping a "threat model" that was really a restatement of
   known bugs.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

from agents.base_agent import BaseAgent
from shared import risk
from shared.budget import Budget
from shared.evidence import summarise, verify_evidence
from shared.llm_service import LLMService
from shared.profiles import enforce_profile
from shared.schemas import (
    AgentStatus,
    Finding,
    MergeGroup,
    Profile,
    Provenance,
    TokenUsage,
    ValidationInput,
    ValidationOutput,
)
from shared.structured_log import emit


class ValidationAgent(BaseAgent):
    step_name = "validation"
    input_model = ValidationInput
    output_model = ValidationOutput

    def run(self, agent_input: ValidationInput) -> ValidationOutput:  # type: ignore[override]
        findings = list(agent_input.findings)
        if not findings:
            return ValidationOutput(
                run_id=agent_input.run_id,
                status=AgentStatus.OK,
                findings=[],
            )

        budget = Budget(
            max_llm_calls=agent_input.max_llm_calls,
            max_cost_usd=float(os.environ.get("TM_MAX_COST_USD", "5")),
        )

        root = Path(agent_input.source_path) if agent_input.source_path else None

        # --- 1. verify citations ---------------------------------------
        verified_count, demoted = self._verify(findings, root, agent_input.profile)

        # --- 2. deduplicate --------------------------------------------
        merge_groups, survivors = self._dedupe(findings)

        # --- 3. normalise ratings --------------------------------------
        for finding in survivors:
            # Recompute `overall` from the axes so a model that supplied an
            # inconsistent triple cannot smuggle a severity past the matrix.
            finding.risk.overall = finding.risk.overall.__class__(
                finding.risk.derive(finding.risk.likelihood, finding.risk.impact).value
            )

        # --- 4. enforce the profile ------------------------------------
        clean, violations = enforce_profile(survivors, agent_input.profile)
        held_back = [f.finding_id for f in survivors if f.finding_id not in {c.finding_id for c in clean}]

        ranked = risk.rank(clean)

        emit(
            "lifecycle",
            "validation complete",
            subject="validated",
            run_id=agent_input.run_id,
            input_count=len(findings),
            merged=sum(len(g.merge_ids) for g in merge_groups),
            held_back=len(held_back),
            verified_citations=verified_count,
            demoted=demoted,
        )

        reasons: Dict[str, str] = {}
        for fid in held_back:
            reasons[fid] = "withheld: profile lint violation (see profile_violations)"

        self.usage = TokenUsage(llm_calls=budget.llm_calls, cost_usd=budget.cost_usd)

        return ValidationOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            findings=ranked,
            merge_groups=merge_groups,
            rejected_ids=held_back,
            reject_reasons=reasons,
            evidence_stripped_count=demoted,
            profile_violations=violations,
            usage=self.usage,
        )

    # ------------------------------------------------------------------

    def _verify(self, findings: List[Finding], root, profile: Profile) -> tuple:
        """Check every citation against the real file. Returns (verified, demoted)."""
        if profile == Profile.BLIND or root is None or not root.is_dir():
            # Blind findings carry no citations by construction; anything
            # that does is caught by the lint gate in step 4.
            return 0, 0

        verified_total = 0
        demoted = 0

        for finding in findings:
            if not finding.evidence:
                continue
            finding.evidence = verify_evidence(root, finding.evidence)
            good = sum(1 for e in finding.evidence if e.verified)
            verified_total += good

            if good == 0 and finding.provenance == Provenance.EVIDENCE_BACKED:
                finding.provenance = Provenance.REASONED
                demoted += 1
                emit(
                    "warning",
                    f"demoted to reasoned (no verifiable citation): {finding.title[:80]}",
                    level="warning",
                    finding_id=finding.finding_id,
                    evidence=summarise(finding.evidence),
                )

        return verified_total, demoted

    def _dedupe(self, findings: List[Finding]) -> tuple:
        """Merge near-identical findings, preserving the link between them."""
        pairs = risk.find_duplicates(findings)
        if not pairs:
            return [], findings

        by_keep: Dict[str, List[str]] = {}
        dropped: set = set()
        for keep_id, drop_id, score in pairs:
            by_keep.setdefault(keep_id, []).append(drop_id)
            dropped.add(drop_id)

        index = {f.finding_id: f for f in findings}
        groups: List[MergeGroup] = []
        for keep_id, merge_ids in by_keep.items():
            keeper = index.get(keep_id)
            if keeper is None:
                continue
            # Record the merge on the surviving finding so a reader can see
            # that two passes converged rather than that one was discarded.
            for merged_id in merge_ids:
                merged = index.get(merged_id)
                if merged and merged.source_pass != keeper.source_pass:
                    note = (
                        f"Also surfaced independently by the "
                        f"{merged.source_pass.replace('_', ' ')} pass."
                    )
                    if note not in keeper.technical_rationale:
                        keeper.technical_rationale = (
                            f"{keeper.technical_rationale}\n\n{note}".strip()
                        )
                if merged:
                    keeper.related_finding_ids.append(merged_id)
            groups.append(
                MergeGroup(
                    keep_id=keep_id,
                    merge_ids=merge_ids,
                    reason="same element and STRIDE category with high text overlap",
                )
            )

        survivors = [f for f in findings if f.finding_id not in dropped]
        return groups, survivors


if __name__ == "__main__":
    ValidationAgent().execute()
