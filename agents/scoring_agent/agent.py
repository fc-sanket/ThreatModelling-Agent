"""
agents/scoring_agent/agent.py
==============================

Grades a completed run against a ground-truth inventory.

This is the only agent permitted to read answer-key material, and it runs
last — after every finding is frozen. That ordering is the whole point of
the oracle wall: a scorer that ran earlier, or a modelling agent that could
read the inventory, would turn the run into a transcription exercise and the
resulting numbers into a tautology.

Optional by design. Most runs have no answer key to grade against — that is
the normal case for a real engagement, where nobody knows the full set of
weaknesses in advance. Scoring exists so the *method* can be measured on
systems where ground truth does exist, and the measurement then transfers.
"""

from __future__ import annotations

from pathlib import Path

from agents.base_agent import BaseAgent
from shared.budget import Budget
from shared.llm_service import LLMService
from shared.scorer import load_ground_truth, render_report, score
from shared.schemas import AgentStatus, ScoringInput, ScoringOutput
from shared.structured_log import emit


class ScoringAgent(BaseAgent):
    step_name = "scoring"
    input_model = ScoringInput
    output_model = ScoringOutput

    def run(self, agent_input: ScoringInput) -> ScoringOutput:  # type: ignore[override]
        truth_path = Path(agent_input.ground_truth_path)
        if not truth_path.exists():
            raise FileNotFoundError(f"ground truth not found: {truth_path}")

        ground_truth = load_ground_truth(truth_path)
        if not agent_input.findings:
            raise ValueError("nothing to score: the run produced no findings")

        emit(
            "lifecycle",
            "scoring run against ground truth",
            subject="score_start",
            run_id=agent_input.run_id,
            ground_truth=len(ground_truth),
            findings=len(agent_input.findings),
        )

        budget = Budget(max_llm_calls=agent_input.max_llm_calls, max_cost_usd=3.0)
        result = score(
            agent_input.findings,
            ground_truth,
            llm=LLMService(),
            budget=budget,
            run_id=agent_input.run_id,
        )

        report = render_report(result, ground_truth, agent_input.findings)
        out_path = truth_path.parent / f"scoring-{agent_input.run_id}.md"
        out_path.write_text(report, encoding="utf-8")

        result.report_path = str(out_path)
        result.status = AgentStatus.OK
        self.usage = result.usage

        emit(
            "lifecycle",
            (
                f"recall {result.recall:.1%} | grounded precision "
                f"{result.grounded_precision:.1%} | plausibility "
                f"{result.plausibility:.1%} | {result.plausible_unmatched} "
                "candidate discoveries"
            ),
            subject="score_done",
            run_id=agent_input.run_id,
        )
        return result


if __name__ == "__main__":
    ScoringAgent().execute()
