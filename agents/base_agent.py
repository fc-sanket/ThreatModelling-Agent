"""
agents/base_agent.py
=====================

The skeleton every agent container runs. The shape is identical for all
seven:

    1. Read this container's strict-JSON work order, validated against a
       pydantic model (no agent ever parses free text from another agent).
    2. Load whatever methodology it needs from the shared skills/ volume.
    3. Do the work in run().
    4. POST the strict-JSON result back to the orchestrator.
    5. Exit; the orchestrator reaps the container.

A crash inside run() must still produce a typed error envelope rather than
dying silently — the orchestrator has to be able to distinguish "this
container never started" from "it started and failed" from "it succeeded",
and only an explicit envelope carries that distinction.

One rule specific to this system: a refusal from the model is *not* a crash.
Threat modelling is security work, and a safety classifier occasionally
declines one element out of several hundred. Taking the whole run down for
that would be wrong, so `LLMRefusal` is caught here, recorded, and the agent
is allowed to return a partial result that says what was skipped.
"""

from __future__ import annotations

import os
import sys
import traceback
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Type

from pydantic import BaseModel

from shared.llm_service import LLMRefusal
from shared.orchestrator_client import OrchestratorClient
from shared.schemas import AgentStatus, TokenUsage
from shared.structured_log import emit, error, set_step

SKILLS_ROOT = Path(os.environ.get("SKILLS_ROOT", "/app/skills"))


class BaseAgent(ABC):
    step_name: str = "base_agent"          # matches AgentEnvelope.step
    input_model: Type[BaseModel] = BaseModel
    output_model: Type[BaseModel] = BaseModel

    def __init__(self) -> None:
        set_step(self.step_name)
        os.environ.setdefault("AGENT_STEP", self.step_name)
        self.client = OrchestratorClient()
        self.usage = TokenUsage()
        # Elements/passes a refusal or budget cap prevented us from
        # analysing. Carried into the result so the gap is visible.
        self.skipped: list[str] = []

    # ------------------------------------------------------------------
    # Helpers available to every agent
    # ------------------------------------------------------------------

    @staticmethod
    def load_skill(relative_path: str) -> str:
        """Read a prompt/methodology file from the shared skills volume.

        Raises if missing: an agent that runs without its methodology
        quietly degrades into generic security advice, which is the exact
        failure mode this project was built to avoid.
        """
        path = SKILLS_ROOT / relative_path
        if not path.exists():
            raise FileNotFoundError(f"required skill file not found: {path}")
        return path.read_text(encoding="utf-8")

    def note_skipped(self, name: str, reason: str) -> None:
        entry = f"{name}: {reason}"
        if entry not in self.skipped:
            self.skipped.append(entry)
        emit("warning", f"skipped {name}", level="warning", reason=reason)

    def progress(self, message: str, **fields) -> None:
        emit("progress", message, **fields)
        self.client.submit_progress(self.step_name, {"message": message, **fields})

    # ------------------------------------------------------------------
    # Subclass contract
    # ------------------------------------------------------------------

    @abstractmethod
    def run(self, agent_input: BaseModel) -> BaseModel:
        """Do the actual work. Everything else is plumbing."""
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def execute(self) -> None:
        try:
            agent_input = self.client.read_input(self.input_model)
        except Exception as e:  # malformed input — cannot even start
            print(f"[{self.step_name}] failed to read input: {e}", file=sys.stderr)
            error(f"input_error: {e}", step=self.step_name)
            try:
                self.client.submit_error(self.step_name, f"input_error: {e}")
            except Exception:
                pass  # orchestrator unreachable; exit non-zero and let it reconcile
            sys.exit(1)

        run_id = getattr(agent_input, "run_id", "") or ""
        if run_id:
            os.environ["RUN_ID"] = run_id
        emit("lifecycle", f"{self.step_name} started", subject="start", run_id=run_id)

        try:
            output = self.run(agent_input)
        except LLMRefusal as e:
            # The classifiers declined the whole step. That is a real
            # outcome worth reporting precisely, not a stack trace.
            error(
                f"model declined this step ({e.category})",
                step=self.step_name,
                run_id=run_id,
                category=e.category,
            )
            self.client.submit_error(
                self.step_name,
                f"refusal[{e.category}]: {e.explanation or 'no explanation given'}",
            )
            sys.exit(1)
        except Exception as e:
            tb = traceback.format_exc()
            print(f"[{self.step_name}] run() failed:\n{tb}", file=sys.stderr)
            error(str(e), step=self.step_name, run_id=run_id, subject="run_error")
            self.client.submit_error(self.step_name, f"run_error: {e}")
            sys.exit(1)

        emit(
            "lifecycle",
            f"{self.step_name} completed",
            subject="complete",
            run_id=run_id,
            skipped=len(self.skipped),
            cost_usd=round(self.usage.cost_usd, 4),
            llm_calls=self.usage.llm_calls,
        )
        self.client.submit(self.step_name, output, AgentStatus.OK, self.usage)
        print(f"[{self.step_name}] done, result submitted, exiting.")
        sys.exit(0)
