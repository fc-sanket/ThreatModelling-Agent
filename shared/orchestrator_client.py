"""
shared/orchestrator_client.py
==============================

The only channel an agent uses to talk to the control plane.

Agents never call each other. Every handoff is a typed JSON POST back to the
orchestrator, which decides what runs next. That constraint is what makes
the pipeline debuggable: there is one place where state changes, and one
log that explains why.

Input arrives as `AGENT_INPUT_JSON` (inline) or `AGENT_INPUT_PATH` (a file,
for payloads too large for an env var — a full DFD plus findings routinely
exceeds what is comfortable to pass inline).
"""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Type

import requests
from pydantic import BaseModel

from shared.schemas import AgentEnvelope, AgentStatus, TokenUsage
from shared.structured_log import emit, error


class OrchestratorClient:
    def __init__(self) -> None:
        self.base_url = os.environ.get("ORCHESTRATOR_URL", "http://orchestrator:8080").rstrip("/")
        self.container_id = os.environ.get("CONTAINER_ID", "")
        self.run_id = os.environ.get("RUN_ID", "")
        self.token = os.environ.get("ORCH_TOKEN", "")

    # ------------------------------------------------------------------
    # Input
    # ------------------------------------------------------------------

    def read_input(self, model: Type[BaseModel]) -> BaseModel:
        """Load and validate this container's work order."""
        raw = os.environ.get("AGENT_INPUT_JSON", "")
        if not raw:
            path = os.environ.get("AGENT_INPUT_PATH", "")
            if path and Path(path).exists():
                raw = Path(path).read_text(encoding="utf-8")
        if not raw:
            raise ValueError("no AGENT_INPUT_JSON or AGENT_INPUT_PATH provided")
        return model.model_validate_json(raw)

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _post(self, path: str, body: dict, attempts: int = 4) -> dict:
        url = f"{self.base_url}{path}"
        last: Exception | None = None
        for attempt in range(attempts):
            try:
                response = requests.post(
                    url, json=body, headers=self._headers(), timeout=60
                )
                if response.status_code < 300:
                    return response.json() if response.content else {}
                # 4xx is our bug — retrying won't help.
                if 400 <= response.status_code < 500:
                    raise RuntimeError(
                        f"{path} rejected: {response.status_code} {response.text[:300]}"
                    )
                last = RuntimeError(f"{path} returned {response.status_code}")
            except requests.RequestException as e:
                last = e
            time.sleep(min(15, 2 ** attempt))
        raise last if last else RuntimeError(f"{path} failed")

    def submit(
        self,
        step: str,
        payload: BaseModel,
        status: AgentStatus = AgentStatus.OK,
        usage: TokenUsage | None = None,
    ) -> dict:
        """Deliver this agent's result and let the orchestrator advance."""
        envelope = AgentEnvelope(
            event_id=f"evt-{uuid.uuid4().hex[:10]}",
            run_id=self.run_id,
            container_id=self.container_id,
            step=step,
            status=status,
            payload=json.loads(payload.model_dump_json()),
            usage=usage or TokenUsage(),
        )
        emit("lifecycle", f"{step} submitting result", subject="submit", step=step)
        return self._post(f"/invoke/{self.container_id}/submit", json.loads(envelope.model_dump_json()))

    def submit_progress(self, step: str, payload: dict) -> None:
        """Mid-run heartbeat. Updates the run record; does NOT advance the
        pipeline — a long sweep should stay visible without the orchestrator
        concluding it has finished."""
        body = {
            "run_id": self.run_id,
            "container_id": self.container_id,
            "step": step,
            "payload": payload,
        }
        try:
            self._post(f"/invoke/{self.container_id}/progress", body, attempts=1)
        except Exception as e:  # progress is best-effort by design
            emit("warning", f"progress post failed: {e}", level="warning", step=step)

    def submit_error(self, step: str, message: str) -> None:
        """Report a typed failure.

        A crashed agent must still produce an envelope. The orchestrator
        needs to distinguish "never started" from "started and failed", and
        only an explicit error envelope gives it that.
        """
        envelope = AgentEnvelope(
            run_id=self.run_id,
            container_id=self.container_id,
            step=step,
            status=AgentStatus.ERROR,
            error=message[:2000],
        )
        try:
            self._post(f"/invoke/{self.container_id}/submit", json.loads(envelope.model_dump_json()))
        except Exception as e:
            error(f"could not report failure to orchestrator: {e}", step=step)
