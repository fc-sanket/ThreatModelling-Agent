"""
orchestrator/main.py
=====================

The control plane's HTTP surface.

Two kinds of route:

  * **operator-facing** — start a run, read its state, read its findings.
  * **agent-facing** — `/invoke/{container_id}/submit` and `/progress`,
    the only way a result re-enters the system.

Internal by design. Authentication, validation, and anything user-facing
belong at the gateway (`app.py`); this service assumes its callers are
already inside the platform network.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from orchestrator.control_loop import ControlLoop
from orchestrator.docker_manager import DockerManager
from orchestrator.state_store import StateStore
from shared.profiles import assert_run_inputs
from shared.schemas import RunConfig
from shared.structured_log import emit, set_step

store: StateStore
docker: DockerManager
loop: ControlLoop


@asynccontextmanager
async def lifespan(app: FastAPI):
    global store, docker, loop
    set_step("orchestrator")
    store = StateStore()
    docker = DockerManager()
    loop = ControlLoop(store, docker)
    emit("lifecycle", "orchestrator ready", subject="startup")
    yield
    emit("lifecycle", "orchestrator shutting down", subject="shutdown")


app = FastAPI(title="fc-agentic-threatmodel orchestrator", lifespan=lifespan)


class StartRunRequest(BaseModel):
    config: RunConfig


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "runtime": docker.mode, "persistent": store.db is not None}


# ---------------------------------------------------------------------------
# Operator-facing
# ---------------------------------------------------------------------------

@app.post("/model")
def start_run(request: StartRunRequest) -> dict:
    """Start a threat-modeling run."""
    try:
        # The profile wall, checked before anything is spawned. A blind run
        # given a source path is rejected here rather than discovered later.
        assert_run_inputs(request.config)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    run_id = loop.start_run(request.config)
    return {"run_id": run_id, "status": "running"}


@app.get("/runs")
def list_runs(limit: int = 50) -> dict:
    return {"runs": store.list_runs(limit)}


@app.get("/runs/{run_id}")
def get_run(run_id: str) -> dict:
    record = store.get_run(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown run: {run_id}")
    pad = store.get_pad(run_id)
    return {
        "run": record.model_dump(),
        "coverage": pad.get("coverage", {}),
        "last_progress": pad.get("last_progress", {}),
    }


@app.get("/runs/{run_id}/findings")
def get_findings(run_id: str) -> dict:
    if store.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail=f"unknown run: {run_id}")
    findings = store.get_findings(run_id)
    return {
        "run_id": run_id,
        "count": len(findings),
        "findings": [f.model_dump() for f in findings],
    }


@app.post("/runs/{run_id}/stop")
def stop_run(run_id: str) -> dict:
    record = store.get_run(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown run: {run_id}")
    store.update_run(run_id, status="stopped", current_step="")
    emit("lifecycle", "run stopped by operator", subject="run_stop", run_id=run_id)
    return {"run_id": run_id, "status": "stopped"}


# ---------------------------------------------------------------------------
# Agent-facing
# ---------------------------------------------------------------------------

@app.post("/invoke/{container_id}/submit")
def submit(container_id: str, envelope: Dict[str, Any]) -> dict:
    """Ingest an agent result and advance the pipeline."""
    envelope.setdefault("container_id", container_id)
    return loop.handle_result(envelope)


@app.post("/invoke/{container_id}/progress")
def progress(container_id: str, body: Dict[str, Any]) -> dict:
    """Mid-run heartbeat. Never advances the pipeline."""
    body.setdefault("container_id", container_id)
    return loop.handle_progress(body)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("ORCHESTRATOR_PORT", "8080")),
        log_level="info",
    )
