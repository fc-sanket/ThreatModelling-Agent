"""
app.py
=======

Public API gateway.

The only service meant to be reachable from outside the platform network.
It authenticates, validates, and proxies to the orchestrator — it holds no
state and makes no pipeline decisions, so the control plane stays the single
place where a run's behaviour is decided.

Two checks happen here rather than downstream:

  * **JWT** on every route except `/health`.
  * **Profile inputs**, so a blind run handed a source path is rejected with
    a 400 that explains why, before any container starts. The orchestrator
    repeats the check — this one exists so the caller gets a useful error
    instead of a failed run.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

import jwt
import requests
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from shared.profiles import assert_run_inputs
from shared.schemas import Profile, RunConfig

ORCHESTRATOR_URL = os.environ.get("ORCHESTRATOR_URL", "http://orchestrator:8080").rstrip("/")
JWT_SECRET = os.environ.get("API_JWT_SECRET", "")
JWT_AUDIENCE = os.environ.get("API_JWT_AUDIENCE", "fc-threatmodel")

app = FastAPI(title="fc-agentic-threatmodel API")


def authenticate(authorization: Optional[str] = Header(None)) -> dict:
    """Verify the bearer token.

    An unset secret fails closed. A gateway that silently accepts every
    request because someone forgot an environment variable is worse than one
    that refuses to start serving.
    """
    if not JWT_SECRET:
        raise HTTPException(
            status_code=503,
            detail="API_JWT_SECRET is not configured; refusing to serve unauthenticated requests",
        )
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"], audience=JWT_AUDIENCE)
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=401, detail=f"invalid token: {e}") from e


def _proxy(method: str, path: str, **kwargs) -> dict:
    try:
        response = requests.request(
            method, f"{ORCHESTRATOR_URL}{path}", timeout=60, **kwargs
        )
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"orchestrator unreachable: {e}") from e
    if response.status_code >= 400:
        raise HTTPException(status_code=response.status_code, detail=response.text[:500])
    return response.json() if response.content else {}


class StartRunRequest(BaseModel):
    profile: Profile = Profile.BLIND
    title: str = ""
    source_path: str = ""
    doc_paths: list[str] = []
    github_url: str = ""
    github_token: str = ""
    report_formats: list[str] = ["markdown", "threat-dragon", "docx"]
    ground_truth_path: str = ""
    max_cost_usd: float = 15.0


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/model")
def start_run(request: StartRunRequest, claims: dict = Depends(authenticate)) -> dict:
    config = RunConfig(
        profile=request.profile,
        title=request.title,
        source_path=request.source_path,
        doc_paths=request.doc_paths,
        github_url=request.github_url,
        github_token=request.github_token,
        report_formats=request.report_formats,
        ground_truth_path=request.ground_truth_path,
        max_cost_usd=request.max_cost_usd,
    )
    try:
        assert_run_inputs(config)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    return _proxy("POST", "/model", json={"config": config.model_dump(mode="json")})


@app.get("/runs")
def list_runs(limit: int = 50, claims: dict = Depends(authenticate)) -> dict:
    return _proxy("GET", f"/runs?limit={limit}")


@app.get("/runs/{run_id}")
def get_run(run_id: str, claims: dict = Depends(authenticate)) -> dict:
    return _proxy("GET", f"/runs/{run_id}")


@app.get("/runs/{run_id}/findings")
def get_findings(run_id: str, claims: dict = Depends(authenticate)) -> dict:
    return _proxy("GET", f"/runs/{run_id}/findings")


@app.post("/runs/{run_id}/stop")
def stop_run(run_id: str, claims: dict = Depends(authenticate)) -> dict:
    return _proxy("POST", f"/runs/{run_id}/stop")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("API_PORT", "8000")))
