"""
orchestrator/docker_manager.py
===============================

Spawns agent containers as siblings on the platform network.

Two execution modes, same interface:

  * **docker** — the production path. Each agent is a disposable container
    started via the Docker socket, given its work order, and removed when
    it exits.
  * **subprocess** — the same agents run as local processes. This exists so
    the pipeline can be exercised without building seven images, which
    matters during development and makes the control loop testable.

Work orders go in as `AGENT_INPUT_PATH` rather than `AGENT_INPUT_JSON`
whenever they are large. A DFD plus a few hundred findings comfortably
exceeds a sane environment-variable size, and the failure when it does is
an opaque exec error rather than anything that names the real problem.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Dict, Optional

from pydantic import BaseModel

from shared.structured_log import emit

_INLINE_LIMIT = 60_000  # bytes; beyond this the work order goes to a file

_ENTRYPOINTS = {
    "ingest": "agents/ingest_agent/agent.py",
    "decompose": "agents/decompose_agent/agent.py",
    "stride": "agents/stride_agent/agent.py",
    "blindspot": "agents/blindspot_agent/agent.py",
    "validation": "agents/validation_agent/agent.py",
    "report": "agents/report_agent/agent.py",
    "scoring": "agents/scoring_agent/agent.py",
}


class DockerManager:
    def __init__(self) -> None:
        self.mode = os.environ.get("AGENT_RUNTIME", "subprocess").lower()
        self.image_prefix = os.environ.get("AGENT_IMAGE_PREFIX", "fc-tm")
        self.network = os.environ.get("PLATFORM_NETWORK", "")
        self.orchestrator_url = os.environ.get(
            "ORCHESTRATOR_URL", "http://orchestrator:8080"
        )
        self.project_root = Path(__file__).resolve().parents[1]
        self.work_dir = Path(os.environ.get("WORK_ORDER_DIR", "/tmp/fc-tm-orders"))
        self.work_dir.mkdir(parents=True, exist_ok=True)

        self._client = None
        if self.mode == "docker":
            try:
                import docker

                self._client = docker.from_env()
                self._client.ping()
            except Exception as e:
                emit(
                    "warning",
                    f"docker runtime unavailable ({e}); falling back to subprocess",
                    level="warning",
                )
                self.mode = "subprocess"

        emit("lifecycle", f"agent runtime: {self.mode}", subject="runtime")

    # ------------------------------------------------------------------

    def spawn(self, step: str, payload: BaseModel, run_id: str) -> str:
        """Start an agent. Returns the container id used to correlate its result."""
        container_id = f"{step}-{uuid.uuid4().hex[:10]}"
        body = payload.model_dump_json()

        env = {
            "RUN_ID": run_id,
            "CONTAINER_ID": container_id,
            "AGENT_STEP": step,
            "ORCHESTRATOR_URL": self.orchestrator_url,
            "SKILLS_ROOT": os.environ.get("SKILLS_ROOT", str(self.project_root / "skills")),
            "WORKSPACE_ROOT": os.environ.get("WORKSPACE_ROOT", "/shared/workspaces"),
            "ANTHROPIC_API_KEY": os.environ.get("ANTHROPIC_API_KEY", ""),
            "TM_WORKER_MODEL": os.environ.get("TM_WORKER_MODEL", ""),
            "TM_ARCHITECT_MODEL": os.environ.get("TM_ARCHITECT_MODEL", ""),
            "TM_MAX_COST_USD": os.environ.get("TM_MAX_COST_USD", "15"),
            "TM_MAX_LLM_CALLS": os.environ.get("TM_MAX_LLM_CALLS", "120"),
            "TM_MAX_TOOL_CALLS": os.environ.get("TM_MAX_TOOL_CALLS", "400"),
        }

        if len(body.encode("utf-8")) > _INLINE_LIMIT:
            order_path = self.work_dir / f"{container_id}.json"
            order_path.write_text(body, encoding="utf-8")
            env["AGENT_INPUT_PATH"] = str(order_path)
        else:
            env["AGENT_INPUT_JSON"] = body

        emit(
            "lifecycle",
            f"spawning {step}",
            subject="spawn",
            run_id=run_id,
            container_id=container_id,
            runtime=self.mode,
        )

        if self.mode == "docker":
            self._spawn_docker(step, container_id, env)
        else:
            self._spawn_subprocess(step, container_id, env)

        return container_id

    # ------------------------------------------------------------------

    def _spawn_docker(self, step: str, container_id: str, env: Dict[str, str]) -> None:
        volumes = {}
        for host_path, mount, mode in (
            (os.environ.get("HOST_DATA_DIR", ""), "/shared", "rw"),
            (os.environ.get("HOST_SKILLS_DIR", ""), "/app/skills", "ro"),
            (os.environ.get("HOST_LOGS_DIR", ""), "/logs", "rw"),
        ):
            if host_path:
                volumes[host_path] = {"bind": mount, "mode": mode}

        self._client.containers.run(
            image=f"{self.image_prefix}-{step.replace('_', '-')}:latest",
            name=container_id,
            environment=env,
            volumes=volumes or None,
            network=self.network or None,
            detach=True,
            remove=True,
        )

    def _spawn_subprocess(self, step: str, container_id: str, env: Dict[str, str]) -> None:
        entrypoint = self.project_root / _ENTRYPOINTS[step]
        child_env = dict(os.environ)
        child_env.update(env)
        child_env["PYTHONPATH"] = str(self.project_root)

        log_dir = self.project_root / "logs"
        log_dir.mkdir(exist_ok=True)
        log_path = log_dir / f"{container_id}.log"

        def runner() -> None:
            with log_path.open("w", encoding="utf-8") as log:
                subprocess.run(
                    [sys.executable, str(entrypoint)],
                    env=child_env,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    cwd=str(self.project_root),
                )

        # Detached: the agent reports back over HTTP like a container would,
        # so the control loop never blocks on a child process.
        threading.Thread(target=runner, daemon=True, name=container_id).start()

    # ------------------------------------------------------------------

    def cleanup(self, container_id: str) -> None:
        order_path = self.work_dir / f"{container_id}.json"
        order_path.unlink(missing_ok=True)
        if self.mode == "docker" and self._client is not None:
            try:
                container = self._client.containers.get(container_id)
                container.remove(force=True)
            except Exception:
                pass  # already reaped by remove=True
