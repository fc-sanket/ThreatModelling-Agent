"""
shared/structured_log.py
=========================

One-line-per-event JSON logging, shared by the orchestrator and every agent.

Agents are disposable containers whose stdout is the only forensic record of
what they did. Free-text logging makes a failed run unreconstructable, so
everything is emitted as a single JSON object per line with a fixed envelope
(`kind`, `step`, `run_id`), which `docker logs` and the orchestrator's log
reader can both filter on.

Secrets are redacted on the way out rather than at the call site, because
the call sites are many and the redaction rule is one.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
from datetime import datetime, timezone
from typing import Any

_local = threading.local()

_REDACT_KEYS = re.compile(
    r"(api[_-]?key|token|secret|password|passwd|authorization|credential)",
    re.IGNORECASE,
)
_REDACT_VALUE = re.compile(
    r"\b(sk-ant-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)"
)


def set_step(step: str) -> None:
    _local.step = step


def _step() -> str:
    return getattr(_local, "step", os.environ.get("AGENT_STEP", "orchestrator"))


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("***redacted***" if _REDACT_KEYS.search(str(k)) else _redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        return _REDACT_VALUE.sub("***redacted***", value)
    return value


def emit(
    kind: str,
    message: str = "",
    *,
    step: str = "",
    run_id: str = "",
    level: str = "info",
    **fields: Any,
) -> None:
    """Write one structured event to stdout."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "kind": kind,
        "step": step or _step(),
        "run_id": run_id or os.environ.get("RUN_ID", ""),
        "message": message,
    }
    record.update(_redact(fields))
    stream = sys.stderr if level in ("error", "warning") else sys.stdout
    print(json.dumps(record, default=str), file=stream, flush=True)


def lifecycle(subject: str, message: str = "", **fields: Any) -> None:
    emit("lifecycle", message or subject, subject=subject, **fields)


def progress(message: str, **fields: Any) -> None:
    emit("progress", message, **fields)


def finding(title: str, **fields: Any) -> None:
    emit("finding", title, **fields)


def error(message: str, **fields: Any) -> None:
    emit("error", message, level="error", **fields)


def warn(message: str, **fields: Any) -> None:
    emit("warning", message, level="warning", **fields)
