"""
orchestrator/state_store.py
============================

All persistent state, in one place.

Collections:

    runs              one document per run: config, status, step progress
    findings          every finding produced, keyed by run
    pad               per-run scratch: the DFD path, wave bookkeeping,
                      coverage metadata, accumulated usage
    processed_events  event-id ledger for idempotent result ingestion

The ledger is what makes the control plane safe to restart. An agent that
submits, times out waiting for the HTTP response, and retries would
otherwise have its result applied twice — appending its findings a second
time and advancing the pipeline a step too far. `claim_event` makes the
first write win and every retry a no-op.

Mongo is optional. A single-process run against a local path does not need
a database to be useful, so the store falls back to an in-memory
implementation with identical semantics. The fallback loses state on
restart, which is fine for a one-shot run and wrong for a service — the
difference is logged at startup so it is never a surprise.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from shared.schemas import Finding, RunRecord, RunStatus
from shared.structured_log import emit


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateStore:
    """Mongo-backed store with an in-memory fallback."""

    def __init__(self, url: str = "", db_name: str = "") -> None:
        self._lock = threading.RLock()
        self._memory: Dict[str, Dict[str, Any]] = {
            "runs": {},
            "findings": {},
            "pad": {},
            "processed_events": {},
        }
        self.db = None

        url = url or os.environ.get("MONGO_URL", "")
        db_name = db_name or os.environ.get("MONGO_DB", "fc_threatmodel")

        if url:
            try:
                from pymongo import MongoClient

                client = MongoClient(url, serverSelectionTimeoutMS=4000)
                client.admin.command("ping")
                self.db = client[db_name]
                self.db.runs.create_index("run_id", unique=True)
                self.db.findings.create_index("run_id")
                self.db.processed_events.create_index("event_id", unique=True)
                emit("lifecycle", f"state store: mongo at {db_name}", subject="store")
            except Exception as e:
                emit(
                    "warning",
                    f"mongo unavailable ({e}); using in-memory state. "
                    "Run state will not survive an orchestrator restart.",
                    level="warning",
                    subject="store",
                )
        else:
            emit(
                "lifecycle",
                "state store: in-memory (no MONGO_URL set). Run state will "
                "not survive an orchestrator restart.",
                subject="store",
            )

    # ------------------------------------------------------------------
    # Event ledger
    # ------------------------------------------------------------------

    def claim_event(self, event_id: str) -> bool:
        """Claim an event id. True the first time, False on every retry."""
        if not event_id:
            return True
        with self._lock:
            if self.db is not None:
                from pymongo.errors import DuplicateKeyError

                try:
                    self.db.processed_events.insert_one(
                        {"event_id": event_id, "claimed_at": _now()}
                    )
                    return True
                except DuplicateKeyError:
                    return False
            if event_id in self._memory["processed_events"]:
                return False
            self._memory["processed_events"][event_id] = _now()
            return True

    # ------------------------------------------------------------------
    # Runs
    # ------------------------------------------------------------------

    def create_run(self, record: RunRecord) -> None:
        document = json.loads(record.model_dump_json())
        with self._lock:
            if self.db is not None:
                self.db.runs.insert_one(dict(document))
            else:
                self._memory["runs"][record.run_id] = document
            self._memory["pad"].setdefault(record.run_id, {})

    def get_run(self, run_id: str) -> Optional[RunRecord]:
        with self._lock:
            if self.db is not None:
                document = self.db.runs.find_one({"run_id": run_id}, {"_id": 0})
            else:
                document = self._memory["runs"].get(run_id)
        return RunRecord.model_validate(document) if document else None

    def update_run(self, run_id: str, **fields: Any) -> None:
        fields["updated_at"] = _now()
        with self._lock:
            if self.db is not None:
                self.db.runs.update_one({"run_id": run_id}, {"$set": fields})
            else:
                document = self._memory["runs"].get(run_id)
                if document:
                    document.update(fields)

    def list_runs(self, limit: int = 50) -> List[dict]:
        with self._lock:
            if self.db is not None:
                return list(
                    self.db.runs.find({}, {"_id": 0}).sort("created_at", -1).limit(limit)
                )
            documents = sorted(
                self._memory["runs"].values(),
                key=lambda d: d.get("created_at", ""),
                reverse=True,
            )
            return documents[:limit]

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def add_findings(self, run_id: str, findings: List[Finding]) -> int:
        if not findings:
            return 0
        documents = [json.loads(f.model_dump_json()) for f in findings]
        for document in documents:
            document["run_id"] = run_id
        with self._lock:
            if self.db is not None:
                self.db.findings.insert_many(documents)
            else:
                self._memory["findings"].setdefault(run_id, []).extend(documents)
        return len(documents)

    def get_findings(self, run_id: str) -> List[Finding]:
        with self._lock:
            if self.db is not None:
                documents = list(self.db.findings.find({"run_id": run_id}, {"_id": 0}))
            else:
                documents = list(self._memory["findings"].get(run_id, []))
        return [Finding.model_validate(d) for d in documents]

    def replace_findings(self, run_id: str, findings: List[Finding]) -> None:
        """Swap the finding set wholesale.

        Validation merges duplicates and withholds profile violations, so
        the surviving set is authoritative — appending would resurrect the
        findings it just removed.
        """
        documents = [json.loads(f.model_dump_json()) for f in findings]
        for document in documents:
            document["run_id"] = run_id
        with self._lock:
            if self.db is not None:
                self.db.findings.delete_many({"run_id": run_id})
                if documents:
                    self.db.findings.insert_many(documents)
            else:
                self._memory["findings"][run_id] = documents

    # ------------------------------------------------------------------
    # Pad — per-run scratch
    # ------------------------------------------------------------------

    def get_pad(self, run_id: str) -> dict:
        with self._lock:
            if self.db is not None:
                document = self.db.pad.find_one({"run_id": run_id}, {"_id": 0}) or {}
                return {k: v for k, v in document.items() if k != "run_id"}
            return dict(self._memory["pad"].get(run_id, {}))

    def update_pad(self, run_id: str, **fields: Any) -> dict:
        with self._lock:
            if self.db is not None:
                self.db.pad.update_one(
                    {"run_id": run_id}, {"$set": fields}, upsert=True
                )
                return self.get_pad(run_id)
            pad = self._memory["pad"].setdefault(run_id, {})
            pad.update(fields)
            return dict(pad)

    def pad_append(self, run_id: str, key: str, values: List[Any]) -> dict:
        """Append to a list on the pad.

        Used for wave bookkeeping, where several stride containers report
        concurrently and each needs to add to the same list without
        clobbering the others' additions.
        """
        with self._lock:
            pad = self.get_pad(run_id)
            current = list(pad.get(key) or [])
            current.extend(values)
            return self.update_pad(run_id, **{key: current})

    # ------------------------------------------------------------------

    def mark_failed(self, run_id: str, step: str, error: str) -> None:
        run = self.get_run(run_id)
        failed = list(run.failed_steps) if run else []
        if step and step not in failed:
            failed.append(step)
        self.update_run(
            run_id,
            status=RunStatus.FAILED.value,
            failed_steps=failed,
            error=error[:2000],
        )
