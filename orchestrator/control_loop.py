"""
orchestrator/control_loop.py
=============================

The pipeline state machine. The only thing that decides what runs next.

    ingest → decompose → stride (waves) → blindspot → validation
           → report → [scoring]

Agents never call each other, so this file is the complete description of
the run's control flow. Two parts of it carry real weight:

**Wave chunking.** The STRIDE sweep is per-element and the elements are
independent, so the work is split into waves that run as concurrent
containers. The pipeline advances only when the last wave reports, tracked
by counting completions rather than by waiting on any one container — a
wave that dies still decrements, and the run continues with its elements
recorded as unreached rather than hanging forever.

**Coverage accumulation.** Every step that skips something writes the
reason onto the pad, and the pad is handed to the report step. This is what
turns "the sweep didn't look at three components" from an invisible gap
into a line in the deliverable. A threat model that overstates its coverage
is worse than none, because it retires a question that is still open.

LLM routing was considered and rejected. The pipeline is a fixed sequence
with one branch (scoring on/off); a model deciding it would add latency,
cost, and a failure mode in exchange for nothing.
"""

from __future__ import annotations

import os
import threading
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from orchestrator.docker_manager import DockerManager
from orchestrator.state_store import StateStore
from shared.budget import Budget, split_for_wave
from shared.schemas import (
    ALL_STEPS,
    BlindspotInput,
    BlindspotOutput,
    DecomposeInput,
    DecomposeOutput,
    DfdModel,
    ElementType,
    Finding,
    IngestInput,
    IngestOutput,
    Profile,
    ReportInput,
    ReportOutput,
    RunConfig,
    RunRecord,
    RunStatus,
    ScoringInput,
    StrideInput,
    StrideOutput,
    StrideWaveItem,
    TokenUsage,
    ValidationInput,
    ValidationOutput,
)
from shared.stride_taxonomy import categories_for, looks_like_log_store
from shared.structured_log import emit, error

# How many elements one stride container handles. Small enough that waves
# run concurrently and a failure costs little; large enough that per-container
# overhead stays amortised.
_WAVE_SIZE = int(os.environ.get("TM_WAVE_SIZE", "4"))
_MAX_CONCURRENT_WAVES = int(os.environ.get("TM_MAX_CONCURRENT_WAVES", "4"))


class ControlLoop:
    def __init__(self, store: StateStore, docker: DockerManager) -> None:
        self.store = store
        self.docker = docker
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Entry
    # ------------------------------------------------------------------

    def start_run(self, config: RunConfig) -> str:
        run_id = f"tm-{uuid.uuid4().hex[:12]}"
        record = RunRecord(run_id=run_id, config=config, status=RunStatus.RUNNING)
        self.store.create_run(record)
        self.store.update_pad(
            run_id,
            coverage={"passes_run": [], "skip_reasons": {}, "unreached": []},
        )

        emit(
            "lifecycle",
            f"run started ({config.profile.value} profile)",
            subject="run_start",
            run_id=run_id,
        )
        self._spawn("ingest", IngestInput(run_id=run_id, config=config), run_id)
        return run_id

    # ------------------------------------------------------------------
    # Result ingestion
    # ------------------------------------------------------------------

    def handle_result(self, envelope: dict) -> dict:
        """Apply one agent result and advance the pipeline."""
        event_id = envelope.get("event_id", "")
        if not self.store.claim_event(event_id):
            return {"status": "duplicate", "event_id": event_id}

        run_id = envelope.get("run_id", "")
        step = envelope.get("step", "")
        status = envelope.get("status", "ok")
        container_id = envelope.get("container_id", "")

        self.docker.cleanup(container_id)

        run = self.store.get_run(run_id)
        if run is None:
            return {"status": "unknown_run", "run_id": run_id}
        if run.status in (RunStatus.FAILED, RunStatus.STOPPED):
            return {"status": "run_closed"}

        usage = TokenUsage.model_validate(envelope.get("usage") or {})
        self._accumulate_usage(run_id, usage)

        if status == "error":
            return self._handle_failure(run_id, step, envelope.get("error", ""))

        payload = envelope.get("payload") or {}
        try:
            with self._lock:
                self._advance(run_id, step, payload)
        except Exception as e:
            error(f"control loop error after {step}: {e}", run_id=run_id)
            self.store.mark_failed(run_id, step, f"control_loop_error: {e}")
            return {"status": "error", "error": str(e)}

        return {"status": "accepted", "step": step}

    def handle_progress(self, body: dict) -> dict:
        """Mid-run heartbeat. Updates the record; never advances the pipeline.

        Keeping progress inert is what lets a long sweep stay visible without
        the orchestrator concluding the step has finished.
        """
        run_id = body.get("run_id", "")
        if run_id:
            self.store.update_pad(run_id, last_progress=body.get("payload", {}))
        return {"status": "ok"}

    # ------------------------------------------------------------------
    # Step transitions
    # ------------------------------------------------------------------

    def _advance(self, run_id: str, step: str, payload: dict) -> None:
        run = self.store.get_run(run_id)
        if run is None:
            return
        config = run.config

        if step == "ingest":
            self._after_ingest(run_id, config, IngestOutput.model_validate(payload))
        elif step == "decompose":
            self._after_decompose(run_id, config, DecomposeOutput.model_validate(payload))
        elif step == "stride":
            self._after_stride_wave(run_id, config, StrideOutput.model_validate(payload))
        elif step == "blindspot":
            self._after_blindspot(run_id, config, BlindspotOutput.model_validate(payload))
        elif step == "validation":
            self._after_validation(run_id, config, ValidationOutput.model_validate(payload))
        elif step == "report":
            self._after_report(run_id, config, ReportOutput.model_validate(payload))
        elif step == "scoring":
            self._finish(run_id)

        self._mark_complete(run_id, step)

    # --- ingest -------------------------------------------------------

    def _after_ingest(self, run_id: str, config: RunConfig, out: IngestOutput) -> None:
        self.store.update_run(run_id, workspace_path=out.workspace_path)
        self.store.update_pad(
            run_id,
            workspace_path=out.workspace_path,
            source_path=out.source_path,
            doc_paths=out.doc_paths,
        )

        if not self._wants(config, "decompose"):
            self._finish(run_id)
            return

        self._spawn(
            "decompose",
            DecomposeInput(
                run_id=run_id,
                profile=config.profile,
                workspace_path=out.workspace_path,
                source_path=out.source_path,
                doc_paths=out.doc_paths,
                title=config.title,
            ),
            run_id,
        )

    # --- decompose ----------------------------------------------------

    def _after_decompose(self, run_id: str, config: RunConfig, out: DecomposeOutput) -> None:
        self.store.update_run(run_id, dfd_path=out.dfd_path)
        self.store.update_pad(run_id, dfd_path=out.dfd_path, dfd=out.dfd.model_dump())

        if not self._wants(config, "stride"):
            self._start_blindspot(run_id, config)
            return

        waves = self._build_waves(out.dfd)
        if not waves:
            emit(
                "warning",
                "no in-scope elements to sweep; skipping to blind-spot passes",
                level="warning",
                run_id=run_id,
            )
            self._start_blindspot(run_id, config)
            return

        self.store.update_pad(
            run_id, wave_total=len(waves), wave_done=0, stride_titles=[]
        )
        emit(
            "lifecycle",
            f"dispatching {len(waves)} STRIDE wave(s)",
            subject="waves",
            run_id=run_id,
            elements=sum(len(w) for w in waves),
        )

        pad = self.store.get_pad(run_id)
        per_wave = split_for_wave(
            Budget(
                max_llm_calls=config.max_llm_calls,
                max_tool_calls=config.max_tool_calls,
                max_cost_usd=config.max_cost_usd,
            ),
            min(len(waves), _MAX_CONCURRENT_WAVES),
        )

        for index, wave in enumerate(waves):
            self._spawn(
                "stride",
                StrideInput(
                    run_id=run_id,
                    profile=config.profile,
                    workspace_path=pad.get("workspace_path", ""),
                    source_path=pad.get("source_path", ""),
                    dfd_path=out.dfd_path,
                    wave=wave,
                    wave_index=index,
                    max_llm_calls=per_wave.max_llm_calls,
                    max_tool_calls=per_wave.max_tool_calls,
                ),
                run_id,
            )

    @staticmethod
    def _build_waves(dfd: DfdModel) -> List[List[StrideWaveItem]]:
        """Turn the model into per-element work items, chunked into waves.

        Categories are decided here, in code, from the element type — not
        left to the prompt. That is what makes the sweep's completeness a
        property of the system rather than of the model's memory.
        """
        items: List[StrideWaveItem] = []

        for element in dfd.in_scope_elements():
            if element.element_type == ElementType.TRUST_BOUNDARY:
                continue  # boundaries qualify flows; they are not threatened themselves
            is_log = element.element_type == ElementType.DATA_STORE and looks_like_log_store(
                element.name, element.description
            )
            categories = categories_for(element.element_type, is_log_store=is_log)
            if not categories:
                continue
            items.append(
                StrideWaveItem(
                    element_id=element.element_id,
                    element_type=element.element_type,
                    element_name=element.name,
                    categories=categories,
                )
            )

        # Boundary-crossing flows get their own items: they are where the
        # interesting threats concentrate, and they belong to no single
        # element.
        for flow in dfd.flows:
            if not flow.crosses_boundary:
                continue
            items.append(
                StrideWaveItem(
                    element_id=flow.flow_id,
                    element_type=ElementType.DATA_FLOW,
                    element_name=flow.name,
                    categories=categories_for(ElementType.DATA_FLOW),
                )
            )

        return [items[i: i + _WAVE_SIZE] for i in range(0, len(items), _WAVE_SIZE)]

    # --- stride waves -------------------------------------------------

    def _after_stride_wave(self, run_id: str, config: RunConfig, out: StrideOutput) -> None:
        self.store.add_findings(run_id, out.findings)
        self.store.pad_append(run_id, "stride_titles", [f.title for f in out.findings])

        if out.elements_unreached:
            pad = self.store.get_pad(run_id)
            coverage = pad.get("coverage") or {}
            unreached = list(coverage.get("unreached") or [])
            unreached.extend(out.elements_unreached)
            coverage["unreached"] = sorted(set(unreached))
            self.store.update_pad(run_id, coverage=coverage)

        pad = self.store.pad_append(run_id, "_wave_tick", [out.wave_index])
        done = len(pad.get("_wave_tick") or [])
        total = int(pad.get("wave_total") or 0)

        emit(
            "lifecycle",
            f"STRIDE wave {done}/{total} complete",
            subject="wave_done",
            run_id=run_id,
            findings=len(out.findings),
        )

        if done < total:
            return  # other waves still running
        self._start_blindspot(run_id, config)

    # --- blindspot ----------------------------------------------------

    def _start_blindspot(self, run_id: str, config: RunConfig) -> None:
        if not self._wants(config, "blindspot"):
            self._start_validation(run_id, config)
            return

        pad = self.store.get_pad(run_id)
        self._spawn(
            "blindspot",
            BlindspotInput(
                run_id=run_id,
                profile=config.profile,
                workspace_path=pad.get("workspace_path", ""),
                source_path=pad.get("source_path", ""),
                dfd_path=pad.get("dfd_path", ""),
                passes=config.blindspot_passes,
                known_titles=list(pad.get("stride_titles") or []),
                max_llm_calls=max(16, config.max_llm_calls // 3),
                max_tool_calls=max(40, config.max_tool_calls // 3),
            ),
            run_id,
        )

    def _after_blindspot(self, run_id: str, config: RunConfig, out: BlindspotOutput) -> None:
        self.store.add_findings(run_id, out.findings)

        pad = self.store.get_pad(run_id)
        coverage = pad.get("coverage") or {}
        coverage["passes_run"] = [p.value for p in out.passes_run]
        skip_reasons = dict(coverage.get("skip_reasons") or {})
        skip_reasons.update(out.skip_reasons)
        coverage["skip_reasons"] = skip_reasons
        self.store.update_pad(run_id, coverage=coverage)

        self._start_validation(run_id, config)

    # --- validation ---------------------------------------------------

    def _start_validation(self, run_id: str, config: RunConfig) -> None:
        findings = self.store.get_findings(run_id)
        if not self._wants(config, "validation") or not findings:
            self._start_report(run_id, config)
            return

        pad = self.store.get_pad(run_id)
        self._spawn(
            "validation",
            ValidationInput(
                run_id=run_id,
                profile=config.profile,
                workspace_path=pad.get("workspace_path", ""),
                source_path=pad.get("source_path", ""),
                findings=findings,
                dfd=self._pad_dfd(pad),
            ),
            run_id,
        )

    def _after_validation(self, run_id: str, config: RunConfig, out: ValidationOutput) -> None:
        # Authoritative replacement: merges and withheld findings are gone,
        # and appending would bring them back.
        self.store.replace_findings(run_id, out.findings)
        self.store.update_run(run_id, finding_count=len(out.findings))

        if out.profile_violations:
            pad = self.store.get_pad(run_id)
            coverage = pad.get("coverage") or {}
            coverage["profile_violations"] = out.profile_violations[:40]
            self.store.update_pad(run_id, coverage=coverage)

        self._start_report(run_id, config)

    # --- report -------------------------------------------------------

    def _start_report(self, run_id: str, config: RunConfig) -> None:
        if not self._wants(config, "report"):
            self._finish(run_id)
            return

        pad = self.store.get_pad(run_id)
        self._spawn(
            "report",
            ReportInput(
                run_id=run_id,
                profile=config.profile,
                title=config.title,
                workspace_path=pad.get("workspace_path", ""),
                findings=self.store.get_findings(run_id),
                dfd=self._pad_dfd(pad),
                formats=config.report_formats,
                client_name=config.title,
                coverage=pad.get("coverage") or {},
            ),
            run_id,
        )

    def _after_report(self, run_id: str, config: RunConfig, out: ReportOutput) -> None:
        self.store.update_run(
            run_id, artifacts=[a.model_dump() for a in out.artifacts]
        )

        if config.ground_truth_path and self._wants(config, "scoring"):
            self._spawn(
                "scoring",
                ScoringInput(
                    run_id=run_id,
                    findings=self.store.get_findings(run_id),
                    ground_truth_path=config.ground_truth_path,
                ),
                run_id,
            )
            return

        self._finish(run_id)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _spawn(self, step: str, payload, run_id: str) -> None:
        self.store.update_run(run_id, current_step=step)
        self.docker.spawn(step, payload, run_id)

    def _mark_complete(self, run_id: str, step: str) -> None:
        run = self.store.get_run(run_id)
        if run is None:
            return
        completed = list(run.completed_steps)
        if step not in completed:
            completed.append(step)
        self.store.update_run(run_id, completed_steps=completed)

    def _finish(self, run_id: str) -> None:
        run = self.store.get_run(run_id)
        status = RunStatus.DONE if run and run.status == RunStatus.RUNNING else (
            run.status if run else RunStatus.DONE
        )
        self.store.update_run(run_id, status=status.value, current_step="")
        emit("lifecycle", "run complete", subject="run_done", run_id=run_id)

    def _handle_failure(self, run_id: str, step: str, message: str) -> dict:
        """Decide whether a failed step ends the run.

        Decomposition and ingest are load-bearing — everything downstream is
        derived from them, so their failure is terminal. A failed sweep wave
        or blind-spot pass is a coverage gap: the run continues and the gap
        is recorded, because partial findings with an honest statement of
        what is missing beat no findings at all.
        """
        emit("error", f"{step} failed: {message}", level="error", run_id=run_id)

        if step in ("ingest", "decompose"):
            self.store.mark_failed(run_id, step, message)
            return {"status": "failed", "step": step}

        pad = self.store.get_pad(run_id)
        coverage = pad.get("coverage") or {}
        skip_reasons = dict(coverage.get("skip_reasons") or {})
        skip_reasons[step] = message[:300]
        coverage["skip_reasons"] = skip_reasons
        self.store.update_pad(run_id, coverage=coverage)

        run = self.store.get_run(run_id)
        config = run.config if run else RunConfig()

        with self._lock:
            if step == "stride":
                pad = self.store.pad_append(run_id, "_wave_tick", [-1])
                if len(pad.get("_wave_tick") or []) >= int(pad.get("wave_total") or 0):
                    self._start_blindspot(run_id, config)
            elif step == "blindspot":
                self._start_validation(run_id, config)
            elif step == "validation":
                self._start_report(run_id, config)
            elif step in ("report", "scoring"):
                self._finish(run_id)

        return {"status": "degraded", "step": step}

    def _accumulate_usage(self, run_id: str, usage: TokenUsage) -> None:
        run = self.store.get_run(run_id)
        if run is None:
            return
        total = run.usage.merge(usage)
        self.store.update_run(run_id, usage=total.model_dump())

    @staticmethod
    def _wants(config: RunConfig, step: str) -> bool:
        steps = config.run_steps or ALL_STEPS
        return step in steps

    @staticmethod
    def _pad_dfd(pad: dict) -> Optional[DfdModel]:
        raw = pad.get("dfd")
        if raw:
            return DfdModel.model_validate(raw)
        path = pad.get("dfd_path")
        if path and Path(path).exists():
            return DfdModel.model_validate_json(Path(path).read_text(encoding="utf-8"))
        return None
