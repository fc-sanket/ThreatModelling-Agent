"""
agents/report_agent/agent.py
=============================

Renders validated findings into deliverables.

Deliberately has no model access. By the time this runs, every judgement has
been made: the threats are found, the citations are verified, the duplicates
are merged, the profile is enforced. Rendering is a pure transformation, and
keeping it pure means a report can be regenerated from stored findings
without spending a token or risking the text drifting between runs.

The profile gate is applied once more here, immediately before writing. That
is redundant with the validation step by design — this is the last point at
which a blind deliverable can still be stopped from carrying source-level
detail, and the cost of a duplicated check is nothing next to the cost of
shipping the wrong document.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from agents.base_agent import BaseAgent
from shared import docx_export, markdown_export, sarif_export, td_export
from shared.profiles import enforce_profile
from shared.sarif_export import SarifNotApplicable
from shared.schemas import (
    AgentStatus,
    DfdModel,
    Profile,
    ReportArtifact,
    ReportInput,
    ReportOutput,
)
from shared.structured_log import emit

_VERSION_FILE = Path(__file__).resolve().parents[2] / "VERSION"


class ReportAgent(BaseAgent):
    step_name = "report"
    input_model = ReportInput
    output_model = ReportOutput

    def run(self, agent_input: ReportInput) -> ReportOutput:  # type: ignore[override]
        workspace = Path(agent_input.workspace_path)
        out_dir = workspace / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)

        # Last gate before anything is written to disk.
        findings, violations = enforce_profile(agent_input.findings, agent_input.profile)
        if violations:
            emit(
                "warning",
                f"{len(violations)} finding(s) withheld at render time",
                level="warning",
                run_id=agent_input.run_id,
            )

        dfd = agent_input.dfd
        coverage = _coverage_from(agent_input)
        title = agent_input.title or (dfd.title if dfd else "Threat Model")
        artifacts: List[ReportArtifact] = []

        for fmt in agent_input.formats:
            try:
                artifact = self._render(
                    fmt, out_dir, findings, dfd, title, agent_input, coverage
                )
            except SarifNotApplicable as e:
                # Not an error — a format that cannot honestly describe this
                # run. Record why rather than writing a misleading file.
                artifacts.append(
                    ReportArtifact(format=fmt, path="", bytes=0, note=str(e))
                )
                emit("warning", f"skipping {fmt}: {e}", level="warning")
                continue
            except Exception as e:
                artifacts.append(
                    ReportArtifact(format=fmt, path="", bytes=0, note=f"render failed: {e}")
                )
                emit("error", f"{fmt} render failed: {e}", level="error")
                continue

            if artifact:
                artifacts.append(artifact)
                emit(
                    "lifecycle",
                    f"wrote {fmt}",
                    subject="artifact",
                    run_id=agent_input.run_id,
                    path=artifact.path,
                    bytes=artifact.bytes,
                )

        return ReportOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            artifacts=artifacts,
            lint_violations=violations,
        )

    # ------------------------------------------------------------------

    def _render(
        self,
        fmt: str,
        out_dir: Path,
        findings,
        dfd: DfdModel | None,
        title: str,
        agent_input: ReportInput,
        coverage: dict,
    ) -> ReportArtifact | None:
        fmt = fmt.strip().lower()

        if fmt in ("markdown", "md"):
            path = out_dir / "threat-model.md"
            size = markdown_export.write(
                path,
                findings,
                dfd=dfd,
                title=title,
                profile=agent_input.profile,
                coverage=coverage,
            )
            return ReportArtifact(format="markdown", path=str(path), bytes=size)

        if fmt in ("threat-dragon", "threatdragon", "td"):
            if dfd is None:
                raise ValueError("Threat Dragon export needs a DFD model")
            path = out_dir / "threat-dragon-model.json"
            size = td_export.write_model(
                dfd, findings, path, title=title, owner=agent_input.client_name
            )
            return ReportArtifact(
                format="threat-dragon",
                path=str(path),
                bytes=size,
                note="Import via Threat Dragon → Open an existing threat model.",
            )

        if fmt in ("docx", "word", "report"):
            path = out_dir / "threat-model-report.docx"
            size = docx_export.render(
                path,
                findings,
                dfd=dfd,
                client_name=agent_input.client_name,
                title=title,
                profile=agent_input.profile,
                assessment_date=_today(),
                coverage=coverage,
            )
            return ReportArtifact(
                format="docx",
                path=str(path),
                bytes=size,
                note="Open in Word and press Ctrl+A then F9 to build the table of contents.",
            )

        if fmt == "sarif":
            path = out_dir / "threat-model.sarif"
            size = sarif_export.write(
                path,
                findings,
                profile=agent_input.profile,
                tool_version=_version(),
            )
            return ReportArtifact(format="sarif", path=str(path), bytes=size)

        raise ValueError(f"unknown report format: {fmt}")


def _coverage_from(agent_input: ReportInput) -> dict:
    """Coverage metadata travels on the pad from the sweep and blind-spot steps."""
    return dict(agent_input.coverage or {})


def _today() -> str:
    from datetime import date

    return date.today().isoformat()


def _version() -> str:
    try:
        return _VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return "0.1.0"


if __name__ == "__main__":
    ReportAgent().execute()
