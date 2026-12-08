"""
agents/ingest_agent/agent.py
=============================

Gets the subject of the threat model onto shared storage, and nothing else.

Deliberately dumb — no LLM call. It resolves one of three sources into a
workspace the rest of the pipeline can read:

  * a GitHub tarball (EVIDENCE profile)
  * a local source tree (EVIDENCE profile)
  * a set of architecture documents (BLIND profile)

The profile wall is enforced here, at the earliest possible point. A blind
run that is handed a source path is not a blind run however it is labelled,
and discovering that at render time — after a model has already read code
it shouldn't have — is too late to fix. `assert_run_inputs` refuses the run
before a single file is copied.

This is also the only agent that ever sees `github_token`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from agents.base_agent import BaseAgent
from shared.code_tools import inventory
from shared.profiles import assert_run_inputs, is_oracle_path
from shared.schemas import AgentStatus, IngestInput, IngestOutput, Profile
from shared.structured_log import emit

WORKSPACE_ROOT = Path(os.environ.get("WORKSPACE_ROOT", "/shared/workspaces"))


class IngestAgent(BaseAgent):
    step_name = "ingest"
    input_model = IngestInput
    output_model = IngestOutput

    def run(self, agent_input: IngestInput) -> IngestOutput:  # type: ignore[override]
        config = agent_input.config

        # Refuse a mislabelled run before anything is copied.
        assert_run_inputs(config)

        workspace = WORKSPACE_ROOT / agent_input.run_id
        workspace.mkdir(parents=True, exist_ok=True)

        if config.profile == Profile.BLIND:
            return self._ingest_documents(agent_input, workspace)
        return self._ingest_source(agent_input, workspace)

    # ------------------------------------------------------------------
    # Blind profile: architecture documents only
    # ------------------------------------------------------------------

    def _ingest_documents(self, agent_input: IngestInput, workspace: Path) -> IngestOutput:
        docs_dir = workspace / "docs"
        docs_dir.mkdir(parents=True, exist_ok=True)
        copied: list[str] = []
        skipped_oracle: list[str] = []

        for raw in agent_input.config.doc_paths:
            source = Path(raw)
            if not source.exists():
                self.note_skipped(raw, "file not found")
                continue
            # A blind run handed SOLUTIONS.md or the ground-truth inventory
            # would be transcribing answers, not modelling. Refuse quietly
            # and report it rather than failing the run.
            if is_oracle_path(str(source)):
                skipped_oracle.append(source.name)
                self.note_skipped(source.name, "confirmed-vulnerability reference material")
                continue
            target = docs_dir / source.name
            shutil.copy2(source, target)
            copied.append(str(target))

        if not copied:
            raise ValueError(
                "no usable architecture documents were ingested; a blind run "
                "has nothing to reason from"
            )

        total_bytes = sum(Path(p).stat().st_size for p in copied)
        emit(
            "lifecycle",
            f"ingested {len(copied)} architecture document(s)",
            subject="ingest_docs",
            run_id=agent_input.run_id,
        )

        note = f"blind profile: {len(copied)} document(s), no source tree read."
        if skipped_oracle:
            note += (
                " Excluded as answer-key material: " + ", ".join(skipped_oracle) + "."
            )

        return IngestOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            workspace_path=str(workspace),
            doc_paths=copied,
            file_count=len(copied),
            total_bytes=total_bytes,
            notes=note,
        )

    # ------------------------------------------------------------------
    # Evidence profile: a source tree
    # ------------------------------------------------------------------

    def _ingest_source(self, agent_input: IngestInput, workspace: Path) -> IngestOutput:
        config = agent_input.config
        source_dir = workspace / "source"

        if config.github_url:
            self._fetch_github(config.github_url, config.github_token, source_dir)
        else:
            origin = Path(config.source_path)
            if not origin.is_dir():
                raise ValueError(f"source_path is not a directory: {origin}")
            if source_dir.exists():
                shutil.rmtree(source_dir)
            shutil.copytree(
                origin,
                source_dir,
                symlinks=False,
                ignore=shutil.ignore_patterns(
                    ".git", "node_modules", "__pycache__", ".venv", "venv",
                    "dist", "build", "target", ".mypy_cache", ".pytest_cache",
                ),
            )

        stats = inventory(source_dir)
        emit(
            "lifecycle",
            f"ingested {stats['file_count']} source files",
            subject="ingest_source",
            run_id=agent_input.run_id,
            languages=stats["languages"],
        )

        return IngestOutput(
            run_id=agent_input.run_id,
            status=AgentStatus.OK,
            workspace_path=str(workspace),
            source_path=str(source_dir),
            file_count=stats["file_count"],
            total_bytes=stats["total_bytes"],
            languages=stats["languages"],
            notes=f"evidence profile: source tree at {source_dir}",
        )

    @staticmethod
    def _fetch_github(url: str, token: str, target: Path) -> None:
        """Download a repository tarball.

        curl rather than `git clone` so no credential helper, no history,
        and nothing left on disk that could leak the token.
        """
        parsed = urlparse(url)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"cannot parse owner/repo from {url}")
        owner, repo = parts[0], parts[1].removesuffix(".git")

        codeload = f"https://codeload.github.com/{owner}/{repo}/tar.gz/HEAD"
        cmd = ["curl", "-fsSL", codeload, "-o", "-"]
        if token:
            cmd[1:1] = ["-H", f"Authorization: Bearer {token}"]

        target.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            archive = Path(tmp.name)
        try:
            with archive.open("wb") as fh:
                result = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, timeout=300)
            if result.returncode != 0:
                raise RuntimeError(
                    f"tarball download failed for {owner}/{repo}: "
                    f"{result.stderr.decode('utf-8', 'replace')[:300]}"
                )
            with tarfile.open(archive, "r:gz") as tar:
                members = [m for m in tar.getmembers() if _safe_member(m.name)]
                tar.extractall(target, members=members)
            # GitHub wraps everything in a single <repo>-<sha>/ directory.
            entries = [p for p in target.iterdir() if p.is_dir()]
            if len(entries) == 1:
                inner = entries[0]
                for child in inner.iterdir():
                    shutil.move(str(child), str(target / child.name))
                inner.rmdir()
        finally:
            archive.unlink(missing_ok=True)


def _safe_member(name: str) -> bool:
    """Reject archive entries that would escape the extraction directory."""
    normalised = os.path.normpath(name)
    return not (normalised.startswith("..") or os.path.isabs(normalised))


if __name__ == "__main__":
    IngestAgent().execute()
