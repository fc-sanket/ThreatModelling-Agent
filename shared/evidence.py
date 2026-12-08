"""
shared/evidence.py
===================

Verifies that a citation points at code that actually exists.

This is the single highest-value check in a code-aware threat modelling
system, and the reason is unglamorous: models are very good at producing a
plausible file path, a plausible line number and a plausible-looking snippet
for a vulnerability that is real in general but absent from *this* codebase.
The finding reads perfectly. The citation is fiction. Nobody notices until
an engineer opens the file.

So nothing is trusted. Every citation is re-derived from the file on disk:

  * the quoted snippet must be findable in the named file,
  * the line number is recomputed from where it was actually found rather
    than believed,
  * and a citation that cannot be located is marked unverified with a
    reason, never silently dropped -- a dropped citation looks like a
    finding that never claimed one.

Matching is deliberately tolerant of how a model quotes code. It will have
copied line-number gutters from `read_file` output, re-indented, collapsed
whitespace, or elided the middle with `...`. None of those mean the snippet
is fake. Changing an identifier does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

from shared.code_tools import ToolError, resolve_safe_path
from shared.schemas import Evidence

MAX_EVIDENCE_PER_FINDING = 5

# "  42\tcode" or "42: code" or "42 | code" -- gutters produced by read_file
# or by the model imitating it.
_GUTTER = re.compile(r"^\s*\d{1,6}\s*(?:\t|\||:)\s?")

# Elision markers a model inserts when it shortens a quote.
_ELISION = re.compile(r"\.\.\.|…|/\*\s*\.\.\.\s*\*/|#\s*\.\.\.")


@dataclass
class EvidenceCheck:
    path: str
    line: int
    snippet: str
    verified: bool
    note: str = ""

    def to_evidence(self) -> Evidence:
        return Evidence(
            path=self.path,
            line=self.line,
            snippet=self.snippet,
            verified=self.verified,
            verify_note=self.note,
        )


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

def normalise_path(value: str) -> str:
    """Strip the decorations models add to paths: backticks, quotes, a
    trailing `:42`, a leading `./`."""
    text = (value or "").strip().strip("`'\"")
    text = re.sub(r":\d+(?:-\d+)?$", "", text)
    text = re.sub(r"^\./", "", text)
    return text.replace("\\", "/").strip()


def _strip_gutter(lines: Sequence[str]) -> List[str]:
    return [_GUTTER.sub("", ln) for ln in lines]


def _normalise(line: str) -> str:
    """Collapse whitespace so indentation changes do not break a match."""
    return re.sub(r"\s+", " ", line).strip()


def _snippet_lines(snippet: str) -> List[str]:
    raw = [ln for ln in (snippet or "").splitlines()]
    stripped = _strip_gutter(raw)
    out = []
    for ln in stripped:
        if _ELISION.search(ln) and not _normalise(_ELISION.sub("", ln)):
            continue  # a line that was only an elision marker
        norm = _normalise(ln)
        if norm:
            out.append(norm)
    return out


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _find_run(haystack: List[str], needles: List[str]) -> Optional[int]:
    """Index of the first place every needle appears in order.

    Consecutive-run matching is wrong here: models legitimately quote
    non-adjacent lines as one snippet (a sink and the variable feeding it,
    ten lines apart). Requiring order but not adjacency accepts that while
    still rejecting a snippet whose lines appear in the wrong sequence.
    """
    if not needles:
        return None
    pos = 0
    first_hit: Optional[int] = None
    for needle in needles:
        found = None
        for i in range(pos, len(haystack)):
            if needle == haystack[i] or (len(needle) > 12 and needle in haystack[i]):
                found = i
                break
        if found is None:
            return None
        if first_hit is None:
            first_hit = found
        pos = found + 1
    return first_hit


def _find_single(haystack: List[str], needle: str) -> Optional[int]:
    for i, line in enumerate(haystack):
        if needle == line or (len(needle) > 12 and needle in line):
            return i
    return None


def verify_one(root: Path, path: str, snippet: str, claimed_line: int = 0) -> EvidenceCheck:
    """Check one citation against the file on disk."""
    clean_path = normalise_path(path)
    if not clean_path:
        return EvidenceCheck(path, claimed_line, snippet, False, "no path given")

    try:
        target = resolve_safe_path(root, clean_path)
    except ToolError as e:
        return EvidenceCheck(clean_path, claimed_line, snippet, False, str(e))

    if not target.exists() or not target.is_file():
        return EvidenceCheck(
            clean_path, claimed_line, snippet, False,
            "cited file does not exist in the analysed tree",
        )

    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return EvidenceCheck(clean_path, claimed_line, snippet, False, f"unreadable: {e}")

    file_lines = [_normalise(ln) for ln in text.splitlines()]
    needles = _snippet_lines(snippet)

    if not needles:
        # No snippet to check. The path is real, so this is a weak-but-honest
        # citation rather than a fabrication.
        line = claimed_line if 0 < claimed_line <= len(file_lines) else 0
        return EvidenceCheck(
            clean_path, line, snippet, False,
            "file exists but no snippet was quoted to verify against",
        )

    idx = _find_run(file_lines, needles)
    if idx is None and len(needles) > 1:
        # Fall back to the most distinctive single line. A model that quoted
        # five lines and got one of them slightly wrong has still shown it
        # read the file.
        best = max(needles, key=len)
        idx = _find_single(file_lines, best)
        if idx is not None:
            return EvidenceCheck(
                clean_path, idx + 1, snippet, True,
                "partial match: quoted block differs but its key line is present",
            )

    if idx is None:
        return EvidenceCheck(
            clean_path, claimed_line, snippet, False,
            "snippet not found in the cited file",
        )

    return EvidenceCheck(clean_path, idx + 1, snippet, True, "")


def verify_evidence(
    root: Path,
    items: Sequence[Evidence],
    *,
    max_items: int = MAX_EVIDENCE_PER_FINDING,
) -> List[Evidence]:
    """Verify a finding's citations, returning them with `verified` and
    corrected line numbers set."""
    out: List[Evidence] = []
    for item in list(items)[:max_items]:
        check = verify_one(root, item.path, item.snippet, item.line)
        out.append(check.to_evidence())
    return out


def summarise(items: Sequence[Evidence]) -> str:
    """One line for the run log."""
    if not items:
        return "no citations"
    ok = sum(1 for e in items if e.verified)
    return f"{ok}/{len(items)} citations verified"
