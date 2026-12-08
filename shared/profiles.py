"""
shared/profiles.py
===================

The wall between the two kinds of claim this system can make, and the lint
gate that keeps it standing.

Background, because the rule looks arbitrary without it. This project
previously produced an "enterprise threat model" whose findings were written
from a list of already-confirmed bugs -- complete with file paths, working
payloads and CVSS scores. Every individual sentence was true. The document
was still worthless as a threat model, because it demonstrated nothing about
whether the *process* could find anything: it was the answer key with a cover
page. The deliverable was withdrawn and rewritten from architecture alone.

So the distinction is not stylistic. A BLIND finding and an EVIDENCE finding
are different epistemic objects:

    BLIND     "If this input is not parameterised, an attacker could ..."
              Reasoned from design. Nothing was read but the architecture.
              Conditional language, qualitative risk, no citations.
              Audience: a client who wants to know what to worry about.

    EVIDENCE  "storefront-php/search.php:41 concatenates $_GET['q'] into ..."
              Reasoned from source. Every citation verified against the file.
              Assertive language, citations required.
              Audience: engineers who have to fix it.

A flag on a shared code path is not enough to keep these apart -- that is
exactly how the two got mixed the first time. So BLIND output passes through
`lint_blind_finding` before any renderer will accept it, and anything that
smells like source knowledge (a path, a line number, a payload, a tool name,
a CVSS vector, an internal vulnerability key) is a hard violation.

The gate is deliberately noisy rather than clever. A false positive costs a
reworded sentence. A false negative costs the deliverable's credibility.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Sequence, Tuple

from shared.schemas import Finding, Profile, Provenance, RunConfig


# ---------------------------------------------------------------------------
# Patterns that betray source-level knowledge in supposedly blind prose
# ---------------------------------------------------------------------------

# file.ext:123  /  file.ext line 123
_FILE_LINE = re.compile(
    r"\b[\w./\\-]+\.(?:py|js|ts|jsx|tsx|php|java|go|rb|cs|c|h|cpp|xml|json|ya?ml|conf|ini|sql|sh)\s*(?::\s*\d+|\bline\s+\d+)",
    re.IGNORECASE,
)

# A bare source filename or a path with a directory separator.
_SOURCE_PATH = re.compile(
    r"(?:(?<=\s)|^)(?:[\w-]+[/\\])+[\w.-]+\.\w{1,6}\b"
    r"|(?:(?<=\s)|^)[\w-]+\.(?:py|js|ts|jsx|tsx|php|java|go|rb|cs|cpp|sql|sh)\b",
)

# Absolute-looking unix paths, incl. the classic traversal targets.
_ABS_PATH = re.compile(r"(?:(?<=\s)|^)/(?:etc|var|usr|opt|root|home|proc|tmp)/[\w./-]*")

_CVSS = re.compile(r"CVSS[:\s]|\bAV:[NALP]/AC:[LH]/", re.IGNORECASE)

# Payload shapes. These are what "steps to reproduce" looks like, which is
# precisely what a blind model has no business knowing.
_PAYLOADS: Sequence[Tuple[str, re.Pattern]] = (
    ("sql payload", re.compile(r"'\s*(?:or|and)\s+['\d]|--\s*$|\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE | re.MULTILINE)),
    ("script payload", re.compile(r"<\s*script\b|javascript:|onerror\s*=", re.IGNORECASE)),
    ("traversal payload", re.compile(r"\.\./|\.\.\\\\|%2e%2e[/%]", re.IGNORECASE)),
    ("template payload", re.compile(r"\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{[^}]*\}|\{\{\s*config\b|\{\{\s*self\b")),
    ("ldap payload", re.compile(r"\)\(\s*(?:uid|cn|objectClass)\s*=\s*\*|\*\)\(")),
    ("nosql operator", re.compile(r'"\$(?:ne|gt|regex|where|gte|lt)"\s*:')),
    ("command chain", re.compile(r"(?:;|\|\||&&|\$\(|`)\s*(?:cat|whoami|id|curl|wget|nc|bash|sh)\b")),
    ("metadata endpoint", re.compile(r"169\.254\.169\.254|metadata\.google\.internal")),
    ("shell invocation", re.compile(r"\bcurl\s+-|\bwget\s+http|\bnc\s+-|\bpython\s+-c\b")),
)

# Named tools. A client report should read as if a person did the work,
# because a person did -- naming the scanner turns a threat model into a
# tool receipt, and leaks which bugs were already confirmed by which tool.
_TOOL_NAMES = (
    "stride gpt", "stride-gpt", "stridegpt",
    "threat dragon", "threatdragon", "owasp threat dragon",
    "semgrep", "trufflehog", "gitleaks", "trivy", "joern",
    "burp", "burpsuite", "sqlmap", "nuclei", "metasploit", "ysoserial",
    "nmap", "zap", "owasp zap", "snyk", "checkmarx", "fortify", "veracode",
    "sonarqube", "bandit", "brakeman", "codeql",
)

# Internal vulnerability keys from the ground-truth inventory. If one of
# these appears in blind prose, the answer key leaked.
_VULN_KEY = re.compile(
    r"\b(?:sqli|nosqli|xss|ssrf|lfi|xxe|idor|bola|csrf|ssti|jwt)_[a-z_]{3,}\b"
    r"|\b[a-z]{3,}_(?:injection|traversal|pollution|escalation|bypass|protection|validation|enumeration)_[a-z_]+\b"
)


@dataclass(frozen=True)
class Violation:
    """One reason a piece of blind output is not blind."""
    kind: str
    field: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.field}: {self.kind} -- {self.excerpt!r}"


def _excerpt(text: str, match: re.Match, width: int = 48) -> str:
    start = max(0, match.start() - 12)
    end = min(len(text), match.end() + 12)
    return text[start:end].strip().replace("\n", " ")[:width]


def lint_blind_text(text: str, field: str = "text") -> List[Violation]:
    """Every way this string reveals that source code was read."""
    out: List[Violation] = []
    if not text:
        return out

    for pattern, kind in (
        (_FILE_LINE, "file:line citation"),
        (_ABS_PATH, "absolute filesystem path"),
        (_SOURCE_PATH, "source file path"),
        (_CVSS, "CVSS score"),
        (_VULN_KEY, "internal vulnerability key"),
    ):
        for m in pattern.finditer(text):
            out.append(Violation(kind, field, _excerpt(text, m)))

    for kind, pattern in _PAYLOADS:
        for m in pattern.finditer(text):
            out.append(Violation(kind, field, _excerpt(text, m)))

    lowered = text.lower()
    for tool in _TOOL_NAMES:
        idx = lowered.find(tool)
        if idx >= 0:
            out.append(Violation("tool name", field, text[idx:idx + len(tool)]))

    return out


# Fields of a Finding that end up as prose in the client deliverable.
_PROSE_FIELDS = (
    "title",
    "description",
    "technical_rationale",
    "attack_path",
    "business_impact",
)


def lint_blind_finding(finding: Finding) -> List[Violation]:
    """Check one finding for blind-profile violations.

    Structural checks come first: evidence or a CVSS vector on a blind
    finding is a violation regardless of what the prose says, because it
    means something upstream handed a blind renderer evidence-grade data.
    """
    out: List[Violation] = []

    if finding.evidence:
        out.append(
            Violation(
                "evidence attached to blind finding",
                "evidence",
                f"{len(finding.evidence)} citation(s)",
            )
        )
    if finding.provenance == Provenance.EVIDENCE_BACKED:
        out.append(
            Violation("evidence-backed provenance in blind run", "provenance", finding.provenance.value)
        )
    if finding.risk.cvss_vector:
        out.append(Violation("CVSS vector", "risk.cvss_vector", finding.risk.cvss_vector))

    for field in _PROSE_FIELDS:
        out.extend(lint_blind_text(getattr(finding, field, "") or "", field))
    for i, m in enumerate(finding.mitigations):
        out.extend(lint_blind_text(m, f"mitigations[{i}]"))

    return out


def sanitise_blind_finding(finding: Finding) -> Finding:
    """Make a finding structurally blind: drop citations, drop the CVSS
    vector, reset provenance.

    This only fixes what can be fixed mechanically. Prose that names a file
    cannot be rewritten safely here -- `lint_blind_finding` still has to run
    afterwards, and a remaining violation is a hard stop, not a warning.
    """
    cleaned = finding.model_copy(deep=True)
    cleaned.evidence = []
    cleaned.provenance = Provenance.REASONED
    cleaned.profile = Profile.BLIND
    cleaned.risk.cvss_vector = ""
    return cleaned


def enforce_profile(
    findings: Iterable[Finding],
    profile: Profile,
) -> Tuple[List[Finding], List[str]]:
    """Apply the profile's rules to a finding set before it is rendered.

    Returns (findings_ok_to_render, violation_strings). For BLIND, findings
    are sanitised first and then re-linted; anything still dirty is dropped
    rather than published, and the reason is returned so the run record can
    show what was held back.

    For EVIDENCE the rule runs the other way: a finding claiming
    evidence-backed provenance with no *verified* citation is demoted to
    reasoned rather than dropped -- it may still be a real threat, it just
    has not earned the stronger claim.
    """
    out: List[Finding] = []
    problems: List[str] = []

    for f in findings:
        if profile == Profile.BLIND:
            candidate = sanitise_blind_finding(f)
            violations = lint_blind_finding(candidate)
            if violations:
                problems.extend(f"{candidate.finding_id} {v}" for v in violations)
                continue
            out.append(candidate)
        else:
            candidate = f.model_copy(deep=True)
            candidate.profile = Profile.EVIDENCE
            if candidate.provenance == Provenance.EVIDENCE_BACKED and not candidate.has_verified_evidence:
                candidate.provenance = Provenance.REASONED
                problems.append(
                    f"{candidate.finding_id} demoted to reasoned: no verified evidence"
                )
            out.append(candidate)

    return out, problems


def assert_run_inputs(config: RunConfig) -> None:
    """Guard the wall at the point a run is created.

    A blind run that is handed a source path is not a blind run, however it
    is labelled, so this refuses rather than quietly ignoring the field.
    """
    if config.profile == Profile.BLIND:
        if config.source_path or config.github_url:
            raise ValueError(
                "blind profile run was given a source location "
                "(source_path/github_url); a blind run reasons from "
                "architecture documents only"
            )
        if not config.doc_paths:
            raise ValueError("blind profile run requires at least one architecture document")
    else:
        if not (config.source_path or config.github_url):
            raise ValueError("evidence profile run requires source_path or github_url")


# ---------------------------------------------------------------------------
# The oracle wall
# ---------------------------------------------------------------------------

# Files that contain confirmed-vulnerability knowledge. A modelling agent
# that reads one of these is no longer modelling, it is transcribing. Only
# the scoring agent may touch them, and it runs after every finding is
# already frozen.
ORACLE_BASENAMES = (
    "solutions.md",
    "sast_findings_report.md",
    "vulnerabilities.json",
    "ground-truth.json",
    "ground_truth.json",
    "03-vulnerability-stride-inventory.md",
    "05-threat-dragon-model.json",
)


def is_oracle_path(path: str) -> bool:
    """True if this path is answer-key material.

    `05-threat-dragon-model.json` is on the list for a reason that is easy to
    miss: it looks like a neutral diagram, but it was populated *from* the
    inventory, so feeding it to an agent as "prior context" hands over the
    answer key in diagram form.
    """
    name = (path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in ORACLE_BASENAMES
