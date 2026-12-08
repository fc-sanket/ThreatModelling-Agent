"""
shared/markdown_export.py
==========================

The review format: everything in one readable file, with the DFD embedded.

This is what gets read during the run, before anyone decides whether the
DOCX is worth generating. It carries two things the polished deliverable
deliberately does not emphasise: the full finding set with no curation
quota, and an explicit coverage section naming anything the run did not
reach.

That second part is the point. A report that is silent about its gaps reads
as complete, and a threat model that overstates its own coverage is worse
than no threat model — it retires a question that is still open.
"""

from __future__ import annotations

from typing import Dict, Optional, Sequence

from shared import risk
from shared.mermaid import dfd_to_mermaid_only
from shared.schemas import DfdModel, Finding, Profile
from shared.stride_taxonomy import ALL_CATEGORIES, coverage_matrix


def render(
    findings: Sequence[Finding],
    *,
    dfd: Optional[DfdModel] = None,
    title: str = "Threat Model",
    profile: Profile = Profile.BLIND,
    coverage: Optional[Dict] = None,
) -> str:
    lines: list[str] = []
    ranked = risk.rank(findings)
    dist = risk.distribution(ranked)

    lines.append(f"# {title}")
    lines.append("")
    lines.append(_profile_banner(profile))
    lines.append("")

    # --- summary ---------------------------------------------------------
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **Findings:** {dist['total']}")
    lines.append(f"- **High:** {dist['high']}  **Medium:** {dist['medium']}  **Low:** {dist['low']}")
    if dfd:
        crossings = sum(1 for f in dfd.flows if f.crosses_boundary)
        lines.append(
            f"- **Model:** {len(dfd.elements)} elements, {len(dfd.flows)} flows, "
            f"{crossings} trust-boundary crossings"
        )
    lines.append("")

    # --- coverage --------------------------------------------------------
    lines.append("## Coverage")
    lines.append("")
    matrix = coverage_matrix(ranked)
    lines.append("| STRIDE category | Findings | High | Medium | Low |")
    lines.append("|---|---:|---:|---:|---:|")
    for category in ALL_CATEGORIES:
        row = matrix.get(category.value, {"total": 0, "high": 0, "medium": 0, "low": 0})
        lines.append(
            f"| {category.value} | {row['total']} | {row['high']} | "
            f"{row['medium']} | {row['low']} |"
        )
    lines.append("")

    # The honesty section. Rendered even when empty, so its absence in a
    # given report can't be mistaken for "nothing was skipped".
    lines.append("### What this run did and did not reach")
    lines.append("")
    if coverage:
        passes_run = coverage.get("passes_run") or []
        passes_skipped = coverage.get("skip_reasons") or {}
        unreached = coverage.get("unreached") or []

        if passes_run:
            lines.append(
                "Blind-spot passes completed: " + ", ".join(sorted(passes_run)) + "."
            )
            lines.append("")
        if passes_skipped:
            lines.append("Passes not run:")
            lines.append("")
            for name, reason in sorted(passes_skipped.items()):
                lines.append(f"- **{name}** — {reason}")
            lines.append("")
        if unreached:
            lines.append(
                "Model elements not analysed (budget or refusal): "
                + ", ".join(sorted(unreached))
                + "."
            )
            lines.append("")
        if not (passes_skipped or unreached):
            lines.append("Every requested pass completed and every in-scope element was analysed.")
            lines.append("")
    else:
        lines.append("No coverage metadata was recorded for this run.")
        lines.append("")

    # --- diagram ---------------------------------------------------------
    if dfd:
        lines.append("## System model")
        lines.append("")
        diagram = dfd_to_mermaid_only(dfd)
        if diagram:
            lines.append(diagram)
            lines.append("")
        if dfd.assumptions:
            lines.append("**Assumptions:**")
            lines.append("")
            lines.extend(f"- {a}" for a in dfd.assumptions)
            lines.append("")
        if dfd.open_questions:
            lines.append("**Open questions:**")
            lines.append("")
            lines.extend(f"- {q}" for q in dfd.open_questions)
            lines.append("")

    # --- finding index ---------------------------------------------------
    lines.append("## Findings")
    lines.append("")
    lines.append("| ID | Title | STRIDE | Component | Risk | Source |")
    lines.append("|---|---|---|---|---|---|")
    for index, finding in enumerate(ranked, start=1):
        lines.append(
            f"| F-{index:02d} | {finding.title} | {finding.stride.value} | "
            f"{finding.element_name or '—'} | {finding.risk.overall.value.upper()} | "
            f"{finding.source_pass.replace('_', ' ')} |"
        )
    lines.append("")

    # --- detail ----------------------------------------------------------
    for index, finding in enumerate(ranked, start=1):
        lines.append(f"### F-{index:02d} · {finding.title}")
        lines.append("")
        lines.append(f"| Field | Value |")
        lines.append(f"|---|---|")
        lines.append(f"| STRIDE | {finding.stride.value} |")
        if finding.stride_secondary:
            lines.append(
                "| Secondary impact | "
                + ", ".join(c.value for c in finding.stride_secondary)
                + " |"
            )
        lines.append(
            f"| Risk | **{finding.risk.overall.value.upper()}** "
            f"(Likelihood {finding.risk.likelihood.value} × "
            f"Impact {finding.risk.impact.value}) |"
        )
        lines.append(f"| Component | {finding.element_name or '—'} |")
        if finding.trust_boundary:
            lines.append(f"| Trust boundary | {finding.trust_boundary} |")
        lines.append(f"| CWE | {finding.cwe or '—'} |")
        lines.append(f"| MITRE ATT&CK | {finding.mitre_attack or '—'} |")
        lines.append(f"| Confidence | {finding.confidence.value} |")
        lines.append(
            f"| Basis | {'evidence-backed' if finding.has_verified_evidence else 'reasoned from design'} |"
        )
        lines.append(f"| Found by | {finding.source_pass.replace('_', ' ')} pass |")
        lines.append("")

        if finding.description:
            lines.append(f"**Threat.** {finding.description}")
            lines.append("")
        if finding.technical_rationale:
            lines.append(f"**Rationale.** {finding.technical_rationale}")
            lines.append("")
        if finding.attack_path:
            lines.append(f"**Potential attack path.** {finding.attack_path}")
            lines.append("")
        if finding.business_impact:
            lines.append(f"**Business impact.** {finding.business_impact}")
            lines.append("")

        if finding.evidence:
            lines.append("**Evidence**")
            lines.append("")
            for item in finding.evidence:
                mark = "verified" if item.verified else f"unverified — {item.verify_note or 'not located'}"
                location = f"`{item.path}`" + (f":{item.line}" if item.line else "")
                lines.append(f"- {location} ({mark})")
                if item.snippet and item.verified:
                    lines.append("")
                    lines.append("  ```")
                    for snippet_line in item.snippet.splitlines()[:8]:
                        lines.append(f"  {snippet_line}")
                    lines.append("  ```")
            lines.append("")

        if finding.mitigations:
            lines.append("**Recommended mitigations**")
            lines.append("")
            for i, mitigation in enumerate(finding.mitigations, start=1):
                lines.append(f"{i}. {mitigation}")
            lines.append("")

        lines.append("---")
        lines.append("")

    return "\n".join(lines)


def _profile_banner(profile: Profile) -> str:
    if profile == Profile.BLIND:
        return (
            "> **Architecture-level threat model.** Findings below are "
            "plausible threats reasoned from the system's design. Nothing "
            "here has been confirmed by reading source code or by "
            "exploitation, and the risk ratings are qualitative judgements "
            "rather than measured scores."
        )
    return (
        "> **Evidence-backed threat model.** Findings below were derived from "
        "the source tree. Citations marked *verified* were located in the "
        "analysed files; findings without a verified citation are marked as "
        "reasoned and should be treated as unconfirmed."
    )


def write(path, *args, **kwargs) -> int:
    text = render(*args, **kwargs)
    path.write_text(text, encoding="utf-8")
    return len(text.encode("utf-8"))
