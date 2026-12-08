"""
shared/finding_parse.py
========================

Turns a model's JSON output into validated `Finding` objects.

Shared by the STRIDE sweep and the blind-spot passes, which emit the same
finding shape from different prompts. Keeping the parser in one place means
both benefit from the same tolerance and the same guardrails.

The guardrails matter more than the tolerance:

  * A finding whose STRIDE category cannot be resolved is dropped, not
    guessed into a default bucket. Silently defaulting everything to
    Tampering is a documented LLM failure mode, and a run that did it
    would still produce a confident-looking report.
  * Evidence is accepted as *claimed*, never as verified — only
    `shared/evidence.py`, reading the real file, may set `verified`.
  * Severity is taken from the model's own Likelihood x Impact judgement
    when supplied, since it has read the context; keyword heuristics are
    the fallback, not the default.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from shared import risk
from shared.llm_json import extract_json_array
from shared.schemas import (
    Confidence,
    DfdModel,
    Evidence,
    Finding,
    Profile,
    Provenance,
    RiskRating,
    StrideCategory,
)
from shared.stride_taxonomy import classify_attack, classify_cwe
from shared.structured_log import emit

_STRIDE_ALIASES: Dict[str, StrideCategory] = {
    "s": StrideCategory.SPOOFING,
    "spoofing": StrideCategory.SPOOFING,
    "spoof": StrideCategory.SPOOFING,
    "t": StrideCategory.TAMPERING,
    "tampering": StrideCategory.TAMPERING,
    "tamper": StrideCategory.TAMPERING,
    "r": StrideCategory.REPUDIATION,
    "repudiation": StrideCategory.REPUDIATION,
    "i": StrideCategory.INFORMATION_DISCLOSURE,
    "information disclosure": StrideCategory.INFORMATION_DISCLOSURE,
    "information_disclosure": StrideCategory.INFORMATION_DISCLOSURE,
    "info disclosure": StrideCategory.INFORMATION_DISCLOSURE,
    "disclosure": StrideCategory.INFORMATION_DISCLOSURE,
    "d": StrideCategory.DENIAL_OF_SERVICE,
    "denial of service": StrideCategory.DENIAL_OF_SERVICE,
    "denial_of_service": StrideCategory.DENIAL_OF_SERVICE,
    "dos": StrideCategory.DENIAL_OF_SERVICE,
    "e": StrideCategory.ELEVATION_OF_PRIVILEGE,
    "elevation of privilege": StrideCategory.ELEVATION_OF_PRIVILEGE,
    "elevation_of_privilege": StrideCategory.ELEVATION_OF_PRIVILEGE,
    "eop": StrideCategory.ELEVATION_OF_PRIVILEGE,
    "privilege escalation": StrideCategory.ELEVATION_OF_PRIVILEGE,
}

_CONFIDENCE_ALIASES = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "med": Confidence.MEDIUM,
    "low": Confidence.LOW,
}


def parse_stride(value: Any) -> Optional[StrideCategory]:
    """Resolve a STRIDE category, or None.

    Returning None rather than a default is deliberate — see the module
    docstring.
    """
    key = str(value or "").strip().lower()
    if not key:
        return None
    if key in _STRIDE_ALIASES:
        return _STRIDE_ALIASES[key]
    for alias, category in _STRIDE_ALIASES.items():
        if len(alias) > 2 and alias in key:
            return category
    return None


def parse_findings(
    raw: str,
    *,
    run_id: str,
    profile: Profile,
    source_pass: str = "stride",
    dfd: Optional[DfdModel] = None,
    default_element_id: str = "",
    default_element_name: str = "",
) -> List[Finding]:
    """Parse a model response into findings, dropping anything unusable."""
    items = extract_json_array(raw, "findings")
    findings: List[Finding] = []

    for item in items:
        if not isinstance(item, dict):
            continue

        title = str(item.get("title", "")).strip()
        if not title:
            continue

        stride = parse_stride(item.get("stride") or item.get("category") or item.get("type"))
        if stride is None:
            emit(
                "warning",
                f"dropped finding with unresolvable STRIDE category: {title[:80]}",
                level="warning",
                source_pass=source_pass,
            )
            continue

        description = str(item.get("description", "")).strip()

        element_name = str(item.get("component") or item.get("element") or "").strip()
        element_id = default_element_id
        if dfd and element_name:
            match = dfd.element_by_name(element_name)
            if match:
                element_id = match.element_id
        if not element_name:
            element_name = default_element_name

        rating = _parse_risk(item, description)

        evidence = _parse_evidence(item)
        # Provenance follows what the finding actually carries, not what the
        # model asserted about itself.
        provenance = (
            Provenance.EVIDENCE_BACKED
            if profile == Profile.EVIDENCE and evidence
            else Provenance.REASONED
        )

        secondary: List[StrideCategory] = []
        for value in item.get("stride_secondary") or item.get("secondary") or []:
            parsed = parse_stride(value)
            if parsed and parsed != stride and parsed not in secondary:
                secondary.append(parsed)

        findings.append(
            Finding(
                run_id=run_id,
                title=title,
                stride=stride,
                stride_secondary=secondary,
                element_id=element_id,
                element_name=element_name,
                trust_boundary=str(item.get("trust_boundary", "")).strip(),
                cwe=str(item.get("cwe", "")).strip() or classify_cwe(title, description, stride),
                mitre_attack=str(item.get("mitre_attack") or item.get("attack", "")).strip()
                or classify_attack(title, description, stride),
                owasp=str(item.get("owasp", "")).strip(),
                description=description,
                technical_rationale=str(item.get("technical_rationale") or item.get("rationale", "")).strip(),
                attack_path=str(item.get("attack_path") or item.get("attack_scenario", "")).strip(),
                business_impact=str(item.get("business_impact") or item.get("impact_statement", "")).strip(),
                mitigations=[str(m).strip() for m in (item.get("mitigations") or []) if str(m).strip()],
                risk=rating,
                confidence=_CONFIDENCE_ALIASES.get(
                    str(item.get("confidence", "")).strip().lower(), Confidence.MEDIUM
                ),
                profile=profile,
                provenance=provenance,
                source_pass=source_pass,
                evidence=evidence,
            )
        )

    return findings


def _parse_risk(item: Dict[str, Any], description: str) -> RiskRating:
    """Prefer the model's own rating; fall back to heuristics.

    The model has read the component and the surrounding context; the
    keyword heuristic has read a sentence. When the model supplies both
    axes, use them.
    """
    raw_likelihood = item.get("likelihood")
    raw_impact = item.get("impact")

    if raw_likelihood and raw_impact:
        likelihood = risk.parse_likelihood(str(raw_likelihood))
        impact = risk.parse_impact(str(raw_impact))
        return RiskRating(
            likelihood=likelihood,
            impact=impact,
            overall=RiskRating.derive(likelihood, impact),
            rationale=str(item.get("risk_rationale", "")).strip()
            or (
                f"Likelihood {likelihood.value} x Impact {impact.value}. "
                "Rating reflects an architecture-level judgement, not a "
                "confirmed-exploit technical score."
            ),
        )

    return risk.assess(f"{item.get('title', '')} {description}")


def _parse_evidence(item: Dict[str, Any]) -> List[Evidence]:
    """Collect citations as *claimed*. Verification happens elsewhere."""
    out: List[Evidence] = []
    raw = item.get("evidence") or []
    if isinstance(raw, dict):
        raw = [raw]
    for entry in raw:
        if isinstance(entry, str):
            out.append(Evidence(path=entry))
            continue
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or entry.get("file") or "").strip()
        if not path:
            continue
        try:
            line = int(entry.get("line") or entry.get("line_number") or 0)
        except (TypeError, ValueError):
            line = 0
        out.append(
            Evidence(
                path=path,
                line=line,
                snippet=str(entry.get("snippet") or entry.get("code") or ""),
                verified=False,
            )
        )
    return out[:5]


def dedupe_against(
    new: Sequence[Finding], known_titles: Sequence[str], threshold: float = 0.8
) -> List[Finding]:
    """Drop findings that restate something a previous pass already reported.

    Used by the blind-spot passes, which deliberately re-examine ground the
    STRIDE sweep already covered. Re-finding the same issue is a sign the
    passes agree, not a second finding.
    """
    if not known_titles:
        return list(new)

    known_tokens = [risk._tokens(t) for t in known_titles]  # noqa: SLF001
    out: List[Finding] = []
    for finding in new:
        tokens = risk._tokens(finding.title)  # noqa: SLF001
        duplicate = False
        for other in known_tokens:
            if not tokens or not other:
                continue
            overlap = len(tokens & other) / len(tokens | other)
            if overlap >= threshold:
                duplicate = True
                break
        if not duplicate:
            out.append(finding)
    return out
