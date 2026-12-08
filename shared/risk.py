"""
shared/risk.py
===============

Qualitative risk rating and finding ranking.

The decision encoded here is the refusal to emit CVSS by default. CVSS
scores the exploitability of a *confirmed* vulnerability; a threat model
produces plausible threats reasoned from design. Putting `8.6 (High)` on
something nobody has exploited borrows a precision the work does not have,
and readers treat the number as evidence. A Likelihood x Impact rating is
coarser and honest about being a judgement call.

EVIDENCE-profile findings may carry a CVSS vector when a proof of concept
genuinely exists, but it is never the primary rating.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Sequence

from shared.schemas import Finding, Impact, Likelihood, RiskRating, Severity

# How much a given factor moves likelihood. Kept explicit so a rating can be
# explained to a client rather than asserted.
_LIKELIHOOD_RAISERS = (
    ("reachable without authentication", 2),
    ("internet-facing", 2),
    ("anonymous", 2),
    ("no authentication", 2),
    ("single request", 1),
    ("well-known technique", 1),
    ("publicly documented", 1),
    ("default configuration", 1),
    ("no rate limiting", 1),
)

_LIKELIHOOD_LOWERERS = (
    ("requires administrative access", -2),
    ("requires internal network access", -1),
    ("requires a prior compromise", -2),
    ("requires physical access", -2),
    ("narrow timing window", -1),
)

_IMPACT_RAISERS = (
    ("code execution", 2),
    ("remote code execution", 2),
    ("credential", 2),
    ("full account takeover", 2),
    ("lateral movement", 1),
    ("all users", 2),
    ("personal data", 1),
    ("pii", 1),
    ("financial", 1),
    ("audit trail", 1),
    ("complete compromise", 2),
)

_SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_SCALE = [Likelihood.LOW, Likelihood.MEDIUM, Likelihood.HIGH]


def _shift(level, delta: int, scale):
    idx = scale.index(level) + delta
    return scale[max(0, min(len(scale) - 1, idx))]


def assess(
    description: str,
    *,
    base_likelihood: Likelihood = Likelihood.MEDIUM,
    base_impact: Impact = Impact.MEDIUM,
) -> RiskRating:
    """Derive a rating from a finding's narrative.

    Used only when the analysing model did not supply its own rating — the
    model's judgement, which has read the actual context, beats keyword
    matching. This is the floor, not the preferred path.
    """
    text = (description or "").lower()

    l_delta = sum(w for k, w in _LIKELIHOOD_RAISERS if k in text)
    l_delta += sum(w for k, w in _LIKELIHOOD_LOWERERS if k in text)
    i_delta = sum(w for k, w in _IMPACT_RAISERS if k in text)

    likelihood = _shift(base_likelihood, max(-2, min(2, l_delta)), _SCALE)
    impact_scale = [Impact.LOW, Impact.MEDIUM, Impact.HIGH]
    impact = _shift(base_impact, max(-2, min(2, i_delta)), impact_scale)

    overall = RiskRating.derive(likelihood, impact)
    return RiskRating(
        likelihood=likelihood,
        impact=impact,
        overall=overall,
        rationale=(
            f"Likelihood {likelihood.value} x Impact {impact.value}. "
            "Rating reflects an architecture-level judgement of how readily the "
            "threat could be realised and the business consequence if it were, "
            "not a confirmed-exploit technical score."
        ),
    )


def parse_likelihood(value: str, default: Likelihood = Likelihood.MEDIUM) -> Likelihood:
    text = (value or "").strip().lower()
    for level in Likelihood:
        if level.value.lower() == text:
            return level
    return default


def parse_impact(value: str, default: Impact = Impact.MEDIUM) -> Impact:
    text = (value or "").strip().lower()
    for level in Impact:
        if level.value.lower() == text:
            return level
    return default


def severity_rank(severity: Severity) -> int:
    return _SEVERITY_ORDER.get(severity, 0)


def rank(findings: Iterable[Finding]) -> List[Finding]:
    """Order findings the way a report should present them.

    Severity first, then verified-evidence findings above reasoned ones at
    the same severity — a reader scanning the list should hit the things
    that are both serious and demonstrable first.
    """
    return sorted(
        findings,
        key=lambda f: (
            -severity_rank(f.risk.overall),
            0 if f.has_verified_evidence else 1,
            f.stride.value,
            f.title.lower(),
        ),
    )


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

_STOPWORDS = {
    "the", "a", "an", "of", "in", "on", "to", "for", "and", "or", "is", "are",
    "via", "with", "without", "not", "no", "by", "from", "that", "this", "at",
    "could", "may", "can", "be", "been", "has", "have", "its", "it",
}


def _tokens(text: str) -> set:
    words = re.findall(r"[a-z0-9]+", (text or "").lower())
    return {w for w in words if w not in _STOPWORDS and len(w) > 2}


# Minimum shared vocabulary before similarity means anything. Two three-word
# titles can overlap perfectly by coincidence.
_MIN_SHARED_TOKENS = 3


def similarity(a: Finding, b: Finding) -> float:
    """Overlap coefficient of title+description tokens, 0..1.

    Overlap (|A∩B| / min(|A|,|B|)) rather than Jaccard (|A∩B| / |A∪B|),
    because the duplicates this has to catch come from *different passes*
    and are therefore worded differently and at different lengths. Jaccard
    divides by the union, so the more verbose of two descriptions of the
    same weakness drags the score down for saying more — the opposite of
    what we want. A terse STRIDE finding and a detailed second-order one
    describing one weakness score 0.46 under Jaccard and 0.63 under
    overlap; only the second reflects reality.

    The trade is that overlap treats a short finding wholly contained in a
    longer one as a full match. That is the correct call here: containment
    is what a restatement looks like. `_MIN_SHARED_TOKENS` keeps trivially
    short titles from matching by accident.
    """
    ta = _tokens(f"{a.title} {a.description}")
    tb = _tokens(f"{b.title} {b.description}")
    if not ta or not tb:
        return 0.0
    shared = len(ta & tb)
    if shared < _MIN_SHARED_TOKENS:
        return 0.0
    return shared / min(len(ta), len(tb))


def find_duplicates(findings: Sequence[Finding], threshold: float = 0.6) -> List[tuple]:
    """Return (keep_id, duplicate_id, score) triples.

    The STRIDE sweep and the blind-spot passes look at the same system from
    different angles, so the same weakness legitimately surfaces twice —
    once as "Tampering on this flow" and once as "second-order write/read
    split". Both are real; reporting both as separate findings inflates the
    count and makes the report look padded.

    Same element and same category is required before text similarity is
    even considered, because two genuinely different SQL injection points
    in different services share most of their vocabulary.
    """
    pairs: List[tuple] = []
    seen: set = set()
    for i, a in enumerate(findings):
        if a.finding_id in seen:
            continue
        for b in findings[i + 1:]:
            if b.finding_id in seen:
                continue
            if a.stride != b.stride:
                continue
            same_place = (
                (a.element_id and a.element_id == b.element_id)
                or (a.element_name and a.element_name.lower() == b.element_name.lower())
            )
            if not same_place:
                continue
            score = similarity(a, b)
            if score >= threshold:
                # Keep the one with verified evidence; otherwise the richer one.
                if b.has_verified_evidence and not a.has_verified_evidence:
                    keep, drop = b, a
                elif len(b.description) > len(a.description) * 1.5:
                    keep, drop = b, a
                else:
                    keep, drop = a, b
                pairs.append((keep.finding_id, drop.finding_id, round(score, 3)))
                seen.add(drop.finding_id)
    return pairs


def distribution(findings: Sequence[Finding]) -> dict:
    """Severity tally for the report's executive summary."""
    out = {"total": len(findings), "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        key = f.risk.overall.value
        if key == "critical":
            key = "high"
        if key in out:
            out[key] += 1
    return out
