"""
shared/scorer.py
=================

Grades a run against a ground-truth inventory.

This module exists because the previous, hand-done evaluation of this
problem had three measurement flaws, and inheriting them would make every
future number untrustworthy. Each is fixed here deliberately.

**1. Hits and misses must partition the ground truth.**
The earlier scoring reported recall as "roughly 30-35 of 67" and misses as
"roughly 13 of 67" — leaving 28% of the answer key in neither bucket,
because hits were counted per finding and misses per table row. Here every
ground-truth id lands in exactly one of {matched-exact, matched-bundled,
missed}, and `_assert_partition` refuses to return a result where it does
not. A recall number that does not account for every item is not a recall
number.

**2. Precision and plausibility are different measurements.**
The earlier evaluation reported "precision effectively 100%" on the grounds
that nothing was fabricated. That is a real and valuable property — but it
is not precision against ground truth, and collapsing the two hid the most
interesting output. Findings that are architecturally sound yet absent from
the answer key are *candidate discoveries*, not false positives; an answer
key only catalogues what someone already knew. Reporting one number made
those invisible, which is how an evaluation concludes "no new findings
emerged" while sitting on several. Two numbers are reported:

    grounded precision  — fraction of output matching a known finding
    plausibility        — fraction that is defensible from the architecture

and the gap between them is routed to `candidate_discovery_ids`.

**3. Category accuracy needs measuring.**
Defaulting every threat to one STRIDE bucket is a known failure mode that a
recall number alone cannot detect. `stride_agreement` measures it.

The matcher is an LLM, because matching "SQL Injection — Login" to
"Unvalidated input reaching a downstream interpreter at the authentication
boundary" is a semantic judgement no string metric makes well. It is given
the ground truth and the findings and asked for a mapping; the partition
and the arithmetic are then enforced in code, where they cannot drift.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Sequence

from shared.budget import Budget
from shared.llm_json import extract_first_json_object
from shared.llm_service import LLMService, Tier
from shared.schemas import (
    Finding,
    GroundTruthItem,
    MatchKind,
    ScoreMatch,
    ScoringOutput,
    StrideCategory,
)
from shared.structured_log import emit

_MATCH_SYSTEM = """\
You are grading a threat model against a ground-truth inventory of
confirmed findings for the same system.

You will be given:
  * GROUND TRUTH — findings known to exist, each with a stable id.
  * PRODUCED — the findings a threat-modeling run output, each with an id.

Decide, for every ground-truth item, whether the run surfaced it.

Match on **mechanism and affected component**, not on wording. A produced
finding that describes the same underlying weakness in different language
is a match. A produced finding that happens to share vocabulary but
describes a different weakness, or the same weakness in a different
component, is not.

Three outcomes per ground-truth item:
  * "matched-exact"   — a produced finding describes this specific weakness.
  * "matched-bundled" — a produced finding covers this weakness as part of a
                        broader scenario that also covers other items. Real
                        coverage at a coarser grain.
  * "missed"          — no produced finding covers it at any grain.

Then classify each produced finding that matched NOTHING in the ground truth:
  * "plausible"   — architecturally sound and consistent with the system as
                    described; it may well be a real weakness the inventory
                    does not record. An inventory only lists what someone
                    already found.
  * "implausible" — contradicts the described architecture, or describes a
                    component or technology that does not exist in it.

Be strict about "implausible": that label means the claim is inconsistent
with the system, not merely that you cannot confirm it.

Return ONLY this JSON object:

{
  "matches": [
    {"gt_id": "...", "kind": "matched-exact|matched-bundled|missed",
     "finding_ids": ["..."], "stride_agreed": true|false, "note": "..."}
  ],
  "unmatched": [
    {"finding_id": "...", "verdict": "plausible|implausible", "note": "..."}
  ]
}

Every ground-truth id must appear in "matches" exactly once. Every produced
finding that matched nothing must appear in "unmatched" exactly once.
"""


def load_ground_truth(path: Path) -> List[GroundTruthItem]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("findings", data) if isinstance(data, dict) else data
    return [GroundTruthItem.model_validate(item) for item in items]


def _gt_block(items: Sequence[GroundTruthItem]) -> str:
    return "\n".join(
        f"- [{item.gt_id}] {item.title} | component: {item.component} | "
        f"STRIDE: {item.stride.value} | severity: {item.severity.value}"
        + (f" | {item.notes}" if item.notes else "")
        for item in items
    )


def _findings_block(findings: Sequence[Finding]) -> str:
    out = []
    for finding in findings:
        description = (finding.description or "")[:400]
        out.append(
            f"- [{finding.finding_id}] {finding.title} | component: "
            f"{finding.element_name or 'unspecified'} | STRIDE: "
            f"{finding.stride.value} | pass: {finding.source_pass}\n"
            f"    {description}"
        )
    return "\n".join(out)


def score(
    findings: Sequence[Finding],
    ground_truth: Sequence[GroundTruthItem],
    *,
    llm: LLMService | None = None,
    budget: Budget | None = None,
    run_id: str = "",
) -> ScoringOutput:
    """Grade a finding set. Enforces the partition in code."""
    if not ground_truth:
        raise ValueError("cannot score against an empty ground truth")

    llm = llm or LLMService()
    budget = budget or Budget(max_llm_calls=10, max_cost_usd=3.0)

    prompt = (
        f"## GROUND TRUTH ({len(ground_truth)} items)\n\n{_gt_block(ground_truth)}\n\n"
        f"## PRODUCED ({len(findings)} findings)\n\n{_findings_block(findings)}\n\n"
        "Produce the mapping as specified."
    )

    response = llm.complete(
        _MATCH_SYSTEM,
        [{"role": "user", "content": prompt}],
        tier=Tier.ARCHITECT,   # the judgement, not the volume
        effort="high",
        budget=budget,
    )

    data = extract_first_json_object(response.text)
    matches = _normalise_matches(data.get("matches", []), ground_truth, findings)
    unmatched = _normalise_unmatched(data.get("unmatched", []), findings, matches)

    return _tally(matches, unmatched, findings, ground_truth, run_id, response.usage)


# ---------------------------------------------------------------------------
# Normalisation — the partition is enforced here, not trusted
# ---------------------------------------------------------------------------

def _normalise_matches(
    raw: Sequence[dict],
    ground_truth: Sequence[GroundTruthItem],
    findings: Sequence[Finding],
) -> List[ScoreMatch]:
    gt_ids = {item.gt_id for item in ground_truth}
    gt_index = {item.gt_id: item for item in ground_truth}
    finding_index = {f.finding_id: f for f in findings}

    seen: Dict[str, ScoreMatch] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        gt_id = str(entry.get("gt_id", "")).strip()
        if gt_id not in gt_ids or gt_id in seen:
            continue

        kind = _match_kind(entry.get("kind"))
        ids = [
            str(f).strip()
            for f in (entry.get("finding_ids") or [])
            if str(f).strip() in finding_index
        ]
        # A match with no surviving finding reference is a miss, whatever it
        # was labelled. This catches a hallucinated finding id.
        if kind != MatchKind.MISSED and not ids:
            kind = MatchKind.MISSED

        agreed = False
        if ids:
            gt_item = gt_index[gt_id]
            agreed = any(
                finding_index[fid].stride == gt_item.stride
                or gt_item.stride in finding_index[fid].stride_secondary
                for fid in ids
            )

        seen[gt_id] = ScoreMatch(
            gt_id=gt_id,
            kind=kind,
            finding_ids=ids,
            stride_agreed=agreed,
            note=str(entry.get("note", ""))[:300],
        )

    # Anything the matcher failed to mention is a miss. Omission is not
    # allowed to quietly shrink the denominator.
    for gt_id in gt_ids - set(seen):
        seen[gt_id] = ScoreMatch(
            gt_id=gt_id,
            kind=MatchKind.MISSED,
            note="not addressed by the matcher; counted as missed",
        )

    return [seen[item.gt_id] for item in ground_truth]


def _normalise_unmatched(
    raw: Sequence[dict],
    findings: Sequence[Finding],
    matches: Sequence[ScoreMatch],
) -> Dict[str, str]:
    """Verdicts for findings that matched nothing, keyed by finding id."""
    claimed: set = set()
    for match in matches:
        claimed.update(match.finding_ids)

    valid_ids = {f.finding_id for f in findings}
    verdicts: Dict[str, str] = {}

    for entry in raw:
        if not isinstance(entry, dict):
            continue
        fid = str(entry.get("finding_id", "")).strip()
        if fid not in valid_ids or fid in claimed:
            continue
        verdict = str(entry.get("verdict", "")).strip().lower()
        verdicts[fid] = "implausible" if verdict == "implausible" else "plausible"

    # Default an unaddressed leftover to plausible rather than implausible:
    # calling a finding architecturally inconsistent is a strong claim, and
    # the matcher declining to make it is not evidence for it.
    for fid in valid_ids - claimed - set(verdicts):
        verdicts[fid] = "plausible"

    return verdicts


def _match_kind(value) -> MatchKind:
    text = str(value or "").strip().lower()
    if text in ("matched-exact", "exact", "match"):
        return MatchKind.EXACT
    if text in ("matched-bundled", "bundled", "partial"):
        return MatchKind.BUNDLED
    return MatchKind.MISSED


# ---------------------------------------------------------------------------
# Tally
# ---------------------------------------------------------------------------

def _assert_partition(matches: Sequence[ScoreMatch], total: int) -> None:
    exact = sum(1 for m in matches if m.kind == MatchKind.EXACT)
    bundled = sum(1 for m in matches if m.kind == MatchKind.BUNDLED)
    missed = sum(1 for m in matches if m.kind == MatchKind.MISSED)
    if exact + bundled + missed != total or len(matches) != total:
        raise AssertionError(
            f"scoring partition broken: {exact} exact + {bundled} bundled + "
            f"{missed} missed != {total} ground-truth items "
            f"({len(matches)} match records). A recall figure that does not "
            "account for every ground-truth item is not reportable."
        )


def _tally(
    matches: Sequence[ScoreMatch],
    unmatched: Dict[str, str],
    findings: Sequence[Finding],
    ground_truth: Sequence[GroundTruthItem],
    run_id: str,
    usage,
) -> ScoringOutput:
    total_gt = len(ground_truth)
    _assert_partition(matches, total_gt)

    exact = sum(1 for m in matches if m.kind == MatchKind.EXACT)
    bundled = sum(1 for m in matches if m.kind == MatchKind.BUNDLED)
    missed = sum(1 for m in matches if m.kind == MatchKind.MISSED)
    recall = (exact + bundled) / total_gt

    grounded_ids: set = set()
    for match in matches:
        if match.kind != MatchKind.MISSED:
            grounded_ids.update(match.finding_ids)

    total_findings = len(findings)
    grounded = len(grounded_ids)
    plausible = sum(1 for v in unmatched.values() if v == "plausible")
    implausible = sum(1 for v in unmatched.values() if v == "implausible")

    grounded_precision = grounded / total_findings if total_findings else 0.0
    # Plausibility counts matched findings as sound by construction: a
    # finding that matches the answer key is architecturally sound.
    plausibility = (
        (grounded + plausible) / total_findings if total_findings else 0.0
    )

    agreed = sum(1 for m in matches if m.kind != MatchKind.MISSED and m.stride_agreed)
    stride_agreement = agreed / (exact + bundled) if (exact + bundled) else 0.0

    per_category: Dict[str, float] = {}
    for category in StrideCategory:
        in_category = [g for g in ground_truth if g.stride == category]
        if not in_category:
            continue
        ids = {g.gt_id for g in in_category}
        hit = sum(
            1 for m in matches if m.gt_id in ids and m.kind != MatchKind.MISSED
        )
        per_category[category.value] = round(hit / len(in_category), 4)

    emit(
        "lifecycle",
        "scoring complete",
        subject="scored",
        run_id=run_id,
        recall=round(recall, 4),
        grounded_precision=round(grounded_precision, 4),
        plausibility=round(plausibility, 4),
        candidates=plausible,
    )

    return ScoringOutput(
        run_id=run_id,
        total_ground_truth=total_gt,
        matched_exact=exact,
        matched_bundled=bundled,
        missed=missed,
        recall=round(recall, 4),
        matches=list(matches),
        total_findings=total_findings,
        grounded_matches=grounded,
        grounded_precision=round(grounded_precision, 4),
        plausible_unmatched=plausible,
        implausible=implausible,
        plausibility=round(plausibility, 4),
        candidate_discovery_ids=[
            fid for fid, verdict in unmatched.items() if verdict == "plausible"
        ],
        stride_agreement=round(stride_agreement, 4),
        per_category_recall=per_category,
        usage=usage,
    )


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def render_report(
    result: ScoringOutput,
    ground_truth: Sequence[GroundTruthItem],
    findings: Sequence[Finding],
) -> str:
    gt_index = {g.gt_id: g for g in ground_truth}
    f_index = {f.finding_id: f for f in findings}

    lines: List[str] = []
    lines.append("# Scoring Report")
    lines.append("")
    lines.append("## Recall (coverage of the answer key)")
    lines.append("")
    lines.append(f"- Ground-truth items: **{result.total_ground_truth}**")
    lines.append(f"- Matched exactly: **{result.matched_exact}**")
    lines.append(f"- Matched as part of a broader finding: **{result.matched_bundled}**")
    lines.append(f"- Missed: **{result.missed}**")
    lines.append(f"- **Recall: {result.recall:.1%}**")
    lines.append("")
    lines.append(
        f"_Partition check: {result.matched_exact} + {result.matched_bundled} + "
        f"{result.missed} = {result.total_ground_truth}. Every ground-truth "
        "item is accounted for._"
    )
    lines.append("")

    lines.append("## Precision — reported as two numbers, deliberately")
    lines.append("")
    lines.append(f"- Findings produced: **{result.total_findings}**")
    lines.append(f"- Matching a known finding: **{result.grounded_matches}**")
    lines.append(f"- **Grounded precision: {result.grounded_precision:.1%}**")
    lines.append(f"- Unmatched but architecturally sound: **{result.plausible_unmatched}**")
    lines.append(f"- Inconsistent with the architecture: **{result.implausible}**")
    lines.append(f"- **Plausibility: {result.plausibility:.1%}**")
    lines.append("")
    lines.append(
        "A single precision figure would treat every unmatched finding as an "
        "error. The answer key only records what someone already found, so a "
        "sound finding absent from it is a candidate discovery — not a false "
        "positive. The gap between these two numbers is where new findings "
        "live."
    )
    lines.append("")

    if result.candidate_discovery_ids:
        lines.append("### Candidate discoveries (triage these)")
        lines.append("")
        for fid in result.candidate_discovery_ids:
            finding = f_index.get(fid)
            if finding:
                lines.append(
                    f"- **{finding.title}** ({finding.stride.value}, "
                    f"{finding.risk.overall.value}) — found by the "
                    f"{finding.source_pass.replace('_', ' ')} pass"
                )
        lines.append("")

    lines.append("## STRIDE category accuracy")
    lines.append("")
    lines.append(
        f"- Category agreement on matched findings: **{result.stride_agreement:.1%}**"
    )
    lines.append("")
    lines.append("| Category | Ground truth | Recall |")
    lines.append("|---|---:|---:|")
    for category, value in sorted(result.per_category_recall.items()):
        count = sum(1 for g in ground_truth if g.stride.value == category)
        lines.append(f"| {category} | {count} | {value:.1%} |")
    lines.append("")

    missed = [m for m in result.matches if m.kind == MatchKind.MISSED]
    if missed:
        lines.append("## Missed findings")
        lines.append("")
        lines.append("| Ground truth | Component | STRIDE | Severity |")
        lines.append("|---|---|---|---|")
        for match in missed:
            item = gt_index.get(match.gt_id)
            if item:
                lines.append(
                    f"| {item.title} | {item.component} | {item.stride.value} | "
                    f"{item.severity.value} |"
                )
        lines.append("")

    return "\n".join(lines)
