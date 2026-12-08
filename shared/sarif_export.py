"""
shared/sarif_export.py
=======================

SARIF 2.1.0 output, for CI and code-scanning dashboards.

Only meaningful for the EVIDENCE profile: SARIF is built around physical
locations in files, and a blind finding has none by construction. Rather
than emit a file full of locationless results — which GitHub and most
viewers render as an unhelpful flat list — a blind run is refused here and
the caller is told why.

The `level` mapping is deliberately conservative. A reasoned finding with no
verified citation comes through as `note` rather than `error`, because an
unconfirmed architectural concern that fails a build is a concern people
learn to suppress.
"""

from __future__ import annotations

import json
from typing import Sequence

from shared.schemas import Finding, Profile

_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


class SarifNotApplicable(Exception):
    """SARIF was requested for a run that cannot produce file locations."""


def build(findings: Sequence[Finding], *, profile: Profile, tool_version: str = "0.1.0") -> dict:
    if profile == Profile.BLIND:
        raise SarifNotApplicable(
            "SARIF describes findings by file location; a blind-profile run "
            "reasons from architecture only and has no locations to report. "
            "Use the markdown, Threat Dragon, or DOCX output instead."
        )

    rules: list[dict] = []
    results: list[dict] = []
    seen_rules: set = set()

    for finding in findings:
        rule_id = finding.cwe or f"STRIDE-{finding.stride.name}"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": finding.stride.value.replace(" ", ""),
                    "shortDescription": {"text": f"{finding.stride.value} threat"},
                    "fullDescription": {
                        "text": (
                            f"Threats in the {finding.stride.value} STRIDE "
                            "category identified by architectural and source analysis."
                        )
                    },
                    "help": {
                        "text": "\n".join(finding.mitigations)
                        or "See the accompanying threat model report."
                    },
                    "properties": {
                        "tags": ["threat-model", "stride", finding.stride.value.lower()]
                    },
                }
            )

        verified = [e for e in finding.evidence if e.verified]
        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": e.path},
                    "region": {"startLine": max(1, e.line)},
                }
            }
            for e in verified
        ]

        # A finding with no verified location still belongs in the file —
        # dropping it would under-report. It just carries no location, and
        # the level reflects the weaker claim.
        level = _LEVEL.get(finding.risk.overall.value, "warning")
        if not verified:
            level = "note"

        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (
                    f"{finding.title}. {finding.description}"
                    + (
                        ""
                        if verified
                        else " (Reasoned from design; no citation could be verified "
                        "against the analysed tree.)"
                    )
                ).strip()
            },
            "properties": {
                "stride": finding.stride.value,
                "likelihood": finding.risk.likelihood.value,
                "impact": finding.risk.impact.value,
                "severity": finding.risk.overall.value,
                "component": finding.element_name,
                "sourcePass": finding.source_pass,
                "provenance": finding.provenance.value,
                "confidence": finding.confidence.value,
                "mitreAttack": finding.mitre_attack,
            },
        }
        if locations:
            result["locations"] = locations
        results.append(result)

    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fc-agentic-threatmodel",
                        "version": tool_version,
                        "informationUri": "https://owasp.org/www-community/Threat_Modeling",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write(path, findings: Sequence[Finding], *, profile: Profile, tool_version: str = "0.1.0") -> int:
    text = json.dumps(build(findings, profile=profile, tool_version=tool_version), indent=2)
    path.write_text(text, encoding="utf-8")
    return len(text.encode("utf-8"))
