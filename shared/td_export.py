"""
shared/td_export.py
====================

Emits an OWASP Threat Dragon v2.3.0 model.

Threat Dragon is the canonical machine format for this tool's output, for a
reason worth stating plainly: it generates nothing itself. It is a diagram
editor and a model store, and the discovery work belongs to the analysis
pipeline. Treating it as the export target — rather than as a competing
tool — means every run lands in something a human can open, rearrange,
annotate, re-export, and diff between runs, without this project having to
build a diagram editor.

Two details make the difference between a file that imports and a file that
imports *usefully*:

  * **`threatFrequency` must match the real threat counts per cell.** It
    drives the per-element category tally in the UI; a cell whose tally
    disagrees with its own threat list looks corrupt.
  * **Layout has to be deterministic.** Threat Dragon stores absolute
    coordinates, so a model re-exported after a second run should diff
    cleanly rather than showing every node as moved. Positions are derived
    from trust zone and element type, never from iteration order.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Dict, List, Sequence

from shared.schemas import (
    DfdElement,
    DfdModel,
    ElementType,
    Finding,
    Profile,
    StrideCategory,
)
from shared.stride_taxonomy import looks_like_log_store

_TD_VERSION = "2.3.0"
_OTM_VERSION = "0.1.0"

_SHAPE = {
    ElementType.PROCESS: "process",
    ElementType.DATA_STORE: "store",
    ElementType.EXTERNAL_ACTOR: "actor",
    ElementType.TRUST_BOUNDARY: "trust-boundary-box",
}

_TM_TYPE = {
    ElementType.PROCESS: "tm.Process",
    ElementType.DATA_STORE: "tm.Store",
    ElementType.EXTERNAL_ACTOR: "tm.Actor",
    ElementType.TRUST_BOUNDARY: "tm.BoundaryBox",
}

# Threat Dragon's threatFrequency keys.
_FREQ_KEY = {
    StrideCategory.SPOOFING: "spoofing",
    StrideCategory.TAMPERING: "tampering",
    StrideCategory.REPUDIATION: "repudiation",
    StrideCategory.INFORMATION_DISCLOSURE: "informationDisclosure",
    StrideCategory.DENIAL_OF_SERVICE: "denialOfService",
    StrideCategory.ELEVATION_OF_PRIVILEGE: "elevationOfPrivilege",
}

_SEVERITY_LABEL = {
    "critical": "High",   # Threat Dragon has no Critical tier
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Low",
}

# Layout constants. Columns are by element role, rows by trust zone.
_COL_X = {
    ElementType.EXTERNAL_ACTOR: 80,
    ElementType.PROCESS: 340,
    ElementType.DATA_STORE: 620,
    ElementType.TRUST_BOUNDARY: 40,
}
_ROW_HEIGHT = 130
_ROW_START = 80


def _empty_frequency() -> Dict[str, int]:
    return {key: 0 for key in _FREQ_KEY.values()}


def _threat_dicts(findings: Sequence[Finding], start_number: int) -> tuple:
    """Convert findings into Threat Dragon threat objects."""
    threats = []
    frequency = _empty_frequency()
    number = start_number

    for finding in findings:
        frequency[_FREQ_KEY[finding.stride]] += 1
        description = finding.description
        if finding.technical_rationale:
            description = f"{description}\n\n{finding.technical_rationale}".strip()
        if finding.attack_path:
            description = f"{description}\n\nPotential attack path: {finding.attack_path}".strip()

        threats.append(
            {
                "id": finding.finding_id,
                "title": finding.title,
                "status": finding.status.value,
                "severity": _SEVERITY_LABEL.get(finding.risk.overall.value, "Medium"),
                "type": finding.stride.value,
                "description": description,
                "mitigation": "\n".join(
                    f"{i + 1}. {m}" for i, m in enumerate(finding.mitigations)
                )
                or "No mitigation recorded.",
                "modelType": "STRIDE",
                "new": False,
                "number": number,
                "score": "",
            }
        )
        number += 1

    return threats, frequency, number


def _element_cell(
    element: DfdElement,
    position: dict,
    findings: Sequence[Finding],
    start_number: int,
) -> tuple:
    threats, frequency, next_number = _threat_dicts(findings, start_number)
    shape = _SHAPE.get(element.element_type, "process")

    size = (
        {"width": 160, "height": 80}
        if element.element_type != ElementType.TRUST_BOUNDARY
        else {"width": 400, "height": 200}
    )

    cell = {
        "id": element.element_id,
        "shape": shape,
        "zIndex": 10,
        "position": position,
        "size": size,
        "attrs": {},
        "data": {
            "type": _TM_TYPE.get(element.element_type, "tm.Process"),
            "name": element.name,
            "description": element.description,
            "outOfScope": element.out_of_scope,
            "reasonOutOfScope": element.reason_out_of_scope,
            "hasOpenThreats": bool(threats),
            "threats": threats,
        },
    }

    # Per-element-type fields, matching a model verified to import cleanly.
    # Note `threatFrequency` belongs to processes only — stores, actors and
    # flows do not carry it, and adding it there trips the bundled schema
    # validator for no benefit.
    if element.element_type == ElementType.PROCESS:
        cell["data"].update(
            {
                "handlesCardPayment": element.handles_payment,
                "handlesGoodsOrServices": False,
                "isWebApplication": bool(element.route_prefix or element.internet_facing),
                "privilegeLevel": element.privilege_level,
                "threatFrequency": frequency,
            }
        )
    elif element.element_type == ElementType.DATA_STORE:
        cell["data"].update(
            {
                "isALog": looks_like_log_store(element.name, element.description),
                "isEncrypted": False,
                "isSigned": False,
                "storesCredentials": element.handles_credentials,
                "storesInventory": False,
            }
        )
    elif element.element_type == ElementType.EXTERNAL_ACTOR:
        cell["data"]["providesAuthentication"] = bool(element.authentication)

    return cell, next_number


def _flow_cell(flow, findings: Sequence[Finding], start_number: int) -> tuple:
    """Build a flow edge.

    The key set here matches a model verified to import cleanly — flows
    carry no `threatFrequency`, no `labels`, and no `connector`. Threat
    Dragon tolerates some extra keys, but its bundled schema validator
    complains about them, and a model that imports with a warning is a
    model somebody learns to ignore warnings on.
    """
    threats, _frequency, next_number = _threat_dicts(findings, start_number)
    cell = {
        "id": flow.flow_id,
        "shape": "flow",
        "zIndex": 5,
        "attrs": {},
        "source": {"cell": flow.source_id},
        "target": {"cell": flow.target_id},
        "data": {
            "type": "tm.Flow",
            "name": flow.name,
            "description": flow.description,
            "outOfScope": False,
            "reasonOutOfScope": "",
            "hasOpenThreats": bool(threats),
            "isBidirectional": flow.bidirectional,
            "isEncrypted": flow.encrypted,
            "isPublicNetwork": flow.crosses_boundary and not flow.encrypted,
            "protocol": flow.protocol,
            "threats": threats,
        },
    }
    return cell, next_number


def _boundary_cell(boundary, positions: Dict[str, dict]) -> dict:
    """Draw a trust boundary as a box around the elements inside it.

    Without these the exported diagram shows components and arrows but not
    the lines that make it a *threat* model — the boundaries are the whole
    reason the arrows matter. The box is sized from the laid-out positions
    of its member elements, with padding, so it encloses them visually.
    """
    members = [positions[e] for e in boundary.inside_ids if e in positions]
    if members:
        min_x = min(p["x"] for p in members) - 40
        min_y = min(p["y"] for p in members) - 40
        max_x = max(p["x"] for p in members) + 200
        max_y = max(p["y"] for p in members) + 120
    else:
        min_x, min_y, max_x, max_y = 20, 10, 720, 120

    return {
        "id": boundary.boundary_id,
        "shape": "trust-boundary-box",
        # Below everything else, so the box reads as a background region
        # rather than covering the nodes it contains.
        "zIndex": 1,
        "position": {"x": min_x, "y": min_y},
        "size": {"width": max(240, max_x - min_x), "height": max(120, max_y - min_y)},
        "attrs": {},
        "data": {
            "type": "tm.BoundaryBox",
            "name": boundary.name,
            "description": boundary.description,
            "isTrustBoundary": True,
            "hasOpenThreats": False,
        },
    }


def _layout(dfd: DfdModel) -> Dict[str, dict]:
    """Deterministic positions, grouped by trust zone then element type."""
    zones = sorted({e.trust_zone or "unzoned" for e in dfd.elements})
    zone_row: Dict[str, int] = {zone: i for i, zone in enumerate(zones)}

    per_cell: Dict[str, int] = defaultdict(int)
    positions: Dict[str, dict] = {}

    # Sorting by name keeps a re-export stable when element ids change.
    for element in sorted(dfd.elements, key=lambda e: (e.trust_zone or "", e.name.lower())):
        zone = element.trust_zone or "unzoned"
        column = _COL_X.get(element.element_type, 340)
        key = f"{zone}:{element.element_type.value}"
        offset = per_cell[key]
        per_cell[key] += 1

        positions[element.element_id] = {
            "x": column + (offset % 2) * 190,
            "y": _ROW_START + zone_row[zone] * _ROW_HEIGHT * 2 + (offset // 2) * 100,
        }

    return positions


def build_model(
    dfd: DfdModel,
    findings: Sequence[Finding],
    *,
    title: str = "",
    owner: str = "",
) -> dict:
    """Build an importable Threat Dragon model."""
    by_element: Dict[str, List[Finding]] = defaultdict(list)
    by_flow: Dict[str, List[Finding]] = defaultdict(list)
    orphans: List[Finding] = []

    element_ids = {e.element_id for e in dfd.elements}
    flow_ids = {f.flow_id for f in dfd.flows}

    for finding in findings:
        if finding.flow_id and finding.flow_id in flow_ids:
            by_flow[finding.flow_id].append(finding)
        elif finding.element_id and finding.element_id in element_ids:
            by_element[finding.element_id].append(finding)
        else:
            orphans.append(finding)

    # A finding whose element was dropped during parsing still has to appear
    # somewhere, or the export silently loses it. Attach orphans to the
    # first process so they remain visible and countable.
    if orphans:
        fallback = next(
            (e for e in dfd.elements if e.element_type == ElementType.PROCESS),
            dfd.elements[0] if dfd.elements else None,
        )
        if fallback is not None:
            by_element[fallback.element_id].extend(orphans)

    positions = _layout(dfd)
    cells: List[dict] = []
    number = 1

    # Boundary boxes first so they sit behind the nodes they enclose.
    for boundary in dfd.boundaries:
        cells.append(_boundary_cell(boundary, positions))

    for element in dfd.elements:
        cell, number = _element_cell(
            element,
            positions.get(element.element_id, {"x": 100, "y": 100}),
            by_element.get(element.element_id, []),
            number,
        )
        cells.append(cell)

    for flow in dfd.flows:
        cell, number = _flow_cell(flow, by_flow.get(flow.flow_id, []), number)
        cells.append(cell)

    profile_note = (
        "Findings are reasoned from architecture and design only; none have "
        "been confirmed by inspecting source or by exploitation."
        if dfd.profile == Profile.BLIND
        else "Findings are derived from source analysis; citations were "
        "verified against the analysed tree."
    )

    return {
        "version": _TD_VERSION,
        "otmVersion": _OTM_VERSION,
        "summary": {
            "id": dfd.model_id,
            "title": title or dfd.title or "Threat Model",
            "owner": owner,
            "description": f"{dfd.description}\n\n{profile_note}".strip(),
        },
        "detail": {
            "contributors": [],
            "diagramTop": 1,
            "threatTop": max(0, number - 1),
            "reviewer": "",
            "diagrams": [
                {
                    "id": 1,
                    "title": "System context",
                    "diagramType": "STRIDE",
                    "placeholder": "New STRIDE diagram description",
                    "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                    "version": _TD_VERSION,
                    "cells": cells,
                }
            ],
        },
    }


def write_model(
    dfd: DfdModel,
    findings: Sequence[Finding],
    path,
    *,
    title: str = "",
    owner: str = "",
) -> int:
    """Write the model to disk; returns bytes written."""
    model = build_model(dfd, findings, title=title, owner=owner)
    text = json.dumps(model, indent=2)
    path.write_text(text, encoding="utf-8")
    return len(text.encode("utf-8"))
