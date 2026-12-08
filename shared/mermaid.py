"""
shared/mermaid.py
==================

Renders a DfdModel as a Mermaid diagram.

Mermaid is the lingua franca here: it renders in the Markdown report, in
GitHub, in the docs the blind profile consumes as input, and it is what the
reference tool's DFD tab accepts. Emitting it keeps the model human-checkable
without a rendering dependency — which matters, because the fastest way to
spot a bad decomposition is to look at the picture.

Subgraphs are grouped by trust zone rather than by element type. Grouping by
type produces a tidy diagram that hides the thing the reader needs to see;
grouping by zone makes every boundary crossing a visible edge between boxes.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List

from shared.schemas import DfdModel, ElementType

_SHAPES = {
    ElementType.PROCESS: ("[", "]"),
    ElementType.DATA_STORE: ("[(", ")]"),
    ElementType.EXTERNAL_ACTOR: ("((", "))"),
    ElementType.TRUST_BOUNDARY: ("{{", "}}"),
    ElementType.DATA_FLOW: ("[", "]"),
}


def _node_id(raw: str) -> str:
    """Mermaid node ids must be bare identifiers."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    return cleaned if cleaned and cleaned[0].isalpha() else f"n_{cleaned}"


def _label(text: str) -> str:
    """Mermaid chokes on quotes and brackets inside labels."""
    return (
        (text or "")
        .replace('"', "'")
        .replace("[", "(")
        .replace("]", ")")
        .replace("\n", " ")
        .strip()
    )


def dfd_to_mermaid(dfd: DfdModel) -> str:
    """Render the model as a Markdown document with an embedded diagram."""
    lines: List[str] = []
    lines.append(f"# {dfd.title or 'Data Flow Diagram'}")
    lines.append("")
    if dfd.description:
        lines.append(dfd.description)
        lines.append("")
    lines.append(f"*Profile: {dfd.profile.value}*")
    lines.append("")
    lines.append("```mermaid")
    lines.append("flowchart TB")

    zones: Dict[str, list] = defaultdict(list)
    for element in dfd.elements:
        if element.element_type == ElementType.TRUST_BOUNDARY:
            continue
        zones[element.trust_zone or "unzoned"].append(element)

    for zone, members in zones.items():
        safe_zone = _node_id(zone)
        lines.append(f'    subgraph {safe_zone}["{_label(zone)}"]')
        for element in members:
            open_s, close_s = _SHAPES.get(element.element_type, ("[", "]"))
            node = _node_id(element.element_id)
            label = _label(element.name)
            if element.technology:
                label += f"<br/>{_label(element.technology)}"
            lines.append(f'        {node}{open_s}"{label}"{close_s}')
        lines.append("    end")

    lines.append("")
    for flow in dfd.flows:
        source = _node_id(flow.source_id)
        target = _node_id(flow.target_id)
        label = _label(flow.name)
        if flow.protocol:
            label += f" ({_label(flow.protocol)})"
        # Boundary crossings get a solid arrow; internal flows a dotted one,
        # so the eye lands on the crossings first.
        arrow = "-->" if flow.crosses_boundary else "-.->"
        lines.append(f'    {source} {arrow}|"{label}"| {target}')

    lines.append("```")
    lines.append("")

    crossings = [f for f in dfd.flows if f.crosses_boundary]
    if crossings:
        lines.append("## Trust boundary crossings")
        lines.append("")
        lines.append("| Flow | From | To | Boundary | Authenticated | Encrypted |")
        lines.append("|---|---|---|---|---|---|")
        for flow in crossings:
            source = dfd.element_by_id(flow.source_id)
            target = dfd.element_by_id(flow.target_id)
            lines.append(
                f"| {flow.name} | {source.name if source else '?'} | "
                f"{target.name if target else '?'} | {flow.boundary_name or '—'} | "
                f"{'yes' if flow.authenticated else 'no'} | "
                f"{'yes' if flow.encrypted else 'no'} |"
            )
        lines.append("")

    if dfd.assumptions:
        lines.append("## Assumptions")
        lines.append("")
        lines.extend(f"- {a}" for a in dfd.assumptions)
        lines.append("")

    if dfd.open_questions:
        lines.append("## Open questions")
        lines.append("")
        lines.extend(f"- {q}" for q in dfd.open_questions)
        lines.append("")

    return "\n".join(lines)


def dfd_to_mermaid_only(dfd: DfdModel) -> str:
    """Just the fenced diagram, for embedding elsewhere."""
    full = dfd_to_mermaid(dfd)
    start = full.find("```mermaid")
    end = full.find("```", start + 3)
    return full[start: end + 3] if start >= 0 else ""
