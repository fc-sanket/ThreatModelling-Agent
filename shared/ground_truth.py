"""
shared/ground_truth.py
=======================

Converts a prose vulnerability inventory into a machine-readable answer key.

The inventory this was built against is a Markdown document with one table
per service. It reads fine and scores badly, for a reason that is invisible
until you try to parse it: rows for findings that are *always* vulnerable
(no feature toggle) are written with an em-dash in the STRIDE column and the
real category one column to the right.

    | vuln_key | Title                  | STRIDE | Secondary      | Severity |
    | sqli_login | SQL Injection — Login | Spoofing | Tampering     | High     |
    | *(fixed)* DOM-based XSS          | —      | Tampering      | Medium   |
                                        ^^^ category is in the next column

A parser that reads column 3 drops every one of those into a `—` bucket.
In the source document that is 8 of 67 rows — 12% of the answer key
silently uncategorised, which would quietly depress every recall figure
computed against it. `_row_to_item` detects the shift and reads across.

Those rows also carry no `vuln_key`, so they have no stable identifier to
score against. Synthetic ids are minted from the component and a slug of
the title, which stay stable as long as the title does.

This module is **oracle-side only**. Nothing in the modelling pipeline
imports it; only the scoring agent does, and that runs after every finding
is already frozen.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import List, Optional

from shared.schemas import GroundTruthItem, Severity, StrideCategory

_STRIDE_BY_NAME = {c.value.lower(): c for c in StrideCategory}
_SEVERITY_BY_NAME = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}

_DASHES = {"—", "–", "-", ""}
_FIXED_MARKER = re.compile(r"\*?\(?fixed[^)]*\)?\*?", re.IGNORECASE)


def _clean(cell: str) -> str:
    """Strip markdown emphasis and code ticks from a table cell."""
    text = (cell or "").strip()
    text = text.replace("**", "").replace("`", "")
    return text.strip()


def _is_dash(cell: str) -> bool:
    return _clean(cell).strip() in _DASHES


def _parse_stride(cell: str) -> Optional[StrideCategory]:
    text = _clean(cell).lower()
    if text in _STRIDE_BY_NAME:
        return _STRIDE_BY_NAME[text]
    for name, category in _STRIDE_BY_NAME.items():
        if name in text:
            return category
    return None


def _parse_severity(cell: str) -> Severity:
    return _SEVERITY_BY_NAME.get(_clean(cell).lower(), Severity.MEDIUM)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", _clean(text).lower()).strip("-")[:48]


def _header_map(cells: List[str]) -> Optional[dict]:
    """Map a header row to column indices, or None if it isn't a header.

    Three layouts appear in the source and more will appear in other
    inventories, so columns are resolved by name rather than by counting.
    Guessing from column count is what made the 4-column infrastructure
    table parse as though its Component column held a STRIDE category.
    """
    names = [_clean(c).lower() for c in cells]
    mapping: dict = {}
    for index, name in enumerate(names):
        if name in ("vuln_key", "key", "id"):
            mapping["vuln_key"] = index
        elif name in ("title", "finding", "name"):
            mapping["title"] = index
        elif name == "stride":
            mapping["stride"] = index
        elif name.startswith("secondary"):
            mapping["secondary"] = index
        elif name == "severity":
            mapping["severity"] = index
        elif name == "component":
            mapping["component"] = index
    if "title" in mapping and "stride" in mapping:
        return mapping
    return None


def _row_to_item(
    cells: List[str],
    header: dict,
    component: str,
    category: str,
    index: int,
) -> Optional[GroundTruthItem]:
    """Parse one table row, correcting the column shift on `(fixed)` rows."""

    def column(key: str, default: str = "") -> str:
        position = header.get(key)
        if position is None or position >= len(cells):
            return default
        return cells[position]

    vuln_key_cell = column("vuln_key")
    title_cell = column("title")
    stride_cell = column("stride")
    secondary_cell = column("secondary")
    severity_cell = column("severity")

    # The infrastructure table names the affected component per row rather
    # than per section heading.
    if "component" in header:
        row_component = _clean(column("component"))
        if row_component:
            component = row_component

    title = _clean(title_cell)
    toggle_controlled = True

    # The column shift. Findings with no feature toggle are written with the
    # title in the `vuln_key` column and an em-dash where the title belongs:
    #
    #   | *(fixed)* DOM-based XSS via `location.hash` | — | Tampering | ... |
    #     ^ title lives here                           ^ title column
    #
    # Reading the title column naively yields an empty string for every one
    # of these rows, and they then collide on an empty slug and vanish from
    # the answer key entirely. Detect the dash and read across.
    if _is_dash(title_cell) and _clean(vuln_key_cell):
        title = _clean(vuln_key_cell)
        vuln_key_cell = ""

    if _FIXED_MARKER.search(title):
        toggle_controlled = False
        title = _FIXED_MARKER.sub("", title).strip(" *—-")

    if not title or title.lower() in ("title", "finding"):
        return None

    stride = _parse_stride(stride_cell)
    severity = _parse_severity(severity_cell)
    secondary: List[StrideCategory] = []
    extra = _parse_stride(secondary_cell)
    if extra and extra != stride:
        secondary = [extra]

    if stride is None:
        # Refuse to guess. A ground-truth item with an invented category
        # corrupts the category-accuracy measurement that depends on it.
        print(
            f"  ! skipped (no resolvable STRIDE category): {title}",
            file=sys.stderr,
        )
        return None

    vuln_key = _clean(vuln_key_cell)
    if vuln_key.startswith("*") or _FIXED_MARKER.search(vuln_key) or not vuln_key:
        vuln_key = ""

    gt_id = vuln_key or f"{_slug(component)}-{_slug(title)}" or f"gt-{index:03d}"

    return GroundTruthItem(
        gt_id=gt_id,
        vuln_key=vuln_key,
        title=title,
        component=component,
        stride=stride,
        stride_secondary=secondary,
        severity=severity,
        toggle_controlled=toggle_controlled,
        category=category,
        notes="" if toggle_controlled else "always vulnerable (no toggle)",
    )


def _section_category(heading: str) -> str:
    text = heading.lower()
    if "infrastructure" in text:
        return "infrastructure"
    if "control-panel" in text or "meta" in text:
        return "meta"
    return "service"


def parse_inventory(path: Path) -> List[GroundTruthItem]:
    """Parse the Markdown inventory into ground-truth items."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()

    items: List[GroundTruthItem] = []
    seen_ids: set = set()
    component = "unspecified"
    category = "service"
    header: Optional[dict] = None
    index = 0

    for line in lines:
        stripped = line.strip()

        if stripped.startswith("## "):
            heading = stripped[3:].strip()
            # "## storefront-php" or "## partner-api + MongoDB"
            component = heading.split("(")[0].split("—")[0].strip()
            category = _section_category(heading)
            header = None  # each section restates its own header
            continue

        if not stripped.startswith("|"):
            continue
        # Separator row.
        if re.fullmatch(r"\|[\s:\-|]+\|", stripped):
            continue

        cells = [c for c in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue

        candidate = _header_map(cells)
        if candidate is not None:
            header = candidate
            continue
        if header is None:
            # A data row before any recognised header — this is a table we
            # do not know how to read (e.g. the category-totals summary).
            continue

        index += 1
        item = _row_to_item(cells, header, component, category, index)
        if item is None:
            continue
        # Several services share an `audit_logging` key; disambiguate by
        # component so ids stay unique and scoreable.
        if item.gt_id in seen_ids:
            item.gt_id = f"{item.gt_id}@{_slug(component)}"
        if item.gt_id in seen_ids:
            continue
        seen_ids.add(item.gt_id)
        items.append(item)

    return items


def write_ground_truth(source: Path, target: Path, system: str = "") -> dict:
    """Parse an inventory and write the answer key, with a self-check."""
    items = parse_inventory(source)
    if not items:
        raise ValueError(f"no ground-truth items parsed from {source}")

    by_category: dict = {}
    for item in items:
        by_category[item.stride.value] = by_category.get(item.stride.value, 0) + 1

    payload = {
        "system": system or source.stem,
        "source": str(source),
        "count": len(items),
        "by_stride": by_category,
        "always_vulnerable": sum(1 for i in items if not i.toggle_controlled),
        "findings": [json.loads(i.model_dump_json()) for i in items],
    }

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(
            "usage: python -m shared.ground_truth <inventory.md> <output.json> [system]",
            file=sys.stderr,
        )
        raise SystemExit(2)

    source = Path(sys.argv[1])
    target = Path(sys.argv[2])
    system = sys.argv[3] if len(sys.argv) > 3 else ""

    result = write_ground_truth(source, target, system)
    print(f"Parsed {result['count']} ground-truth findings from {source}")
    print(f"  always-vulnerable rows (column-shift corrected): {result['always_vulnerable']}")
    for category, count in sorted(result["by_stride"].items()):
        print(f"  {category:<24} {count}")
    print(f"Wrote {target}")
