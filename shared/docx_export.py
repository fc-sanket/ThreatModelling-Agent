"""
shared/docx_export.py
======================

Renders findings into the client-deliverable Word report.

The section structure is not invented here — it mirrors a report template
that has already been through client review, so the output drops into an
existing deliverable format rather than asking a reader to learn a new one:

    Cover → TOC → §1 Executive Summary → §2 Engagement Context
          → §3 Methodology → §4 Finding Overview → §5 Detailed Findings
          → §6 Appendix

Two decisions are deliberate departures from how the template has been used
before.

**No per-category curation quota.** The earlier hand-built report presented
exactly three findings per STRIDE category. That quota was a budget for
manual effort, and it distorted the risk picture: a system with nineteen
information-disclosure findings and three denial-of-service findings
rendered both as three, so the reader saw a flat distribution that did not
exist. An agent has no such budget, so the true distribution is reported and
severity does the prioritising. `max_per_category` exists for callers who
explicitly want the old presentation, and when used it says in the document
how many findings were withheld.

**The risk column is qualitative.** Likelihood × Impact, never CVSS. CVSS
scores the exploitability of a confirmed vulnerability; nothing in an
architectural threat model is confirmed, and a decimal score attached to a
hypothesis reads to a client as measurement rather than judgement.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from shared import risk
from shared.schemas import DfdModel, Finding, Profile
from shared.stride_taxonomy import ALL_CATEGORIES, DEFINITIONS, coverage_matrix

_ACCENT = RGBColor(0x1F, 0x3B, 0x63)
_MUTED = RGBColor(0x60, 0x6A, 0x78)
_SEVERITY_COLOUR = {
    "critical": RGBColor(0xA8, 0x1C, 0x1C),
    "high": RGBColor(0xC0, 0x39, 0x2B),
    "medium": RGBColor(0xC8, 0x7F, 0x0A),
    "low": RGBColor(0x2E, 0x7D, 0x32),
    "info": RGBColor(0x60, 0x6A, 0x78),
}


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _add_toc_field(paragraph) -> None:
    """Insert a real TOC field.

    Word populates this on open (or on Ctrl+A then F9). Writing a static
    list instead would go stale the moment anyone edits the document.
    """
    run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = r'TOC \o "1-2" \h \z \u'
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    placeholder = OxmlElement("w:t")
    placeholder.text = "Right-click and choose Update Field to build the table of contents."
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for node in (begin, instr, separate, placeholder, end):
        run._r.append(node)


def _kv_table(doc, rows: Sequence[tuple]) -> None:
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    for key, value in rows:
        cells = table.add_row().cells
        cells[0].text = str(key)
        cells[1].text = str(value)
        for paragraph in cells[0].paragraphs:
            for run in paragraph.runs:
                run.bold = True
    _tighten(table)


def _tighten(table) -> None:
    for row in table.rows:
        for cell in row.cells:
            for paragraph in cell.paragraphs:
                paragraph.paragraph_format.space_before = Pt(2)
                paragraph.paragraph_format.space_after = Pt(2)
                for run in paragraph.runs:
                    run.font.size = Pt(9.5)


def _caption(doc, text: str) -> None:
    paragraph = doc.add_paragraph()
    run = paragraph.add_run(text)
    run.italic = True
    run.font.size = Pt(8.5)
    run.font.color.rgb = _MUTED


def _section_marker(doc, number: int, title: str) -> None:
    marker = doc.add_paragraph()
    run = marker.add_run(f"SECTION {number:02d}")
    run.bold = True
    run.font.size = Pt(8)
    run.font.color.rgb = _MUTED
    doc.add_heading(title, level=1)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def render(
    path: Path,
    findings: Sequence[Finding],
    *,
    dfd: Optional[DfdModel] = None,
    client_name: str = "",
    title: str = "",
    profile: Profile = Profile.BLIND,
    assessment_date: str = "",
    coverage: Optional[Dict] = None,
    max_per_category: int = 0,
    diagram_image: Optional[Path] = None,
) -> int:
    ranked = risk.rank(findings)
    presented, withheld = _curate(ranked, max_per_category)

    doc = Document()
    _style(doc)

    client = client_name or "Client"
    report_title = title or f"{client} — Threat Modeling Assessment"

    _cover(doc, report_title, client, profile, assessment_date)
    doc.add_page_break()

    doc.add_heading("Table of Contents", level=1)
    _add_toc_field(doc.add_paragraph())
    doc.add_page_break()

    _executive_summary(doc, presented, withheld, profile)
    doc.add_page_break()

    _engagement_context(doc, dfd, assessment_date, diagram_image)
    doc.add_page_break()

    _methodology(doc, profile, bool(max_per_category))
    doc.add_page_break()

    _finding_overview(doc, presented, coverage, withheld)
    doc.add_page_break()

    _detailed_findings(doc, presented, profile)

    _appendix(doc, dfd, coverage, profile)

    doc.save(str(path))
    return path.stat().st_size


def _style(doc) -> None:
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    for level, size in ((1, 18), (2, 13), (3, 11)):
        style = doc.styles[f"Heading {level}"]
        style.font.size = Pt(size)
        style.font.color.rgb = _ACCENT


def _curate(ranked: List[Finding], max_per_category: int) -> tuple:
    """Apply an optional per-category cap, counting what was dropped."""
    if max_per_category <= 0:
        return ranked, {}

    kept: List[Finding] = []
    counts: Dict[str, int] = defaultdict(int)
    withheld: Dict[str, int] = defaultdict(int)
    for finding in ranked:
        key = finding.stride.value
        if counts[key] < max_per_category:
            kept.append(finding)
            counts[key] += 1
        else:
            withheld[key] += 1
    return kept, dict(withheld)


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _cover(doc, report_title: str, client: str, profile: Profile, date: str) -> None:
    for _ in range(5):
        doc.add_paragraph()

    heading = doc.add_paragraph()
    heading.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = heading.add_run(report_title)
    run.bold = True
    run.font.size = Pt(26)
    run.font.color.rgb = _ACCENT

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run(
        "Architecture-Level Threat Model"
        if profile == Profile.BLIND
        else "Evidence-Backed Threat Model"
    )
    run.font.size = Pt(13)
    run.font.color.rgb = _MUTED

    doc.add_paragraph()
    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = meta.add_run(f"Prepared for {client}\n{date or 'Date not recorded'}")
    run.font.size = Pt(10.5)
    run.font.color.rgb = _MUTED

    doc.add_paragraph()
    notice = doc.add_paragraph()
    notice.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = notice.add_run(
        "Confidential — contains security analysis of the named system."
    )
    run.italic = True
    run.font.size = Pt(9)
    run.font.color.rgb = _MUTED


def _executive_summary(doc, findings, withheld: Dict, profile: Profile) -> None:
    _section_marker(doc, 1, "Executive Summary")
    doc.add_paragraph("High-level overview of assessment scope, approach, and risk posture.")

    dist = risk.distribution(findings)
    scope_sentence = (
        "This report presents a STRIDE-based architectural threat model of the "
        "system described in Section 2. The assessment analysed the system's "
        "components, data flows, and trust boundaries to identify plausible "
        "threats across all six STRIDE categories. Findings describe risks "
        "reasoned from design; none has been confirmed through source review "
        "or exploitation."
        if profile == Profile.BLIND
        else "This report presents a STRIDE-based threat model derived from "
        "analysis of the system's source code. Findings cite the code paths "
        "they rest on, and those citations were verified against the analysed "
        "tree. Findings without a verified citation are identified as reasoned "
        "rather than confirmed."
    )
    doc.add_paragraph(scope_sentence)

    if withheld:
        total_withheld = sum(withheld.values())
        doc.add_paragraph(
            f"This document presents a curated subset of the finding set. "
            f"{total_withheld} further finding(s) were identified and are "
            f"withheld from the detailed section for brevity; the full set is "
            f"available in the accompanying machine-readable model."
        )

    doc.add_heading("Severity Distribution", level=2)
    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    header = table.rows[0].cells
    for index, label in enumerate(("Severity", "Count", "% of presented")):
        header[index].text = label
        for paragraph in header[index].paragraphs:
            for run in paragraph.runs:
                run.bold = True

    total = max(1, dist["total"])
    for label, key in (("High", "high"), ("Medium", "medium"), ("Low", "low")):
        cells = table.add_row().cells
        cells[0].text = label
        cells[1].text = str(dist[key])
        cells[2].text = f"{round(dist[key] * 100 / total)}%"
        for paragraph in cells[0].paragraphs:
            for run in paragraph.runs:
                run.bold = True
                run.font.color.rgb = _SEVERITY_COLOUR.get(key, _MUTED)
    _tighten(table)

    doc.add_paragraph()
    doc.add_paragraph(
        f"Total findings presented: {dist['total']}. Risk ratings are "
        "qualitative (Likelihood × Impact) and reflect an architecture-level "
        "judgement rather than a measured exploitability score."
    )


def _engagement_context(doc, dfd, date: str, diagram_image: Optional[Path]) -> None:
    _section_marker(doc, 2, "Engagement Context")
    doc.add_paragraph("Scope, objectives, and approach for this threat modeling assessment.")

    doc.add_heading("System Context & Data Flow Diagram", level=2)
    if diagram_image and Path(diagram_image).exists():
        doc.add_picture(str(diagram_image), width=Inches(6.2))
        _caption(
            doc,
            "Figure 1 — system-context diagram showing external actors, the "
            "edge ingress, application-tier components, their data stores, and "
            "the trust boundaries between each tier.",
        )
    else:
        _caption(
            doc,
            "Figure 1 — the system-context diagram is provided alongside this "
            "report as an importable threat model and as a rendered diagram in "
            "the accompanying Markdown output.",
        )

    if dfd:
        doc.add_heading("Scope of Engagement", level=2)
        table = doc.add_table(rows=1, cols=4)
        table.style = "Table Grid"
        header = table.rows[0].cells
        for index, label in enumerate(("#", "Component", "Type", "Role")):
            header[index].text = label
            for paragraph in header[index].paragraphs:
                for run in paragraph.runs:
                    run.bold = True
        for index, element in enumerate(dfd.in_scope_elements(), start=1):
            cells = table.add_row().cells
            cells[0].text = str(index)
            cells[1].text = element.name
            cells[2].text = element.element_type.value
            cells[3].text = element.description or element.technology or "—"
        _tighten(table)

    doc.add_heading("Objectives", level=2)
    for objective in (
        "Decompose the system into a data flow diagram covering every component, "
        "data store, actor, and trust boundary.",
        "Apply the STRIDE framework systematically across all six threat categories.",
        "Apply targeted analyses for threat classes that component-oriented "
        "modeling is known to under-serve.",
        "Present findings in business-risk terms suitable for prioritisation, "
        "independent of any specific tool or technique used to surface them.",
    ):
        doc.add_paragraph(objective, style="List Bullet")

    doc.add_heading("Assessment Date", level=2)
    doc.add_paragraph(date or "Not recorded")


def _methodology(doc, profile: Profile, curated: bool) -> None:
    _section_marker(doc, 3, "Methodology")
    doc.add_paragraph("The STRIDE/DFD threat modeling process used to produce this report.")

    doc.add_heading("Assessment Phases", level=2)
    phases = [
        (
            "System Decomposition",
            "Built a data flow diagram of every component, data store, actor, "
            "and the flows between them, identifying which flows cross a trust "
            "boundary.",
        ),
        (
            "Architecture-Level STRIDE Analysis",
            "Applied the STRIDE categories appropriate to each element type — "
            "processes against all six; data stores against Tampering, "
            "Information Disclosure, Denial of Service, and Repudiation where "
            "the store holds an audit trail; data flows against Tampering, "
            "Information Disclosure, and Denial of Service; external actors "
            "against Spoofing and Repudiation.",
        ),
        (
            "Targeted Analysis of Known Blind Spots",
            "Component-oriented modeling systematically under-serves certain "
            "threat classes — workflow and lifecycle bypass, concurrency, "
            "second-order data handling, framework protections that are absent "
            "by default, and business rules decided from client-supplied "
            "values. Each was examined as a separate pass rather than left to "
            "the component sweep.",
        ),
        (
            "Risk Rating",
            "Assigned a qualitative Likelihood × Impact rating to each threat. "
            "CVSS is deliberately not used: it scores the exploitability of a "
            "confirmed vulnerability, and findings in an architectural threat "
            "model are not confirmed.",
        ),
    ]
    if curated:
        phases.append(
            (
                "Curation",
                "Selected a representative subset of findings per category for "
                "the detailed section. The complete finding set accompanies "
                "this report in machine-readable form.",
            )
        )

    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    for index, (name, description) in enumerate(phases, start=1):
        cells = table.add_row().cells
        cells[0].text = str(index)
        cells[1].text = f"{name}\n{description}"
        for paragraph in cells[1].paragraphs[:1]:
            for run in paragraph.runs:
                run.bold = True
    _tighten(table)

    doc.add_heading("Scope Note", level=2)
    doc.add_paragraph(
        "This assessment follows the STRIDE framework as adopted by the OWASP "
        "Threat Modeling Process. Findings are classified against STRIDE, CWE, "
        "and MITRE ATT&CK."
    )
    doc.add_paragraph(
        "This report is an architecture-level threat model. Findings describe "
        "plausible risks reasoned from system design — not vulnerabilities "
        "confirmed through penetration testing or exploitation. Confirming or "
        "ruling out each finding requires follow-up verification."
        if profile == Profile.BLIND
        else "This report is a source-informed threat model. Where a finding "
        "cites a code location, that citation was verified to exist in the "
        "analysed tree. Verification that a cited weakness is exploitable in a "
        "running deployment is out of scope and requires dynamic testing."
    )

    doc.add_heading("STRIDE Category Definitions", level=2)
    table = doc.add_table(rows=1, cols=2)
    table.style = "Table Grid"
    header = table.rows[0].cells
    header[0].text = "Category"
    header[1].text = "Definition"
    for cell in header:
        for paragraph in cell.paragraphs:
            for run in paragraph.runs:
                run.bold = True
    for category in ALL_CATEGORIES:
        cells = table.add_row().cells
        cells[0].text = category.value
        cells[1].text = DEFINITIONS[category]
    _tighten(table)


def _finding_overview(doc, findings, coverage: Optional[Dict], withheld: Dict) -> None:
    _section_marker(doc, 4, "Finding Overview")
    doc.add_paragraph("STRIDE category coverage and the full list of presented findings.")

    doc.add_heading("STRIDE Coverage", level=2)
    matrix = coverage_matrix(findings)
    table = doc.add_table(rows=1, cols=5)
    table.style = "Table Grid"
    header = table.rows[0].cells
    for index, label in enumerate(("Category", "Findings", "High", "Medium", "Low")):
        header[index].text = label
        for paragraph in header[index].paragraphs:
            for run in paragraph.runs:
                run.bold = True
    for category in ALL_CATEGORIES:
        row = matrix.get(category.value, {"total": 0, "high": 0, "medium": 0, "low": 0})
        cells = table.add_row().cells
        cells[0].text = category.value
        cells[1].text = str(row["total"])
        cells[2].text = str(row["high"])
        cells[3].text = str(row["medium"])
        cells[4].text = str(row["low"])
    _tighten(table)

    if withheld:
        doc.add_paragraph()
        doc.add_paragraph(
            "Withheld from the detailed section: "
            + ", ".join(f"{count} × {name}" for name, count in sorted(withheld.items()))
            + "."
        )

    doc.add_heading("All Presented Findings", level=2)
    table = doc.add_table(rows=1, cols=4)
    table.style = "Table Grid"
    header = table.rows[0].cells
    for index, label in enumerate(("ID", "Title", "STRIDE Category", "Risk")):
        header[index].text = label
        for paragraph in header[index].paragraphs:
            for run in paragraph.runs:
                run.bold = True
    for index, finding in enumerate(findings, start=1):
        cells = table.add_row().cells
        cells[0].text = f"F-{index:02d}"
        cells[1].text = finding.title
        cells[2].text = finding.stride.value
        cells[3].text = finding.risk.overall.value.upper()
        for paragraph in cells[3].paragraphs:
            for run in paragraph.runs:
                run.bold = True
                run.font.color.rgb = _SEVERITY_COLOUR.get(
                    finding.risk.overall.value, _MUTED
                )
    _tighten(table)


def _detailed_findings(doc, findings, profile: Profile) -> None:
    _section_marker(doc, 5, "Detailed Findings")

    for index, finding in enumerate(findings, start=1):
        doc.add_heading(f"F-{index:02d} · {finding.title}", level=2)

        rows = [
            ("STRIDE Category", finding.stride.value),
            ("Qualitative Severity", finding.risk.overall.value.upper()),
            ("Affected Component(s)", finding.element_name or "—"),
            ("Trust Boundary", finding.trust_boundary or "—"),
            ("CWE Reference", finding.cwe or "—"),
            ("MITRE ATT&CK", finding.mitre_attack or "—"),
            ("Status", "Identified — pending verification"),
        ]
        if finding.stride_secondary:
            rows.insert(
                1,
                (
                    "Secondary Impact",
                    ", ".join(c.value for c in finding.stride_secondary),
                ),
            )
        _kv_table(doc, rows)
        doc.add_paragraph()

        _block(doc, "Threat Description", finding.description)
        _block(doc, "Technical Rationale", finding.technical_rationale)

        doc.add_heading("Qualitative Risk Rating", level=3)
        doc.add_paragraph(
            f"Likelihood: {finding.risk.likelihood.value}    "
            f"Impact: {finding.risk.impact.value}    "
            f"Overall: {finding.risk.overall.value.upper()}"
        )
        doc.add_paragraph(
            finding.risk.rationale
            or (
                "Rating reflects an architecture-level judgement of how readily "
                "the threat could be realised and the business consequence if "
                "it were, not a confirmed-exploit technical score."
            )
        )

        _block(doc, "Potential Attack Path", finding.attack_path)
        _block(doc, "Business Impact", finding.business_impact)

        # Citations appear only under the evidence profile. A blind report
        # that carried them would be exactly the conflation this structure
        # exists to prevent.
        if profile == Profile.EVIDENCE:
            verified = [e for e in finding.evidence if e.verified]
            if verified:
                doc.add_heading("Evidence", level=3)
                for item in verified:
                    doc.add_paragraph(
                        f"{item.path}:{item.line}" if item.line else item.path,
                        style="List Bullet",
                    )

        if finding.mitigations:
            doc.add_heading("Recommended Mitigations", level=3)
            for mitigation in finding.mitigations:
                doc.add_paragraph(mitigation, style="List Number")

        doc.add_paragraph()


def _block(doc, heading: str, body: str) -> None:
    if not body:
        return
    doc.add_heading(heading, level=3)
    doc.add_paragraph(body)


def _appendix(doc, dfd, coverage: Optional[Dict], profile: Profile) -> None:
    doc.add_page_break()
    _section_marker(doc, 6, "Appendix")

    doc.add_heading("A. Assessment Coverage", level=2)
    doc.add_paragraph(
        "A threat model that is silent about its own gaps reads as complete. "
        "This section records what the assessment did not reach, so that any "
        "remaining uncertainty stays visible."
    )
    if coverage:
        passes_run = coverage.get("passes_run") or []
        skipped = coverage.get("skip_reasons") or {}
        unreached = coverage.get("unreached") or []

        if passes_run:
            doc.add_paragraph(
                "Targeted analyses completed: " + ", ".join(sorted(passes_run)) + "."
            )
        if skipped:
            doc.add_paragraph("Analyses not performed:")
            for name, reason in sorted(skipped.items()):
                doc.add_paragraph(f"{name} — {reason}", style="List Bullet")
        if unreached:
            doc.add_paragraph(
                "Components not analysed: " + ", ".join(sorted(unreached)) + "."
            )
        if not skipped and not unreached:
            doc.add_paragraph(
                "All planned analyses completed and every in-scope component "
                "was examined."
            )
    else:
        doc.add_paragraph("No coverage metadata was recorded for this assessment.")

    if dfd and dfd.assumptions:
        doc.add_heading("B. Assumptions", level=2)
        for assumption in dfd.assumptions:
            doc.add_paragraph(assumption, style="List Bullet")

    if dfd and dfd.open_questions:
        doc.add_heading("C. Open Questions", level=2)
        doc.add_paragraph(
            "Answering these would materially sharpen the assessment; each was "
            "left open because the information was not available."
        )
        for question in dfd.open_questions:
            doc.add_paragraph(question, style="List Bullet")

    doc.add_heading("D. Interpreting These Findings", level=2)
    doc.add_paragraph(
        "Each finding describes a threat that the system's design permits, not "
        "a vulnerability that has been observed. Prioritise by the qualitative "
        "rating, then verify the high-rated findings against the implementation "
        "before planning remediation. A finding that verification rules out is "
        "a successful outcome of this process, not an error in it."
        if profile == Profile.BLIND
        else "Each finding cites the code it rests on. Citations marked verified "
        "were located in the analysed tree; findings without one are reasoned "
        "and should be confirmed before remediation work is scheduled. "
        "Exploitability in a running deployment requires dynamic testing to "
        "establish."
    )
