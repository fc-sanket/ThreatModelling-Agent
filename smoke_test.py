"""
smoke_test.py
==============

Exercises everything that does not require a model: schemas, the STRIDE
matrix, wave construction, evidence verification, deduplication, the
profile lint gate, all four exporters, and the scorer's partition guard.

Run from the project root:

    PYTHONPATH=. python smoke_test.py

Deliberately covers the *negative* paths too — a blind finding carrying a
file path must be withheld, a fabricated citation must fail verification,
and a broken scoring partition must raise. Those are the behaviours that
protect the output's credibility, so a green run that only proved the happy
path would be worth very little.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from shared import risk
from shared.evidence import verify_evidence
from shared.profiles import enforce_profile, is_oracle_path, lint_blind_text
from shared.schemas import (
    Confidence,
    DfdElement,
    DfdFlow,
    DfdModel,
    ElementType,
    Evidence,
    Finding,
    Impact,
    Likelihood,
    MatchKind,
    Profile,
    Provenance,
    RiskRating,
    ScoreMatch,
    Severity,
    StrideCategory,
    TrustBoundary,
)
from shared.stride_taxonomy import categories_for, classify_cwe, coverage_matrix

PASS, FAIL = 0, 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}" + (f" — {detail}" if detail else ""))


def section(title: str) -> None:
    print(f"\n{title}")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def build_dfd() -> DfdModel:
    customer = DfdElement(
        element_type=ElementType.EXTERNAL_ACTOR,
        name="Anonymous customer",
        trust_zone="internet",
    )
    storefront = DfdElement(
        element_type=ElementType.PROCESS,
        name="storefront",
        technology="PHP 8.1",
        route_prefix="/store/",
        trust_zone="application",
        internet_facing=True,
        handles_credentials=True,
    )
    database = DfdElement(
        element_type=ElementType.DATA_STORE,
        name="catalogue database",
        technology="MySQL 8",
        trust_zone="data",
    )
    audit = DfdElement(
        element_type=ElementType.DATA_STORE,
        name="audit log",
        description="append-only record of security events",
        trust_zone="data",
    )
    login = DfdFlow(
        name="login",
        source_id=customer.element_id,
        target_id=storefront.element_id,
        protocol="HTTPS",
        data_classification="credentials",
        crosses_boundary=True,
        boundary_name="Internet to application",
    )
    query = DfdFlow(
        name="catalogue query",
        source_id=storefront.element_id,
        target_id=database.element_id,
        protocol="TCP/MySQL",
        authenticated=True,
    )
    return DfdModel(
        title="Smoke Test System",
        description="A minimal system used to exercise the pipeline.",
        profile=Profile.EVIDENCE,
        elements=[customer, storefront, database, audit],
        flows=[login, query],
        boundaries=[
            TrustBoundary(
                name="Internet to application",
                outside_ids=[customer.element_id],
                inside_ids=[storefront.element_id],
            )
        ],
        assumptions=["TLS terminates at the application."],
        open_questions=["Is the audit log writable by the application role?"],
    )


def make_finding(
    title: str,
    stride: StrideCategory,
    element: DfdElement,
    *,
    severity: Severity = Severity.HIGH,
    evidence: list | None = None,
    profile: Profile = Profile.EVIDENCE,
    source_pass: str = "stride",
    description: str = "",
) -> Finding:
    return Finding(
        title=title,
        stride=stride,
        element_id=element.element_id,
        element_name=element.name,
        description=description or f"{title} affecting {element.name}.",
        technical_rationale="Rationale for the smoke test.",
        attack_path="An attacker would reach the endpoint and submit crafted input.",
        business_impact="Loss of customer data.",
        mitigations=["Parameterise the query.", "Add server-side validation."],
        risk=RiskRating(
            likelihood=Likelihood.HIGH,
            impact=Impact.HIGH,
            overall=severity,
            rationale="Smoke test rating.",
        ),
        confidence=Confidence.HIGH,
        profile=profile,
        provenance=Provenance.EVIDENCE_BACKED if evidence else Provenance.REASONED,
        source_pass=source_pass,
        evidence=evidence or [],
        cwe=classify_cwe(title, "", stride),
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_stride_matrix() -> None:
    section("STRIDE matrix (completeness is a property of code, not the prompt)")
    check("process gets all six", len(categories_for(ElementType.PROCESS)) == 6)
    check(
        "data flow gets T/I/D only",
        set(categories_for(ElementType.DATA_FLOW))
        == {
            StrideCategory.TAMPERING,
            StrideCategory.INFORMATION_DISCLOSURE,
            StrideCategory.DENIAL_OF_SERVICE,
        },
    )
    check(
        "external actor gets S/R only",
        set(categories_for(ElementType.EXTERNAL_ACTOR))
        == {StrideCategory.SPOOFING, StrideCategory.REPUDIATION},
    )
    plain = categories_for(ElementType.DATA_STORE, is_log_store=False)
    logged = categories_for(ElementType.DATA_STORE, is_log_store=True)
    check("plain store has no Repudiation", StrideCategory.REPUDIATION not in plain)
    check("log store does have Repudiation", StrideCategory.REPUDIATION in logged)
    check("trust boundary is not threatened directly", categories_for(ElementType.TRUST_BOUNDARY) == [])


def test_wave_building(dfd: DfdModel) -> None:
    section("Wave construction")
    from orchestrator.control_loop import ControlLoop

    waves = ControlLoop._build_waves(dfd)
    items = [item for wave in waves for item in wave]
    names = {i.element_name for i in items}

    check("every in-scope element is swept", {"storefront", "catalogue database", "audit log"} <= names)
    check("boundary-crossing flow gets its own item", "login" in names)
    check("non-crossing flow does not", "catalogue query" not in names)

    audit_item = next(i for i in items if i.element_name == "audit log")
    check("audit log is swept for Repudiation", StrideCategory.REPUDIATION in audit_item.categories)


def test_evidence_verification() -> None:
    section("Evidence verification (fabricated citations must not survive)")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "search.php"
        target.write_text(
            "<?php\n"
            "$q = $_GET['q'];\n"
            "$sql = \"SELECT * FROM products WHERE name LIKE '%$q%'\";\n"
            "$result = mysqli_query($conn, $sql);\n",
            encoding="utf-8",
        )

        real = verify_evidence(
            root,
            [Evidence(path="search.php", line=99, snippet="$sql = \"SELECT * FROM products WHERE name LIKE '%$q%'\";")],
        )
        check("a real snippet verifies", real[0].verified)
        check("the line number is corrected from the file", real[0].line == 3, f"got {real[0].line}")

        fake = verify_evidence(
            root, [Evidence(path="search.php", line=2, snippet="$stmt->bind_param('s', $q);")]
        )
        check("a fabricated snippet does not verify", not fake[0].verified)

        missing = verify_evidence(root, [Evidence(path="does_not_exist.php", snippet="anything")])
        check("a citation to a missing file does not verify", not missing[0].verified)

        escape = verify_evidence(root, [Evidence(path="../../etc/passwd", snippet="root")])
        check("a path escaping the workspace is refused", not escape[0].verified)

        # Indentation and gutter noise are how models legitimately quote code.
        tolerant = verify_evidence(
            root, [Evidence(path="search.php", snippet="    3\t$sql = \"SELECT * FROM products WHERE name LIKE '%$q%'\";")]
        )
        check("a gutter-prefixed quote still verifies", tolerant[0].verified)


def test_profile_gate(dfd: DfdModel) -> None:
    section("Profile lint gate (the wall that keeps blind output blind)")
    storefront = dfd.elements[1]

    check("a file:line citation is caught", bool(lint_blind_text("see storefront/search.php:41")))
    check("a SQL payload is caught", bool(lint_blind_text("submit ' OR 1=1-- to the search box")))
    check("a traversal payload is caught", bool(lint_blind_text("request ../../etc/passwd")))
    check("a tool name is caught", bool(lint_blind_text("confirmed with sqlmap")))
    check("a CVSS score is caught", bool(lint_blind_text("CVSS: 9.8 critical")))
    check("an internal vuln key is caught", bool(lint_blind_text("tracked as sqli_login in the inventory")))
    check(
        "ordinary conditional prose passes",
        not lint_blind_text(
            "If the search parameter is not parameterised before reaching the "
            "query, an attacker could alter the statement's meaning."
        ),
    )

    dirty = make_finding(
        "SQL injection in search",
        StrideCategory.TAMPERING,
        storefront,
        evidence=[Evidence(path="storefront/search.php", line=41, snippet="x", verified=True)],
        profile=Profile.BLIND,
    )
    dirty.attack_path = "Submit ' OR 1=1-- to storefront/search.php:41"

    kept, problems = enforce_profile([dirty], Profile.BLIND)
    check("a dirty blind finding is withheld, not published", len(kept) == 0)
    check("the reason is reported", len(problems) > 0)

    clean = make_finding(
        "Unvalidated input reaching the catalogue query",
        StrideCategory.TAMPERING,
        storefront,
        profile=Profile.BLIND,
    )
    clean.attack_path = (
        "An unauthenticated visitor could submit crafted input to the search "
        "feature. If that value is not parameterised before it reaches the "
        "catalogue query, the statement's meaning could be altered."
    )
    kept, problems = enforce_profile([clean], Profile.BLIND)
    check("a clean blind finding survives", len(kept) == 1)
    check("and carries no citations", kept and not kept[0].evidence)

    unverified = make_finding(
        "Something plausible",
        StrideCategory.SPOOFING,
        storefront,
        evidence=[Evidence(path="a.php", snippet="x", verified=False)],
    )
    unverified.provenance = Provenance.EVIDENCE_BACKED
    kept, problems = enforce_profile([unverified], Profile.EVIDENCE)
    check("an unverified evidence claim is demoted, not deleted", len(kept) == 1)
    check(
        "and its provenance drops to reasoned",
        kept and kept[0].provenance == Provenance.REASONED,
    )

    check("the oracle wall recognises SOLUTIONS.md", is_oracle_path("/repo/docs/SOLUTIONS.md"))
    check(
        "and the pre-populated diagram, which embeds the answer key",
        is_oracle_path("05-threat-dragon-model.json"),
    )
    check("ordinary source is not blocked", not is_oracle_path("services/api/routes.js"))


def test_dedupe(dfd: DfdModel) -> None:
    section("Deduplication")
    storefront = dfd.elements[1]
    database = dfd.elements[2]

    a = make_finding(
        "Unvalidated search input reaches the catalogue query",
        StrideCategory.TAMPERING,
        storefront,
        description="The search parameter reaches the catalogue query without parameterisation.",
    )
    b = make_finding(
        "Search parameter reaches catalogue query unparameterised",
        StrideCategory.TAMPERING,
        storefront,
        source_pass="second_order",
        description="The search parameter reaches the catalogue query without being parameterised.",
    )
    c = make_finding(
        "Database credentials travel in cleartext",
        StrideCategory.INFORMATION_DISCLOSURE,
        database,
        description="The connection to the catalogue database is not encrypted.",
    )

    pairs = risk.find_duplicates([a, b, c])
    check("near-identical findings on the same element merge", len(pairs) == 1, f"got {pairs}")
    check("a distinct finding is not merged", all(c.finding_id not in p for p in pairs))

    different_element = make_finding(
        "Unvalidated search input reaches the catalogue query",
        StrideCategory.TAMPERING,
        database,
        description="The search parameter reaches the catalogue query without parameterisation.",
    )
    check(
        "identical text on a different element does NOT merge",
        len(risk.find_duplicates([a, different_element])) == 0,
    )


def test_risk_matrix() -> None:
    section("Risk matrix")
    check("High x High is High", RiskRating.derive(Likelihood.HIGH, Impact.HIGH) == Severity.HIGH)
    check("Low x Low is Low", RiskRating.derive(Likelihood.LOW, Impact.LOW) == Severity.LOW)
    check("Low x High is Medium", RiskRating.derive(Likelihood.LOW, Impact.HIGH) == Severity.MEDIUM)
    check("Medium x Medium is Medium", RiskRating.derive(Likelihood.MEDIUM, Impact.MEDIUM) == Severity.MEDIUM)


def test_exports(dfd: DfdModel) -> None:
    section("Exporters")
    from shared import docx_export, markdown_export, sarif_export, td_export
    from shared.sarif_export import SarifNotApplicable

    storefront = dfd.elements[1]
    audit = dfd.elements[3]
    findings = [
        make_finding(
            "Unvalidated input reaches the catalogue query",
            StrideCategory.TAMPERING,
            storefront,
            evidence=[Evidence(path="search.php", line=3, snippet="x", verified=True)],
        ),
        make_finding(
            "Authentication events are not recorded",
            StrideCategory.REPUDIATION,
            audit,
            severity=Severity.MEDIUM,
            source_pass="narrow_endpoint",
        ),
    ]
    coverage = {
        "passes_run": ["state_machine", "concurrency"],
        "skip_reasons": {"dependency": "requires source access"},
        "unreached": ["notification service"],
    }

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)

        # --- Threat Dragon ---
        model = td_export.build_model(dfd, findings, title="Smoke Test")
        check("TD model declares version 2.3.0", model["version"] == "2.3.0")
        cells = model["detail"]["diagrams"][0]["cells"]
        check(
            "TD emits a cell per element, flow and boundary",
            len(cells) == len(dfd.elements) + len(dfd.flows) + len(dfd.boundaries),
            f"got {len(cells)}",
        )
        boundary_cells = [c for c in cells if c["shape"] == "trust-boundary-box"]
        check("trust boundaries are drawn", len(boundary_cells) == len(dfd.boundaries))
        check(
            "boundary boxes sit behind the nodes they enclose",
            all(c["zIndex"] < 5 for c in boundary_cells),
        )

        # The flow key set must match a model known to import without the
        # bundled schema validator complaining.
        flow_cells = [c for c in cells if c["shape"] == "flow"]
        check(
            "flow cells carry no extra top-level keys",
            all(
                set(c.keys()) == {"id", "shape", "zIndex", "attrs", "source", "target", "data"}
                for c in flow_cells
            ),
            f"got {sorted(flow_cells[0].keys())}",
        )
        check(
            "flow data carries no threatFrequency",
            all("threatFrequency" not in c["data"] for c in flow_cells),
        )

        total_threats = sum(len(c["data"].get("threats", [])) for c in cells)
        check("every finding lands on a cell", total_threats == len(findings), f"got {total_threats}")

        # threatFrequency belongs to process cells only, and must agree with
        # that cell's own threat list — a tally that contradicts the threats
        # beneath it reads as a corrupt model.
        process_cells = [c for c in cells if c["shape"] == "process"]
        check(
            "threatFrequency matches each process cell's threat count",
            all(
                sum(c["data"]["threatFrequency"].values()) == len(c["data"]["threats"])
                for c in process_cells
            ),
        )
        check(
            "only process cells carry threatFrequency",
            all(
                "threatFrequency" not in c["data"]
                for c in cells
                if c["shape"] != "process"
            ),
        )
        check("threatTop reflects the numbering", model["detail"]["threatTop"] == len(findings))

        td_path = out / "td.json"
        td_export.write_model(dfd, findings, td_path, title="Smoke Test")
        reloaded = json.loads(td_path.read_text())
        check("the written model round-trips as JSON", reloaded["summary"]["title"] == "Smoke Test")

        # Layout must be stable, or a re-export diffs as "everything moved".
        again = td_export.build_model(dfd, findings, title="Smoke Test")
        positions_a = [c.get("position") for c in cells if "position" in c]
        positions_b = [
            c.get("position") for c in again["detail"]["diagrams"][0]["cells"] if "position" in c
        ]
        check("layout is deterministic across exports", positions_a == positions_b)

        # --- Markdown ---
        md = markdown_export.render(
            findings, dfd=dfd, title="Smoke Test", profile=Profile.EVIDENCE, coverage=coverage
        )
        check("markdown embeds the diagram", "```mermaid" in md)
        check("markdown names what was skipped", "dependency" in md and "notification service" in md)
        check("markdown lists every finding", all(f.title in md for f in findings))

        # --- SARIF ---
        sarif = sarif_export.build(findings, profile=Profile.EVIDENCE)
        check("SARIF declares 2.1.0", sarif["version"] == "2.1.0")
        results = sarif["runs"][0]["results"]
        check("SARIF keeps every finding", len(results) == len(findings))
        located = [r for r in results if "locations" in r]
        check("only verified citations become locations", len(located) == 1)
        check(
            "a finding with no verified citation is downgraded to note",
            next(r for r in results if "locations" not in r)["level"] == "note",
        )

        refused = False
        try:
            sarif_export.build(findings, profile=Profile.BLIND)
        except SarifNotApplicable:
            refused = True
        check("SARIF refuses a blind run rather than emitting empty locations", refused)

        # --- DOCX ---
        docx_path = out / "report.docx"
        size = docx_export.render(
            docx_path,
            findings,
            dfd=dfd,
            client_name="Smoke Client",
            title="Smoke Test Report",
            profile=Profile.EVIDENCE,
            assessment_date="2026-12-08",
            coverage=coverage,
        )
        check("DOCX is written", docx_path.exists() and size > 10_000, f"{size} bytes")

        from docx import Document

        document = Document(str(docx_path))
        headings = [p.text for p in document.paragraphs if p.style.name.startswith("Heading")]
        for expected in (
            "Executive Summary",
            "Engagement Context",
            "Methodology",
            "Finding Overview",
            "Detailed Findings",
            "Appendix",
        ):
            check(f"DOCX has the {expected} section", any(expected in h for h in headings))
        check(
            "DOCX records assessment coverage in the appendix",
            any("Assessment Coverage" in h for h in headings),
        )


def test_coverage_matrix(dfd: DfdModel) -> None:
    section("Coverage matrix")
    storefront = dfd.elements[1]
    findings = [
        make_finding("A", StrideCategory.TAMPERING, storefront, severity=Severity.HIGH),
        make_finding("B", StrideCategory.TAMPERING, storefront, severity=Severity.LOW),
        make_finding("C", StrideCategory.SPOOFING, storefront, severity=Severity.MEDIUM),
    ]
    matrix = coverage_matrix(findings)
    check("tampering total is right", matrix["Tampering"]["total"] == 2)
    check("tampering high/low split is right", matrix["Tampering"]["high"] == 1 and matrix["Tampering"]["low"] == 1)
    check("an empty category reports zero rather than vanishing", matrix["Denial of Service"]["total"] == 0)


def test_scorer_partition() -> None:
    section("Scorer partition guard (the fix for the Phase 2 measurement flaw)")
    from shared.scorer import _assert_partition, _tally
    from shared.schemas import GroundTruthItem, TokenUsage

    ground_truth = [
        GroundTruthItem(
            gt_id=f"gt-{i}",
            title=f"Finding {i}",
            component="storefront",
            stride=StrideCategory.TAMPERING,
            severity=Severity.HIGH,
        )
        for i in range(5)
    ]

    incomplete = [
        ScoreMatch(gt_id="gt-0", kind=MatchKind.EXACT, finding_ids=["f1"]),
        ScoreMatch(gt_id="gt-1", kind=MatchKind.MISSED),
    ]
    raised = False
    try:
        _assert_partition(incomplete, 5)
    except AssertionError:
        raised = True
    check("a partition that drops items is rejected", raised)

    complete = [
        ScoreMatch(gt_id="gt-0", kind=MatchKind.EXACT, finding_ids=["f1"], stride_agreed=True),
        ScoreMatch(gt_id="gt-1", kind=MatchKind.BUNDLED, finding_ids=["f1"], stride_agreed=True),
        ScoreMatch(gt_id="gt-2", kind=MatchKind.MISSED),
        ScoreMatch(gt_id="gt-3", kind=MatchKind.MISSED),
        ScoreMatch(gt_id="gt-4", kind=MatchKind.MISSED),
    ]
    _assert_partition(complete, 5)
    check("a complete partition passes", True)

    dfd = build_dfd()
    storefront = dfd.elements[1]
    f1 = make_finding("Matched finding", StrideCategory.TAMPERING, storefront)
    f1.finding_id = "f1"
    f2 = make_finding("Novel but sound finding", StrideCategory.SPOOFING, storefront)
    f2.finding_id = "f2"
    f3 = make_finding("Inconsistent finding", StrideCategory.DENIAL_OF_SERVICE, storefront)
    f3.finding_id = "f3"

    result = _tally(
        complete,
        {"f2": "plausible", "f3": "implausible"},
        [f1, f2, f3],
        ground_truth,
        "run-smoke",
        TokenUsage(),
    )

    check("recall counts exact + bundled", result.recall == 0.4, f"got {result.recall}")
    check("hits and misses sum to the ground truth", result.matched_exact + result.matched_bundled + result.missed == 5)
    check("grounded precision counts only matched output", result.grounded_precision == round(1 / 3, 4))
    check(
        "plausibility counts matched plus sound-but-novel",
        result.plausibility == round(2 / 3, 4),
        f"got {result.plausibility}",
    )
    check("the two metrics genuinely differ", result.grounded_precision != result.plausibility)
    check("the sound-but-novel finding is surfaced for triage", result.candidate_discovery_ids == ["f2"])
    check("the inconsistent finding is counted separately", result.implausible == 1)
    check("category agreement is measured", result.stride_agreement == 1.0)


def test_ground_truth_fixture() -> None:
    section("Ground truth")
    path = Path("data/ground-truth/vulnappfvwa.json")
    if not path.exists():
        print("  skip (not generated in this workspace)")
        return

    data = json.loads(path.read_text())
    check("all 67 inventory findings parsed", data["count"] == 67, f"got {data['count']}")
    check(
        "the 8 column-shifted rows were recovered",
        data["always_vulnerable"] == 8,
        f"got {data['always_vulnerable']}",
    )
    check("every finding has a title", all(f["title"] for f in data["findings"]))
    check("every finding has a stable id", len({f["gt_id"] for f in data["findings"]}) == data["count"])
    check(
        "category totals match the inventory's own tally",
        data["by_stride"]
        == {
            "Spoofing": 16,
            "Tampering": 13,
            "Repudiation": 4,
            "Information Disclosure": 19,
            "Denial of Service": 3,
            "Elevation of Privilege": 12,
        },
        f"got {data['by_stride']}",
    )


def main() -> int:
    print("fc_agentic_threatmodel — smoke test (no model calls)")
    dfd = build_dfd()

    test_stride_matrix()
    test_wave_building(dfd)
    test_evidence_verification()
    test_profile_gate(dfd)
    test_dedupe(dfd)
    test_risk_matrix()
    test_exports(dfd)
    test_coverage_matrix(dfd)
    test_scorer_partition()
    test_ground_truth_fixture()

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
