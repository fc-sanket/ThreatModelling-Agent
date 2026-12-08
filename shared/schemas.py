"""
shared/schemas.py
==================

Single source of truth for every JSON contract in the system. Every agent
reads a request shaped like one of the *Input models below and returns a
response shaped like one of the *Output models. Nothing in this project
communicates in free text across a container boundary -- if it crosses one,
it is one of these models, validated by pydantic before it is trusted
anywhere else.

Three vocabularies meet in this file and the naming deliberately keeps each
one recognisable rather than inventing a fourth:

  * STRIDE / DFD terms (Process, DataStore, ExternalActor, DataFlow,
    TrustBoundary) from the methodology.
  * OWASP Threat Dragon's model terms (tm.Process, threatFrequency,
    outOfScope), because td_export has to round-trip into that tool.
  * The report's terms (technical_rationale, attack_path, business_impact),
    because docx_export has to fill a template a human already signed off on.

The one concept that is ours: `Profile`. A finding produced by reasoning
about architecture alone and a finding produced by reading source code are
different *kinds of claim*, and the project's methodology correction says
they must never be laundered into each other. `Profile` is carried on the
run, every finding, and every renderer, and `shared/profiles.py` enforces it.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Profile(str, Enum):
    """Which kind of claim a run (and therefore every finding in it) makes.

    BLIND -- reasoned from architecture/design documents only. The agent is
      not permitted to read the source tree. Findings are conditional
      ("if input is not parameterised..."), carry a qualitative
      Likelihood x Impact rating, and may not cite a file, a line, a payload
      or a tool name. This is what goes to a client.

    EVIDENCE -- reasoned from the source tree. Findings assert, cite
      file:line, and every citation is checked against the real file by
      shared/evidence.py before the finding is allowed to claim it. This is
      internal engineering output.

    Mixing them is the specific failure this project already made once; see
    profiles.py for the lint gate that makes it mechanically impossible.
    """
    BLIND = "blind"
    EVIDENCE = "evidence"


class StrideCategory(str, Enum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Likelihood(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Impact(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Confidence(str, Enum):
    """Categorical, matching house convention -- not numeric."""
    HIGH = "HIGH"
    MEDIUM = "Medium"
    LOW = "Low"


class ElementType(str, Enum):
    """DFD element kinds. STRIDE applies differently to each -- see
    shared/stride_taxonomy.py for the per-type category matrix."""
    PROCESS = "process"
    DATA_STORE = "store"
    EXTERNAL_ACTOR = "actor"
    DATA_FLOW = "flow"
    TRUST_BOUNDARY = "boundary"


class FindingStatus(str, Enum):
    OPEN = "Open"
    MITIGATED = "Mitigated"
    TRANSFERRED = "Transferred"
    ACCEPTED = "Accepted"
    DUPLICATE = "Duplicate"
    REJECTED = "Rejected"


class Provenance(str, Enum):
    """How a finding came to exist. Drives which renderers will accept it."""
    REASONED = "reasoned"              # architectural inference, BLIND profile
    EVIDENCE_BACKED = "evidence-backed"  # cited and verified against source


class BlindspotPass(str, Enum):
    """The eight supplementary analyses.

    These exist because the project's own Phase 2 measurement showed a plain
    STRIDE sweep reproducibly misses certain bug classes -- not occasionally,
    but predictably, and the methodology doc predicted which ones before the
    run confirmed it. Each pass below is aimed at one documented miss class.
    STRIDE finds what STRIDE finds; these find the rest.
    """
    STATE_MACHINE = "state_machine"          # workflow/lifecycle bypass
    CONCURRENCY = "concurrency"              # races, TOCTOU, double-spend
    SECOND_ORDER = "second_order"            # write-path sink -> read-path source
    FRAMEWORK_DEFAULTS = "framework_defaults"  # protections off by default (CSRF...)
    NARROW_ENDPOINT = "narrow_endpoint"      # open redirect, cert validation, enum
    DEPENDENCY = "dependency"                # known-vulnerable pinned versions
    CLIENT_SIDE = "client_side"              # DOM XSS, secrets in shipped JS
    BUSINESS_RULE = "business_rule"          # client-trusted price/qty/policy


class AgentStatus(str, Enum):
    OK = "ok"
    ERROR = "error"


class RunStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    STOPPED = "stopped"


# Pipeline step names. These are the keys in AgentEnvelope.step and the
# collection keys in state_store; keep them stable.
Step = Literal[
    "ingest",
    "decompose",
    "stride",
    "blindspot",
    "validation",
    "report",
    "scoring",
]

ALL_STEPS: List[str] = [
    "ingest",
    "decompose",
    "stride",
    "blindspot",
    "validation",
    "report",
    "scoring",
]


# ---------------------------------------------------------------------------
# Envelope every agent response is wrapped in
# ---------------------------------------------------------------------------

class TokenUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    llm_calls: int = 0
    cost_usd: float = 0.0

    def merge(self, other: "TokenUsage") -> "TokenUsage":
        return TokenUsage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_read_tokens=self.cache_read_tokens + other.cache_read_tokens,
            cache_write_tokens=self.cache_write_tokens + other.cache_write_tokens,
            llm_calls=self.llm_calls + other.llm_calls,
            cost_usd=round(self.cost_usd + other.cost_usd, 6),
        )


class AgentEnvelope(BaseModel):
    """Every agent container's final POST back to the Orchestrator uses this
    shape. `payload` holds the agent-specific *Output model serialised as a
    plain dict -- one fixed outer shape means the ingestion route never has to
    guess which model it received; `step` tells it which one to validate
    against."""
    event_id: str = Field(default_factory=lambda: _new_id("evt"))
    run_id: str
    container_id: str = ""
    step: str
    status: AgentStatus = AgentStatus.OK
    error: str = ""
    payload: Dict[str, Any] = Field(default_factory=dict)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    created_at: str = Field(default_factory=_now)


# ---------------------------------------------------------------------------
# The DFD -- what decompose_agent produces and everything downstream consumes
# ---------------------------------------------------------------------------

class DfdElement(BaseModel):
    """One node in the data flow diagram.

    `evidence_paths` is how a BLIND-profile run stays honest: in that profile
    the list is empty because no source was read, and renderers can assert
    that rather than trusting a flag.
    """
    element_id: str = Field(default_factory=lambda: _new_id("el"))
    element_type: ElementType
    name: str
    description: str = ""

    # Where it sits. trust_zone is a label from the model's own boundary set.
    trust_zone: str = ""
    technology: str = ""          # "PHP 8.1", "nginx", "MongoDB 7"
    route_prefix: str = ""        # "/store/", "/api/" -- when it has one

    # Security-relevant attributes a threat sweep keys off.
    internet_facing: bool = False
    handles_credentials: bool = False
    handles_pii: bool = False
    handles_payment: bool = False
    privilege_level: str = ""     # "anonymous", "user", "admin", "operator"
    authentication: str = ""      # how callers authenticate to it
    out_of_scope: bool = False
    reason_out_of_scope: str = ""

    evidence_paths: List[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str) -> str:
        if not (v or "").strip():
            raise ValueError("DFD element name must not be blank")
        return v.strip()


class DfdFlow(BaseModel):
    """A directed data flow between two elements.

    `crosses_boundary` is the single most load-bearing field in the model:
    STRIDE is applied per element, but the elements that matter are the ones
    on flows that cross a trust boundary.
    """
    flow_id: str = Field(default_factory=lambda: _new_id("fl"))
    name: str
    source_id: str
    target_id: str
    description: str = ""
    protocol: str = ""            # "HTTPS", "TCP/MySQL", "LDAP"
    data_classification: str = ""  # "credentials", "PII", "config", "public"
    authenticated: bool = False
    encrypted: bool = False
    crosses_boundary: bool = False
    boundary_name: str = ""
    bidirectional: bool = False
    evidence_paths: List[str] = Field(default_factory=list)


class TrustBoundary(BaseModel):
    boundary_id: str = Field(default_factory=lambda: _new_id("tb"))
    name: str
    description: str = ""
    # Element ids on the lower-trust and higher-trust sides.
    outside_ids: List[str] = Field(default_factory=list)
    inside_ids: List[str] = Field(default_factory=list)


class DfdModel(BaseModel):
    """The complete decomposition. This is 'what are we building?' answered."""
    model_id: str = Field(default_factory=lambda: _new_id("dfd"))
    title: str = ""
    description: str = ""
    profile: Profile = Profile.BLIND
    elements: List[DfdElement] = Field(default_factory=list)
    flows: List[DfdFlow] = Field(default_factory=list)
    boundaries: List[TrustBoundary] = Field(default_factory=list)
    assumptions: List[str] = Field(default_factory=list)
    open_questions: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=_now)

    def element_by_id(self, element_id: str) -> Optional[DfdElement]:
        return next((e for e in self.elements if e.element_id == element_id), None)

    def element_by_name(self, name: str) -> Optional[DfdElement]:
        want = (name or "").strip().lower()
        return next((e for e in self.elements if e.name.lower() == want), None)

    def in_scope_elements(self) -> List[DfdElement]:
        return [e for e in self.elements if not e.out_of_scope]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

class Evidence(BaseModel):
    """A citation into the source tree. `verified` is set by
    shared/evidence.py, never by a model -- an LLM claiming its own citation
    is real is exactly the failure mode this guards."""
    path: str
    line: int = 0
    snippet: str = ""
    verified: bool = False
    verify_note: str = ""


class RiskRating(BaseModel):
    """Qualitative Likelihood x Impact.

    Deliberately not CVSS. CVSS encodes exploitability of a *confirmed*
    vulnerability; nothing a threat model produces is confirmed, so a CVSS
    score on it reads as a precision the work does not have. EVIDENCE-profile
    findings may additionally carry `cvss_vector` when a PoC exists, but the
    qualitative rating is always the primary.
    """
    likelihood: Likelihood
    impact: Impact
    overall: Severity
    rationale: str = ""
    cvss_vector: str = ""

    @staticmethod
    def derive(likelihood: Likelihood, impact: Impact) -> Severity:
        """The matrix the report's risk column is rendered from."""
        matrix = {
            (Likelihood.HIGH, Impact.HIGH): Severity.HIGH,
            (Likelihood.HIGH, Impact.MEDIUM): Severity.HIGH,
            (Likelihood.HIGH, Impact.LOW): Severity.MEDIUM,
            (Likelihood.MEDIUM, Impact.HIGH): Severity.HIGH,
            (Likelihood.MEDIUM, Impact.MEDIUM): Severity.MEDIUM,
            (Likelihood.MEDIUM, Impact.LOW): Severity.LOW,
            (Likelihood.LOW, Impact.HIGH): Severity.MEDIUM,
            (Likelihood.LOW, Impact.MEDIUM): Severity.LOW,
            (Likelihood.LOW, Impact.LOW): Severity.LOW,
        }
        return matrix[(likelihood, impact)]


class Finding(BaseModel):
    """One threat. The field set is the union of what the Threat Dragon model,
    the DOCX template and the scorer each need, so a finding can be rendered
    into any of them without a second pass."""
    finding_id: str = Field(default_factory=lambda: _new_id("tm"))
    run_id: str = ""
    title: str
    stride: StrideCategory
    stride_secondary: List[StrideCategory] = Field(default_factory=list)

    # Where it lives in the model.
    element_id: str = ""
    element_name: str = ""
    flow_id: str = ""
    trust_boundary: str = ""

    # Classification.
    cwe: str = ""                 # "CWE-89"
    mitre_attack: str = ""        # "T1190 (Exploit Public-Facing Application)"
    owasp: str = ""               # "A03:2021 Injection" / "API1:2023 BOLA"

    # Narrative, mapped 1:1 onto the report template's subsections.
    description: str = ""          # "Threat Description"
    technical_rationale: str = ""  # "Technical Rationale"
    attack_path: str = ""          # "Potential Attack Path"
    business_impact: str = ""      # "Business Impact"
    mitigations: List[str] = Field(default_factory=list)

    risk: RiskRating
    status: FindingStatus = FindingStatus.OPEN
    confidence: Confidence = Confidence.MEDIUM

    # Provenance and audit.
    profile: Profile = Profile.BLIND
    provenance: Provenance = Provenance.REASONED
    source_pass: str = "stride"    # "stride" or a BlindspotPass value
    evidence: List[Evidence] = Field(default_factory=list)
    related_finding_ids: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=_now)

    @property
    def has_verified_evidence(self) -> bool:
        return any(e.verified for e in self.evidence)


# ---------------------------------------------------------------------------
# Per-agent input / output contracts
# ---------------------------------------------------------------------------

class RunConfig(BaseModel):
    """Everything that shapes a run, resolved once at /model and then carried
    on the pad so a restarted orchestrator can rebuild the run."""
    profile: Profile = Profile.BLIND
    title: str = ""
    # Only one of these is used, per profile. A BLIND run with a source path
    # set is rejected at the gateway -- see app.py.
    source_path: str = ""          # EVIDENCE: path to the code tree
    doc_paths: List[str] = Field(default_factory=list)  # BLIND: architecture docs
    github_url: str = ""
    github_token: str = ""

    run_steps: List[str] = Field(default_factory=lambda: list(ALL_STEPS))
    blindspot_passes: List[BlindspotPass] = Field(
        default_factory=lambda: list(BlindspotPass)
    )
    report_formats: List[str] = Field(
        default_factory=lambda: ["markdown", "threat-dragon", "docx"]
    )
    ground_truth_path: str = ""    # enables the scoring step when set

    max_llm_calls: int = 120
    max_tool_calls: int = 400
    max_cost_usd: float = 15.0
    worker_model: str = ""
    architect_model: str = ""


# --- ingest -----------------------------------------------------------------

class IngestInput(BaseModel):
    run_id: str
    config: RunConfig


class IngestOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    # For EVIDENCE runs: where the tree landed. For BLIND runs: where the
    # architecture documents landed. Downstream never needs to know which
    # mode produced it, only which profile is active.
    workspace_path: str = ""
    source_path: str = ""
    doc_paths: List[str] = Field(default_factory=list)
    file_count: int = 0
    total_bytes: int = 0
    languages: Dict[str, int] = Field(default_factory=dict)
    notes: str = ""


# --- decompose --------------------------------------------------------------

class DecomposeInput(BaseModel):
    run_id: str
    profile: Profile
    workspace_path: str
    source_path: str = ""
    doc_paths: List[str] = Field(default_factory=list)
    title: str = ""


class DecomposeOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    dfd: DfdModel
    dfd_path: str = ""             # where dfd_model.json was written
    mermaid_path: str = ""
    element_count: int = 0
    flow_count: int = 0
    boundary_crossing_count: int = 0
    usage: TokenUsage = Field(default_factory=TokenUsage)


# --- stride -----------------------------------------------------------------

class StrideWaveItem(BaseModel):
    """One unit of STRIDE work: an element (or flow) and the categories that
    apply to it. The orchestrator chunks these into waves so several stride
    containers run concurrently rather than one walking the whole model."""
    element_id: str
    element_type: ElementType
    element_name: str
    categories: List[StrideCategory]


class StrideInput(BaseModel):
    run_id: str
    profile: Profile
    workspace_path: str
    source_path: str = ""
    dfd_path: str = ""
    dfd: Optional[DfdModel] = None
    wave: List[StrideWaveItem] = Field(default_factory=list)
    wave_index: int = 0
    max_llm_calls: int = 40
    max_tool_calls: int = 120


class StrideOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    wave_index: int = 0
    findings: List[Finding] = Field(default_factory=list)
    elements_covered: List[str] = Field(default_factory=list)
    elements_unreached: List[str] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)


# --- blindspot --------------------------------------------------------------

class BlindspotInput(BaseModel):
    run_id: str
    profile: Profile
    workspace_path: str
    source_path: str = ""
    dfd_path: str = ""
    dfd: Optional[DfdModel] = None
    passes: List[BlindspotPass] = Field(default_factory=list)
    # Findings already produced by the STRIDE sweep, so a pass can say
    # "this is the same thing seen differently" instead of re-reporting it.
    known_titles: List[str] = Field(default_factory=list)
    max_llm_calls: int = 40
    max_tool_calls: int = 120


class BlindspotOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    findings: List[Finding] = Field(default_factory=list)
    passes_run: List[BlindspotPass] = Field(default_factory=list)
    passes_skipped: List[BlindspotPass] = Field(default_factory=list)
    skip_reasons: Dict[str, str] = Field(default_factory=dict)
    usage: TokenUsage = Field(default_factory=TokenUsage)


# --- validation -------------------------------------------------------------

class ValidationInput(BaseModel):
    run_id: str
    profile: Profile
    workspace_path: str
    source_path: str = ""
    findings: List[Finding] = Field(default_factory=list)
    dfd: Optional[DfdModel] = None
    max_llm_calls: int = 30


class MergeGroup(BaseModel):
    keep_id: str
    merge_ids: List[str] = Field(default_factory=list)
    reason: str = ""


class ValidationOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    findings: List[Finding] = Field(default_factory=list)   # survivors, rated
    merge_groups: List[MergeGroup] = Field(default_factory=list)
    rejected_ids: List[str] = Field(default_factory=list)
    reject_reasons: Dict[str, str] = Field(default_factory=dict)
    evidence_stripped_count: int = 0
    profile_violations: List[str] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)


# --- report -----------------------------------------------------------------

class ReportInput(BaseModel):
    run_id: str
    profile: Profile
    title: str = ""
    workspace_path: str
    findings: List[Finding] = Field(default_factory=list)
    dfd: Optional[DfdModel] = None
    formats: List[str] = Field(default_factory=lambda: ["markdown"])
    client_name: str = ""
    # What the run did not reach: passes skipped and why, elements never
    # analysed. Rendered into every deliverable so an incomplete assessment
    # cannot be mistaken for a clean one.
    coverage: Dict[str, Any] = Field(default_factory=dict)


class ReportArtifact(BaseModel):
    format: str
    path: str
    bytes: int = 0
    note: str = ""


class ReportOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK
    artifacts: List[ReportArtifact] = Field(default_factory=list)
    lint_violations: List[str] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)


# --- scoring ----------------------------------------------------------------

class GroundTruthItem(BaseModel):
    """One entry in the answer key. Lives only on the scoring side of the
    wall -- no modelling agent is ever given these."""
    gt_id: str
    vuln_key: str = ""
    title: str
    component: str
    stride: StrideCategory
    stride_secondary: List[StrideCategory] = Field(default_factory=list)
    severity: Severity
    toggle_controlled: bool = True
    category: str = "service"      # "service" | "infrastructure" | "meta"
    notes: str = ""


class MatchKind(str, Enum):
    EXACT = "matched-exact"
    BUNDLED = "matched-bundled"
    MISSED = "missed"


class ScoreMatch(BaseModel):
    gt_id: str
    kind: MatchKind
    finding_ids: List[str] = Field(default_factory=list)
    stride_agreed: bool = False
    note: str = ""


class ScoringInput(BaseModel):
    run_id: str
    findings: List[Finding] = Field(default_factory=list)
    ground_truth_path: str
    max_llm_calls: int = 40


class ScoringOutput(BaseModel):
    run_id: str
    status: AgentStatus = AgentStatus.OK

    # Recall side -- a strict partition over every ground-truth id.
    total_ground_truth: int = 0
    matched_exact: int = 0
    matched_bundled: int = 0
    missed: int = 0
    recall: float = 0.0
    matches: List[ScoreMatch] = Field(default_factory=list)

    # Precision side -- deliberately two numbers, not one. The gap between
    # them is the interesting output: findings that are architecturally
    # sound but absent from the answer key are candidate discoveries, not
    # errors, and collapsing the two metrics hides them.
    total_findings: int = 0
    grounded_matches: int = 0
    grounded_precision: float = 0.0
    plausible_unmatched: int = 0
    implausible: int = 0
    plausibility: float = 0.0
    candidate_discovery_ids: List[str] = Field(default_factory=list)

    # Category accuracy -- guards the common "everything is Tampering" collapse.
    stride_agreement: float = 0.0
    per_category_recall: Dict[str, float] = Field(default_factory=dict)

    report_path: str = ""
    usage: TokenUsage = Field(default_factory=TokenUsage)


# ---------------------------------------------------------------------------
# Run record (orchestrator-owned)
# ---------------------------------------------------------------------------

class RunRecord(BaseModel):
    run_id: str
    status: RunStatus = RunStatus.QUEUED
    config: RunConfig
    current_step: str = ""
    completed_steps: List[str] = Field(default_factory=list)
    failed_steps: List[str] = Field(default_factory=list)
    workspace_path: str = ""
    dfd_path: str = ""
    finding_count: int = 0
    artifacts: List[ReportArtifact] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    error: str = ""
    created_at: str = Field(default_factory=_now)
    updated_at: str = Field(default_factory=_now)


# Map step name -> (input model, output model) so the orchestrator's
# ingestion route can validate without a chain of ifs.
STEP_MODELS: Dict[str, tuple] = {
    "ingest": (IngestInput, IngestOutput),
    "decompose": (DecomposeInput, DecomposeOutput),
    "stride": (StrideInput, StrideOutput),
    "blindspot": (BlindspotInput, BlindspotOutput),
    "validation": (ValidationInput, ValidationOutput),
    "report": (ReportInput, ReportOutput),
    "scoring": (ScoringInput, ScoringOutput),
}
