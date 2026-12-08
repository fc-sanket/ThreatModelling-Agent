"""
shared/stride_taxonomy.py
==========================

The STRIDE-per-element matrix, plus the lookup tables that turn a threat
into something classifiable (CWE, MITRE ATT&CK, OWASP).

The matrix is not a detail. Applying all six categories to every element is
how a sweep stays systematic rather than drifting toward whatever the model
finds interesting -- but applying all six to a *data flow* produces
nonsense, because a flow cannot repudiate anything. The classic Microsoft
mapping below is what keeps the sweep both complete and sane:

    Process        S T R I D E     (a running thing can be attacked every way)
    Data store       T R I D       (R only when the store is itself a log)
    Data flow        T   I D
    External actor S   R

Keeping this in code rather than in a prompt means the sweep's completeness
is a property of the system, not of whether the model remembered.
"""

from __future__ import annotations

from typing import Dict, List

from shared.schemas import ElementType, StrideCategory

S = StrideCategory.SPOOFING
T = StrideCategory.TAMPERING
R = StrideCategory.REPUDIATION
I = StrideCategory.INFORMATION_DISCLOSURE
D = StrideCategory.DENIAL_OF_SERVICE
E = StrideCategory.ELEVATION_OF_PRIVILEGE

ALL_CATEGORIES: List[StrideCategory] = [S, T, R, I, D, E]

_MATRIX: Dict[ElementType, List[StrideCategory]] = {
    ElementType.PROCESS: [S, T, R, I, D, E],
    ElementType.DATA_STORE: [T, R, I, D],
    ElementType.DATA_FLOW: [T, I, D],
    ElementType.EXTERNAL_ACTOR: [S, R],
    # Boundaries are not threatened themselves; they qualify the flows that
    # cross them. Returning empty keeps callers from inventing threats here.
    ElementType.TRUST_BOUNDARY: [],
}


def categories_for(element_type: ElementType, *, is_log_store: bool = False) -> List[StrideCategory]:
    """Which STRIDE categories apply to this element type.

    `is_log_store` exists because Repudiation against a data store is only
    meaningful when the store holds the audit trail -- a product catalogue
    cannot be repudiated, an audit log can.
    """
    cats = list(_MATRIX.get(element_type, []))
    if element_type == ElementType.DATA_STORE and not is_log_store:
        cats = [c for c in cats if c != R]
    return cats


def looks_like_log_store(name: str, description: str = "") -> bool:
    text = f"{name} {description}".lower()
    return any(w in text for w in ("audit", "log", "journal", "event store", "trail"))


# ---------------------------------------------------------------------------
# Category definitions -- rendered into the report's methodology section and
# injected into sweep prompts so the model and the document agree on terms.
# ---------------------------------------------------------------------------

DEFINITIONS: Dict[StrideCategory, str] = {
    S: "Pretending to be something or someone other than yourself.",
    T: "Modifying data or code without authorization.",
    R: "Claiming to not have performed an action, when in fact you did.",
    I: "Exposing information to parties not authorized to see it.",
    D: "Degrading or denying service to legitimate users.",
    E: "Gaining capabilities without proper authorization.",
}

# The security property each category attacks. Useful in prompts: asking
# "how could integrity fail here" produces better threats than asking
# "find a Tampering threat".
PROPERTY: Dict[StrideCategory, str] = {
    S: "Authentication",
    T: "Integrity",
    R: "Non-repudiation",
    I: "Confidentiality",
    D: "Availability",
    E: "Authorization",
}


# ---------------------------------------------------------------------------
# Classification hints
# ---------------------------------------------------------------------------

# A default CWE per category, used only when the analysing model does not
# supply a more specific one. Deliberately generic -- a wrong-but-specific
# CWE is worse than a right-but-broad one.
DEFAULT_CWE: Dict[StrideCategory, str] = {
    S: "CWE-287",   # Improper Authentication
    T: "CWE-20",    # Improper Input Validation
    R: "CWE-778",   # Insufficient Logging
    I: "CWE-200",   # Exposure of Sensitive Information
    D: "CWE-400",   # Uncontrolled Resource Consumption
    E: "CWE-269",   # Improper Privilege Management
}

DEFAULT_ATTACK: Dict[StrideCategory, str] = {
    S: "T1078 (Valid Accounts)",
    T: "T1565 (Data Manipulation)",
    R: "T1070 (Indicator Removal)",
    I: "T1213 (Data from Information Repositories)",
    D: "T1499 (Endpoint Denial of Service)",
    E: "T1068 (Exploitation for Privilege Escalation)",
}

# Mechanism -> CWE. Checked against a finding's title and description to
# upgrade the generic default above. Ordered most-specific first, because
# "sql injection" must win over the bare word "injection".
_CWE_BY_MECHANISM: List[tuple] = [
    ("second-order sql", "CWE-89"),
    ("sql injection", "CWE-89"),
    ("sqli", "CWE-89"),
    ("nosql", "CWE-943"),
    ("ldap injection", "CWE-90"),
    ("xpath injection", "CWE-643"),
    ("command injection", "CWE-78"),
    ("os command", "CWE-78"),
    ("expression language", "CWE-917"),
    ("el injection", "CWE-917"),
    ("server-side template", "CWE-1336"),
    ("ssti", "CWE-1336"),
    ("template injection", "CWE-1336"),
    ("graphql", "CWE-943"),
    ("prototype pollution", "CWE-1321"),
    ("deserial", "CWE-502"),
    ("pickle", "CWE-502"),
    ("xxe", "CWE-611"),
    ("external entity", "CWE-611"),
    ("zip slip", "CWE-22"),
    ("path traversal", "CWE-22"),
    ("directory traversal", "CWE-22"),
    ("local file inclusion", "CWE-98"),
    ("lfi", "CWE-98"),
    ("file upload", "CWE-434"),
    ("stored xss", "CWE-79"),
    ("reflected xss", "CWE-79"),
    ("dom-based xss", "CWE-79"),
    ("cross-site scripting", "CWE-79"),
    ("xss", "CWE-79"),
    ("csrf", "CWE-352"),
    ("cross-site request forgery", "CWE-352"),
    ("ssrf", "CWE-918"),
    ("server-side request forgery", "CWE-918"),
    ("open redirect", "CWE-601"),
    ("session fixation", "CWE-384"),
    ("insecure cookie", "CWE-614"),
    ("idor", "CWE-639"),
    ("bola", "CWE-639"),
    ("object-level authorization", "CWE-639"),
    ("mass assignment", "CWE-915"),
    ("function-level authoriz", "CWE-285"),
    ("privilege escalation", "CWE-269"),
    ("race condition", "CWE-362"),
    ("toctou", "CWE-367"),
    ("double-spend", "CWE-362"),
    ("workflow bypass", "CWE-841"),
    ("state machine", "CWE-841"),
    ("business flow", "CWE-840"),
    ("price manipulation", "CWE-472"),
    ("hardcoded", "CWE-798"),
    ("default credential", "CWE-1392"),
    ("weak password", "CWE-521"),
    ("brute", "CWE-307"),
    ("credential stuffing", "CWE-307"),
    ("rate limit", "CWE-770"),
    ("resource consumption", "CWE-400"),
    ("account enumeration", "CWE-204"),
    ("user enumeration", "CWE-204"),
    ("certificate validation", "CWE-295"),
    ("hostname verification", "CWE-297"),
    ("cors", "CWE-942"),
    ("jwt", "CWE-347"),
    ("signature verification", "CWE-347"),
    ("algorithm confusion", "CWE-347"),
    ("predictable", "CWE-330"),
    ("insecure random", "CWE-338"),
    ("replay", "CWE-294"),
    ("cleartext", "CWE-319"),
    ("unencrypted", "CWE-319"),
    ("plaintext password", "CWE-256"),
    ("md5", "CWE-327"),
    ("excessive data exposure", "CWE-213"),
    ("audit log", "CWE-778"),
    ("logging", "CWE-778"),
    ("log injection", "CWE-117"),
    ("introspection", "CWE-200"),
    ("single point of failure", "CWE-1104"),
]

_ATTACK_BY_MECHANISM: List[tuple] = [
    ("ssrf", "T1090 (Proxy)"),
    ("deserial", "T1203 (Exploitation for Client Execution)"),
    ("command injection", "T1059 (Command and Scripting Interpreter)"),
    ("template injection", "T1059 (Command and Scripting Interpreter)"),
    ("ssti", "T1059 (Command and Scripting Interpreter)"),
    ("file upload", "T1505.003 (Web Shell)"),
    ("web shell", "T1505.003 (Web Shell)"),
    ("sql injection", "T1190 (Exploit Public-Facing Application)"),
    ("injection", "T1190 (Exploit Public-Facing Application)"),
    ("jwt", "T1550.001 (Application Access Token)"),
    ("session", "T1539 (Steal Web Session Cookie)"),
    ("brute", "T1110 (Brute Force)"),
    ("credential stuffing", "T1110.004 (Credential Stuffing)"),
    ("enumeration", "T1087 (Account Discovery)"),
    ("audit log", "T1070 (Indicator Removal)"),
    ("log injection", "T1070 (Indicator Removal)"),
    ("rate limit", "T1499 (Endpoint Denial of Service)"),
    ("resource consumption", "T1499 (Endpoint Denial of Service)"),
    ("cleartext", "T1040 (Network Sniffing)"),
    ("unencrypted", "T1040 (Network Sniffing)"),
    ("metadata", "T1552.005 (Cloud Instance Metadata API)"),
    ("hardcoded", "T1552.001 (Credentials In Files)"),
    ("privilege escalation", "T1068 (Exploitation for Privilege Escalation)"),
    ("mass assignment", "T1548 (Abuse Elevation Control Mechanism)"),
    ("path traversal", "T1083 (File and Directory Discovery)"),
]


def classify_cwe(title: str, description: str, stride: StrideCategory) -> str:
    """Best CWE for a finding, falling back to the category default."""
    text = f"{title} {description}".lower()
    for needle, cwe in _CWE_BY_MECHANISM:
        if needle in text:
            return cwe
    return DEFAULT_CWE[stride]


def classify_attack(title: str, description: str, stride: StrideCategory) -> str:
    """Best ATT&CK technique for a finding, falling back to the default."""
    text = f"{title} {description}".lower()
    for needle, tech in _ATTACK_BY_MECHANISM:
        if needle in text:
            return tech
    return DEFAULT_ATTACK[stride]


def coverage_matrix(findings) -> Dict[str, Dict[str, int]]:
    """Category x severity tally, as the report's coverage table wants it."""
    out: Dict[str, Dict[str, int]] = {
        c.value: {"total": 0, "high": 0, "medium": 0, "low": 0}
        for c in ALL_CATEGORIES
    }
    for f in findings:
        bucket = out.setdefault(
            f.stride.value, {"total": 0, "high": 0, "medium": 0, "low": 0}
        )
        bucket["total"] += 1
        sev = f.risk.overall.value
        if sev == "critical":
            sev = "high"
        if sev in bucket:
            bucket[sev] += 1
    return out
