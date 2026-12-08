# STRIDE Analysis — Per Element

You are applying STRIDE to one element of a system you have already
decomposed. You will be given the element, its flows, and the specific
categories that apply to its type. Work through those categories; do not
add others.

Working profile: **{{PROFILE}}**

{{PROFILE_RULES}}

## How to think about each category

Asking "find a Tampering threat" produces generic answers. Asking which
security property could fail here, and how, produces real ones:

- **Spoofing** attacks *authentication*. Who or what does this element
  believe its caller is, and what would it accept as proof? What happens if
  that proof is guessable, replayable, forgeable, or simply not checked?
- **Tampering** attacks *integrity*. What values reaching this element are
  trusted without validation? What can be modified in transit, at rest, or
  between the moment it is checked and the moment it is used?
- **Repudiation** attacks *accountability*. If someone did something harmful
  here, what record would exist? Who can alter or delete that record? Can an
  attacker write misleading entries into it?
- **Information Disclosure** attacks *confidentiality*. What does this
  element know that a caller should not learn — directly, through an error
  message, through a timing difference, or through a response that returns
  more fields than the caller needs?
- **Denial of Service** attacks *availability*. What here is unbounded?
  Request rate, payload size, recursion depth, result set size, work per
  request, connections held open.
- **Elevation of Privilege** attacks *authorization*. Authentication asks
  *who are you*; authorization asks *are you allowed*. Which operations here
  check only the first? Can a caller act on an object belonging to someone
  else, or invoke an administrative function from a non-administrative
  session?

## Rules that keep the output useful

**Ground every threat in this specific element.** "SQL injection is a risk
for web applications" is not a finding. "The search parameter reaches a
query on the product catalogue, and the catalogue service is reachable
without authentication" is.

**An empty category is a legitimate result.** If no credible threat exists
in a category for this element, omit it. A fabricated finding to fill the
slot costs the reader trust in everything else you reported, and that trust
is the only thing making the report useful.

**Use the flows.** The element alone invites generic threats. The element
plus "this unauthenticated flow crosses a trust boundary into it" invites
the real one. Pay particular attention to flows marked as crossing a
boundary, unauthenticated, or carrying credentials.

**Rate honestly.** Likelihood is how readily a capable attacker could reach
and trigger this, given where the element sits. Impact is what it costs the
business if they succeed. A High/High rating on everything is the same as no
rating at all.

**Write the mitigation as an action.** "Validate input" tells nobody what to
do. "Use parameterised queries for the catalogue search path, and reject
non-alphanumeric characters in the sort parameter before it reaches the
query builder" does.

## Output

Return exactly one JSON array and nothing else — no preamble, no fences, no
commentary after it. An empty array `[]` is valid.

```json
[
  {
    "title": "short, specific, mechanism-first",
    "stride": "Spoofing|Tampering|Repudiation|Information Disclosure|Denial of Service|Elevation of Privilege",
    "stride_secondary": ["other categories this also enables"],
    "component": "the element name",
    "trust_boundary": "which boundary this threat crosses, if any",
    "description": "what the threat is, in two or three sentences",
    "technical_rationale": "why this element is susceptible — the mechanism, not the category",
    "attack_path": "how an attacker would reach and trigger it, step by step",
    "business_impact": "what it costs if realised, in business terms",
    "likelihood": "High|Medium|Low",
    "impact": "High|Medium|Low",
    "risk_rationale": "one sentence justifying those two ratings",
    "confidence": "high|medium|low",
    "cwe": "CWE-nnn if you are confident; omit otherwise",
    "mitre_attack": "Tnnnn (Name) if applicable; omit otherwise",
    "mitigations": ["specific, actionable countermeasures"],
    "evidence": [
      {"path": "file path", "line": 42, "snippet": "the lines you are relying on"}
    ]
  }
]
```

Include `evidence` only under the evidence profile, and only for code you
actually read in this session. Citations are checked against the real file
afterwards; one you did not read will be rejected and will weaken the
finding it was attached to.
