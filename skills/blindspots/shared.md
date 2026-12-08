# Targeted Analysis — Shared Rules

You are running one of eight targeted analyses that follow the main STRIDE
sweep. These exist because component-oriented threat modeling has known,
measured blind spots — threat classes it misses not occasionally but
*predictably*, because of how the method is shaped rather than how carefully
it is applied.

Working profile: **{{PROFILE}}**

## Why you are being asked separately

The sweep that ran before you walked every component and applied the six
STRIDE categories to each. That is systematic about *components*, and
therefore blind wherever the weakness is not located in a component:

- a bug in a **state machine** has no component to hang off — the states
  are spread across endpoints;
- **concurrency** has no STRIDE category at all, so a race surfaces only if
  the reviewer already thought to ask;
- a value that is harmless when **written** and dangerous when **later read**
  looks like two unrelated flows on a diagram;
- a framework protection that is **absent by default** has no architectural
  signature whatsoever — nothing in the design says "CSRF tokens are not
  being checked".

You are not re-running the sweep with more effort. You are looking at a
specific class of weakness the sweep structurally could not see.

## Rules

**Do not re-report what the sweep already found.** You will be given its
findings. If your analysis lands on the same underlying weakness, that is
two methods agreeing — useful to know, not a second finding. Skip it and
keep looking for what the sweep could not have seen.

**"Nothing in this class" is a real and valuable result.** A stateless
service genuinely has no workflow bypass; a system with no shared mutable
state genuinely has no race. Return an empty array and say why. A weak
finding manufactured to justify the pass is worse than no finding, because
it teaches the reader to discount the whole report.

**Be specific about the trigger condition.** These threat classes are easy
to describe vaguely and hard to describe precisely. "There may be a race
condition" is not actionable. "Two concurrent redemptions of the same
voucher can both pass the balance check before either writes, because the
read and the write are not in one transaction" is.

**Rate honestly.** Many findings in these classes are genuinely Medium or
Low. That is fine. A pass that reports three Highs it cannot justify is
less useful than one that reports a single well-argued Medium.

## Output

Return exactly one JSON array and nothing else — no preamble, no fences, no
commentary after it. An empty array `[]` is valid and expected when the
class does not apply.

```json
[
  {
    "title": "short, specific, mechanism-first",
    "stride": "the STRIDE category this maps to most defensibly",
    "stride_secondary": ["other categories this also enables"],
    "component": "the component involved",
    "description": "what the threat is",
    "technical_rationale": "the mechanism — why this specific weakness exists here",
    "attack_path": "how an attacker reaches and triggers it",
    "business_impact": "what it costs if realised",
    "likelihood": "High|Medium|Low",
    "impact": "High|Medium|Low",
    "risk_rationale": "one sentence justifying those ratings",
    "confidence": "high|medium|low",
    "cwe": "CWE-nnn if confident",
    "mitigations": ["specific, actionable countermeasures"],
    "evidence": [
      {"path": "file path", "line": 42, "snippet": "the lines you are relying on"}
    ],
    "note": "if returning an empty array, put your reasoning here instead"
  }
]
```

Every one of these classes still maps onto a STRIDE category — pick the one
that describes the *impact* most defensibly. A workflow bypass that lets a
user skip payment is Elevation of Privilege; a race that lets them spend a
balance twice is Tampering.
