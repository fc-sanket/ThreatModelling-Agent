# Architecture — FC Agentic Threat Modeling

Control-plane orchestrator + disposable specialist agents. Agents never call
each other: every handoff is typed JSON through the Orchestrator.

---

## 1. One-look diagram

```mermaid
flowchart TB
  subgraph clients [Clients]
    CLI["curl / Postman"]
  end

  subgraph gateway [Public edge]
    GW["app.py gateway :8000<br/>JWT · validate · profile check · proxy"]
  end

  subgraph control [Control plane]
    ORCH["Orchestrator :8080<br/>control_loop · state_store"]
    MONGO[("MongoDB<br/>runs · findings · pad · processed_events")]
  end

  subgraph workers [Disposable agents]
    IN[ingest]
    DE[decompose]
    ST["stride<br/>wave 1..N"]
    BS["blindspot<br/>8 passes"]
    VA[validation]
    RE[report]
    SC["scoring<br/>optional"]
  end

  subgraph vols [Shared volumes]
    WS["/shared/workspaces/{run_id}"]
    SK["/app/skills (RO)"]
    LG["/logs"]
  end

  subgraph out [Deliverables]
    MD[markdown]
    TD["Threat Dragon JSON"]
    DX[DOCX]
    SA[SARIF]
  end

  CLI --> GW
  GW -->|"POST /model"| ORCH
  ORCH <--> MONGO
  ORCH -->|"spawn via Docker socket"| workers
  workers -->|"submit / progress"| ORCH
  workers --- WS
  workers --- SK
  workers --- LG
  RE --> MD & TD & DX & SA
```

**Happy-path pipeline**

```mermaid
flowchart LR
  S[POST /model] --> P{profile?}
  P -->|blind| IN[ingest docs]
  P -->|evidence| IN2[ingest source]
  IN --> DE[decompose]
  IN2 --> DE
  DE --> W{build waves}
  W --> ST["stride wave 1..N<br/>(concurrent)"]
  ST --> J{all waves in?}
  J -->|no| ST
  J -->|yes| BS[blindspot · 8 passes]
  BS --> VA[validation]
  VA --> RE[report]
  RE --> G{ground truth set?}
  G -->|yes| SC[scoring]
  G -->|no| STOP[done]
  SC --> STOP
```

---

## 2. What this system is

An agentic threat-modeling pipeline that:

1. Ingests a system — architecture documents (blind) or a source tree (evidence)
2. Decomposes it into a DFD: components, stores, actors, flows, trust boundaries
3. Applies STRIDE per element, with categories chosen in code by element type
4. Runs **eight targeted passes** at threat classes STRIDE structurally misses
5. Verifies every citation against the real file, merges duplicates, enforces the profile
6. Renders Threat Dragon JSON, DOCX, Markdown and SARIF
7. Optionally grades itself against a ground-truth inventory

**Design principles**

| Principle | In practice |
|---|---|
| One control plane | Only the Orchestrator decides the next step and spawns containers |
| No agent-to-agent calls | Handoffs are Orchestrator APIs + shared volumes |
| Strict JSON contracts | `shared/schemas.py` — never free text across a boundary |
| Disposable workers | One job → submit → exit |
| Methodology lives in `skills/` | How to hunt a race condition is a file, not Python |
| Completeness is code, not prompt | The STRIDE-per-element matrix is a lookup table |
| Nothing is trusted | Citations are re-derived from disk; partitions are asserted |
| Gaps are reported | Anything skipped is named in every deliverable |

---

## 3. Top-level layout

| Path | Role |
|---|---|
| `app.py` | Public FastAPI gateway (`:8000`): JWT, validation, proxy |
| `orchestrator/` | Control plane: `main.py`, `control_loop.py`, `docker_manager.py`, `state_store.py` |
| `agents/` | Seven disposable workers + `base_agent.py` |
| `shared/` | Schemas, LLM service, exporters, evidence, profiles, scorer |
| `skills/` | Methodology prompts (RO mount at `/app/skills`) |
| `data/` | Workspaces, ground-truth inventories, work orders |
| `logs/` | Per-container agent logs |
| `smoke_test.py` | Full deterministic-path test, no model calls |

---

## 4. The two profiles

This is the system's central constraint, not a presentation option. A finding
reasoned from architecture and one derived from source are **different kinds
of claim**, and mixing them produces a document that looks like a threat model
and is really a restatement of already-known bugs.

| | `blind` | `evidence` |
|---|---|---|
| Input | Architecture documents | Source tree |
| Filesystem tools | **None** | Sandboxed read/list/search/grep |
| Language | Conditional — "if … could" | Assertive, cited |
| Citations | **Prohibited** | Required, verified against disk |
| Risk rating | Qualitative Likelihood × Impact | Same; CVSS only with a PoC |
| SARIF | Refused (no file locations exist) | Emitted |
| Audience | Client deliverable | Internal engineering |

Enforced in four places, deliberately redundantly:

1. `app.py` — rejects a blind run given a source path (400 with the reason)
2. `orchestrator/main.py` — same check before any container starts
3. `agents/ingest_agent` — `assert_run_inputs` before a byte is copied
4. `shared/profiles.py` — the lint gate, run at validation **and** at render

### The oracle wall

`shared/profiles.ORACLE_BASENAMES` blocks answer-key material — `SOLUTIONS.md`,
a vulnerability inventory, a **pre-populated Threat Dragon model**. The last one
is easy to miss: it looks like a neutral diagram but was built *from* the
inventory, so handing it to an agent as "prior context" leaks the answers in
diagram form. The block is enforced in `shared/code_tools.py`, at the only place
the filesystem is reachable, rather than trusted to a prompt.

Only `scoring` may read these, and it runs after every finding is frozen.

---

## 5. Orchestrator (control plane)

### Responsibilities

- Assign `run_id`, persist the run record and the per-run pad
- Spawn the next agent via the Docker socket (or subprocess in dev)
- Apply typed results; advance the pipeline
- Chunk the STRIDE sweep into concurrent waves and join on completion
- Accumulate coverage metadata so gaps reach the deliverable

### Result path

```mermaid
sequenceDiagram
  participant A as Agent container
  participant O as Orchestrator
  participant M as Mongo

  A->>O: POST /invoke/{id}/submit (AgentEnvelope)
  Note over O: claim_event(event_id)<br/>duplicate → no-op
  O->>O: _advance(run_id, step, payload)
  O->>M: findings + run record + pad
  O->>O: spawn next step (or join waves)
```

`claim_event` is what makes restarts safe. An agent that submits, times out
waiting for the response, and retries would otherwise have its findings
appended twice and the pipeline advanced a step too far.

`/progress` updates the record only — it never advances the pipeline, so a
long sweep stays visible without the orchestrator concluding it has finished.

### Collections

| Collection | Purpose |
|---|---|
| `runs` | One document per run: config, status, steps, usage, artifacts |
| `findings` | Every finding, keyed by run |
| `pad` | Per-run scratch: DFD path, wave bookkeeping, coverage |
| `processed_events` | Event-id ledger for idempotent ingestion |

Mongo is optional. Without `MONGO_URL` the store falls back to memory with
identical semantics — fine for a one-shot run, wrong for a service. The
difference is logged at startup so it is never a surprise.

### Failure policy

| Step fails | Behaviour |
|---|---|
| `ingest`, `decompose` | **Terminal.** Everything downstream derives from them |
| `stride` wave | Wave counted as done, its elements recorded unreached, run continues |
| `blindspot` | Pass recorded as skipped with the reason, run continues |
| `validation` | Skipped; report renders the unvalidated set |
| `report`, `scoring` | Run closes |

Partial findings with an honest statement of what is missing beat no findings.

---

## 6. Agents

All extend `agents/base_agent.py`: typed input → `run()` → submit. A model
refusal is caught and reported as a typed outcome, not a stack trace.

### 6.1 ingest

| | |
|--|--|
| **In** | `IngestInput` — run config |
| **Out** | `IngestOutput` — workspace path, source or doc paths, inventory |
| **Job** | Resolve GitHub tarball / local tree / documents onto shared storage |

Only agent that sees `github_token`. Uses a tarball rather than `git clone`
so no credential helper and no history are left on disk; archive members that
would escape the extraction directory are rejected.

### 6.2 decompose

| | |
|--|--|
| **In** | `DecomposeInput` |
| **Out** | `DecomposeOutput` — `DfdModel`, `dfd_model.json`, `DFD.md` |
| **Skill** | `skills/decompose/prompt.md` |
| **Tier** | architect |

Highest-leverage step: a missed component never gets analysed. Under evidence
it explores with the sandboxed tools; under blind it reads the documents with
no tools at all. The prompt pushes hard on trust boundaries, because a diagram
without them is a deployment diagram.

### 6.3 stride (wave-based)

| | |
|--|--|
| **In** | `StrideInput` — a wave of `StrideWaveItem` |
| **Out** | `StrideOutput` — findings, elements covered, elements unreached |
| **Skill** | `skills/stride/prompt.md` |
| **Tier** | worker |

**Categories are decided in `control_loop._build_waves`, not in the prompt**,
from `shared/stride_taxonomy.py`:

```
process        S T R I D E
data store       T R I D     (R only when it is a log)
data flow        T   I D
external actor S   R
trust boundary   (none — boundaries qualify flows)
```

A prompt saying "apply all six" gets five on a bad day and invents Repudiation
against a data flow on a worse one. Boundary-crossing flows get their own work
items — they belong to no single element and are where threats concentrate.

One element per call: batching makes the model spend its attention on whichever
element looks most interesting and give the rest a sentence each.

### 6.4 blindspot — the differentiator

| | |
|--|--|
| **In** | `BlindspotInput` — passes + titles already found |
| **Out** | `BlindspotOutput` — findings, passes run, **passes skipped + why** |
| **Skills** | `skills/blindspots/shared.md` + one file per pass |
| **Tier** | worker at `xhigh` effort |

A STRIDE sweep is systematic about components and therefore blind wherever the
weakness is not *in* a component. Each pass targets one such class:

| Pass | What STRIDE cannot see |
|---|---|
| `state_machine` | Lifecycle transitions — the states are spread across endpoints |
| `concurrency` | No STRIDE category exists for "two requests at once" |
| `second_order` | A DFD draws one flow per source→sink; this needs two |
| `framework_defaults` | An absent control has no architectural signature |
| `narrow_endpoint` | One parameter on one handler leaves no mark on the design |
| `dependency` | A pinned version is invisible above the manifest |
| `client_side` | The browser is modelled as an actor, not as somewhere your code runs |
| `business_rule` | The code does exactly what it was written to do |

`dependency`, `client_side` and `second_order` are **skipped under the blind
profile** — they cannot be answered honestly from architecture alone, and
guessing would both fabricate and leak source-level detail into a client
document. Skipped is recorded with its reason, never silently omitted.

### 6.5 validation

| | |
|--|--|
| **In** | `ValidationInput` |
| **Out** | `ValidationOutput` — survivors, merge groups, violations |

Four steps, in order: **verify citations** against disk → **demote** (never
delete) findings whose citation could not be located → **merge** duplicates,
recording that two passes converged → **enforce the profile**.

No model access for the first three; they are deterministic.

### 6.6 report

| | |
|--|--|
| **In** | `ReportInput` — findings, DFD, formats, coverage |
| **Out** | `ReportOutput` — artifacts + lint violations |

No model access at all. Every judgement is already made, so rendering is a pure
transformation and a report can be regenerated from stored findings for free.

| Format | Notes |
|---|---|
| `threat-dragon` | v2.3.0, cell-for-cell identical in schema to a model verified to import |
| `docx` | Cover → TOC → Exec Summary → Context → Methodology → Overview → Findings → Appendix |
| `markdown` | Full set, no curation quota, with the coverage section |
| `sarif` | 2.1.0 — **refused** for blind runs rather than emitting locationless results |

### 6.7 scoring (optional)

| | |
|--|--|
| **In** | `ScoringInput` — findings + ground-truth path |
| **Out** | `ScoringOutput` + a Markdown scoring report |

See §8.

---

## 7. Budgets and the grace round

`shared/budget.py` caps LLM calls, tool calls, and cost. A cap **never**
terminates work outright — it revokes the right to explore and grants one
final **grace round** in which the agent is told its budget is gone and asked
to report what it established.

Stopping dead produces a run that looks complete (no error, a report is
emitted) and silently dropped whatever it was working on. Anything not reached
lands in `unreached` and is named in every deliverable.

---

## 8. Scoring — three deliberate corrections

The previous hand-done evaluation of this problem had three measurement flaws.
Inheriting them would make every future number untrustworthy.

**1. Hits and misses must partition the ground truth.** The earlier scoring
reported ~35 hits and ~13 misses out of 67 — leaving 28% in neither bucket,
because hits were counted per finding and misses per table row.
`_assert_partition` refuses to return a result where every ground-truth id is
not in exactly one of {matched-exact, matched-bundled, missed}.

**2. Precision and plausibility are different measurements.** "Precision
effectively 100%" meant *nothing was fabricated* — a real property, but not
precision against ground truth. Collapsing them hid the interesting output: an
inventory only records what someone already found, so a sound finding absent
from it is a **candidate discovery**, not a false positive. Two numbers are
reported, and the gap routes to `candidate_discovery_ids`.

**3. Category accuracy needs measuring.** Defaulting every threat to one STRIDE
bucket is a known failure mode a recall number cannot detect.

The matcher is an LLM — matching "SQL Injection — Login" to "Unvalidated input
reaching a downstream interpreter at the authentication boundary" is a semantic
judgement. The partition and the arithmetic are then enforced in code, where
they cannot drift.

### Ground truth

`shared/ground_truth.py` converts a prose inventory into a scoreable answer key
and corrects a column shift in rows for always-vulnerable findings, where the
title sits in the `vuln_key` column and the title cell holds an em-dash. Read
naively, those 8 of 67 rows parse to empty titles, collide on an empty id, and
**vanish from the answer key** — quietly depressing every recall figure measured
against it.

---

## 9. Trust boundaries (of this system)

- **Public:** gateway `:8000` only. JWT required; an unset secret fails closed.
- **Internal:** orchestrator submit/progress, platform network.
- **Docker socket:** mounted into the orchestrator so it can spawn siblings.
  That is full control of the host daemon — keep the orchestrator off any
  publicly reachable network.
- **Secrets:** `github_token` reaches only `ingest`; LLM keys are injected at
  spawn; `structured_log` redacts key-shaped values on the way out.
- **Agent filesystem:** every path resolved and re-checked against the
  workspace root; symlinks allowed only when they also resolve inside it.

---

## 10. Ops

| Service | Port |
|---|---|
| Public API | 8000 |
| Orchestrator | 8080 (internal) |
| MongoDB | 27017 (internal) |

`AGENT_RUNTIME=docker` spawns containers; `subprocess` runs the same agents as
local processes, which is what makes the control loop testable without building
seven images.

---

## 11. Mental model

The Orchestrator is the floor manager. Each agent is a station that receives a
structured work order, does one job, and returns a structured report. `skills/`
holds the playbook at each station. The DFD is the shared map everything is
reasoned against. The profile is the rule about which kind of claim the shop is
allowed to make today — and the lint gate is the inspector at the door.
