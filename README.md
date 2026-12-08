# fc_agentic_threatmodel

An agentic STRIDE threat-modeling pipeline. Point it at a codebase or a set of
architecture documents; it decomposes the system into a data flow diagram,
applies STRIDE per element, runs eight targeted passes at the threat classes
STRIDE structurally misses, verifies its own citations, and renders an
importable Threat Dragon model, a client-ready DOCX, Markdown, and SARIF.

Architecture: [`ARCHITECTURE.md`](ARCHITECTURE.md).

---

## Why this is not a wrapper around one prompt

A plain STRIDE sweep is systematic about *components*, and therefore blind
wherever the weakness is not in a component. The gaps are predictable rather
than random — they follow from the shape of the method:

| Threat class | Why a component sweep cannot see it |
|---|---|
| Workflow / lifecycle bypass | The states are spread across endpoints; no component owns them |
| Concurrency | STRIDE has no category for "two requests at once" |
| Second-order data | A DFD draws one flow per source→sink; this needs the write path *and* the read path |
| Absent framework defaults | The absence of a control looks exactly like its presence |
| Narrow endpoint bugs | One parameter on one handler leaves no mark on the architecture |
| Dependency versions | A pinned version is invisible above the manifest |
| Client-side code | The browser gets modelled as an actor, not as somewhere your code runs |
| Business rules | The code does exactly what it was written to do |

Each has its own pass, its own methodology file in `skills/blindspots/`, and
its own success criterion. A pass that genuinely does not apply says so and is
recorded as skipped **with its reason** — silence and "not applicable" must
never look the same in the output.

---

## The two profiles

The central constraint. A finding reasoned from architecture and one derived
from source are different kinds of claim, and mixing them produces a document
that looks like a threat model but is really a restatement of known bugs.

```bash
# Blind — client deliverable. No source access. Conditional language.
# Citations, payloads, CVSS scores and tool names are mechanically rejected.
--profile blind --doc-paths architecture.md dataflows.md

# Evidence — internal. Reads the tree. Every citation verified against disk.
--profile evidence --source-path /path/to/repo
```

A blind run given a source path is **rejected** at the gateway with the reason,
not silently downgraded. See `ARCHITECTURE.md` §4.

---

## Quick start

### Local, no containers

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements-common.txt \
  -r requirements-api.txt -r orchestrator/requirements.txt

export ANTHROPIC_API_KEY=sk-ant-...
export PYTHONPATH=.
export SKILLS_ROOT=$PWD/skills
export WORKSPACE_ROOT=$PWD/data/workspaces
export AGENT_RUNTIME=subprocess

# Terminal 1
./.venv/bin/python -m uvicorn orchestrator.main:app --port 8080

# Terminal 2
curl -s localhost:8080/model -H 'content-type: application/json' -d '{
  "config": {
    "profile": "evidence",
    "title": "My Service",
    "source_path": "/absolute/path/to/repo",
    "report_formats": ["markdown", "threat-dragon", "docx"],
    "max_cost_usd": 10
  }
}'

curl -s localhost:8080/runs/<run_id> | python3 -m json.tool
```

Artifacts land in `data/workspaces/<run_id>/reports/`.

### Containers

```bash
cp .env.example .env            # fill in ANTHROPIC_API_KEY and API_JWT_SECRET
export HOST_DATA_DIR=$PWD/data HOST_SKILLS_DIR=$PWD/skills HOST_LOGS_DIR=$PWD/logs
./build_agents.sh
docker compose up -d
```

The orchestrator mounts the Docker socket to spawn sibling agents. That is full
control of the host daemon — keep it off any publicly reachable network. Only
the gateway on `:8000` is meant to be reachable, and it requires a JWT.

---

## API

All gateway routes except `/health` require `Authorization: Bearer <jwt>`
signed with `API_JWT_SECRET` (HS256, audience `API_JWT_AUDIENCE`).

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/model` | Start a run |
| `GET` | `/runs` | List runs |
| `GET` | `/runs/{id}` | Run status, step progress, coverage |
| `GET` | `/runs/{id}/findings` | All findings |
| `POST` | `/runs/{id}/stop` | Stop a run |

---

## Outputs

| Format | What it is |
|---|---|
| `threat-dragon` | OWASP Threat Dragon v2.3.0. Import via **Open an existing threat model** |
| `docx` | Client report: cover, TOC, exec summary, context, methodology, findings, appendix |
| `markdown` | Full finding set with the DFD embedded and a coverage section |
| `sarif` | SARIF 2.1.0 for CI. **Refused for blind runs** — no file locations exist |

Threat Dragon output is cell-for-cell schema-identical to a model verified to
import into a live instance. Open http://localhost:8080 → *Login to Local
Session* → *Open an existing threat model* → paste the JSON.

### Every deliverable states what the run did not reach

A threat model that is silent about its gaps reads as complete, and an
overstated model retires a question that is still open. Passes skipped (with
reasons), elements never analysed, and findings withheld by the profile gate
all appear in the Markdown coverage section and the DOCX appendix.

---

## Scoring (optional)

Set `ground_truth_path` to grade a run against a known inventory:

```bash
# Build an answer key from a prose inventory
PYTHONPATH=. python -m shared.ground_truth \
  ../03-vulnerability-stride-inventory.md \
  data/ground-truth/vulnappfvwa.json VulnAppFVWA
```

Three metrics, reported separately on purpose:

- **Recall** — hits and misses form a strict partition of every ground-truth id.
  A recall figure that does not account for every item is not reportable, and
  `_assert_partition` refuses to emit one.
- **Grounded precision** — fraction of output matching the answer key.
- **Plausibility** — fraction that is architecturally sound.

The gap between the last two is the interesting part. An inventory only records
what someone already found, so a sound finding absent from it is a **candidate
discovery**, not a false positive. Those are listed by id for triage. Reporting
one number makes them invisible — which is how an evaluation concludes "no new
findings emerged" while sitting on several.

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | Required unless an `ant auth login` profile is active |
| `TM_WORKER_MODEL` | `claude-sonnet-5` | Per-element sweep (high volume) |
| `TM_ARCHITECT_MODEL` | `claude-opus-5` | Decomposition, synthesis, scoring |
| `TM_MAX_COST_USD` | `15` | Per-run cost ceiling |
| `TM_MAX_LLM_CALLS` | `120` | Per-run call ceiling |
| `TM_MAX_TOOL_CALLS` | `400` | Per-run filesystem-call ceiling |
| `TM_WAVE_SIZE` | `4` | Elements per concurrent stride container |
| `AGENT_RUNTIME` | `subprocess` | `docker` in production |
| `MONGO_URL` | unset | Without it, state is in-memory and lost on restart |
| `API_JWT_SECRET` | — | Gateway auth; unset fails closed |

Budgets never kill work outright. A cap revokes exploration and grants one
final reporting round, so a run that hits its ceiling reports what it found and
names what it did not reach.

---

## Development

```bash
PYTHONPATH=. python smoke_test.py
```

85 checks across the whole deterministic path — no API key, no model calls.
It covers the negative paths deliberately: a fabricated citation must fail
verification, a blind finding carrying a file path must be withheld, a broken
scoring partition must raise, and SARIF must refuse a blind run. Those are the
behaviours that protect the output's credibility, so a green run that only
proved the happy path would be worth very little.

### Where to change things

| To change… | Edit |
|---|---|
| How a threat class is hunted | `skills/blindspots/*.md` — a file, not Python |
| How decomposition or the sweep is framed | `skills/decompose/`, `skills/stride/` |
| Which STRIDE categories apply to an element type | `shared/stride_taxonomy.py` |
| What blind output may not contain | `shared/profiles.py` |
| Pipeline order, wave size, failure policy | `orchestrator/control_loop.py` |
| Report structure | `shared/docx_export.py` |

---

## Limitations

- **Findings are threats, not confirmed vulnerabilities.** Even under the
  evidence profile, a verified citation proves the code exists — not that it is
  exploitable in a running deployment. That needs dynamic testing.
- **Decomposition quality bounds everything.** A component missed at the DFD
  stage is never analysed. Check `DFD.md` before trusting a run.
- **The scorer's matcher is a model.** Match decisions are semantic judgements;
  the partition and arithmetic around them are enforced in code, but the
  matching itself is not deterministic.
- **The dependency pass reads manifests, not an advisory database.** It reports
  low confidence where it is inferring an affected range rather than confirming
  it.
- **No dynamic testing.** Nothing is executed against a running instance.
