# Client Intake — Threat Modeling Engagement

What to ask a client before a run, why each answer matters, and what degrades
if it is missing.

**The answers to Sections 1–5 are the deliverable.** Written up, they become
the architecture document the blind-profile run reasons from — this is not
paperwork wrapped around the tool, it is the tool's input. Budget a 60–90
minute kickoff call plus whatever the client can send in advance.

---

## 0. Engagement mode — ask this first

Everything else follows from it.

> **Will we have read access to the source code, or are we working from
> documentation and conversation only?**

| Answer | Mode | What changes |
|---|---|---|
| No code access | **Architecture-level** | Findings are conditional and unconfirmed. Dependency, client-side, and second-order analysis cannot run honestly and are reported as not performed. |
| Read access granted | **Evidence-backed** | Findings cite code; citations are verified. All eight targeted analyses run. |

Both are legitimate. The first is what a real engagement looks like when a
client will not grant source access, and it is the mode a client-facing
deliverable should come from. Say plainly which one the report represents —
the difference is the difference between "this threat exists in your design"
and "this code does this".

If code access is granted, also ask: **which repositories, and is there
anything in them we must not read?**

---

## 1. Business context

Drives the business-impact statement and the Likelihood × Impact rating. A
threat model that cannot say what a breach costs this business produces
severity ratings nobody can act on.

1. What does this system do, in two or three sentences, for someone who has
   never seen it?
2. Who are its users, and roughly how many?
3. What is the worst realistic outcome if this system is compromised —
   financial, regulatory, operational, reputational?
4. Is there a compliance regime in scope (PCI DSS, HIPAA, GDPR, SOC 2,
   DORA)? Which controls are you already assessed against?
5. Has this system had a security incident, a penetration test, or an audit
   finding before? What was found?
6. **Is there a part of this system that worries you?** Often the single most
   productive question on the call.

---

## 2. Scope

Determines what gets modelled. Getting this wrong wastes the engagement.

1. Which components, services, and repositories are in scope?
2. What is explicitly **out** of scope, and why? (Third-party SaaS, a legacy
   system being retired, the corporate network.)
3. Are there environments we should distinguish — production versus staging?
   Which one does the architecture we are modelling reflect?
4. Who owns each component? Who do we ask when something is unclear?
5. Is there a change freeze, release, or migration in flight that will make
   this model stale?

---

## 3. Architecture — the core of the intake

This is what the decomposition step consumes. The quality of these answers
bounds everything downstream: a component not described here is never
analysed, and no later care recovers it.

### 3.1 Components

> List every service, application, scheduled job, and worker. For each:
> what it does, what it is written in, what version of its framework, and
> what path or hostname it is reached on.

### 3.2 Data stores

> Every database, cache, queue, object store, and file volume. What is in
> each, which components read and write it, and is any of it an audit log?

Flag audit logs explicitly — it changes which threat categories apply to them.

### 3.3 Data flows — the half clients usually skip

> For each connection between two components: what moves across it, over
> what protocol, is it authenticated, and is it encrypted?

A list of components with no flows between them is an inventory, not an
architecture. If you get nothing else from the call, get this.

### 3.4 Trust boundaries

> Where does the level of trust change?

Walk the client through these explicitly — most people do not think in these
terms unprompted:

- Which components are reachable from the public internet?
- Does the edge or gateway enforce authentication, or is each service
  responsible for its own?
- Can any internal service reach any other, or is there segmentation?
- Where does an unauthenticated request become an authenticated one?
- Where does a normal user become an administrator?

### 3.5 External dependencies

> Which third-party APIs, identity providers, payment processors, and SaaS
> platforms does this system call, or accept calls from?

> **Does any feature take a URL, hostname, or file path from a user or
> partner and act on it?** Webhook registration, "import from URL", avatar
> fetching, callback configuration.

That last question surfaces one of the most reliably serious classes of
finding, and clients rarely volunteer it.

### 3.6 Existing diagrams

> Send whatever you have: architecture diagrams, network diagrams, data flow
> diagrams, API specifications, infrastructure-as-code, docker-compose or
> Kubernetes manifests, reverse-proxy configuration.

Deployment and configuration files describe topology more accurately than
most architecture documents, because they cannot drift from reality.

---

## 4. Identity, access, and data

### 4.1 Actors and privilege

> List every kind of user and system that interacts with this, and what each
> is allowed to do. Include anonymous visitors, internal staff roles,
> administrators, service accounts, and partner systems.

Roles with different privileges are modelled as separate actors. "User" as a
single undifferentiated category hides the authorization boundary, which is
consistently the weakest one in real systems.

### 4.2 Authentication

1. How does each component authenticate its callers? (Session cookie, bearer
   token, mutual TLS, API key, SSO, none.)
2. If tokens are used: what signs them, how long do they live, can they be
   revoked, and what happens on signature failure?
3. Is multi-factor authentication available or enforced? For whom?
4. How do services authenticate to **each other** — or do they trust the
   network?

### 4.3 Authorization

1. Where is the decision made that a given user may act on a given object?
2. Is it enforced per-request on the server, or established once at login?
3. Are identifiers in URLs sequential, or unguessable?

### 4.4 Data sensitivity

> What personal, financial, health, or otherwise regulated data does the
> system hold? Where does each category live, and who can read it?

> Where are secrets kept — API keys, database credentials, signing keys?

### 4.5 Logging and accountability

1. What security-relevant events are recorded — logins, failures, privilege
   changes, data exports, administrative actions?
2. Where do those records go, how long are they kept, and **who can modify
   or delete them?**
3. Could you reconstruct what an attacker did from what you record today?

---

## 5. Questions the targeted analyses depend on

Each of these feeds one of the eight passes aimed at threat classes a
component-level review structurally misses. If a client can answer only a few
questions beyond Section 3, make it these.

| Ask | Feeds |
|---|---|
| **Which entities have a status or lifecycle** (order, account, document, refund, subscription)? What are the legal transitions, and which must be irreversible? | Workflow and lifecycle bypass |
| **Where does the system decrement, reserve, or consume something?** Balances, stock, quotas, credits, single-use codes, rate limits. | Concurrency and race conditions |
| **What values does the system store from user input and later re-read and act on?** Names, filenames, review text, imported records. | Second-order data handling |
| **Which framework and version is each component on?** Has anyone explicitly configured CSRF protection, security headers, CORS, or session cookie flags? | Absent framework defaults |
| **Are there endpoints that redirect, upload, download, or send mail based on a parameter?** | Narrow endpoint sweep |
| **When were dependencies last updated?** Is anything deliberately pinned to an old version, and why? | Dependency versions |
| **What runs in the browser?** Single-page app, server-rendered pages, embedded third-party scripts? | Client-side code |
| **Which business decisions involve money, entitlement, or limits** — pricing, discounts, refunds, quotas, trials? Where is each decided: on the client or on the server? | Business rules |

The last one is worth labouring. The failure is always the same shape: a value
the client sends is used for a decision the server should have made from its
own data. Clients answer it readily when asked directly and never volunteer it.

---

## 6. Deliverable expectations

Settle these before the run so the output matches what was expected.

1. Who reads this report — engineers, a security team, an executive, an
   auditor, a customer?
2. Do you want every finding, or a curated set per category? (Default: every
   finding. A per-category cap is available and states how many were withheld.)
3. Do you need the model in an editable form to maintain yourselves?
   (OWASP Threat Dragon output is provided by default.)
4. Should findings feed a tracker or a code-scanning dashboard?
   (SARIF is available for evidence-backed engagements.)
5. Is there a report template or classification marking we must follow?
6. What is the deadline, and is it tied to an audit or release?

---

## 7. Logistics

1. Who is the technical point of contact for follow-up questions?
2. Is a 60–90 minute architecture walkthrough possible, with someone who
   knows the system end to end?
3. If code access: how is it granted, and does it require an NDA or a
   security review on your side first?
4. How should the report be delivered, and does it need encryption?
5. Who may receive it?

---

## Minimum viable intake

If a client will not do a full kickoff, this is the floor. Below it, decline
or scope down rather than producing a model that looks authoritative and is
not:

- [ ] A component list with technology and version per component
- [ ] The flows between those components, with protocol and authentication
- [ ] Which components are internet-facing
- [ ] The user roles and what each may do
- [ ] What sensitive data exists and where it lives
- [ ] Business impact of a compromise, in the client's own words

**A component list with no flows between them is not enough.** It produces a
threat model about boxes rather than about the system, and that is worse than
no model, because it retires a question that is still open.

---

## What to say about gaps

Whatever is not answered becomes an explicit open question in the
deliverable — not a silent omission, and not a guess. Tell the client this up
front. It converts "we did not know" from an embarrassment into a finding
about their documentation, which is often true and usually actionable.
