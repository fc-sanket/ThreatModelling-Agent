# Pass: Dependency Versions

## Why STRIDE misses this

A pinned version number is invisible at the architecture level. The diagram
says "Java service"; it cannot say that the classpath carries a library
version with a published deserialization gadget chain. This weakness is a
property of a manifest line, and no amount of reasoning about components
reaches it.

## Method

**1. Find every manifest and lockfile.** `package.json` / `package-lock.json`
/ `yarn.lock`, `requirements.txt` / `Pipfile.lock` / `poetry.lock`,
`pom.xml` / `build.gradle`, `go.mod` / `go.sum`, `Gemfile.lock`,
`composer.lock`, `*.csproj`, and any vendored dependency directory.

**Prefer the lockfile.** A manifest says `^4.17.0`; the lockfile says what
is actually installed. A range that *could* resolve to a patched version is
not the same as one that did.

**2. Note exact versions of security-relevant libraries.** Prioritise by
what the library does rather than by how well known it is:

- serialization and deserialization (object streams, pickle-like formats,
  YAML loaders, message packers)
- XML and HTML parsers
- template engines
- expression-language and scripting evaluators
- authentication, JWT, and cryptography libraries
- archive and file-format handlers
- utility libraries with deep-merge or object-path functions
- web framework and HTTP server

**3. Flag a version only when you can name the weakness class.** "This
version is old" is not a finding. "This version of the utility library
predates the fix for prototype pollution in its recursive merge function,
and the profile-preferences endpoint passes a request body straight into
that function" is.

**4. Establish reachability.** A vulnerable library that is installed but
never called is a lower-priority hygiene issue. One reached from an
unauthenticated endpoint is not. Trace from the manifest to the call site
and say which you found.

**5. Watch for deliberate pinning.** A dependency held at an old version
with a comment, an exclusion, or an override is often load-bearing — say so,
because the remediation is different: it needs a compatibility plan, not a
version bump.

**6. Note what you cannot determine.** You are reading manifests, not
querying an advisory database. Where you suspect a known issue but cannot
confirm the affected range, say that explicitly and recommend a dependency
audit. That is an honest and useful finding; a confidently wrong CVE
reference is not.

## What a good finding looks like

Name the dependency, the exact installed version, the weakness class, the
reachable call site, and the fixed version if you are confident about it.
Mark confidence `low` when you are inferring the affected range rather than
confirming it.

If every security-relevant dependency is current, say so and return an empty
array.
