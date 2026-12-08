# Pass: Absent Framework Protections

## Why STRIDE misses this

This class has no architectural signature at all. Nothing in a design
document or a data flow diagram says "CSRF tokens are not being validated"
or "security headers are absent". The absence of a control looks exactly
like the presence of one. Catching it requires knowing what a given stack
provides by default, what it requires you to switch on, and then checking
which switches were actually thrown.

## Method

**1. Identify the stack precisely.** Framework and major version, templating
engine, session library, ORM, HTTP server, reverse proxy. The version
matters: defaults change between major versions, and a protection that is
automatic in v4 often needed opting into in v3.

**2. For each component, enumerate what is NOT on by default.** The
recurring list across most stacks:

- **CSRF protection** — on by default in some full-stack frameworks, absent
  in most API-first and micro-frameworks. If sessions are cookie-based and
  there is no token check and no `SameSite` attribute, state-changing
  requests are forgeable.
- **Session cookie flags** — `HttpOnly`, `Secure`, and `SameSite` are
  frequently not set by default. Also: is the session identifier
  regenerated on privilege change at login? Absence of that is session
  fixation.
- **Output escaping** — autoescaping is on in some template engines and off
  in others, and nearly every engine has a "raw" construct that disables it.
- **Security headers** — `Content-Security-Policy`,
  `Strict-Transport-Security`, `X-Content-Type-Options`,
  `X-Frame-Options` are almost never present unless deliberately added.
- **CORS** — a permissive origin policy combined with credentialed requests.
  A wildcard origin with credentials is a specific, checkable misconfiguration.
- **Mass assignment** — does the ORM bind whole request bodies to models
  without an allow-list?
- **Rate limiting** — essentially never a default.
- **Error verbosity** — debug mode, stack traces, and detailed database
  errors reaching production responses.
- **Parser hardening** — XML parsers that resolve external entities by
  default, deserializers that accept arbitrary types, YAML loaders that
  construct objects.

**3. Check whether anything added it back.** Middleware registration,
framework configuration, proxy configuration, a security module. The
finding is only real if the protection is absent *and* nothing else supplies
it — a header set at the reverse proxy counts, even if the application does
not set it.

**4. Match the control to the actual exposure.** CSRF matters for
cookie-authenticated state-changing endpoints; it does not matter for an API
authenticated solely by a bearer token the browser never attaches
automatically. Report what applies to this system.

## Under the blind profile

You may reason about this from the stack named in the architecture — "a
framework of this type does not provide CSRF protection by default, so
unless it was added explicitly, cookie-authenticated state-changing requests
may be forgeable". Keep it conditional. Do not claim to have checked.

## What a good finding looks like

Name the protection, the stack's default, the exposure, and what you checked
for the mitigation. "Sessions are cookie-based and state-changing endpoints
accept form posts. This framework does not enable CSRF protection by
default, no CSRF middleware is registered, and the session cookie does not
set `SameSite`, so a third-party page can issue authenticated state-changing
requests on a logged-in user's behalf."
