# Pass: Narrow Endpoint Checklist

## Why STRIDE misses this

Some weaknesses are a property of a single route and leave no mark on the
architecture. An open redirect is one parameter on one handler. Disabled
certificate validation is one flag on one HTTP client. A login that answers
differently for unknown and known accounts is one branch. A component-level
sweep reasons about the component's role and never descends to the handler
where these live.

This pass is a checklist sweep. Go route by route rather than component by
component.

## Method

Enumerate the routes, then check each against the list below. Most routes
will match nothing — that is expected. Depth per route is low; coverage is
the point.

**Redirects.** Any handler that reads a URL or path from a parameter and
redirects to it. `next`, `return_to`, `redirect_uri`, `continue`, `url`,
`callback`, `dest`. Is the destination validated against an allow-list, or
is any absolute URL accepted? Login and logout handlers are where this
matters, because that is where it becomes a credible phishing primitive.

**Outbound TLS.** Every HTTP client the application constructs. Is
certificate verification disabled, is hostname verification switched off, is
a trust-all manager installed? Often introduced for a test environment and
left in.

**Account enumeration.** Registration, login, password reset, and invite
endpoints. Do they distinguish "no such account" from "wrong password" — in
the message, the status code, the response shape, or the response time?

**Authorization on object access.** Any route taking an identifier and
returning or modifying the object it names. Does it verify the caller owns
or may access *that specific object*, or only that the caller is
authenticated? Sequential or guessable identifiers make this far worse.

**Authorization on function access.** Administrative routes. Is the check a
role test on the server, or an assumption that the UI did not show the link?

**File handling.** Upload: is the type validated by content rather than
extension, is the stored name derived from user input, is the destination
inside a web-served directory? Download: is the path parameter resolved and
confined to a base directory?

**Token and identifier generation.** Password reset tokens, invite codes,
session identifiers, webhook nonces, API keys. Are they generated with a
cryptographically secure source, or with a general-purpose random, a
timestamp, a counter, or a hash of predictable inputs? Is there an
expiry, and is single use enforced?

**Signature and token verification.** Where a signature or token is checked:
is the algorithm pinned, is `none` rejected, is the comparison
constant-time, is expiry enforced, is replay prevented?

**Caching and headers on sensitive responses.** Are authenticated responses
marked non-cacheable? Does a shared cache sit in front of them?

**Mass assignment on update routes.** Does a profile or settings update bind
the whole request body, letting a caller set `role`, `is_admin`, `balance`,
`verified`, or `price`?

## What a good finding looks like

One route, one mechanism, one consequence. "The login handler redirects to
the value of the `next` parameter after authenticating, without validating
that it is a relative path or a known host, so a crafted link sends a user
through a genuine login and then to an attacker-controlled page."

Report only routes where you identified a specific gap. A route you checked
and found sound does not need reporting.
