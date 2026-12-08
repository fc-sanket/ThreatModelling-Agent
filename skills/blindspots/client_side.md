# Pass: Client-Side Code

## Why STRIDE misses this

Threat modeling tends to treat the browser as an actor rather than as a
place where your own code runs. Everything shipped to the client is readable
and modifiable by anyone who receives it, and weaknesses there are invisible
in any server-side decomposition.

## Method

**1. Locate what ships to the browser.** Static JavaScript, inline scripts
in templates, bundled frontend assets, service workers, source maps, and any
configuration object rendered into the page.

**2. DOM-based injection.** Find where untrusted input reaches a DOM sink
without the server being involved:

- *Sources*: `location.hash`, `location.search`, `location.pathname`,
  `document.referrer`, `window.name`, `postMessage` data, values read back
  from `localStorage` or `sessionStorage`.
- *Sinks*: `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`,
  `eval`, `Function`, `setTimeout`/`setInterval` with a string argument,
  `jQuery.html()`, assignment to `location` or `src`, framework-specific
  raw-HTML bindings.

The server never sees this payload, so no server-side control stops it.

**3. Secrets in shipped code.** API keys, tokens, internal hostnames,
credentials, signing keys, and private endpoint paths embedded in scripts or
in a configuration object rendered into the page. Check committed `.env`
files and source maps too.

Distinguish genuinely secret values from publishable ones — a public
analytics key is not a finding; a key that authorises writes is.

**4. Client-side storage.** What is written to `localStorage`,
`sessionStorage`, IndexedDB, or a non-`HttpOnly` cookie? Credentials,
long-lived tokens, personal data, and "remember me" values stored where any
script on the origin can read them are the recurring problem.

**5. Client-side trust.** Validation, authorization, pricing, or feature
gating performed only in the browser. The question is always: what does the
*server* check when the same request arrives without the UI? A hidden form
field, a disabled button, or a role check in the frontend router is not a
control.

**6. Cross-origin messaging.** `postMessage` handlers that do not verify
`event.origin`, and `postMessage` calls that send to `"*"`.

**7. Third-party scripts.** Scripts loaded from external origins into pages
that handle authentication or payment, without Subresource Integrity. Each
one can read everything on the page.

## What a good finding looks like

Name the source, the sink, and why nothing in between stops it. "The search
results page reads the query from `location.hash` and assigns it to
`innerHTML` without escaping, so a crafted link executes script in the
origin's context without the payload ever reaching the server."

If no client-side code ships, or it is a server-rendered application with no
meaningful client logic, say so and return an empty array.
