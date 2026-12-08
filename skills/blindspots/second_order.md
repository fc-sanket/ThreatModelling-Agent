# Pass: Second-Order Data Handling

## Why STRIDE misses this

A data flow diagram draws one flow per source-to-sink. Second-order flaws
need two: a **write path** where a value is stored, and a separate **read
path**, often in different code and sometimes in a different service, where
that stored value is used in a dangerous way.

Each path looks fine on its own. The write path escapes correctly for
storage. The read path trusts its input because "it came from our own
database". Neither reviewer sees the other half.

## Method

**1. Inventory what the system stores from untrusted input.** Usernames,
display names, profile fields, review text, filenames, tags, search terms,
addresses, comments, imported records, webhook payloads, log lines.

**2. For each, find every place it is later *read and used*.** Not just
rendered — used. The dangerous consumers:

- concatenated into a **SQL query** (classic second-order SQL injection:
  the value was escaped on insert, then interpolated raw on read);
- rendered into **HTML** by a different template than the one that stored
  it, with different escaping;
- written into a **log, report, or CSV** (log injection, CSV formula
  injection);
- used as a **filesystem path** or part of one;
- passed to a **shell command** or a template engine;
- used to build an **LDAP, XPath, or NoSQL query**;
- sent to a **downstream service** that trusts its caller.

**3. Check whether escaping was applied at the right boundary.** Escaping on
input is contextual and brittle: a value escaped for SQL is not safe for
HTML, and a value escaped for HTML is wrong when later used in a shell
command. The correct pattern is to escape at each *output* boundary. A
system that sanitises on input and trusts thereafter is the classic
second-order setup.

**4. Watch for cross-service trust.** Service A writes, service B reads.
B's authors reasonably assume A validated. Neither did. Internal queues,
shared databases, and shared caches are where this lives.

**5. Include the trust-the-upstream variant.** A response from an internal
or third-party service rendered without escaping is the same bug with a
different source — the data is "ours", so nobody escapes it.

## Signals worth searching for

Values read from the database or a cache and then passed into query
construction, template rendering, path joining, or command execution.
Look especially where the read happens in a different module than the write.

## What a good finding looks like

Name both paths. "Review text is stored with SQL escaping applied on insert.
The order-history report reads the same column and concatenates it into a
query to look up related orders, without parameterisation — so a payload
stored through the review form executes when the report is generated."

A one-path finding belongs to the main sweep, not here. If every consumer
escapes at its own output boundary, say so and return an empty array.
