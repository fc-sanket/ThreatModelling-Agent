# Pass: Concurrency and Race Conditions

## Why STRIDE misses this

STRIDE has no concurrency category. There is no letter for "two requests at
once". A race condition can be argued into Tampering after the fact, but
nothing in the method *prompts* the question, so it surfaces only when a
reviewer already knows to look. The diagram shows one request reaching one
handler; it cannot show two arriving simultaneously.

## Method

**1. Find the check-then-act sequences.** The pattern is always the same:
read a value, make a decision from it, write a new value — without holding
anything that stops a second request interleaving between the read and the
write.

Look for: read balance → compare → deduct; read stock → compare → decrement;
read coupon → check unused → mark used; read quota → compare → increment;
check username free → create user; check file absent → create file.

**2. Establish whether the gap is actually protected.** Something has to
make the sequence atomic. Any of these counts:

- a database transaction *with an appropriate isolation level* — note that
  a transaction alone does not prevent this under read-committed, which is
  the default almost everywhere;
- `SELECT ... FOR UPDATE` or equivalent row-level locking;
- a conditional write: a single `UPDATE ... WHERE balance >= :amount` that
  both checks and acts, or an optimistic-concurrency version column;
- a unique constraint in the database, which turns the race into an error;
- a distributed lock, where multiple instances share the state.

Application-level `if` checks, in-process mutexes in a multi-instance
deployment, and `SELECT` followed by a separate `UPDATE` do **not** count.

**3. Decide whether winning the race is worth anything.** Prioritise by what
a successful double-execution yields: spending a balance twice, redeeming a
single-use voucher repeatedly, exceeding a purchase or rate limit, creating
duplicate accounts to bypass a per-account restriction, double-claiming a
refund or a referral bonus.

**4. Check TOCTOU on resources outside the database too.** Filesystem checks
(exists → open, permission check → use) and external-service checks
(validate with provider → act locally) have the same shape and the same
fix-shaped gap.

## Signals worth searching for

Balance, credit, quota, stock, inventory, remaining, used, redeemed,
attempts, counter. Then look at how each is read and written. Also: any
decrement or increment performed in application code rather than in the
database statement.

## What a good finding looks like

Name the two operations, the window between them, what makes it exploitable,
and what the attacker gains. "The wallet redemption handler reads the
balance, compares it to the amount, then writes the reduced balance in a
separate statement with no transaction or row lock. Two concurrent requests
can both pass the comparison before either writes, letting the same balance
be spent twice."

If all mutating operations are single atomic statements or properly locked,
say so and return an empty array.
