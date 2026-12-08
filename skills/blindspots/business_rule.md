# Pass: Business Rules and Client-Supplied Values

## Why STRIDE misses this

These are not implementation bugs — the code does exactly what it was
written to do. The flaw is in which party the business decision trusts. No
category in STRIDE prompts "is the price in this request the price the
server believes?", and the data flow diagram shows a legitimate, correctly
authenticated flow carrying it.

## Method

**1. Find the decisions with money or entitlement attached.** Pricing,
discounts, totals, shipping cost, tax, refunds, credit, loyalty points,
quotas, trial eligibility, seat counts, feature access.

**2. For each, ask where the authoritative value comes from.** The failure
pattern: a value the client sends is used for a decision the server should
have made from its own data.

- Is **price** read from the request, or looked up server-side from the
  product id at the moment of the transaction?
- Is **quantity** validated — non-negative, integer, within stock, within a
  per-order limit? Negative quantities producing negative totals is a
  recurring and expensive bug.
- Is the **total** recomputed server-side, or accepted as submitted?
- Is a **discount or coupon** re-validated at checkout — still valid, not
  expired, applicable to these items, not already used, within its
  per-customer limit — or trusted because it was validated when applied?
- Is **shipping, tax, or currency** derived from the request in a way that
  lets a caller select a cheaper rate than they are entitled to?

**3. Check the limits that exist only as policy.** Maximum order value,
minimum spend for a discount, one-per-customer, refund within N days,
maximum redemptions. Each is a rule someone wrote down. Find where it is
*enforced* in code, and confirm it is enforced on the server at the moment
of the transaction rather than in the UI or at an earlier step.

**4. Look for compositions nobody priced.** Rules that are individually
sound but combine badly: stacking discounts that were each meant to be
exclusive, a referral bonus claimable by referring yourself, a refund that
returns more than was paid because a discount was applied after the refund
amount was calculated, a loyalty-point conversion that round-trips at a
profit.

**5. Consider the authenticated insider.** These weaknesses are usually
reachable only by a legitimate, logged-in user doing something unintended.
That is the realistic attacker here, and it does not make the finding less
serious.

## Under the blind profile

Reason from the business description: which values would a client plausibly
send, and which decisions depend on them? Keep it conditional — "if the
order total is accepted from the request rather than recomputed from the
catalogue, a caller could set their own price".

## What a good finding looks like

Name the decision, the value, who supplies it, and the gain. "The quick-order
endpoint accepts unit price and quantity in the request body and creates the
order from those values without re-reading the catalogue price, so a caller
can purchase at a price of their choosing."

If every monetary and entitlement decision is made server-side from
server-held data, say so and return an empty array.
