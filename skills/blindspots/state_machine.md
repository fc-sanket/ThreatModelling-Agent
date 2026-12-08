# Pass: State Machine and Workflow Bypass

## Why STRIDE misses this

STRIDE threatens *components*. A workflow bypass lives in the relationships
*between* operations — the order they are supposed to happen in. A data flow
diagram shows that an order-status endpoint exists; it cannot show that the
order lifecycle is `pending → paid → shipped` and that nothing enforces the
arrow. Every individual endpoint looks correctly authenticated, because each
one is. The flaw is that the sequence is never checked.

## Method

**1. Reconstruct the intended lifecycle.** Find the entities with a status,
state, stage, or phase field. Enumerate the values it can take. Those are
your states. Common ones: order (pending → paid → shipped → delivered),
account (invited → registered → verified → active → suspended), document
(draft → submitted → approved → published), subscription, refund, KYC flow,
password reset, multi-step signup.

**2. Draw the legal transitions.** Which state can follow which? Which are
terminal? Which should be irreversible — can an approved document return to
draft, can a refunded order be refunded again?

**3. For each transition, find the guard.** Locate the code that performs
the transition and ask what it checks *before* writing the new state:

- Does it check the **current** state, or just set the new one?
- Does it check the **caller's right** to make this specific transition?
- Can the client **supply the target state directly** — a `status` field in
  a request body that is written through to the record?
- Can a transition be **replayed**, applying twice what should apply once?

**4. Look for the steps that can be skipped entirely.** A multi-step flow
where each step is its own endpoint usually lets a caller invoke step 3
without ever completing steps 1 and 2. Payment, verification, approval, and
terms-acceptance steps are the ones worth skipping, so check those first.

**5. Check the economically interesting direction.** Not every bypass
matters. Moving an order to `cancelled` early is usually harmless; moving it
to `paid` is not. Prioritise transitions that skip payment, skip
verification, skip approval, or restore a consumed entitlement.

## Signals worth searching for

Status assignment from request input; update operations that set a state
field without a corresponding condition on the current state; endpoints
named for a workflow step; state fields in request schemas; enum values that
appear in a model but never in any guard condition.

## What a good finding looks like

Name the entity, the specific illegal transition, what the guard omits, and
what the attacker gains. "The order status endpoint accepts any value of
`status` from the request body and writes it to the order without checking
the current state, so a caller can move their own order from `pending`
directly to `shipped`, skipping payment."

If the system has no multi-step workflows and no entity with a lifecycle,
say so and return an empty array.
