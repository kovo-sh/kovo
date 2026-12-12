# RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP — tie a white-box guard anchor to the probed route

> Status: P0 confirmation-kernel false positive. The fix is landed on `agents/fix-rbac-guard-anchor-route-binding-fp`, and R3-05 independent review is pending.

## Failure class

The FP was confirmed against a route that is deliberately open to every role (a `GET` users list). The `intra_tenant_rbac_bfla` premise was "host-verified", but it was built from these pieces:

- **Bare middleware anchor.** The anchor cited the *definition* of a `requireAdmin` middleware in another file, and nothing attached that definition to the probed route.
- **Unrelated denial.** The only lower-role denial came from an unrelated route.

The host stamped the probe's `operationKey` onto the premise. The kernel then checked `operationKey` equality, which passed by construction.

Root cause: in `src/server/discovery/audit/cam-guard-anchor-verifier.ts`, the TypeScript branch accepted the guard of any exported function or registration enclosing the anchor line. It never checked that this handler serves `operationKey`.

## Fix

**1. Host verifier (the soundness fix).**

- A `target`-scope anchor is accepted only when the anchored handler *is* the probed operation's own registration (`handlerServesOperation`).
- **Router registration.** It binds through its own literal `METHOD path`.
  - A declared parameter segment matches exactly one concrete wire segment, and literal segments must be equal.
  - A mount-prefixed or dynamic path binds nothing, so it fails closed.
- **Any other handler shape.** It binds only when the policy model routes a guard rule of that same handler (same file, symbol and span) to the operation. This compares through the shared `sameOperation` key shape.
- **Bare definitions.** A bare middleware or helper definition never binds. The new reject reason is `operation_unbound`, which is advisory in prove settlement through `guard_anchor_operation_unbound`.
- **Attested-sibling auto-resolution.** It now verifies the sibling guard against the sibling's *own* operation hint, then keys the premise to the probe as before.
- **`sibling` scope.** The kernel's C20/C21 router-bound shape is unchanged.

**2. Kernel (`intra-tenant-rbac.ts`).**

- For a `whitebox_guard` premise on a read probe, the claim is vetoed (`public_operation_veto`) when an explicit control exchange meets all of these conditions:
  - the actor is a same-tenant, authenticated, below-required-role actor, other than the probe itself;
  - the exchange is on the probed operation;
  - the response was a semantic 2xx.

## Not done (by design)

The brief asked for `routeTemplate` to be REQUIRED for `target` scope. That would be a no-op:

- **Already bound.** The kernel fact `operationKey` is minted from `METHOD + pathTemplate`, and `validatePremise` already rejects `premise.operationKey !== pf.operationKey`.
- **Stamped from the same fact.** The host would set `routeTemplate` from the same fact view, so the field would re-assert an already-checked identity and add no soundness.
- **Out-of-lease cost.** It would force type changes on out-of-lease producers (`role-premise-projection.ts`, `lead-admission.ts`, `sibling-role-attestation.ts`) and about 30 test fixtures.
- **Where the hole was.** The FP came from the host binding the wrong source site, and that is closed in item 1.

## Follow-ups

- **Polyglot branch** (`polyglotGuardHits`). It binds non-policy-class rules by file and line only. Apply the same operation binding with `rule.routeHint`.
- **`sibling` scope** (`bindProveGuardAnchor`). It derives `routeTemplate` from the probe itself, so `sameResourceRouter` cannot detect a sibling guard from an unrelated router. Bind the anchored registration's declared route prefix instead.

## Pins

- `tests/kernel-rbac-guard-anchor-route-binding-fp.test.ts`
- `tests/parity/corpus/r305-rbac-guard-anchor-route-binding-fp.json` (`kernelPins`: the FP rejects and the clean twin confirms; on base, the FP pin confirms)
