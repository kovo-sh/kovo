# ADMIN-TEMPLATE-PREVIEW-STAGE2: privileged-actor arithmetic-only `compute_expr` policy (audit ID ledger)

- Date: 2026-12-11
- Branch: `agents/fix-admin-template-preview-stage2-policy`
- Decision: `ADMIN-TEMPLATE-PREVIEW-POLICY → a` (operator-approved).
- Scope: confirmation-kernel `compute_expr` (`src/server/kernel/oracles/compute-expr.ts`), its prove-host settlement
  wiring (`prove-host-settlement.ts` + sibling `prove-compute-expr-actor-boundary.ts`), and the reject lattice.
- Framing: defensive verification-kernel QA. A narrowing rule: every non-witness keeps the verdict unchanged.

## Audit IDs

| ID                            | Area                        | Defect                                                                                                                                                                                                                                                | Rule / clean-twin guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------- | --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ADMIN-TEMPLATE-PREVIEW-STAGE2 | `compute_expr` (both modes) | A sandboxed admin template preview (admin-authored template engine) confirmed `ssti` from host-minted arithmetic alone: the privileged actor is entitled to author templates, so arithmetic evaluation there is the feature, not a boundary crossing. | Rejects `privileged_actor_arithmetic_only` only when the host-attested actor privilege is `privileged` AND a declared lower-tier (`low`, else `anon`) persona's distinct, later, verbatim replay of the challenge-B (store) request is auth-denied (401 / 403 / typed envelope denial / login-sink redirect) without rendering the answer. `low` / `anon` / `undeclared` actors, no declared lower persona, a reachable or non-auth-refused (400 / 404) lower replay, a non-verbatim / early / id-aliased replay, and legacy receipts without actor attestation confirm unchanged. |

## Host attestation

- Actor privilege: `personaPrivilegeLookup` (`prove-persona-privilege.ts`, the one declared-role ladder; opaque labels
  stay `undeclared`). Stamped on the confirmed receipt as `actorPrivilege`.
- Lower replay: only for a `privileged` actor, ONE re-send of the challenge-B (store) request as the first configured
  declared `low` persona (else the first configured `anon` persona), credential headers stripped exactly like the
  anonymous control (`attestedAnonReplayHeaders`), that persona's broker credentials injected. A failed send is counted
  (`coding_prove.compute_expr.actor_boundary.replay_failed.*`) and leaves the verdict unchanged.

## Stage-2 next move

The reject reason names the Stage-2 move: prove an escape from the same template engine with oracle `file_boundary` or
`oob_custody`. Those oracles confirm on their own kernel custody; `compute_expr` carries no Stage-2 indicator field (the
host keeps no cross-round confirmed-verdict ledger, so such a field would have no producer).

## Residuals

- A framework that answers a cross-session CSRF-token mismatch with `403` makes a reachable surface look privileged-only
  to the lower replay (FN, never FP); `400` CSRF refusals keep confirming.
- An `anon`-only lower tier proves "authentication required", not "privileged-only": with no declared `low` persona, a
  privileged actor's arithmetic on any authenticated surface rejects (FN, by decision `a`). Declaring a `low` persona
  restores the precise boundary.

## Pins

- Rejecting FP corpus case `c55-fp-compute-expr-privileged-preview` (`kernelPins`: rejecting FP pins in both modes +
  confirming twins), run by `tests/compute-expr-privileged-stage2-policy.test.ts`, plus real-loopback prove-host cases.
