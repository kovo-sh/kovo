# BH102 bug hunt: field-scope mask replays bind the probed object (audit ID ledger)

- Date: 2026-12-11
- Scope: the `field_scope_rls` confirmation kernel (`src/server/kernel/oracles/field-scope-rls.ts`, mask bracketing
  step 4). R3-05 kernel lane. No new reject codes (reuses `witness_session_unobserved`, already in the lattice).
- Framing: defensive verification-kernel QA. A bracketing mask has to be a replay of the privileged read of the same
  object and field. A replay that asks for another projection says nothing about whether the field is masked.

## Audit IDs

| ID    | Surface                                       | Defect (false confirmation) | Guard |
| ----- | --------------------------------------------- | --------------------------- | ----- |
| BH102 | `evaluateFieldScopeRls` mask bracketing (C-BIND-2D) | Fingerprint `src/server/kernel/oracles/field-scope-rls.ts:evaluateFieldScopeRls:control-not-bound-to-object`. Masks were selected by `sameConcreteTarget`, which accepts any REST body, and bound by `bindEvidence` on the `operation` and `principal` dimensions only (the REST operation check is the operation key). `classifyMask` reads an absent field as `masked`. So `p_low` replays of `POST /people/query {id, fields:[name]}` bracketed a `GET /people/export` witness that returns the field, against a privileged `POST /people/query {id, fields:[salary]}`. The oracle confirmed even though `p_low` is entitled to the field (clean twin). | Each bracketing mask must also bind on the `object` dimension via `impact_step` (`sameImpactTarget`): same method, exact target, decoded operation, canonical args and byte-identical request payload as the privileged read. A mask for another projection is unbound as `object_not_exact`, which is missing evidence: the oracle rejects with the non-refuted `witness_session_unobserved` (deferred until after the refuting checks, as in BH64). It never confirms. The same masks must also bind on `requestPlane` (`nonCredHeadersMatch`: the same non-credential, non-volatile headers as the privileged read). A header can reshape the projection (a field-mask, `Prefer` or `Accept` selector) or drop a scope header. Per-persona anti-forgery values (`isSessionCaptureHeader`) bind by name only, so real exact replays still bind. A request-plane mismatch is downgraded to missing evidence (`witness_session_unobserved`): a reshaped replay shows nothing about whether the bypass was closed, so it must never let a retest report `fixed`. Operation and principal contradictions keep refuting as `witness_session_unbound`. Exact replays still bracket and confirm. Pins: `tests/field-scope-mask-object-binding.test.ts` (both sides another projection; one side another projection; clean twin with exact replays confirms) and parity corpus `bh102-field-scope-rest-mask-other-projection-fp` (signature `field_scope_rls/witness_session_unobserved`; confirmed on main). R3-05 review pins: `r305-bh102-review-field-scope-trailing-slash-mask-fp`, `r305-bh102-review-field-scope-body-view-selector-mask-fp` (both `witness_session_unobserved`, confirmed on main) `r305-bh102-review-field-scope-header-projection-mask-fp` (still open after the first fix, which is why the request-plane binding was added) and round 2 `r305-bh102-review2-field-scope-prefer-minimal-mask-fp` (both `witness_session_unobserved`, confirmed on main). Round 3 `r305-bh102-review3-field-scope-anti-forgery-denial-mask-fp` (anti-forgery name parity; `witness_session_unobserved`, confirmed on main). Unit clean twin: per-persona CSRF header values still confirm. |

## Notes

- Mask selection (`sameConcreteTarget`) is unchanged on purpose. It stays wide so that any `p_low` canonical-op read that
  saw the canary still vetoes (`mask_unstable`), and any non-policy replay still fails closed (`mask_not_policy`). Only
  the bracketing proof gets narrower.
- Open residual (follow-up, not BH102): `requestPlane` drops whole credential headers and volatile headers, so a
  projection selector carried in a cookie, an always-credential header name, or `user-agent` still binds. This was
  already confirmed on main.
- Accepted trade-off (R3-05 round 3, P2): an object mismatch is missing evidence, and missing outranks a contradiction
  in `bindEvidence`. So a stale-credential mask that also sends another body now rejects as non-refuted
  `witness_session_unobserved` instead of `witness_session_unbound`. It never confirms.
- Existing contradiction pins (cross-origin mask, stale credential) still refute as `witness_session_unbound`, because
  their bodies match and the operation or principal dimension contradicts.
