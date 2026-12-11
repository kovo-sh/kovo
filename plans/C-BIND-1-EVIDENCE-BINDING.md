# C-BIND-1: one kernel evidence-binding primitive plus a ratcheted guard (slice 1 of 2, audit ID ledger)

- Date: 2026-12-11
- Scope: new pure kernel support module `src/server/kernel/support/evidence-binding.ts` (`bindEvidence`), its first
  caller `src/server/kernel/oracles/anti-abuse-parity.ts` `evaluateAntiAbuseParity`, the reject-code table entry
  `operation_unbound` (`verify/leads/refuted-reject-codes.ts`), the regenerated `scripts/kernel-manifest.json`, the
  down-only baseline `scripts/evidence-binding-baseline.json`, and the guards
  `tests/kernel-evidence-binding-coverage.test.ts` / `tests/evidence-binding-matrix.test.ts`. Kernel lane (R3-05).
- Framing: defensive verification-kernel QA. More than 35 oracle P1s across BH37–BH56 accepted a control, readback or
  baseline that was not bound to the claim's object, principal, operation, request plane or baseline delta. Slice 1
  names those dimensions in one discriminated-union ADT and routes them through the existing helpers
  (`targetsExactObject`, `matchesBoundTerminalControl`, `credentialHeaderEntries`, `nonCredHeadersMatch`,
  `protocolOperationsAgree`, `isReadbackBoundToTarget`, `hasBracketingBaselineDelta`); an unobserved fact fails closed.

## Audit IDs

| ID                            | Surface                                                      | Defect (false positive)                                                                                                                                                                                                                                                                                                                                                              | Guard                                                                                                                                                                                                                                                                                                 |
| ----------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C-BIND-1-EVIDENCE-BINDING     | `src/server/kernel/support/evidence-binding.ts`              | No single binding primitive: every oracle re-derived (or skipped) object / principal / operation / request-plane / delta binding locally.                                                                                                                                                                                                                                            | `bindEvidence` + `tests/evidence-binding-matrix.test.ts` (bound and unbound case per dimension: anonymous 401 vs principal, route template vs exact id, other GraphQL op on the same path, missing baseline).                                                                                         |
| C-BIND-1-ANTI-ABUSE-OPERATION | `anti-abuse-parity.ts` `evaluateAntiAbuseParity` (fail-open) | Burst rows and the valid control were bound only by origin + method + path. On a single-endpoint transport a GraphQL control that is a different operation (with a per-guess varying document) or a JSON-RPC burst that rotates its method per guess confirmed "no mitigation" although the guessed operation was never shown unthrottled.                                           | `bindEvidence` `operation` requirement per burst row vs control -> `anti_abuse_operation_unbound`; corpus `c10-fp-abuse-oob-cbind1-operation-unbound-control` (2 FP pins + same-operation clean twin that still confirms).                                                                            |
| C-BIND-1-OPERATION-SENTINEL   | `evidence-binding.ts` operation dimension                    | Independent R3-05 review: two requests whose decodes share a codec sentinel opId (over-budget or ambiguous GraphQL document, unidentified persisted query, oversized body, unframeable or binary-only Engine.IO payload, opaque WebSocket frame, GraphQL / JSON-RPC / Socket.IO batch overflow tail) compared equal by plain `operationKey` equality, so different operations bound. | A sentinel opId is an unobserved fact (`unobserved_fact`), pinned against the live decoder in `tests/evidence-binding-matrix.test.ts`; corpus `c10-fp-abuse-oob-cbind1-review-operation-sentinels` and `c10-fp-abuse-oob-cbind1-final-review-socketio` (reviewer pins + sentinel pins + clean twins). |
| C-BIND-1-COVERAGE-RATCHET     | `tests/kernel-evidence-binding-coverage.test.ts`             | Nothing forced new oracles through a binding primitive.                                                                                                                                                                                                                                                                                                                              | Every `evaluate*` export in the kernel manifest calls `bindEvidence` or is listed in `scripts/evidence-binding-baseline.json`; the baseline must equal the unbound set and may never grow vs the merge base.                                                                                          |

## Notes

- The bug-hunt ledger entry `anti-abuse-parity.ts:evaluateAntiAbuseParity:fail-open` was not available on the
  authoring host; the fail-open above was established by running the new FP pins against the base kernel, where both
  confirm.
- Helpers stay where they are and are imported read-only: their files are leased by running BH47–BH56 streams. The
  only new logic in the primitive is fail-closed input handling (unobserved fact, blank or route-template object id).
- Residuals (follow-up, out of this lease):
  - Systemic refactor ticket C-BIND-1-CODEC-UNDECODED-FLAG (repeat-patch escalation). The kernel recognizes codec
    sentinels by their opId spelling, and three independent review passes each found sentinels the list missed:
    first GraphQL / persisted / oversized / batch overflow, then `engineio:malformed` / `engineio:oversized`, then
    `engineio:binary` / `msg:unknown`. The codec's own `isSocketIoDecodeFailure` set omits `binary` and cannot be
    imported from the kernel (codec-spine import ban). The fix is one typed undecoded flag, or one `operation-ir.ts`
    predicate, that every codec sets for EVERY opaque opId (no payload decoded); `bindEvidence` reads it and the
    marker list is deleted. That needs a lease on `protocol/operation-ir.ts` and `protocol/codecs/*`. Until then the
    matrix test pins every known sentinel against the live decoder. Codec opIds audited as naming no hidden
    operation: `engineio:control` / `upgrade` / `handshake` / `poll` and `msg:handshake` carry no payload;
    `next-action:<id>` and tRPC procedure lists keep their identity.
  - A typed WebSocket frame binds by its frame `type` alone (`msg:<type>`), so two frames of the same type that carry
    different payload operations bind. The codec contract defines that identity; the typed-flag ticket should
    revisit it.
  - A structured body the codecs cannot decode falls back to REST on both sides and binds on route alone. One example
    is a GraphQL document that mixes an anonymous operation with a named one, which the spec makes invalid. The same
    typed flag closes this.
  - Operations selected only by a request header on a REST route (method-override, `SOAPAction`-style, or
    target-action headers) are not bound by the operation dimension. Same residual as in BH36.
- Out of scope (slice 2, after BH47–BH56 land): migrate every baselined oracle onto `bindEvidence`, delete the local
  checks, and shrink the baseline to empty.
