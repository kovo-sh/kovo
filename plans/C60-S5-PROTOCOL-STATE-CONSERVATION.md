# C60-S5 — Protocol-state and conservation oracles: host order and observed operations

Ticket: `C60-S5-PROTOCOL-STATE-CONSERVATION`. Execution stream: `C60-EVIDENCE-VIEW-EXEC` (Wave 2). Parent:
[`C60-TYPED-KERNEL-EVIDENCE-VIEW`](C60-TYPED-KERNEL-EVIDENCE-VIEW.md).

## Closed in this slice (three held kernel P1s)

| Audit ID                       | Oracle / site                                                                    | Defect                                                                                                                                                                                                                                                                                                                                | Fix                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------ | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `C60-S5-CONSERVATION-STRADDLE` | `conservation.ts` `twinOrderError` and the twin-interleave check                 | `seq` is completion-ordered. A mutation whose seq sat inside `(before, after)` could still have been sent before the before-read completed, or still be in flight when the after-read was sent. Serial mutations could also overlap. In each case the delta was attributed to the wrong window.                                       | Every arm is a host `WindowArm` (`seq` plus the prove-host `sentOrder` / `doneOrder` stamps), ordered by `host-window.ts` `precedes`. Once either arm of a pair is stamped, both must be stamped and `done < sent`. A one-sided stamp fails closed. Only wholly unstamped (untimed simulation) pairs fall back to seq.                                                                                                                                                                                         |
| `C60-S5-STEPUP-ORDERING`       | `protocol-state.ts` `evaluateStepUpFactorBypass` / `loginCustody`                | Control ordering compared completion `seq` only. A denied wrong-factor or unauth control still in flight when the before-readback ran could commit the effect that the factor-less probe is credited with. The window veto also ran with `timed=false`, so an unspanned uncited mutation outside the seq window was skipped silently. | `protocol-state-helpers.ts` `spanPrecedes`: if either arm is spanned, both must be, with `a.endedAtMs <= b.startedAtMs` (touching spans count as ordered, as in `windowMutation`). One-sided spans fail closed; unspanned pairs stay seq-only. The window veto is `timed` once any cited arm is spanned. The login stage orders enrollment → controls → wrong-factor readback → probe in the same way.                                                                                                         |
| `C60-S5-MASS-DUP-KEY`          | `protocol-state-mass-premise.ts` decode of the twin operation and readback views | `decodeOp` decoded `requestJson` with the codec's last-wins `JSON.parse` fold. A body that repeats a decoded key (also in escaped spelling) can name a different operation to a first-wins server. The twin operation check and the readback grouping then bound a shadowed operation.                                                | `observedOp` decodes through the shared observed-operation primitive (`requestOperation` + `isObservedOperation`). A repeated decoded key in any JSON carrier, or a codec sentinel opId, is unobserved (`null`). The twin check rejects `twin_operation_mismatch` and the readback view is dropped (`readback_mismatch`). `decodeOp` stays as the codec decode for route and batch parity and the settlement opId hint. Control operation identity already goes through `bindEvidence`, which is repeat-aware. |

## Verification

- `tests/kernel-c60-s5-protocol-conservation.test.ts`: 14 cases in under 1 s. All 10 FP variants confirm on the pre-fix
  kernel; the stamped and spanned clean twins confirm both before and after the fix.
- Rejecting FP corpus case `r305-c60-s5-conservation-straddle-and-mass-dup-key-fp` holds:
  - `c23Pins`: 4 conservation straddle variants plus a host-stamped clean twin;
  - `r305Pins`: 3 repeated-key variants plus the GraphQL clean twin.

  The new test file is the only runner for these pins: neither file-prefix harness picks up the `r305-c60-` name. The
  case's proof-receipt path stays unconfirmed (`proof_receipt/none:receipt_unbuildable`).

- Existing suites stay green with no verdict flips: c13 protocol-state, c56 mixed-op race and credential rotation,
  c21 step-up, session elevation, conservation multiset / FP reconcile, c23 wire-leaves, r305 mass-assign.

## Not done: the EvidenceView migration is blocked on a sealing adapter (follow-up)

None of the eight target files can leave `scripts/evidence-view-pending.json` yet. Their custody reads (`seq`,
`requestJson`, `responseBody`) have nowhere legal to move:

1. No production caller seals an `EvidenceView` from host transcripts or witnessed exchanges. `sealLiveEvidenceView`
   has no `src/**` caller, and the firewall exempts only `seal.ts` from rules 1 and 2. A `HostTranscriptEntry` /
   `WitnessedWireExchange` / `ProtocolExchange` → `SealInput` adapter therefore has to live in `seal.ts` (or a new
   custody-owner file registered in `scripts/brand-registry.json`). Both are outside this slice's lease.
2. The view exposes neither the decoded request (`requestJson` / decoded operation) nor the response JSON of a requested
   exchange through a public accessor that these oracles could use (`bind()` decodes the operation only internally).
   `view.decodedOperation()` / `view.walkPayload()` do not exist yet.
3. Live custody (`sealLiveEvidenceView`) leaves every unstamped pair `unordered`. The step-up / mass-assign / c21 / c13
   `@kernel` fixtures are untimed, so migrating to live custody without a stamped-fixture sweep would flip dozens of
   existing TP verdicts (35 in a trial run) out of lease. The protocol-state arms also carry wall-clock spans, not prove-host
   `sentOrder` / `doneOrder` stamps, so `SealInput.sent` / `done` has no source for them.

Interim effect on firewall debt in the touched files: `conservation.ts` 14 → 4, `protocol-state.ts` 38 → 29,
`protocol-state-helpers.ts` 23 → 25 (the seq fallback of `spanPrecedes`). The remaining debt is unchanged.

Follow-up slice `C60-S5B-PROTOCOL-SEALING-ADAPTER` (lease: `seal.ts`, `types.ts`, `scripts/brand-registry.json`,
`non-authz-dispatch.ts`, `prove-protocol-state-settlement.ts`, and the 8 oracle files):

- add a seal-owned transcript adapter plus `decodedRequest` / `requestJson` accessors;
- forward `sentOrder` / `doneOrder` on protocol-state arms from the host shapers;
- forward the raw request body beside the pre-parsed `requestJson`, because a host-folded `requestJson` object cannot
  reveal a repeated key;
- then migrate the oracles and prune them from the pending list.

`protocol-state-jwt.ts` was already absent from the pending list (it has no custody reads), so its uncorroborated
tamper kind is untouched here.
