# TENANCY-HANDLE-SQUAT: standalone `tenancy_handle_squat` kernel oracle

Provenance for `Fixes: TENANCY-HANDLE-SQUAT`. Gap: `tenancy_canary` rejects a cross-tenant read when principal_a
reaches principal_b's object through a handle principal_b's own response issued (`victimIssuedHandle`). It cannot tell
a handed-over handle from one principal_a could predict or pre-register. This oracle proves predictability with
commitment-before-disclosure custody. It never widens `tenancy_canary`.

## S1 (this stream): pure kernel oracle

- `src/server/kernel/oracles/tenancy-handle-squat.ts`: `evaluateTenancyHandleSquat` is pure, synchronous, has zero
  I/O, and uses no wordlists, shape regexes or new numeric caps. It is a `CONFIRMATION_ENTRY_ROOTS` manifest root.
- `src/server/kernel/oracles/tenancy-location-id.ts`: export-only. It exposes the existing linear-time `mentions`
  custody as `exchangeMentions(f, id, planes)`, with no behavior change.
- Reject codes are classified in `src/server/verify/leads/reject-lattice.ts` / `refuted-reject-codes.ts`, as the AST
  totality test requires.

Shared gates:

- `originQuiesceReject` (required proof).
- Unique host `factLogSeq` on every hop (`missing_fact_log_order`).
- Distinct named tenants and personas (`same_persona`, `same_tenant_not_cross_tenant`). An anonymous principal_a
  gets `anon_prober_unsupported`.
- A high-entropy `victim_seed` mint owned by principal_b and bound to its seeding hop.
- The handle carries no ledger secret (`handle_predictability_unproven`).
- Fact-graph integrity, plus fact-id dedupe where a conflicting repeat fails.
- Batched or ambiguous targets are rejected (`ambiguous_target`).
- Denied control `D`: a third named tenant or a credential-free anonymous caller, after the seed, on the hit's bound
  operation (`missing_denied_control`, `handle_publicly_readable`).
- Window grant vetoes (`windowGrantVetoes` before the anchor, `isEffectiveGrant` after it) and the run-wide
  `priorRunGrantVeto`.

Witness `sequential_prediction` (`M1 -> Bc -> M2` + `D`):

- `M1` is a single plain read that carries `P` exactly and is denied or not found.
- `Bc` is a fresh static-collection create that seeds the canary and server-mints `P`. Minting means an exact JSON
  scalar leaf, or the REST empty-body `Location` child. `P` must be absent from `Bc`'s request.
- No principal_b-side exchange mentions `P` before `Bc`.
- `M2` repeats `M1`'s request plane and returns the canary bound to `P` as clean data.
- Before `M2`, no non-principal_b response carried `P` unless its own request also carried it.

Witness `pre_registration` (`Ca -> Cb -> Wb -> Wa -> Rb, Ra` + `D`):

- `Ca` and `Cb` are claims through one decoded operation (`bindEvidence`), with `H` at the same structural position.
- `H` was published to principal_a or to an anonymous caller before `Ca`, and the publishing request did not carry it.
- `Cb` shares no leaf first minted in `Ca`'s response.
- `Wb` and `Wa` write the two canaries through one operation on `H`.
- `Rb` sees its own canary and never principal_a's (`shared_channel_bidirectional`).
- `Ra`, a read of the same target as `Rb`, returns principal_b's canary.

Tests: `tests/kernel-tenancy-handle-squat.test.ts` covers both witnesses (REST JSON leaf, REST `Location`, GraphQL
selector, pre-registration), the six clean-twin rejection rows, the shared gates, and a non-interference pin.

Parity pin: `tests/parity/corpus/tenancy-handle-squat-fp.json` is a REST `Location` Witness A transcript. The parity
harness runs it through `tenancy_canary`, which must reject it (`victim_object_binding_missing`). The unit suite loads
the same JSON and asserts that `evaluateTenancyHandleSquat` confirms it. Gate registrations for S1 are the
`TENANCY_PINS` entry, the fp-signature entry, the outcome-census pins, and the unwired-export ticket
(`TENANCY-HANDLE-SQUAT-S2`).

Non-interference finding: every Witness A shape confirmed here is still rejected by `evaluateTenancyCanary`. That oracle
rejects through `victim_object_binding_missing` or `missing_publicness_control`, not through `victimIssuedHandle`. A REST
record whose own `id` is `P`, with an anonymous control, is a plain IDOR that `tenancy_canary` already confirms, because
`victimIssuedHandle` exempts the bound object id. Both oracles agree on that true positive.

## TENANCY-HANDLE-SQUAT-S2 (next stream): host wiring

- Retire the `scripts/unwired-baseline.json` ticket for `evaluateTenancyHandleSquat` once it has a production caller.

- Bind `evaluateTenancyHandleSquat` on the `createKernel()` facade (`kernel/index.ts`) and in
  `prove-host-settlement.ts`.
- The host must pass every proof-window exchange in `transcript`. The custody, handoff and publication scans are only
  as complete as that transcript.
- Add a parity-corpus dispatch for `tenancy_handle_squat`. Until then the corpus cannot invoke this oracle, so S1's
  six clean-twin rejection rows live in the unit suite.
