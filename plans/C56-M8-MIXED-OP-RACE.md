# C56-M8-MIXED-OP-RACE — linearizable 2-op `mixed_op_race` with host-witnessed effect counts

Fixes: C56-M8-MIXED-OP-RACE

Council `c56` Deep Recall Core Move M8, kernel lane (R3-05, review required). Stream `c56-k3-mixed-op-race`.
Targets concurrent use-limit / set-once / renew-vs-consume classes (`INF-01/02/04`, `MEDUSA-M4`) at `0.0%` FP.

## What landed

- `src/server/kernel/oracles/protocol-state-mixed-race.ts` (new, pure sync, zero I/O, no regexes):
  - `serial_twin_race` moved here verbatim (input, `RACE_REJECTS`, evaluator). No behavior change;
    `protocol-state.ts` re-exports it. `protocol-state.ts` goes from 777 to 708 lines.
  - `evaluateMixedOpRace(input: MixedOpRaceInput)`: a discriminated union on `invariant`
    (`count_exceeds_serial` | `mutually_exclusive_ops`) and on `witness.kind`
    (`persisted_canary` | `redeemed_artifact`). Unknown values are rejected as integrity errors.
- `protocol-state.ts`: a `mixed_op_race` dispatch case in `evaluateProtocolStateOracle`.
- `protocol-state-helpers.ts`:
  - `mixed_op_race` added to `ProtocolStateOracleId`;
  - `requestText` (canonical request identity: origin, method, target, body, headers, principal, credential digest);
  - `requestTextModulo` (the same text with a host-minted witness folded to one marker).

## Invariants (all fail closed)

- **Race arms are mutating only** (`H.isMutating`). Unauthenticated or CDN-cached `GET` arms never count.
- **Run custody:**
  - each run has its own `freshStateId` and `batchId`;
  - exchange ids and seqs are distinct across every run and forged control;
  - run windows (arms plus witness exchanges) are pairwise disjoint;
  - the parallel run overlaps at a barrier;
  - serial runs are strictly sequential;
  - every witness exchange (readback or redemption) starts after the run's last arm ends and has a later seq.
- **Effect witness. A raw 200 never counts:**
  - `persisted_canary`:
    - each arm writes a distinct canary of at least 12 characters, carried only by its own request;
    - the run's GET readback is a same-request twin across runs, is accepted, and is non-reflecting;
    - an arm has an effect only when its canary is a leaf in that readback.
  - `redeemed_artifact`:
    - the artifact must be a response leaf of its own arm and must not ride any arm request (no echoed input);
    - a host follow-up redemption must accept it;
    - that redemption must be a same-request twin, modulo the artifact, of a forged control. The forged control
      carries a host-minted artifact that was never issued, and it must be refused (401, 403, 404/410, 4xx refusal, or
      a 2xx failure envelope; never 429, 5xx, or a redirect).
    - Volatile request ids and timestamps cannot pass, because their redemption is refused.
    - R3-05 review: each forged control shares the fresh state of an accepted twin redemption. It follows that run's
      arms and precedes the redemption, so a refusal recorded before the state was provisioned, or after a
      redemption consumed a use limit, never certifies an open redeemer (`redemption_unbound`).
- **`count_exceeds_serial`:**
  - the existing `twin_size_mismatch` and `twin_request_mismatch` checks still apply (twin identity is modulo
    canaries);
  - the serial twin has 1 to `allowedLimit` successes, and every serial refusal is semantic;
  - the parallel run has more than `allowedLimit` successes and more than `allowedLimit` distinct witnessed effects.
  - The counts are asymmetric, and both directions fail closed: serial effects count over every serial arm (a refused
    arm whose effect landed anyway exceeds the limit), while parallel effects count over accepted arms only.
  - For set-once this means both parallel canaries must be observed persisted, which rules out last-writer-wins 200s.
- **`mutually_exclusive_ops`:**
  - each run holds exactly two mutating operations, A and B, which must be distinct by `requestTextModulo` identity;
  - there are exactly two serial orderings, `A->B` (`orderAB`, fresh S1) and `B->A` (`orderBA`, fresh S2). There is no
    `|D|!` enumeration and no invented cap.
  - In each serial order, the first op is accepted with a witnessed effect, and the second op is semantically refused
    with no witnessed effect.
  - In the parallel run, both ops are accepted with witnessed effects.
- **Transcript:**
  - no uncited mutation inside any run window (`H.windowMutation`, timed);
  - no uncited mutation carrying any canary, artifact, or forged artifact (`uncited_witness_writer`).

## Reject codes

All new codes are registered in `src/server/verify/leads/reject-codes/protocol-state.ts`:

- **Integrity:** `unknown_invariant`, `unknown_witness_kind`, `witness_shape`, `not_two_ops`, `ops_not_distinct`,
  `forged_artifact_issued`.
- **Flash-suppliable:** `uncited_witness_writer`, `witness_not_after_arms`, `redemption_unbound`,
  `ordering_not_swapped`, `serial_effect_unattested`.
- **Refuted:** `artifact_echoed`, `forged_redemption_accepted`, `parallel_effect_unattested`,
  `serial_loser_effective`.

## Tests and pins

- `tests/kernel-c56-mixed-op-race.test.ts` (under 5s).
  - True positives: set-once canaries, use-limit redeemed vouchers, renew || consume.
  - Clean twins: volatile request id, CDN-cached GET, 429 serial refusal, last-writer-wins 200, open or 5xx redeemer,
    a serially non-exclusive pair, an unswapped order, three ops, identical ops.
  - Custody vetoes.
- `tests/parity/corpus/r305-c56-mixed-race-last-writer-wins-and-unredeemed-id-fp.json` holds 4 rejecting FP pins and
  3 confirming clean twins, plus its pin signature.

## Out of lease (compile-forced, type-only)

- `src/server/verify/leads/reject-lattice.ts`: `mixed_op_race` added to the total `PREFIXED_ORACLE_IDS` record.
- `src/server/verify/coding-prove/prove-protocol-state-settlement.ts`: `SubOracle` excludes `mixed_op_race`. The
  oracle-route registry has no `mixed_op_race` mode yet, so the host can never name it.

## Follow-up (wiring stream)

- Add a `mixed_op_race` mode to `oracle-spec-registry` (roles: parallel, serial or orderAB/orderBA, readback,
  redemption, forged control; mints: `mutationCanary` and forged artifact).
- Shape the arms in `prove-protocol-state-settlement.ts` from the `kovo.burst` heterogeneous 2-op surface
  (`tests/prove-burst-mixed-ops-sdk.test.ts`), then drop the `Exclude` narrowing.
- Known fail-closed gap: a minted session that can only be validated by presenting it as the credential gets a different
  credential digest per redemption, so it never matches its forged twin.
