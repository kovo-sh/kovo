# C47-MWPI-W0-K1: fail-closed tenancy proof-window soundness (audit ID ledger)

- Date: 2026-12-09
- Scope: `src/server/kernel/oracles/tenancy-window-soundness.ts` (new confirmation-kernel leaf), `tenancy-canary.ts`,
  `tenancy-context-swap.ts`, and the reject lattice (`src/server/verify/leads/{reject-lattice,refuted-reject-codes}.ts`).
- Framing: defensive verification-kernel QA for multi-worker probe isolation. Tightening only: no previously rejected input
  can now confirm.

## Audit IDs

| ID                | Surface                                          | Defect                                                                                                                                                                                                                               | Guard                                                                                                                                                                                                                                                                           |
| ----------------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C47-MWPI-W0-K1    | tenancy canary proof window (anchor -> readback) | A sibling worker's mutation on the same origin could cause the victim readback change. Mutations answering a non-`ok` outcome (partial-commit 5xx, 2xx error envelope) were skipped, and there was no broker quiescence attestation. | `OriginQuiesceProof` ADT, fail-closed when supplied (`origin_unquiesced`, `foreign_mutations_in_window`, `origin_quiesce_uncertain_epoch`, `origin_quiesce_epoch_mismatch`, `origin_quiesce_proof_invalid`); `mutationMayHaveCommitted` keeps PRG 3xx / 202 / 5xx in the window |
| C47-MWPI-W0-K1-02 | delete readback / probe                          | A no-op delete (`deletedCount: 0`) or an HTML / 429 / 5xx readback of a JSON anchor credited a deletion.                                                                                                                             | `delete_probe_zero_affected`; `readbackUnsound` -> `victim_canary_not_deleted`                                                                                                                                                                                                  |
| C47-MWPI-W0-K1-03 | stale credential generation                      | Exchanges from a superseded session generation earned control / readback credit.                                                                                                                                                     | `evidenceInvalid: 'stale_generation'` -> `after_readback_session_unverified`, `stale_generation_evidence`, no denied-control credit                                                                                                                                             |
| C47-MWPI-W0-K1-04 | baseline read: post-baseline intervening mutation | R3-05 review: `mutationMayHaveCommitted` alone dropped main's any-2xx floor, so a 2xx typed-denial (committed) share of the victim object after the attacker baseline confirmed. | Post-baseline check keeps `isHttp2xx \|\| mutationMayHaveCommitted` -> `intervening_victim_mutation` |

## Pins

- Corpus: `tests/parity/corpus/c47-fp-tenancy-cross-worker-delete-cascade.json` (`side: fp`, `intervening_mutation`).
- Corpus (R3-05 review): `tests/parity/corpus/v10-tenancy-canary-c47-review-typed-denial-share-after-baseline-fp.json` (`intervening_victim_mutation`).
- Rung-1: `tests/kernel-tenancy-window-soundness.test.ts` (6-row adversarial clean-twin checklist).

## Follow-up (W1-S3)

- Mint `originQuiesceProof` and `evidenceInvalid` on every live settlement (`LiveTenancySettlementInput`); no producer exists yet.
