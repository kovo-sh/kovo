# QA-SETTLEMENT-REJECT-CODES-CLOSED-UNION — settlement reject codes registered per family (settlement-evidence-trust 2/2)

- Date: 2026-12-12
- Scope: `src/server/verify/leads/reject-codes/**`, `src/server/verify/leads/reject-lattice.ts` (doc pointer only),
  `src/server/verify/coding-prove/prove-timing-dose-settlement.ts`, and
  `tests/settlement-reject-code-registration-guard.test.ts`.
- Framing: defensive verification QA. Part 1 (`2911f0a44`) made an unregistered / unknown reject code classify
  `'inconclusive'` instead of `'refuted'` and closed the timing-dose settlement's pre-kernel codes. It left a shrink-only
  `PENDING_REGISTRATION` allowlist of 41 `<file>:<code>` entries (39 distinct settlement codes) that were still unregistered. Part 2 registers every one of them
  and deletes the allowlist.
- `scratch/structural/settlement-evidence-trust.md` and the proof branch `agents/bh-proof-9499a8723-12` were not reachable
  from the worker worktree, so the brief and the Part 1 commit are the spec.
- Not a confirmation-kernel change: no path in this diff is in `scripts/kernel-manifest.json`, so no R3-05 parity pin is
  needed.

## Audit IDs

| ID                                    | Surface                                              | Defect                                                                                                                                                                                                                                                       | Fix and guard                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| QA-SETTLEMENT-REJECT-CODES-CLOSED-UNION | `reject-codes/<oracle>.ts` host tables               | 39 settlement-emitted codes (file-boundary, tenancy / secondary-FK / handle-squat, compute_expr, OOB, auth_state_machine, header_contract, signed_url, intra_tenant_rbac, temporal_revocation, and shared relay fallbacks) were classified only by the unknown-code fallback. A regression to that fallback would turn every one of them back into a lead-poisoning refutation. | Each code is a `host` entry `'inconclusive'` in its owning family registry. Codes shared across families, or with no owning registry, go in `shared.ts` (`custody_oracle_rejected`, `kernel_class_unresolved`, `evidence_not_in_fact_log`, `missing_authentication_rejected`). Runtime classes do not change: every code already resolved to `'inconclusive'`. |
| QA-SETTLEMENT-REJECT-CODES-CLOSED-UNION | `prove-timing-dose-settlement.ts` kernel-relay fallback | The `machineCode('custody_oracle_rejected', ...)` fallback was an untyped literal outside the closed union.                                                                                                                                             | `shared.ts` exports the closed union `SharedSettlementRejectCode`. The settlement types the fallback against it, so an unregistered fallback is a compile error, like the `TimingDoseSettlementRejectCode` pre-kernel helper.                                                                                                                                                                                                                                                      |
| QA-SETTLEMENT-REJECT-CODES-CLOSED-UNION | `tests/settlement-reject-code-registration-guard`    | The forward-totality guard tolerated a pending allowlist.                                                                                                                                                                                                    | The guard is renamed from `settlement-reject-code-totality` and keeps one authoritative copy. It runs in under 5 s and checks four things. Every AST-extracted `prove-*-settlement.ts` reject literal must be registered (no allowlist). The only settlement literals allowed to classify `'refuted'` are the exact set of host-observed target refutations (`prove-rbac-settlement.ts:probe_not_ok`). Each bh-proof-9499a8723-12 host evidence gap must be one registry's `'inconclusive'` host code. Unknown codes must stay `'inconclusive'`. |

## Residuals (follow-up streams, out of lease)

- Per-family closed unions in the other `prove-*-settlement.ts` files. Each file's `reject` / `rejectedSettlement` call
  sites still pass `string` literals. The registry tables these files would type against now exist. Adopting them means
  exporting a `<Family>SettlementRejectCode` (`keyof typeof HOST`) per registry and typing that settlement's helper or
  `SettlementRejection<C>` against it, one settlement lease per stream. Until then the AST guard above enforces the same
  invariant in under 5 s.
- `MissingAuthenticationRejectCode` kernel literals (`kernel/support/missing-authentication.ts`) relay through the
  settlement via `res.rejectedBy`, and no registry classifies them. They fail safe to `'inconclusive'`. Registering them
  is a kernel-support classification decision for that family's stream.
